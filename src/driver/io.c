/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Data path and volume IOCTLs.
 *
 * Reads: the caller's IRP goes straight to the lower device (its MDL receives the
 * ciphertext), and a worker decrypts in place on completion.
 * Writes: a worker encrypts into its own preallocated bounce buffers and writes
 * them with preallocated IRPs; two chunks are in flight per worker. Nothing on
 * the I/O path allocates memory, so paging I/O makes progress under memory
 * pressure. */

#include "winluks.h"

#define WORK_READ_DECRYPT   ((PVOID)1)
#define WORK_WRITE          ((PVOID)2)
#define WORK_READ_FALLBACK  ((PVOID)3)
#define WORK_FLUSH_FALLBACK ((PVOID)4)
#define WORK_FAST_WRITE     ((PVOID)5)  // try_fast_write from a worker (do_write if it can't)
#define WORK_FORWARD_READ   ((PVOID)6)  // forward_read from a worker

static bool try_fast_write(wl_volume* vol, PIRP Irp, uint64_t offset, ULONG length);
static void forward_read(wl_volume* vol, PIRP Irp);

#define VOL_VENDOR          "WinLUKS"
#define VOL_PRODUCT         "LUKS volume"
#define VOL_REVISION        "0.1"

/* ------------------------------------------------------------------------
 * Crypto
 * ------------------------------------------------------------------------ */

/* Round keys live in XMM registers while AES-NI runs, and the kernel copies registers to memory behind our back when an
 * interrupt comes: XMM0-5 into a trap frame, the others if it switches threads on the way out. At DISPATCH_LEVEL only the
 * trap frame remains, and the callers burn their stack. That wasn't enough: once in about 80 closes L14 still found a piece
 * of the key where a trap frame has XMM0-5, at a place no burn had reached (F12 did after a hybrid shutdown). So no
 * interrupt comes while AES-NI has keys in registers, in pieces of 8 KiB (measured: 1 us for XTS, 6 us for CBC, which can't
 * be done in parallel). The registers are cleared before interrupts are allowed again.
 *
 * The software cipher (processors without AES-NI) needs 150 to 400 us for as little as 4 KiB, much too long without
 * interrupts: it runs at DISPATCH_LEVEL, and an interrupt can leave parts of its registers in memory.
 *
 * What the ciphers leave on the stack the callers burn: the workers when they exit, the others right after
 * (borrowed_crypt, the open). */
void wl_crypt_iv(wl_volume* vol, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out, ULONG len, bool hw) {
    while (len) {
        ULONG n = min(len, 8 * 1024); // (a multiple of any sector size)

        if (hw) {
            bool on = wl_stop_interrupts();

            luks_crypto_crypt(vol->crypto, encrypt, iv, vol->iv32, in, out, n, true);
            wl_allow_interrupts(on);
        } else {
            KIRQL irql = KeGetCurrentIrql();

            if (irql < DISPATCH_LEVEL)
                KeRaiseIrql(DISPATCH_LEVEL, &irql);

            luks_crypto_crypt(vol->crypto, encrypt, iv, vol->iv32, in, out, n, false);

            if (irql < DISPATCH_LEVEL)
                KeLowerIrql(irql);
        }

        iv += n >> 9;
        in += n;
        out += n;
        len -= n;
    }
}

// payload_pos: byte offset within the payload. in and out may alias.
void wl_crypt(wl_volume* vol, bool encrypt, uint64_t payload_pos, const uint8_t* in, uint8_t* out, ULONG len) {
    bool hw = vol->hw_aes;
    XSTATE_SAVE xs;

    if (hw && !NT_SUCCESS(KeSaveExtendedProcessorState(WL_XSTATE_MASK_CRYPT, &xs)))
        hw = false;

    wl_crypt_iv(vol, encrypt, (payload_pos >> 9) + vol->iv_tweak, in, out, len, hw);

    if (hw)
        KeRestoreExtendedProcessorState(&xs);
}

/* AES-NI on a stack the driver doesn't own (the requester's thread for fast writes, a
 * DPC's or any thread's for reads decrypted in their completion routine), extended state
 * saved by the caller. Such a thread lives on (the lazy writer, a system worker), so what
 * the cipher left on the stack is zeroed right away (the caller made sure
 * WL_BORROWED_STACK_MIN of stack is left). */
static void borrowed_crypt(wl_volume* vol, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out, ULONG len) {
    wl_crypt_iv(vol, encrypt, iv, in, out, len, true);
    luks_burn_stack();
}

/* ------------------------------------------------------------------------
 * Workers
 * ------------------------------------------------------------------------ */

static void log_dead(wl_volume* vol, const char* what, ULONG code) {
    if (InterlockedIncrement(&vol->dead_refusals) <= 30)
        LOG("volume %lu: refused after teardown: %s %08lx\n", vol->number, what, code);
}

/* The status for a request to a torn-down volume. After the underlying device went away
 * the volume behaves like a drive whose medium was removed: DO_VERIFY_VOLUME is set and
 * requests fail with STATUS_VERIFY_REQUIRED, so the mounted file system verifies the
 * volume, fails to (its reads, sent with SL_OVERRIDE_VERIFY_VOLUME, get
 * STATUS_NO_SUCH_DEVICE) and marks it dismounted. Otherwise NTFS keeps the volume mounted
 * forever: its dismount aborts on the first failed log write, and as a non-PnP device we
 * can't send it the removal notifications a disk volume gets. */
static NTSTATUS dead_status(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);

    if ((vol->devobj->Flags & DO_VERIFY_VOLUME) && !(IrpSp->Flags & SL_OVERRIDE_VERIFY_VOLUME)) {
        if (Irp->Tail.Overlay.Thread)
            IoSetHardErrorOrVerifyDevice(Irp, vol->devobj);
        return STATUS_VERIFY_REQUIRED;
    }

    return STATUS_NO_SUCH_DEVICE;
}

/* The status of a request the lower device has answered, for the file system's IRP.
 * STATUS_VERIFY_REQUIRED is about the lower device: passed on as it is, the file system would
 * verify that one, or ours in a state we know nothing of, and may never let go. Such a request
 * waits for a worker to verify the medium (hold_irp); one that gets here can't, or overrides
 * the check and is refused all the same: the medium is taken for lost. */
static NTSTATUS lower_status(wl_volume* vol, PIRP Irp, NTSTATUS Status) {
    if (Status != STATUS_VERIFY_REQUIRED)
        return Status;

    wl_medium_lost(vol);
    return dead_status(vol, Irp);
}

/* A request that the lower device answered with STATUS_VERIFY_REQUIRED (so it did nothing)
 * waits until a worker has verified the medium: then it's sent again, or fails like all the
 * others if the medium isn't there any more. Returns false if it can't: the volume is closed
 * already (dead_status says the same), or its medium can't be told from another.
 * At up to DISPATCH_LEVEL. The request keeps its rundown reference. */
static bool hold_irp(wl_volume* vol, PIRP Irp) {
    bool held = false, wake = false;
    KIRQL irql;

    if (vol->detached_header || (IoGetCurrentIrpStackLocation(Irp)->Flags & SL_OVERRIDE_VERIFY_VOLUME))
        return false;

    KeAcquireSpinLock(&vol->queue_lock, &irql);
    if (vol->state != WINLUKS_STATE_DEAD) {
        InsertTailList(&vol->held, &Irp->Tail.Overlay.ListEntry);
        wake = !vol->verify_wanted;
        vol->verify_wanted = true;
        held = true;
    }
    KeReleaseSpinLock(&vol->queue_lock, irql);

    if (wake)
        KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, 1, false);
    return held;
}

static void queue_irp(wl_volume* vol, PIRP Irp, PVOID work) {
    KIRQL irql;

    Irp->Tail.Overlay.DriverContext[0] = work;

    /* Sending a small request down takes microseconds: it doesn't wait behind requests that
     * keep a worker busy for the whole of a large transfer (the file system may be waiting
     * for it, holding up those large requests in turn) */
    KeAcquireSpinLock(&vol->queue_lock, &irql);
    InsertTailList(work == WORK_FAST_WRITE || work == WORK_FORWARD_READ ? &vol->quick : &vol->queue,
                   &Irp->Tail.Overlay.ListEntry);
    KeReleaseSpinLock(&vol->queue_lock, irql);

    KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, 1, false);
}

static void finish_irp(wl_volume* vol, PIRP Irp, NTSTATUS Status, ULONG_PTR info) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);

    if (Status == STATUS_VERIFY_REQUIRED && hold_irp(vol, Irp))
        return;
    Status = lower_status(vol, Irp, Status);

    if (NT_SUCCESS(Status)) {
        if (IrpSp->MajorFunction == IRP_MJ_READ) {
            InterlockedIncrement64(&vol->reads);
            InterlockedAdd64(&vol->bytes_read, (LONG64)info);
        } else if (IrpSp->MajorFunction == IRP_MJ_WRITE) {
            InterlockedIncrement64(&vol->writes);
            InterlockedAdd64(&vol->bytes_written, (LONG64)info);
        } else if (IrpSp->MajorFunction == IRP_MJ_FLUSH_BUFFERS)
            InterlockedIncrement64(&vol->flushes);
    } else {
        InterlockedIncrement64(&vol->errors);
        info = 0;
    }

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_DISK_INCREMENT);

    ExReleaseRundownProtection(&vol->rundown);
}

static uint8_t* map_irp_buffer(PIRP Irp) {
    MM_PAGE_PRIORITY prio = (Irp->Flags & IRP_PAGING_IO) ? HighPagePriority : NormalPagePriority;

    return MmGetSystemAddressForMdlSafe(Irp->MdlAddress, (MM_PAGE_PRIORITY)(prio | MdlMappingNoExecute));
}

static void split_account(wl_split* sp, NTSTATUS Status, ULONG bytes);

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall slot_done(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID context) {
    wl_slot* s = context;
    wl_split* sp = s->split;

    UNUSED(DeviceObject);

    s->iosb = Irp->IoStatus;
    if (sp) {
        /* part of a split write: accounted here, so that the write that ends it completes
         * the caller's IRP without waiting for a worker to wake up; the slot's next user
         * finds it idle and successful */
        NTSTATUS Status = s->iosb.Status;

        if (NT_SUCCESS(Status) && s->iosb.Information != s->length) {
            LOG("volume %lu: short transfer: %Iu of %lu bytes at %I64x\n", sp->vol->number, s->iosb.Information,
                s->length, s->offset);
            Status = STATUS_UNEXPECTED_IO_ERROR;
        } else if (!NT_SUCCESS(Status) && Status != STATUS_NO_SUCH_DEVICE && Status != STATUS_DEVICE_DOES_NOT_EXIST &&
                   Status != STATUS_VERIFY_REQUIRED)
            LOG("volume %lu: lower I/O (major %u) at %I64x+%lx failed: %08lx\n", sp->vol->number, IRP_MJ_WRITE,
                s->offset, s->length, Status);
        s->split = NULL;
        s->iosb.Status = STATUS_SUCCESS;
        s->iosb.Information = s->length;
        split_account(sp, Status, s->length);
    }
    KeSetEvent(&s->done, IO_NO_INCREMENT, false);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

// Starts an I/O of `length` bytes of the slot's buffer at lower offset `offset`.
// The completion always signals s->done.
static void slot_submit(wl_volume* vol, wl_slot* s, UCHAR major, uint64_t offset, ULONG length, UCHAR sl_flags) {
    PIRP Irp = s->irp;
    PIO_STACK_LOCATION IrpSp;
    PDEVICE_OBJECT dev = vol->lower_dev;

    IoReuseIrp(Irp, STATUS_SUCCESS);

    if (major == IRP_MJ_READ || major == IRP_MJ_WRITE) {
        MmPrepareMdlForReuse(s->part_mdl);
        IoBuildPartialMdl(s->full_mdl, s->part_mdl, s->buf, length);

        Irp->Flags = IRP_NOCACHE | (major == IRP_MJ_READ ? IRP_READ_OPERATION : IRP_WRITE_OPERATION);

        if (dev->Flags & DO_BUFFERED_IO) {
            Irp->AssociatedIrp.SystemBuffer = s->buf;
            Irp->MdlAddress = NULL;
        } else if (dev->Flags & DO_DIRECT_IO)
            Irp->MdlAddress = s->part_mdl;
        else
            Irp->UserBuffer = s->buf;
    }

    Irp->RequestorMode = KernelMode;
    Irp->Tail.Overlay.Thread = PsGetCurrentThread();

    IrpSp = IoGetNextIrpStackLocation(Irp);
    RtlZeroMemory(IrpSp, sizeof(IO_STACK_LOCATION));
    IrpSp->MajorFunction = major;
    IrpSp->Flags = sl_flags;
    IrpSp->FileObject = vol->lower_fo;

    if (major == IRP_MJ_READ) {
        IrpSp->Parameters.Read.Length = length;
        IrpSp->Parameters.Read.ByteOffset.QuadPart = (LONGLONG)offset;
    } else if (major == IRP_MJ_WRITE) {
        IrpSp->Parameters.Write.Length = length;
        IrpSp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)offset;
    }

    s->offset = offset;
    s->length = length;
    s->busy = true;
    KeClearEvent(&s->done);

    IoSetCompletionRoutine(Irp, slot_done, s, true, true, true);

    if (dev->StackSize > Irp->StackCount) {
        // the lower stack grew after we allocated our IRPs (very unusual)
        wl_split* sp = s->split;

        s->split = NULL;
        s->iosb.Status = STATUS_INVALID_DEVICE_STATE;
        s->iosb.Information = 0;
        if (sp) {
            // slot_done won't run: account the bytes here, or the caller's IRP never completes
            s->iosb.Status = STATUS_SUCCESS;
            s->iosb.Information = length;
            split_account(sp, STATUS_INVALID_DEVICE_STATE, length);
        }
        KeSetEvent(&s->done, IO_NO_INCREMENT, false);
        return;
    }

    IoCallDriver(dev, Irp);
}

// Waits for the slot's I/O; returns its status (short transfers are errors).
static NTSTATUS slot_wait(wl_volume* vol, wl_slot* s, UCHAR major) {
    NTSTATUS Status;

    if (!s->busy)
        return STATUS_SUCCESS;

    KeWaitForSingleObject(&s->done, Executive, KernelMode, false, NULL);
    s->busy = false;

    Status = s->iosb.Status;

    if (NT_SUCCESS(Status) && major != IRP_MJ_FLUSH_BUFFERS && s->iosb.Information != s->length) {
        LOG("volume %lu: short transfer: %Iu of %lu bytes at %I64x\n", vol->number, s->iosb.Information, s->length, s->offset);
        Status = STATUS_UNEXPECTED_IO_ERROR;
    }

    if (Status == STATUS_VERIFY_REQUIRED)   // the request was this thread's: the device left its name there
        InterlockedExchangePointer((PVOID*)&vol->verify_dev, IoGetDeviceToVerify(PsGetCurrentThread()));
    else if (!NT_SUCCESS(Status) && Status != STATUS_NO_SUCH_DEVICE && Status != STATUS_DEVICE_DOES_NOT_EXIST)
        LOG("volume %lu: lower I/O (major %u) at %I64x+%lx failed: %08lx\n", vol->number, major, s->offset, s->length, Status);

    return Status;
}

// encrypts bytes pos..end of a write IRP (src: its mapped buffer) and sends them down
static NTSTATUS write_range(wl_volume* vol, wl_worker* w, PIRP Irp, const uint8_t* src, ULONG pos, ULONG end) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t offset = (uint64_t)IrpSp->Parameters.Write.ByteOffset.QuadPart;
    UCHAR sl_flags = IrpSp->Flags & (SL_WRITE_THROUGH | SL_FT_SEQUENTIAL_WRITE | SL_OVERRIDE_VERIFY_VOLUME);
    NTSTATUS Status = STATUS_SUCCESS, s2;
    unsigned int next = 0;

    while (pos < end) {
        wl_slot* s = &w->slot[next];
        ULONG clen = end - pos > WL_CHUNK ? WL_CHUNK : end - pos;

        next = (next + 1) % WL_SLOTS;

        Status = slot_wait(vol, s, IRP_MJ_WRITE);
        if (!NT_SUCCESS(Status))
            break;

        if (vol->state == WINLUKS_STATE_DEAD) {
            Status = dead_status(vol, Irp);
            break;
        }

        // the caller's buffer is never modified (it may be a cache page, or be written twice)
        wl_crypt(vol, true, offset + pos, src + pos, s->buf, clen);

        slot_submit(vol, s, IRP_MJ_WRITE, vol->payload_offset + offset + pos, clen, sl_flags);

        pos += clen;
    }

    for (unsigned int i = 0; i < WL_SLOTS; i++) {
        s2 = slot_wait(vol, &w->slot[i], IRP_MJ_WRITE);
        if (NT_SUCCESS(Status) && !NT_SUCCESS(s2))
            Status = s2;
    }

    return Status;
}

static NTSTATUS do_write(wl_volume* vol, wl_worker* w, PIRP Irp) {
    uint8_t* src = map_irp_buffer(Irp);

    if (!src)
        return STATUS_INSUFFICIENT_RESOURCES;
    return write_range(vol, w, Irp, src, 0, IoGetCurrentIrpStackLocation(Irp)->Parameters.Write.Length);
}

// bytes of a split write are written (or failed): the last of them completes its IRP
static void split_account(wl_split* sp, NTSTATUS Status, ULONG bytes) {
    if (!NT_SUCCESS(Status))
        InterlockedCompareExchange(&sp->status, Status, STATUS_SUCCESS);
    if (InterlockedAdd(&sp->left, -(LONG)bytes) == 0) {
        wl_volume* vol = sp->vol;
        PIRP Irp = sp->irp;

        Status = sp->status;
        ExFreePoolWithTag(sp, WL_TAG);
        finish_irp(vol, Irp, Status, NT_SUCCESS(Status) ? IoGetCurrentIrpStackLocation(Irp)->Parameters.Write.Length : 0);
    }
}

// waits until none of the worker's slots has an I/O in flight (a split write's, from an earlier piece)
static void idle_slots(wl_volume* vol, wl_worker* w) {
    for (unsigned int i = 0; i < WL_SLOTS; i++)
        slot_wait(vol, &w->slot[i], IRP_MJ_WRITE);
}

/* Encrypts a piece of a split write and sends it down without waiting for it: slot_done
 * accounts each lower write. The piece's bytes that are never sent are accounted here. The
 * split (and the piece in it) may be gone once the last lower write is sent. */
static void process_piece(wl_volume* vol, wl_worker* w, wl_piece* p) {
    wl_split* sp = p->split;
    PIRP Irp = sp->irp;
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t offset = (uint64_t)IrpSp->Parameters.Write.ByteOffset.QuadPart;
    UCHAR sl_flags = IrpSp->Flags & (SL_WRITE_THROUGH | SL_FT_SEQUENTIAL_WRITE | SL_OVERRIDE_VERIFY_VOLUME);
    const uint8_t* src = sp->src;
    ULONG pos = p->pos, end = p->end;
    NTSTATUS Status = STATUS_SUCCESS;
    unsigned int next = 0;

    while (pos < end) {
        wl_slot* s = &w->slot[next];
        ULONG clen = end - pos > WL_CHUNK ? WL_CHUNK : end - pos;

        next = (next + 1) % WL_SLOTS;
        slot_wait(vol, s, IRP_MJ_WRITE);    // only ever a split write's: its status is accounted
        if (vol->state == WINLUKS_STATE_DEAD) {
            Status = dead_status(vol, Irp);
            break;
        }

        // the caller's buffer is never modified (it may be a cache page, or be written twice)
        wl_crypt(vol, true, offset + pos, src + pos, s->buf, clen);

        s->split = sp;
        pos += clen;
        slot_submit(vol, s, IRP_MJ_WRITE, vol->payload_offset + offset + pos - clen, clen, sl_flags);
    }

    if (pos < end)
        split_account(sp, Status, end - pos);
}

/* A large write is shared out between the workers, so that it is encrypted on several CPUs
 * at once: NTFS sends the writes into a file it just sized one at a time (as the Cache
 * Manager its writes of up to 4 MiB), so the caller waits for each write's whole latency.
 * With the workers idle it gets a piece for each (of at least 128 KiB): pieces of 512 KiB
 * used two or three CPUs for a 1 MiB write, and sequential unbuffered NTFS writes stayed at
 * 2.9 GB/s against 4.8 for plain NTFS (on disks whose storage is allocated already). With
 * pieces queued already, the workers are busy with concurrent writes (ext4's, queue depth
 * 8): pieces of 512 KiB then, as more of them only cost more lower I/Os (7.5 -> 5.5 GB/s). */
static bool split_write(wl_volume* vol, PIRP Irp, ULONG length) {
    ULONG most = (length + WL_SPLIT_MIN - 1) / WL_SPLIT_MIN, piece, n;
    wl_split* sp;
    wl_piece* p;
    uint8_t* src;
    KIRQL irql;

    if (vol->num_workers < 2 || most < 2 || most > 4096 || length > MAXLONG || !(src = map_irp_buffer(Irp)))
        return false;
    sp = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*sp) + most * sizeof(*p), WL_TAG);
    if (!sp)
        return false;
    sp->vol = vol;
    sp->irp = Irp;
    sp->src = src;
    sp->left = (LONG)length;
    sp->status = STATUS_SUCCESS;
    p = (wl_piece*)(sp + 1);

    KeAcquireSpinLock(&vol->queue_lock, &irql);
    if (!IsListEmpty(&vol->pieces))
        piece = WL_CHUNK;
    else if (most > vol->num_workers) {
        piece = (length + vol->num_workers - 1) / vol->num_workers;
        piece = (piece + WL_SPLIT_ALIGN - 1) & ~(ULONG)(WL_SPLIT_ALIGN - 1);
    } else
        piece = WL_SPLIT_MIN;
    n = (length + piece - 1) / piece;
    for (ULONG i = 0; i < n; i++) {
        p[i].split = sp;
        p[i].pos = i * piece;
        p[i].end = i + 1 < n ? (i + 1) * piece : length;
        InsertTailList(&vol->pieces, &p[i].link);
    }
    KeReleaseSpinLock(&vol->queue_lock, irql);

    KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, (LONG)n, false);
    return true;
}

// Used if the caller's IRP doesn't have a spare stack location for the lower device.
static NTSTATUS do_read_fallback(wl_volume* vol, wl_worker* w, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t offset = (uint64_t)IrpSp->Parameters.Read.ByteOffset.QuadPart;
    ULONG length = IrpSp->Parameters.Read.Length, pos = 0;
    wl_slot* s = &w->slot[0];
    NTSTATUS Status = STATUS_SUCCESS;
    uint8_t* dst;

    dst = map_irp_buffer(Irp);
    if (!dst)
        return STATUS_INSUFFICIENT_RESOURCES;

    while (pos < length) {
        ULONG clen = length - pos > WL_CHUNK ? WL_CHUNK : length - pos;

        slot_submit(vol, s, IRP_MJ_READ, vol->payload_offset + offset + pos, clen, IrpSp->Flags & SL_OVERRIDE_VERIFY_VOLUME);

        Status = slot_wait(vol, s, IRP_MJ_READ);
        if (!NT_SUCCESS(Status))
            break;

        wl_crypt(vol, false, offset + pos, s->buf, dst + pos, clen);

        pos += clen;
    }

    // the bounce buffer only ever held ciphertext
    return Status;
}

static void process_irp(wl_volume* vol, wl_worker* w, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    PVOID work = Irp->Tail.Overlay.DriverContext[0];
    NTSTATUS Status;
    ULONG_PTR info = 0;

    /* Only the work that uses the worker's slots waits for the lower writes of an earlier
     * split write in them: the rest (decrypting, sending small requests down) would stand
     * behind up to a megabyte of writes for nothing. */

    if (work == WORK_READ_DECRYPT) {
        uint8_t* buf = map_irp_buffer(Irp);
        ULONG length = IrpSp->Parameters.Read.Length;

        if (!buf)
            Status = STATUS_INSUFFICIENT_RESOURCES;
        else {
            wl_crypt(vol, false, (uint64_t)IrpSp->Parameters.Read.ByteOffset.QuadPart, buf, buf, length);
            Status = STATUS_SUCCESS;
            info = length;
        }
    } else if (work == WORK_FAST_WRITE && vol->state != WINLUKS_STATE_DEAD &&
               try_fast_write(vol, Irp, (uint64_t)IrpSp->Parameters.Write.ByteOffset.QuadPart,
                              IrpSp->Parameters.Write.Length)) {
        return;     // fast_write_done finishes it
    } else if (work == WORK_FORWARD_READ && vol->state != WINLUKS_STATE_DEAD) {
        forward_read(vol, Irp);
        return;     // read_done finishes it
    } else if (work == WORK_WRITE || work == WORK_FAST_WRITE) {
        idle_slots(vol, w);
        Status = vol->state == WINLUKS_STATE_DEAD ? dead_status(vol, Irp) : do_write(vol, w, Irp);
        if (NT_SUCCESS(Status))
            info = IrpSp->Parameters.Write.Length;
    } else if (work == WORK_READ_FALLBACK || work == WORK_FORWARD_READ) {
        idle_slots(vol, w);
        Status = vol->state == WINLUKS_STATE_DEAD ? dead_status(vol, Irp) : do_read_fallback(vol, w, Irp);
        if (NT_SUCCESS(Status))
            info = IrpSp->Parameters.Read.Length;
    } else if (work == WORK_FLUSH_FALLBACK) {
        idle_slots(vol, w);
        if (vol->state == WINLUKS_STATE_DEAD)
            Status = dead_status(vol, Irp);
        else {
            slot_submit(vol, &w->slot[0], IRP_MJ_FLUSH_BUFFERS, 0, 0, 0);
            Status = slot_wait(vol, &w->slot[0], IRP_MJ_FLUSH_BUFFERS);
        }
    } else
        Status = STATUS_INTERNAL_ERROR;

    finish_irp(vol, Irp, Status, info);
}

/* Verifies the medium for the requests held; they go to the workers again if it's the same:
 * also those that are held meanwhile. (If it was changed once more after that, the device
 * refuses them again.) */
static void verify_medium(wl_volume* vol) {
    bool same = vol->state != WINLUKS_STATE_DEAD && wl_same_medium(vol);
    LIST_ENTRY list;
    LONG n = 0;
    KIRQL irql;

    // from here on none is held any more; the requests held have rundown references
    if (!same)
        wl_medium_lost(vol);

    InitializeListHead(&list);
    KeAcquireSpinLock(&vol->queue_lock, &irql);
    while (!IsListEmpty(&vol->held)) {
        LIST_ENTRY* le = RemoveHeadList(&vol->held);
        PIRP Irp = CONTAINING_RECORD(le, IRP, Tail.Overlay.ListEntry);
        UCHAR major = IoGetCurrentIrpStackLocation(Irp)->MajorFunction;

        Irp->Tail.Overlay.DriverContext[0] = major == IRP_MJ_WRITE  ? WORK_WRITE
                                             : major == IRP_MJ_READ ? WORK_READ_FALLBACK
                                                                    : WORK_FLUSH_FALLBACK;
        InsertTailList(same ? &vol->queue : &list, le);
        n++;
    }
    vol->verify_wanted = vol->verifying = false;
    KeReleaseSpinLock(&vol->queue_lock, irql);

    if (same) {
        if (n)
            KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, n, false);
        return;
    }
    while (!IsListEmpty(&list)) {
        PIRP Irp = CONTAINING_RECORD(RemoveHeadList(&list), IRP, Tail.Overlay.ListEntry);

        finish_irp(vol, Irp, dead_status(vol, Irp), 0);
    }
}

_Function_class_(KSTART_ROUTINE)
static void __stdcall worker_thread(void* context) {
    wl_worker* w = context;
    wl_volume* vol = w->vol;

    while (true) {
        LIST_ENTRY* le;
        KIRQL irql;

        KeWaitForSingleObject(&vol->queue_sem, Executive, KernelMode, false, NULL);

        KeAcquireSpinLock(&vol->queue_lock, &irql);

        if (vol->verify_wanted && !vol->verifying) {
            vol->verifying = true;
            KeReleaseSpinLock(&vol->queue_lock, irql);
            verify_medium(vol);
            continue;
        }

        if (IsListEmpty(&vol->quick) && IsListEmpty(&vol->pieces) && IsListEmpty(&vol->queue)) {
            bool quit = vol->quit != 0;

            KeReleaseSpinLock(&vol->queue_lock, irql);

            if (quit) {
                idle_slots(vol, w);
                break;
            }

            continue;
        }

        // quick work first, but not forever: every eighth turn goes to the plain queue
        if ((++vol->turn & 7) == 0 && !IsListEmpty(&vol->queue))
            le = RemoveHeadList(&vol->queue);
        else if (!IsListEmpty(&vol->quick))
            le = RemoveHeadList(&vol->quick);
        else if (!IsListEmpty(&vol->pieces)) {
            le = RemoveHeadList(&vol->pieces);
            KeReleaseSpinLock(&vol->queue_lock, irql);
            process_piece(vol, w, CONTAINING_RECORD(le, wl_piece, link));
            continue;
        } else
            le = RemoveHeadList(&vol->queue);

        KeReleaseSpinLock(&vol->queue_lock, irql);

        process_irp(vol, w, CONTAINING_RECORD(le, IRP, Tail.Overlay.ListEntry));
    }

    // the stack is freed with the thread: no copies of round keys may be left in it
    luks_burn_stack();

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void free_slot(wl_slot* s) {
    if (s->irp) {
        IoFreeIrp(s->irp);
        s->irp = NULL;
    }

    if (s->part_mdl) {
        IoFreeMdl(s->part_mdl);
        s->part_mdl = NULL;
    }

    if (s->full_mdl) {
        IoFreeMdl(s->full_mdl);
        s->full_mdl = NULL;
    }

    if (s->buf) {
        RtlSecureZeroMemory(s->buf, WL_CHUNK);
        ExFreePoolWithTag(s->buf, WL_TAG);
        s->buf = NULL;
    }
}

static NTSTATUS alloc_slot(wl_volume* vol, wl_slot* s) {
    s->buf = ExAllocatePoolWithTag(NonPagedPoolNx, WL_CHUNK, WL_TAG);
    if (!s->buf)
        return STATUS_INSUFFICIENT_RESOURCES;

    s->full_mdl = IoAllocateMdl(s->buf, WL_CHUNK, false, false, NULL);
    s->part_mdl = IoAllocateMdl(s->buf, WL_CHUNK, false, false, NULL);
    // room for lower filters attaching later
    s->irp = IoAllocateIrp((CCHAR)(vol->lower_dev->StackSize + 2), false);

    if (!s->full_mdl || !s->part_mdl || !s->irp) {
        free_slot(s);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    MmBuildMdlForNonPagedPool(s->full_mdl);
    KeInitializeEvent(&s->done, NotificationEvent, false);
    s->busy = false;
    s->split = NULL;

    return STATUS_SUCCESS;
}

static void free_fast_slot(wl_fast_slot* fs) {
    if (fs->irp) {
        IoFreeIrp(fs->irp);
        fs->irp = NULL;
    }
    if (fs->part_mdl) {
        IoFreeMdl(fs->part_mdl);
        fs->part_mdl = NULL;
    }
    if (fs->full_mdl) {
        IoFreeMdl(fs->full_mdl);
        fs->full_mdl = NULL;
    }
    if (fs->buf) {
        RtlSecureZeroMemory(fs->buf, WL_FAST_WRITE_CHUNK);
        ExFreePoolWithTag(fs->buf, WL_TAG);
        fs->buf = NULL;
    }
}

static NTSTATUS alloc_fast_slot(wl_volume* vol, wl_fast_slot* fs) {
    fs->vol = vol;
    fs->orig_irp = NULL;
    fs->buf = ExAllocatePoolWithTag(NonPagedPoolNx, WL_FAST_WRITE_CHUNK, WL_TAG);
    if (!fs->buf)
        return STATUS_INSUFFICIENT_RESOURCES;

    fs->full_mdl = IoAllocateMdl(fs->buf, WL_FAST_WRITE_CHUNK, false, false, NULL);
    fs->part_mdl = IoAllocateMdl(fs->buf, WL_FAST_WRITE_CHUNK, false, false, NULL);
    fs->irp = IoAllocateIrp((CCHAR)(vol->lower_dev->StackSize + 2), false);

    if (!fs->full_mdl || !fs->part_mdl || !fs->irp) {
        free_fast_slot(fs);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    MmBuildMdlForNonPagedPool(fs->full_mdl);
    return STATUS_SUCCESS;
}

NTSTATUS wl_start_workers(wl_volume* vol) {
    ULONG num = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), i, j;
    NTSTATUS Status = STATUS_SUCCESS;

    if (num < 2)
        num = 2;
    if (num > WL_MAX_WORKERS)
        num = WL_MAX_WORKERS;

    KeInitializeSpinLock(&vol->queue_lock);
    InitializeListHead(&vol->queue);
    InitializeListHead(&vol->quick);
    InitializeListHead(&vol->pieces);
    InitializeListHead(&vol->held);
    KeInitializeSemaphore(&vol->queue_sem, 0, MAXLONG);
    vol->quit = 0;
    vol->num_workers = 0;

    KeInitializeSpinLock(&vol->fast_lock);
    InitializeListHead(&vol->fast_free);
    vol->num_fast_slots = 0;

    for (i = 0; i < num; i++) {
        wl_worker* w = &vol->workers[i];
        OBJECT_ATTRIBUTES oa;
        HANDLE h;

        w->vol = vol;

        for (j = 0; j < WL_SLOTS; j++) {
            Status = alloc_slot(vol, &w->slot[j]);
            if (!NT_SUCCESS(Status))
                break;
        }

        if (NT_SUCCESS(Status)) {
            InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

            Status = PsCreateSystemThread(&h, THREAD_ALL_ACCESS, &oa, NULL, NULL, worker_thread, w);
            if (NT_SUCCESS(Status)) {
                Status = ObReferenceObjectByHandle(h, THREAD_ALL_ACCESS, WL_THREAD_TYPE, KernelMode, (void**)&w->thread, NULL);
                ZwClose(h);

                if (!NT_SUCCESS(Status)) {
                    // can't happen for our own fresh handle, but don't lose the thread
                    w->thread = NULL;
                }
            }
        }

        if (!NT_SUCCESS(Status)) {
            for (j = 0; j < WL_SLOTS; j++)
                free_slot(&w->slot[j]);
            break;
        }

        vol->num_workers++;
    }

    if (vol->num_workers == 0) {
        LOG("volume %lu: couldn't start workers: %08lx\n", vol->number, Status);
        return NT_SUCCESS(Status) ? STATUS_INSUFFICIENT_RESOURCES : Status;
    }

    // Best-effort preallocation of async fast-write slots (workers handle fallback under low memory).
    for (i = 0; i < WL_FAST_SLOTS; i++) {
        if (!NT_SUCCESS(alloc_fast_slot(vol, &vol->fast_slots[i])))
            break;
        InsertTailList(&vol->fast_free, &vol->fast_slots[i].link);
        vol->num_fast_slots++;
    }

    return STATUS_SUCCESS;
}

void wl_stop_workers(wl_volume* vol) {
    ULONG i, j;
    KIRQL irql;

    for (i = 0; i < vol->num_fast_slots; i++)
        free_fast_slot(&vol->fast_slots[i]);
    vol->num_fast_slots = 0;
    InitializeListHead(&vol->fast_free);

    if (vol->num_workers == 0)
        return;

    KeAcquireSpinLock(&vol->queue_lock, &irql);
    vol->quit = 1;
    KeReleaseSpinLock(&vol->queue_lock, irql);

    KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, (LONG)vol->num_workers, false);

    for (i = 0; i < vol->num_workers; i++) {
        wl_worker* w = &vol->workers[i];

        if (w->thread) {
            KeWaitForSingleObject(w->thread, Executive, KernelMode, false, NULL);
            ObDereferenceObject(w->thread);
            w->thread = NULL;
        }

        for (j = 0; j < WL_SLOTS; j++)
            free_slot(&w->slot[j]);
    }

    vol->num_workers = 0;
}

/* ------------------------------------------------------------------------
 * Read / write / flush dispatch
 * ------------------------------------------------------------------------ */

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall fast_write_done(PDEVICE_OBJECT DeviceObject, PIRP LowerIrp, PVOID context) {
    wl_fast_slot* fs = context;
    wl_volume* vol = fs->vol;
    PIRP orig = fs->orig_irp;
    NTSTATUS Status = LowerIrp->IoStatus.Status;
    ULONG_PTR info = LowerIrp->IoStatus.Information;
    ULONG len = fs->length;
    uint64_t off = fs->offset;
    KIRQL irql;

    UNUSED(DeviceObject);

    InterlockedDecrement(&vol->inflight);
    fs->orig_irp = NULL;
    KeAcquireSpinLock(&vol->fast_lock, &irql);
    InsertHeadList(&vol->fast_free, &fs->link);
    KeReleaseSpinLock(&vol->fast_lock, irql);

    if (NT_SUCCESS(Status) && info != len) {
        LOG("volume %lu: short transfer: %Iu of %lu bytes at %I64x\n", vol->number, info, len, off);
        Status = STATUS_UNEXPECTED_IO_ERROR;
    }

    if (!NT_SUCCESS(Status) && Status != STATUS_NO_SUCH_DEVICE && Status != STATUS_DEVICE_DOES_NOT_EXIST &&
        Status != STATUS_VERIFY_REQUIRED)
        LOG("volume %lu: lower I/O (major %u) at %I64x+%lx failed: %08lx\n", vol->number, IRP_MJ_WRITE, off, len, Status);

    finish_irp(vol, orig, Status, NT_SUCCESS(Status) ? len : 0);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static bool try_fast_write(wl_volume* vol, PIRP Irp, uint64_t offset, ULONG length) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT dev = vol->lower_dev;
    wl_fast_slot* fs = NULL;
    KIRQL irql;
    uint8_t* src;
    XSTATE_SAVE xs;
    PIRP lirp;
    PIO_STACK_LOCATION lsp;

    if (!vol->hw_aes || length > WL_FAST_WRITE_CHUNK || KeGetCurrentIrql() > DISPATCH_LEVEL ||
        IoGetRemainingStackSize() < WL_BORROWED_STACK_MIN)
        return false;

    KeAcquireSpinLock(&vol->fast_lock, &irql);
    if (!IsListEmpty(&vol->fast_free))
        fs = CONTAINING_RECORD(RemoveHeadList(&vol->fast_free), wl_fast_slot, link);
    KeReleaseSpinLock(&vol->fast_lock, irql);

    if (!fs)
        return false;

    if (dev->StackSize > fs->irp->StackCount || !(src = map_irp_buffer(Irp)) ||
        !NT_SUCCESS(KeSaveExtendedProcessorState(WL_XSTATE_MASK_CRYPT, &xs))) {
        KeAcquireSpinLock(&vol->fast_lock, &irql);
        InsertHeadList(&vol->fast_free, &fs->link);
        KeReleaseSpinLock(&vol->fast_lock, irql);
        return false;
    }

    borrowed_crypt(vol, true, (offset >> 9) + vol->iv_tweak, src, fs->buf, length);
    KeRestoreExtendedProcessorState(&xs);

    lirp = fs->irp;
    IoReuseIrp(lirp, STATUS_SUCCESS);
    MmPrepareMdlForReuse(fs->part_mdl);
    IoBuildPartialMdl(fs->full_mdl, fs->part_mdl, fs->buf, length);

    lirp->Flags = IRP_NOCACHE | IRP_WRITE_OPERATION;
    if (dev->Flags & DO_BUFFERED_IO) {
        lirp->AssociatedIrp.SystemBuffer = fs->buf;
        lirp->MdlAddress = NULL;
    } else if (dev->Flags & DO_DIRECT_IO)
        lirp->MdlAddress = fs->part_mdl;
    else
        lirp->UserBuffer = fs->buf;

    lirp->RequestorMode = KernelMode;
    lirp->Tail.Overlay.Thread = PsGetCurrentThread();

    lsp = IoGetNextIrpStackLocation(lirp);
    RtlZeroMemory(lsp, sizeof(IO_STACK_LOCATION));
    lsp->MajorFunction = IRP_MJ_WRITE;
    lsp->Flags = IrpSp->Flags & (SL_WRITE_THROUGH | SL_FT_SEQUENTIAL_WRITE | SL_OVERRIDE_VERIFY_VOLUME);
    lsp->FileObject = vol->lower_fo;
    lsp->Parameters.Write.Length = length;
    lsp->Parameters.Write.ByteOffset.QuadPart = (LONGLONG)(vol->payload_offset + offset);

    fs->orig_irp = Irp;
    fs->offset = vol->payload_offset + offset;
    fs->length = length;

    IoSetCompletionRoutine(lirp, fast_write_done, fs, true, true, true);
    InterlockedIncrement(&vol->inflight);
    IoCallDriver(dev, lirp);
    return true;
}

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall read_done(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID context) {
    wl_volume* vol = context;
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG length = IrpSp->Parameters.Read.Length;

    UNUSED(DeviceObject);

    InterlockedDecrement(&vol->inflight);
    if (NT_SUCCESS(Irp->IoStatus.Status) && Irp->IoStatus.Information == length) {
        // Inline AES-NI decryption for small/medium reads eliminates the worker-thread hop.
        if (vol->hw_aes && length <= WL_INLINE_READ_MAX && KeGetCurrentIrql() <= DISPATCH_LEVEL &&
            IoGetRemainingStackSize() >= WL_BORROWED_STACK_MIN) {
            uint8_t* buf = map_irp_buffer(Irp);
            XSTATE_SAVE xs;

            if (buf && NT_SUCCESS(KeSaveExtendedProcessorState(WL_XSTATE_MASK_CRYPT, &xs))) {
                uint64_t pos = (uint64_t)IrpSp->Parameters.Read.ByteOffset.QuadPart;
                borrowed_crypt(vol, false, (pos >> 9) + vol->iv_tweak, buf, buf, length);
                KeRestoreExtendedProcessorState(&xs);

                InterlockedIncrement64(&vol->reads);
                InterlockedAdd64(&vol->bytes_read, (LONG64)length);

                if (Irp->PendingReturned)
                    IoMarkIrpPending(Irp);

                ExReleaseRundownProtection(&vol->rundown);
                return STATUS_CONTINUE_COMPLETION;
            }
        }

        queue_irp(vol, Irp, WORK_READ_DECRYPT);
        return STATUS_MORE_PROCESSING_REQUIRED;
    }

    if (NT_SUCCESS(Irp->IoStatus.Status)) {
        LOG("volume %lu: short read: %Iu of %lu bytes\n", vol->number, Irp->IoStatus.Information, length);
        Irp->IoStatus.Status = STATUS_UNEXPECTED_IO_ERROR;
    }

    if (Irp->IoStatus.Status == STATUS_VERIFY_REQUIRED && hold_irp(vol, Irp))
        return STATUS_MORE_PROCESSING_REQUIRED;

    Irp->IoStatus.Status = lower_status(vol, Irp, Irp->IoStatus.Status);
    Irp->IoStatus.Information = 0;
    InterlockedIncrement64(&vol->errors);

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    ExReleaseRundownProtection(&vol->rundown);

    return STATUS_CONTINUE_COMPLETION;
}

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall flush_done(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID context) {
    wl_volume* vol = context;

    UNUSED(DeviceObject);

    if (NT_SUCCESS(Irp->IoStatus.Status))
        InterlockedIncrement64(&vol->flushes);
    else if (Irp->IoStatus.Status == STATUS_VERIFY_REQUIRED && hold_irp(vol, Irp))
        return STATUS_MORE_PROCESSING_REQUIRED;
    else {
        Irp->IoStatus.Status = lower_status(vol, Irp, Irp->IoStatus.Status);
        InterlockedIncrement64(&vol->errors);
    }

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    ExReleaseRundownProtection(&vol->rundown);

    return STATUS_CONTINUE_COMPLETION;
}

static bool can_forward(wl_volume* vol, PIRP Irp) {
    // our stack location plus every location the lower stack needs, and a device that takes
    // the caller's MDL (a buffered one would look for a system buffer the IRP doesn't have)
    return (vol->lower_dev->Flags & DO_DIRECT_IO) && Irp->CurrentLocation > vol->lower_dev->StackSize;
}

// sends a read (pending, checked, with a spare stack location) down; read_done decrypts it
static void forward_read(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION next;
    LONGLONG offset = IoGetCurrentIrpStackLocation(Irp)->Parameters.Read.ByteOffset.QuadPart;

    IoCopyCurrentIrpStackLocationToNext(Irp);
    next = IoGetNextIrpStackLocation(Irp);
    next->Parameters.Read.ByteOffset.QuadPart = offset + (LONGLONG)vol->payload_offset;
    next->FileObject = vol->lower_fo;

    IoSetCompletionRoutine(Irp, read_done, vol, true, true, true);
    InterlockedIncrement(&vol->inflight);
    IoCallDriver(vol->lower_dev, Irp);
}

static NTSTATUS volume_rw(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    bool write = IrpSp->MajorFunction == IRP_MJ_WRITE, busy;
    LONGLONG offset = write ? IrpSp->Parameters.Write.ByteOffset.QuadPart : IrpSp->Parameters.Read.ByteOffset.QuadPart;
    ULONG length = write ? IrpSp->Parameters.Write.Length : IrpSp->Parameters.Read.Length;

    if (vol->state == WINLUKS_STATE_DEAD) {
        log_dead(vol, write ? "write" : "read", (ULONG)(offset >> 9));
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    if (length == 0)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    // disk semantics: whole sectors, inside the device
    if (offset < 0 || (uint64_t)offset % vol->sector_size || length % vol->sector_size || (uint64_t)offset > vol->length ||
        (uint64_t)length > vol->length - (uint64_t)offset)
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (!Irp->MdlAddress || MmGetMdlByteCount(Irp->MdlAddress) < length)
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (write && vol->readonly)
        return wl_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);

    if (!ExAcquireRundownProtection(&vol->rundown))
        return wl_complete(Irp, dead_status(vol, Irp), 0);

    if (vol->state == WINLUKS_STATE_DEAD) {
        ExReleaseRundownProtection(&vol->rundown);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    IoMarkIrpPending(Irp);

    /* With I/O already in flight (a queue of requests), small writes and reads go down from
     * the workers: sending a request to the disk (and taking its completion interrupt) costs
     * the CPU that sends it, and one thread queueing many requests would otherwise pay it all
     * on one CPU. A lone request goes down at once, without the hop. */
    busy = vol->num_workers > 1 && vol->inflight > 0;
    if (write) {
        if (busy && length <= WL_FAST_WRITE_CHUNK)
            queue_irp(vol, Irp, WORK_FAST_WRITE);
        else if (length >= WL_SPLIT_MIN * 2 && split_write(vol, Irp, length))
            ;
        else if (!try_fast_write(vol, Irp, (uint64_t)offset, length))
            queue_irp(vol, Irp, WORK_WRITE);
    } else if (!can_forward(vol, Irp))
        queue_irp(vol, Irp, WORK_READ_FALLBACK);
    else if (busy)
        queue_irp(vol, Irp, WORK_FORWARD_READ);
    else
        forward_read(vol, Irp);

    return STATUS_PENDING;
}

static NTSTATUS volume_flush(wl_volume* vol, PIRP Irp) {
    if (vol->state == WINLUKS_STATE_DEAD) {
        log_dead(vol, "flush", 0);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    if (vol->readonly)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    if (!ExAcquireRundownProtection(&vol->rundown))
        return wl_complete(Irp, dead_status(vol, Irp), 0);

    if (vol->state == WINLUKS_STATE_DEAD) {
        ExReleaseRundownProtection(&vol->rundown);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    IoMarkIrpPending(Irp);

    if (!can_forward(vol, Irp))
        queue_irp(vol, Irp, WORK_FLUSH_FALLBACK);
    else {
        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoGetNextIrpStackLocation(Irp)->FileObject = vol->lower_fo;
        IoSetCompletionRoutine(Irp, flush_done, vol, true, true, true);
        IoCallDriver(vol->lower_dev, Irp);
    }

    return STATUS_PENDING;
}

/* ------------------------------------------------------------------------
 * Volume IOCTLs (whitelist; everything else is refused)
 * ------------------------------------------------------------------------ */

static void fill_geometry(wl_volume* vol, DISK_GEOMETRY* g) {
    g->BytesPerSector = vol->sector_size;
    g->SectorsPerTrack = 63;
    g->TracksPerCylinder = 255;
    g->Cylinders.QuadPart = (LONGLONG)(vol->length / ((uint64_t)vol->sector_size * 63 * 255));
    g->MediaType = FixedMedia;
}

static NTSTATUS out_check(PIO_STACK_LOCATION IrpSp, ULONG needed) {
    return IrpSp->Parameters.DeviceIoControl.OutputBufferLength < needed ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
}

static NTSTATUS ioctl_query_property(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    STORAGE_PROPERTY_QUERY* q = Irp->AssociatedIrp.SystemBuffer;
    ULONG outlen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    void* out = Irp->AssociatedIrp.SystemBuffer;
    STORAGE_PROPERTY_ID id;
    ULONG needed;

    if (IrpSp->Parameters.DeviceIoControl.InputBufferLength < FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    id = q->PropertyId;

    if (id != StorageDeviceProperty && id != StorageAdapterProperty && id != StorageAccessAlignmentProperty &&
        id != StorageDeviceSeekPenaltyProperty && id != StorageDeviceTrimProperty)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    if (id == StorageDeviceSeekPenaltyProperty && !vol->lower_no_seek_penalty_known)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    if (q->QueryType == PropertyExistsQuery)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    if (q->QueryType != PropertyStandardQuery)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    switch (id) {
        case StorageDeviceProperty: {
            STORAGE_DEVICE_DESCRIPTOR* d = out;
            ULONG base = FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties);
            needed = base + sizeof(VOL_VENDOR) + sizeof(VOL_PRODUCT) + sizeof(VOL_REVISION);

            if (outlen < sizeof(STORAGE_DESCRIPTOR_HEADER))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            if (outlen < needed) {
                d->Version = needed;
                d->Size = needed;
                return wl_complete(Irp, STATUS_SUCCESS, sizeof(STORAGE_DESCRIPTOR_HEADER));
            }

            RtlZeroMemory(d, needed);
            d->Version = sizeof(STORAGE_DEVICE_DESCRIPTOR);
            d->Size = needed;
            d->DeviceType = 0; // direct access
            d->RemovableMedia = false;
            d->BusType = BusTypeVirtual;
            d->VendorIdOffset = base;
            RtlCopyMemory((uint8_t*)d + base, VOL_VENDOR, sizeof(VOL_VENDOR));
            d->ProductIdOffset = base + sizeof(VOL_VENDOR);
            RtlCopyMemory((uint8_t*)d + d->ProductIdOffset, VOL_PRODUCT, sizeof(VOL_PRODUCT));
            d->ProductRevisionOffset = d->ProductIdOffset + sizeof(VOL_PRODUCT);
            RtlCopyMemory((uint8_t*)d + d->ProductRevisionOffset, VOL_REVISION, sizeof(VOL_REVISION));

            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case StorageAdapterProperty: {
            STORAGE_ADAPTER_DESCRIPTOR* a = out;
            needed = sizeof(STORAGE_ADAPTER_DESCRIPTOR);

            if (outlen < sizeof(STORAGE_DESCRIPTOR_HEADER))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            if (outlen < needed) {
                a->Version = needed;
                a->Size = needed;
                return wl_complete(Irp, STATUS_SUCCESS, sizeof(STORAGE_DESCRIPTOR_HEADER));
            }

            RtlZeroMemory(a, needed);
            a->Version = needed;
            a->Size = needed;
            a->MaximumTransferLength = 1024 * 1024;
            a->MaximumPhysicalPages = (1024 * 1024 / PAGE_SIZE) + 1;
            a->AlignmentMask = vol->devobj->AlignmentRequirement;
            a->BusType = BusTypeVirtual;

            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case StorageAccessAlignmentProperty: {
            STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR* a = out;
            needed = sizeof(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR);

            if (outlen < sizeof(STORAGE_DESCRIPTOR_HEADER))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            if (outlen < needed) {
                a->Version = needed;
                a->Size = needed;
                return wl_complete(Irp, STATUS_SUCCESS, sizeof(STORAGE_DESCRIPTOR_HEADER));
            }

            RtlZeroMemory(a, needed);
            a->Version = needed;
            a->Size = needed;
            a->BytesPerCacheLine = 64;
            a->BytesPerLogicalSector = vol->sector_size;
            a->BytesPerPhysicalSector = vol->phys_sector_size;
            a->BytesOffsetForSectorAlignment = 0;

            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case StorageDeviceSeekPenaltyProperty: {
            DEVICE_SEEK_PENALTY_DESCRIPTOR* d = out;
            needed = sizeof(DEVICE_SEEK_PENALTY_DESCRIPTOR);

            if (outlen < needed)
                return wl_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

            RtlZeroMemory(d, needed);
            d->Version = needed;
            d->Size = needed;
            d->IncursSeekPenalty = !vol->lower_no_seek_penalty;

            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case StorageDeviceTrimProperty: {
            DEVICE_TRIM_DESCRIPTOR* d = out;
            needed = sizeof(DEVICE_TRIM_DESCRIPTOR);

            if (outlen < needed)
                return wl_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

            RtlZeroMemory(d, needed);
            d->Version = needed;
            d->Size = needed;
            d->TrimEnabled = vol->discards && vol->lower_trim && !vol->readonly;

            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        default:
            return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);
    }
}

// TRIM: translated to the lower device if discards are allowed, otherwise a successful
// no-op (TRIM is advisory; with discards off, nothing about free space may leak).
static NTSTATUS ioctl_trim(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    DEVICE_MANAGE_DATA_SET_ATTRIBUTES* dsm = Irp->AssociatedIrp.SystemBuffer;
    ULONG inlen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    DEVICE_DATA_SET_RANGE* ranges;
    DEVICE_MANAGE_DATA_SET_ATTRIBUTES* out = NULL;
    DEVICE_DATA_SET_RANGE* oranges;
    ULONG n, i, m = 0, ooff, olen;
    NTSTATUS Status;

    if (inlen < sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (dsm->Action != DeviceDsmAction_Trim)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    if (vol->readonly)
        return wl_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);

    /* A TRIM that doesn't say its ranges are free (as file systems do) and doesn't waive
     * zeros on later reads asks for zeros there: the volume can't give them (deallocated
     * ciphertext decrypts to garbage), whatever the disk below does. Windows' own answer. */
    if (!(dsm->Flags & (DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED | DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT)))
        return wl_complete(Irp, STATUS_TRIM_READ_ZERO_NOT_SUPPORTED, 0);

    if (!vol->discards || !vol->lower_trim)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    if (dsm->Flags & DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE)
        n = 1;
    else {
        if (dsm->DataSetRangesOffset < sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) || dsm->DataSetRangesOffset > inlen ||
            dsm->DataSetRangesLength > inlen - dsm->DataSetRangesOffset ||
            dsm->DataSetRangesLength % sizeof(DEVICE_DATA_SET_RANGE) || dsm->DataSetRangesOffset % 8)
            return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

        n = dsm->DataSetRangesLength / sizeof(DEVICE_DATA_SET_RANGE);
        if (n == 0)
            return wl_complete(Irp, STATUS_SUCCESS, 0);
    }

    ranges = (DEVICE_DATA_SET_RANGE*)((uint8_t*)dsm + dsm->DataSetRangesOffset);

    ooff = (sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) + 7) & ~7;
    olen = ooff + n * sizeof(DEVICE_DATA_SET_RANGE);

    out = ExAllocatePoolWithTag(PagedPool, olen, WL_TAG);
    if (!out)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    RtlZeroMemory(out, olen);
    oranges = (DEVICE_DATA_SET_RANGE*)((uint8_t*)out + ooff);

    for (i = 0; i < n; i++) {
        uint64_t start, len, end;

        if (dsm->Flags & DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE) {
            start = 0;
            len = vol->length;
        } else {
            if (ranges[i].StartingOffset < 0)
                continue;
            start = (uint64_t)ranges[i].StartingOffset;
            len = ranges[i].LengthInBytes;
        }

        if (start >= vol->length)
            continue;
        if (len > vol->length - start)
            len = vol->length - start;

        // only whole sectors, so a neighbouring sector's ciphertext is never touched
        end = (start + len) & ~((uint64_t)vol->sector_size - 1);
        start = (start + vol->sector_size - 1) & ~((uint64_t)vol->sector_size - 1);

        if (end <= start)
            continue;

        oranges[m].StartingOffset = (LONGLONG)(start + vol->payload_offset);
        oranges[m].LengthInBytes = end - start;
        m++;
    }

    if (m == 0) {
        ExFreePoolWithTag(out, WL_TAG);
        return wl_complete(Irp, STATUS_SUCCESS, 0);
    }

    out->Size = sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES);
    out->Action = DeviceDsmAction_Trim;
    // to the disk below, trimmed payload ranges are free space: nobody may read them back
    out->Flags = DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED;
    out->DataSetRangesOffset = ooff;
    out->DataSetRangesLength = m * sizeof(DEVICE_DATA_SET_RANGE);

    if (!ExAcquireRundownProtection(&vol->rundown)) {
        ExFreePoolWithTag(out, WL_TAG);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    if (vol->state == WINLUKS_STATE_DEAD) {
        ExReleaseRundownProtection(&vol->rundown);
        ExFreePoolWithTag(out, WL_TAG);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, out, ooff + m * sizeof(DEVICE_DATA_SET_RANGE), NULL, 0, NULL);

    if (NT_SUCCESS(Status))
        InterlockedIncrement(&vol->trims);
    else
        LOG("volume %lu: TRIM of %lu ranges failed on the underlying device: %08lx\n", vol->number, m, Status);

    // TRIM is advisory: the next read or write has the medium verified
    if (Status == STATUS_VERIFY_REQUIRED)
        Status = vol->state == WINLUKS_STATE_DEAD ? dead_status(vol, Irp) : STATUS_IO_DEVICE_ERROR;

    ExReleaseRundownProtection(&vol->rundown);
    ExFreePoolWithTag(out, WL_TAG);

    return wl_complete(Irp, Status, 0);
}

static NTSTATUS volume_ioctl(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = IrpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG outlen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG inlen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS Status;

    // the mount manager identifies us by name and unique ID, also while we're being deleted
    if (vol->state == WINLUKS_STATE_DEAD && code != IOCTL_MOUNTDEV_QUERY_DEVICE_NAME && code != IOCTL_MOUNTDEV_QUERY_UNIQUE_ID &&
        code != IOCTL_MOUNTDEV_QUERY_SUGGESTED_LINK_NAME && code != IOCTL_MOUNTDEV_QUERY_STABLE_GUID &&
        code != IOCTL_MOUNTDEV_LINK_CREATED && code != IOCTL_MOUNTDEV_LINK_DELETED && code != WL_IOCTL_MOUNTDEV_LINK_CREATED_RW &&
        code != WL_IOCTL_MOUNTDEV_LINK_DELETED_RW) {
        log_dead(vol, "ioctl", code);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    switch (code) {
        // ---- mount manager ----
        case IOCTL_MOUNTDEV_QUERY_DEVICE_NAME: {
            MOUNTDEV_NAME* name = buf;
            ULONG needed = FIELD_OFFSET(MOUNTDEV_NAME, Name) + vol->devname.Length;

            if (outlen < sizeof(MOUNTDEV_NAME))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            name->NameLength = vol->devname.Length;

            if (outlen < needed)
                return wl_complete(Irp, STATUS_BUFFER_OVERFLOW, sizeof(MOUNTDEV_NAME));

            RtlCopyMemory(name->Name, vol->devname.Buffer, vol->devname.Length);
            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case IOCTL_MOUNTDEV_QUERY_UNIQUE_ID: {
            MOUNTDEV_UNIQUE_ID* id = buf;
            ULONG needed = FIELD_OFFSET(MOUNTDEV_UNIQUE_ID, UniqueId) + sizeof(vol->unique_id);

            if (outlen < sizeof(MOUNTDEV_UNIQUE_ID))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            id->UniqueIdLength = sizeof(vol->unique_id);

            if (outlen < needed)
                return wl_complete(Irp, STATUS_BUFFER_OVERFLOW, sizeof(MOUNTDEV_UNIQUE_ID));

            RtlCopyMemory(id->UniqueId, vol->unique_id, sizeof(vol->unique_id));
            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case IOCTL_MOUNTDEV_QUERY_SUGGESTED_LINK_NAME:
        case IOCTL_MOUNTDEV_QUERY_STABLE_GUID:
            return wl_complete(Irp, STATUS_NOT_FOUND, 0);

        case IOCTL_MOUNTDEV_LINK_CREATED:
        case IOCTL_MOUNTDEV_LINK_DELETED:
        case WL_IOCTL_MOUNTDEV_LINK_CREATED_RW:
        case WL_IOCTL_MOUNTDEV_LINK_DELETED_RW:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        // ---- disk ----
        case IOCTL_DISK_GET_DRIVE_GEOMETRY:
            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(DISK_GEOMETRY))))
                return wl_complete(Irp, Status, 0);
            fill_geometry(vol, buf);
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(DISK_GEOMETRY));

        case IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: {
            DISK_GEOMETRY_EX* g = buf;
            ULONG needed = FIELD_OFFSET(DISK_GEOMETRY_EX, Data);

            if (!NT_SUCCESS(Status = out_check(IrpSp, needed)))
                return wl_complete(Irp, Status, 0);

            RtlZeroMemory(g, needed);
            fill_geometry(vol, &g->Geometry);
            g->DiskSize.QuadPart = (LONGLONG)vol->length;
            return wl_complete(Irp, STATUS_SUCCESS, needed);
        }

        case IOCTL_DISK_GET_MEDIA_TYPES:
        case IOCTL_STORAGE_GET_MEDIA_TYPES:
            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(DISK_GEOMETRY))))
                return wl_complete(Irp, Status, 0);
            fill_geometry(vol, buf);
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(DISK_GEOMETRY));

        case IOCTL_DISK_GET_LENGTH_INFO:
            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(GET_LENGTH_INFORMATION))))
                return wl_complete(Irp, Status, 0);
            ((GET_LENGTH_INFORMATION*)buf)->Length.QuadPart = (LONGLONG)vol->length;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(GET_LENGTH_INFORMATION));

        case IOCTL_DISK_GET_PARTITION_INFO: {
            PARTITION_INFORMATION* p = buf;

            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(PARTITION_INFORMATION))))
                return wl_complete(Irp, Status, 0);

            RtlZeroMemory(p, sizeof(PARTITION_INFORMATION));
            p->PartitionLength.QuadPart = (LONGLONG)vol->length;
            p->PartitionType = PARTITION_IFS;
            p->RecognizedPartition = true;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(PARTITION_INFORMATION));
        }

        case IOCTL_DISK_GET_PARTITION_INFO_EX: {
            PARTITION_INFORMATION_EX* p = buf;

            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(PARTITION_INFORMATION_EX))))
                return wl_complete(Irp, Status, 0);

            RtlZeroMemory(p, sizeof(PARTITION_INFORMATION_EX));
            p->PartitionStyle = PARTITION_STYLE_MBR;
            p->PartitionLength.QuadPart = (LONGLONG)vol->length;
            p->Mbr.PartitionType = PARTITION_IFS;
            p->Mbr.RecognizedPartition = true;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(PARTITION_INFORMATION_EX));
        }

        case IOCTL_DISK_SET_PARTITION_INFO:
        case IOCTL_DISK_SET_PARTITION_INFO_EX:
            // format.com sets the type after formatting; there is no partition table
            return wl_complete(Irp, vol->readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS, 0);

        case IOCTL_DISK_VERIFY: {
            VERIFY_INFORMATION* v = buf;

            if (inlen < sizeof(VERIFY_INFORMATION))
                return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

            if (v->StartingOffset.QuadPart < 0 || (uint64_t)v->StartingOffset.QuadPart > vol->length ||
                v->Length > vol->length - (uint64_t)v->StartingOffset.QuadPart)
                return wl_complete(Irp, STATUS_NONEXISTENT_SECTOR, 0);

            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IOCTL_DISK_IS_WRITABLE:
            return wl_complete(Irp, vol->readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS, 0);

        case IOCTL_DISK_CHECK_VERIFY:
        case IOCTL_STORAGE_CHECK_VERIFY:
        case IOCTL_STORAGE_CHECK_VERIFY2:
            if (outlen >= sizeof(ULONG)) {
                *(ULONG*)buf = 0;
                return wl_complete(Irp, STATUS_SUCCESS, sizeof(ULONG));
            }
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IOCTL_DISK_MEDIA_REMOVAL:
        case IOCTL_STORAGE_MEDIA_REMOVAL:
        case IOCTL_DISK_UPDATE_PROPERTIES:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        // ---- storage ----
        case IOCTL_STORAGE_GET_HOTPLUG_INFO: {
            STORAGE_HOTPLUG_INFO* h = buf;

            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(STORAGE_HOTPLUG_INFO))))
                return wl_complete(Irp, Status, 0);

            RtlZeroMemory(h, sizeof(STORAGE_HOTPLUG_INFO));
            h->Size = sizeof(STORAGE_HOTPLUG_INFO);
            // a hot-pluggable device never gets a paging file; fixed disks keep write caching enabled
            h->MediaRemovable = vol->removable;
            h->DeviceHotplug = true;
            h->WriteCacheEnableOverride = !vol->removable;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(STORAGE_HOTPLUG_INFO));
        }

        case IOCTL_STORAGE_QUERY_PROPERTY:
            return ioctl_query_property(vol, Irp);

        case IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:
            return ioctl_trim(vol, Irp);

        case IOCTL_STORAGE_READ_CAPACITY: {
            STORAGE_READ_CAPACITY* c = buf;

            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(STORAGE_READ_CAPACITY))))
                return wl_complete(Irp, Status, 0);

            RtlZeroMemory(c, sizeof(STORAGE_READ_CAPACITY));
            c->Version = sizeof(STORAGE_READ_CAPACITY);
            c->Size = sizeof(STORAGE_READ_CAPACITY);
            c->BlockLength = vol->sector_size;
            c->NumberOfBlocks.QuadPart = (LONGLONG)(vol->length / vol->sector_size);
            c->DiskLength.QuadPart = (LONGLONG)vol->length;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(STORAGE_READ_CAPACITY));
        }

        // ---- volume ----
        case IOCTL_VOLUME_ONLINE:
        case IOCTL_VOLUME_OFFLINE:
        case IOCTL_VOLUME_POST_ONLINE:
        case IOCTL_VOLUME_IS_IO_CAPABLE:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IOCTL_VOLUME_IS_OFFLINE:
            return wl_complete(Irp, STATUS_UNSUCCESSFUL, 0);   // "not offline"

        case IOCTL_VOLUME_GET_GPT_ATTRIBUTES:
            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(VOLUME_GET_GPT_ATTRIBUTES_INFORMATION))))
                return wl_complete(Irp, Status, 0);
            ((VOLUME_GET_GPT_ATTRIBUTES_INFORMATION*)buf)->GptAttributes = 0;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(VOLUME_GET_GPT_ATTRIBUTES_INFORMATION));

        case IOCTL_VOLUME_IS_DYNAMIC:
            if (!NT_SUCCESS(Status = out_check(IrpSp, sizeof(BOOLEAN))))
                return wl_complete(Irp, Status, 0);
            *(BOOLEAN*)buf = false;
            return wl_complete(Irp, STATUS_SUCCESS, sizeof(BOOLEAN));

        // Explicitly refused: these would let callers find or address the ciphertext
        // device behind us (and write around the encryption).
        case IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS:
        case IOCTL_STORAGE_GET_DEVICE_NUMBER:
        // (as are SCSI/ATA pass-through, layout and firmware IOCTLs, by the default)
        default:
            LOG("volume %lu: refusing IOCTL %08lx\n", vol->number, code);
            return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

/* ------------------------------------------------------------------------
 * Dispatch
 * ------------------------------------------------------------------------ */

/* IRP_MN_QUERY_DEVICE_RELATIONS / TargetDeviceRelation (IoGetRelatedTargetDevice): we're not
 * a PnP device, so we name the underlying device's PDO. Handle-based device notifications
 * (RegisterDeviceNotification on a handle to a file on our volume, as Explorer does) and
 * the file system's volume events (FsRtlNotifyVolumeEvent: lock, dismount, ...) go there:
 * Explorer lets go of the drive when it's locked for closing or the disk is removed.
 * Only for a file: attaching a virtual disk (VHDX) kept on our volume, Windows' vhdmp.sys asks
 * without one, and never gives the reference back. With an ordinary volume that's an object of
 * the volume manager; here it would be the disk itself, whose driver then couldn't unload after
 * the disk's removal: no NVMe disk started again until the next boot. */
static NTSTATUS query_target_relation(wl_volume* vol, PIRP Irp) {
    PDEVICE_OBJECT top;
    PIRP Irp2;
    PIO_STACK_LOCATION sp;
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status;

    if (vol->state == WINLUKS_STATE_DEAD || vol->no_target_relation || !IoGetCurrentIrpStackLocation(Irp)->FileObject ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || !ExAcquireRundownProtection(&vol->rundown)) {
        Status = Irp->IoStatus.Status;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return Status;
    }

    top = IoGetAttachedDeviceReference(vol->lower_base);

    KeInitializeEvent(&event, NotificationEvent, false);
    Irp2 = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, top, NULL, 0, NULL, &event, &iosb);
    if (Irp2) {
        Irp2->IoStatus.Status = STATUS_NOT_SUPPORTED;
        Irp2->IoStatus.Information = 0;
        sp = IoGetNextIrpStackLocation(Irp2);
        sp->MinorFunction = IRP_MN_QUERY_DEVICE_RELATIONS;
        sp->Parameters.QueryDeviceRelations.Type = TargetDeviceRelation;
        sp->FileObject = vol->lower_fo;

        Status = IoCallDriver(top, Irp2);
        if (Status == STATUS_PENDING) {
            KeWaitForSingleObject(&event, Executive, KernelMode, false, NULL);
            Status = iosb.Status;
        }
    } else
        Status = STATUS_INSUFFICIENT_RESOURCES;

    ObDereferenceObject(top);
    ExReleaseRundownProtection(&vol->rundown);

    // the relations (a referenced PDO) become the caller's
    if (NT_SUCCESS(Status) && iosb.Information) {
        Irp->IoStatus.Information = iosb.Information;
        return wl_complete(Irp, STATUS_SUCCESS, iosb.Information);
    }

    Status = Irp->IoStatus.Status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

// what makes a direct open a program using the raw volume
#define DATA_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_READ | GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)
#define WL_DATA_OPEN 0x574c4430   // FsContext2 of such a file object

NTSTATUS wl_volume_dispatch(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);

    switch (IrpSp->MajorFunction) {
        case IRP_MJ_CREATE: {
            /* Allowed in every state: during teardown the mount manager must still be able to
             * open us (a direct device open) to find our mount points. Nothing can mount any
             * more (VPB_LOCKED), and reads and writes fail once we aren't active. */
            LONG n;
            PIO_SECURITY_CONTEXT sc = IrpSp->Parameters.Create.SecurityContext;

            /* Only the volume itself can be opened here. A name (or an open relative to a
             * direct handle) belongs to a mounted file system; one that reaches us bypassed it
             * (no file system mounted, e.g. during teardown), and must not get anywhere. */
            if (IrpSp->FileObject && (IrpSp->FileObject->FileName.Length > 0 || IrpSp->FileObject->RelatedFileObject))
                return wl_complete(Irp, STATUS_ACCESS_DENIED, 0);

            n = InterlockedIncrement(&vol->direct_opens);

            /* A program reading or writing the raw volume (Windows' own opens only ask for
             * attributes): marked in the file object (ours: no file system owns it), counted
             * until its cleanup. */
            if (sc && IrpSp->FileObject && (sc->DesiredAccess & DATA_ACCESS)) {
                IrpSp->FileObject->FsContext2 = (PVOID)WL_DATA_OPEN;
                InterlockedIncrement(&vol->data_opens);
            }

            if (vol->state != WINLUKS_STATE_ACTIVE && n <= 64)
                LOG("volume %lu: direct open by process %Iu, access %08lx (%ld open)\n", vol->number, (ULONG_PTR)PsGetCurrentProcessId(),
                    sc ? sc->DesiredAccess : 0, n);
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IRP_MJ_CLEANUP: {
            LONG n = InterlockedDecrement(&vol->direct_opens);

            if (IrpSp->FileObject && IrpSp->FileObject->FsContext2 == (PVOID)WL_DATA_OPEN) {
                IrpSp->FileObject->FsContext2 = NULL;
                InterlockedDecrement(&vol->data_opens);
            }

            if (vol->state != WINLUKS_STATE_ACTIVE && n < 64)
                LOG("volume %lu: direct handle closed by process %Iu (%ld open)\n", vol->number, (ULONG_PTR)PsGetCurrentProcessId(), n);
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IRP_MJ_CLOSE:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_READ:
        case IRP_MJ_WRITE:
            return volume_rw(vol, Irp);

        case IRP_MJ_FLUSH_BUFFERS:
            return volume_flush(vol, Irp);

        case IRP_MJ_DEVICE_CONTROL:
            return volume_ioctl(vol, Irp);

        case IRP_MJ_PNP:
            if (IrpSp->MinorFunction == IRP_MN_QUERY_DEVICE_RELATIONS &&
                IrpSp->Parameters.QueryDeviceRelations.Type == TargetDeviceRelation)
                return query_target_relation(vol, Irp);

            if (IrpSp->MinorFunction == IRP_MN_DEVICE_USAGE_NOTIFICATION) {
                DEVICE_USAGE_NOTIFICATION_TYPE t = IrpSp->Parameters.UsageNotification.Type;

                if (IrpSp->Parameters.UsageNotification.InPath &&
                    (t == DeviceUsageTypePaging || t == DeviceUsageTypeHibernation || t == DeviceUsageTypeDumpFile)) {
                    LOG("volume %lu: refusing paging/hibernation/dump file (type %u)\n", vol->number, t);
                    return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);
                }

                return wl_complete(Irp, STATUS_SUCCESS, 0);
            }
            {
                NTSTATUS Status = Irp->IoStatus.Status;
                IoCompleteRequest(Irp, IO_NO_INCREMENT);
                return Status;
            }

        case IRP_MJ_POWER: {
            NTSTATUS Status = Irp->IoStatus.Status;

            PoStartNextPowerIrp(Irp);
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Status;
        }

        case IRP_MJ_SYSTEM_CONTROL: {
            NTSTATUS Status = Irp->IoStatus.Status;

            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Status;
        }

        default:
            return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}
