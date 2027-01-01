/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The data path and volume IOCTLs.
 *
 * For reads we pass the caller's IRP on to the lower device, which puts the ciphertext in the
 * caller's own buffer. Once it completes, a worker decrypts it in place, or several for a large
 * one.
 *
 * For writes, a worker encrypts the data into its own bounce buffers and writes those with its
 * own IRPs, with two chunks in progress per worker. All of these are allocated in advance.
 * Nothing on the I/O path allocates memory, so paging I/O still works if the system is low on
 * memory. */

#include "winluks.h"

#define WORK_READ_DECRYPT   ((PVOID)1)
#define WORK_WRITE          ((PVOID)2)
#define WORK_READ_FALLBACK  ((PVOID)3)
#define WORK_FLUSH_FALLBACK ((PVOID)4)
#define WORK_FAST_WRITE     ((PVOID)5)  // try_fast_write from a worker, or do_write if that's not possible
#define WORK_FORWARD_READ   ((PVOID)6)  // forward_read from a worker

static bool try_fast_write(wl_volume* vol, PIRP Irp, uint64_t offset, ULONG length);
static void forward_read(wl_volume* vol, PIRP Irp);

#define VOL_VENDOR          "WinLUKS"
#define VOL_PRODUCT         "LUKS volume"
#define VOL_REVISION        "0.1"

/* ------------------------------------------------------------------------
 * Crypto
 * ------------------------------------------------------------------------ */

/* While AES-NI is running, the round keys are in XMM registers. When there's an interrupt, the
 * kernel writes registers to memory: XMM0-5 to a trap frame, and the others if it switches
 * threads. At DISPATCH_LEVEL there's only the trap frame, and callers overwrite their stack
 * afterwards. But this wasn't enough. In about one out of 80 closes, L14 still found part of the
 * key where a trap frame has XMM0-5, in a place that hadn't been overwritten. F12 found the same
 * after a hybrid shutdown. So we disable interrupts while AES-NI has keys in registers, for up
 * to 8 KiB at a time. This takes 1 us for XTS, and 6 us for CBC, which can't be done in
 * parallel. The registers are cleared before interrupts are enabled again.
 *
 * For CPUs without AES-NI, the software cipher needs 150 to 400 us for just 4 KiB, which is much
 * too long to disable interrupts for. So this runs at DISPATCH_LEVEL, and an interrupt can leave
 * parts of its registers in memory.
 *
 * Callers have to overwrite anything that the ciphers leave on the stack. Workers do this when
 * they exit, and others immediately afterwards (borrowed_crypt and when opening a volume). */
void wl_crypt_iv(wl_volume* vol, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out, ULONG len, bool hw) {
    while (len) {
        ULONG n = min(len, 8 * 1024); // this is a multiple of any sector size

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

// payload_pos is the offset in bytes within the payload. in and out can be the same.
void wl_crypt(wl_volume* vol, bool encrypt, uint64_t payload_pos, const uint8_t* in, uint8_t* out, ULONG len) {
    bool hw = vol->hw_aes;
    XSTATE_SAVE xs;

    if (hw && !NT_SUCCESS(KeSaveExtendedProcessorState(WL_XSTATE_MASK_CRYPT, &xs)))
        hw = false;

    wl_crypt_iv(vol, encrypt, (payload_pos >> 9) + vol->iv_tweak, in, out, len, hw);

    if (hw)
        KeRestoreExtendedProcessorState(&xs);
}

/* Uses AES-NI on a stack that doesn't belong to the driver. For fast writes this is the thread
 * sending the request, and for reads decrypted in their completion routine it's a DPC or an
 * arbitrary thread. The caller has saved the extended state, and made sure that there are at
 * least WL_BORROWED_STACK_MIN bytes of stack left. These threads can exist for a long time, such
 * as the lazy writer and system workers, so overwrite what the cipher left on the stack straight
 * away. */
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

/* Returns the status for a request to a volume that has been closed. If the lower device is
 * gone, the volume behaves like a drive whose medium has been removed. DO_VERIFY_VOLUME is set
 * and requests fail with STATUS_VERIFY_REQUIRED, which makes the filesystem verify the volume.
 * This fails, as its reads use SL_OVERRIDE_VERIFY_VOLUME and return STATUS_NO_SUCH_DEVICE, and
 * the filesystem then marks the volume as dismounted. Otherwise NTFS would keep it mounted
 * forever. It aborts a dismount on the first failed write to its log, and as we're not a PnP
 * device, we can't send it the removal notifications that it would get for a disk volume. */
static NTSTATUS dead_status(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);

    if ((vol->devobj->Flags & DO_VERIFY_VOLUME) && !(IrpSp->Flags & SL_OVERRIDE_VERIFY_VOLUME)) {
        if (Irp->Tail.Overlay.Thread)
            IoSetHardErrorOrVerifyDevice(Irp, vol->devobj);
        return STATUS_VERIFY_REQUIRED;
    }

    return STATUS_NO_SUCH_DEVICE;
}

/* Converts the status of a request returned by the lower device to one for the filesystem's IRP.
 * STATUS_VERIFY_REQUIRED refers to the lower device. If we passed it on, the filesystem would
 * verify either that one, or ours in an unknown state, and might never let go of it. Such a
 * request waits for a worker to verify the medium, see hold_irp. If one gets here, either it
 * can't wait or it was refused despite overriding the check, so we treat the medium as lost. */
static NTSTATUS lower_status(wl_volume* vol, PIRP Irp, NTSTATUS Status) {
    if (Status != STATUS_VERIFY_REQUIRED)
        return Status;

    wl_medium_lost(vol);
    return dead_status(vol, Irp);
}

/* Called for a request that the lower device has refused with STATUS_VERIFY_REQUIRED, without
 * doing anything. Holds it until a worker has verified the medium. After that it's sent again,
 * or fails like all the others if the medium is gone. Returns false if this isn't possible,
 * because the volume has been closed (in which case dead_status returns the same), or because we
 * can't tell its medium from another one. Can be called at up to DISPATCH_LEVEL. The request
 * keeps its rundown reference. */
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

    /* Sending on a small request takes a few microseconds. So don't make these wait behind
     * requests that keep a worker busy with a large transfer, as the filesystem might be waiting
     * for one of them before it can complete the large ones. */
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

/* For the workers. If Windows can't map the buffer because memory is short, wait for a moment and try
 * again. Giving up would look like a broken disk to the file system, which could then stop all writes. */
static uint8_t* map_irp_buffer_patiently(wl_volume* vol, PIRP Irp) {
    for (int tries = 0; ; tries++) {
        LARGE_INTEGER delay;
        uint8_t* buf = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, (MM_PAGE_PRIORITY)(HighPagePriority | MdlMappingNoExecute));

        if (buf)
            return buf;
        if (tries == 50) {
            LOG("volume %lu: can't map a buffer of %lu bytes, out of memory\n", vol->number, MmGetMdlByteCount(Irp->MdlAddress));
            return NULL;
        }

        delay.QuadPart = -10 * 10000; // 10 ms
        KeDelayExecutionThread(KernelMode, false, &delay);
    }
}

static void split_account(wl_split* sp, NTSTATUS Status, ULONG bytes);

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall slot_done(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID context) {
    wl_slot* s = context;
    wl_split* sp = s->split;

    UNUSED(DeviceObject);

    s->iosb = Irp->IoStatus;
    if (sp) {
        /* This is part of a split write, so do the accounting here. The last part can then
         * complete the caller's IRP without waiting for a worker to wake up. For the next user
         * of the slot, it's idle and successful. */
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

// Starts I/O of the first length bytes of the slot's buffer at the given offset of the lower
// device. Completing it always signals s->done.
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
        // the lower device stack has grown since we allocated our IRPs, which is very unusual
        wl_split* sp = s->split;

        s->split = NULL;
        s->iosb.Status = STATUS_INVALID_DEVICE_STATE;
        s->iosb.Information = 0;
        if (sp) {
            // slot_done won't be called, so do the accounting here. Otherwise the caller's IRP
            // would never be completed.
            s->iosb.Status = STATUS_SUCCESS;
            s->iosb.Information = length;
            split_account(sp, STATUS_INVALID_DEVICE_STATE, length);
        }
        KeSetEvent(&s->done, IO_NO_INCREMENT, false);
        return;
    }

    IoCallDriver(dev, Irp);
}

// Waits for the slot's I/O and returns its status. Short transfers count as errors.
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

    // this thread sent the request, so that's where the lower device has stored a pointer to itself
    if (Status == STATUS_VERIFY_REQUIRED)
        InterlockedExchangePointer((PVOID*)&vol->verify_dev, IoGetDeviceToVerify(PsGetCurrentThread()));
    else if (!NT_SUCCESS(Status) && Status != STATUS_NO_SUCH_DEVICE && Status != STATUS_DEVICE_DOES_NOT_EXIST)
        LOG("volume %lu: lower I/O (major %u) at %I64x+%lx failed: %08lx\n", vol->number, major, s->offset, s->length, Status);

    return Status;
}

// Encrypts bytes pos to end of a write IRP and sends them to the lower device. src is the IRP's
// mapped buffer.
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

        // never modify the caller's buffer, as it could be a cache page or be written twice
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
    uint8_t* src = map_irp_buffer_patiently(vol, Irp);

    if (!src)
        return STATUS_INSUFFICIENT_RESOURCES;
    return write_range(vol, w, Irp, src, 0, IoGetCurrentIrpStackLocation(Irp)->Parameters.Write.Length);
}

// Records that part of a split request is done or has failed. After the last part, this
// completes the IRP.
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

// Waits until none of the worker's slots have I/O in progress, which can be left over from an
// earlier piece of a split write.
static void idle_slots(wl_volume* vol, wl_worker* w) {
    for (unsigned int i = 0; i < WL_SLOTS; i++)
        slot_wait(vol, &w->slot[i], IRP_MJ_WRITE);
}

/* Decrypts a piece of a split read. Or encrypts one of a split write, and sends it to the lower
 * device without waiting. slot_done does the accounting for each write, and this function does it
 * for any bytes that never get sent. Once the last write has been sent, the split might no longer
 * exist, along with the piece in it. */
static void process_piece(wl_volume* vol, wl_worker* w, wl_piece* p) {
    wl_split* sp = p->split;
    PIRP Irp = sp->irp;
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t offset = (uint64_t)IrpSp->Parameters.Write.ByteOffset.QuadPart;
    UCHAR sl_flags = IrpSp->Flags & (SL_WRITE_THROUGH | SL_FT_SEQUENTIAL_WRITE | SL_OVERRIDE_VERIFY_VOLUME);
    uint8_t* src = sp->src;
    ULONG pos = p->pos, end = p->end;
    NTSTATUS Status = STATUS_SUCCESS;
    unsigned int next = 0;

    // the data has already been read
    if (IrpSp->MajorFunction == IRP_MJ_READ) {
        wl_crypt(vol, false, (uint64_t)IrpSp->Parameters.Read.ByteOffset.QuadPart + pos, src + pos, src + pos, end - pos);
        split_account(sp, STATUS_SUCCESS, end - pos);
        return;
    }

    while (pos < end) {
        wl_slot* s = &w->slot[next];
        ULONG clen = end - pos > WL_CHUNK ? WL_CHUNK : end - pos;

        next = (next + 1) % WL_SLOTS;
        // this can only be from a split write, whose status has already been accounted for
        slot_wait(vol, s, IRP_MJ_WRITE);
        if (vol->state == WINLUKS_STATE_DEAD) {
            Status = dead_status(vol, Irp);
            break;
        }

        // never modify the caller's buffer, as it could be a cache page or be written twice
        wl_crypt(vol, true, offset + pos, src + pos, s->buf, clen);

        s->split = sp;
        pos += clen;
        slot_submit(vol, s, IRP_MJ_WRITE, vol->payload_offset + offset + pos - clen, clen, sl_flags);
    }

    if (pos < end)
        split_account(sp, Status, end - pos);
}

/* Splits a large write between the workers, so that several CPUs can encrypt it at the same
 * time. When writing to a file that has just been extended, NTFS sends one write at a time, as
 * does the cache manager for its writes of up to 4 MiB. The caller then has to wait for the
 * whole latency of each one.
 *
 * If the workers are idle, each one gets a piece of at least 128 KiB. With pieces of 512 KiB, a
 * 1 MiB write only used two or three CPUs, and sequential unbuffered writes on NTFS reached 2.9
 * GB/s, compared to 4.8 without encryption (on disks whose storage was already allocated). If
 * there are already pieces in the queue, the workers are busy with concurrent writes, such as
 * from ext4 at a queue depth of 8. In that case we use pieces of 512 KiB, as smaller ones only
 * cause more I/O to the lower device (5.5 instead of 7.5 GB/s). */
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

/* Splits a large read between the workers once the lower device is done with it, for the same
 * reason. A single CPU needs about as long to decrypt a megabyte as a fast disk to read it. This is
 * only worth it if the workers have nothing else to do. Otherwise there are more reads waiting,
 * and each worker decrypts one of them. Called at up to DISPATCH_LEVEL. */
static bool split_read(wl_volume* vol, PIRP Irp, ULONG length) {
    ULONG n = min(length / WL_SPLIT_MIN, vol->num_workers), piece;
    wl_split* sp;
    wl_piece* p;
    uint8_t* buf;
    KIRQL irql;
    bool idle;

    if (n < 2 || length > MAXLONG || !IsListEmpty(&vol->pieces) || !IsListEmpty(&vol->queue) || !(buf = map_irp_buffer(Irp)))
        return false;
    sp = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*sp) + n * sizeof(*p), WL_TAG);
    if (!sp)
        return false;
    sp->vol = vol;
    sp->irp = Irp;
    sp->src = buf;
    sp->left = (LONG)length;
    sp->status = STATUS_SUCCESS;
    p = (wl_piece*)(sp + 1);

    piece = ((length + n - 1) / n + WL_SPLIT_ALIGN - 1) & ~(ULONG)(WL_SPLIT_ALIGN - 1);
    n = (length + piece - 1) / piece;
    for (ULONG i = 0; i < n; i++) {
        p[i].split = sp;
        p[i].pos = i * piece;
        p[i].end = i + 1 < n ? (i + 1) * piece : length;
    }

    KeAcquireSpinLock(&vol->queue_lock, &irql);
    idle = IsListEmpty(&vol->pieces) && IsListEmpty(&vol->queue);
    for (ULONG i = 0; idle && i < n; i++)
        InsertTailList(&vol->pieces, &p[i].link);
    KeReleaseSpinLock(&vol->queue_lock, irql);

    if (!idle) {
        ExFreePoolWithTag(sp, WL_TAG);
        return false;
    }

    KeReleaseSemaphore(&vol->queue_sem, IO_NO_INCREMENT, (LONG)n, false);
    return true;
}

// Used if the caller's IRP doesn't have an unused stack location for the lower device.
static NTSTATUS do_read_fallback(wl_volume* vol, wl_worker* w, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    uint64_t offset = (uint64_t)IrpSp->Parameters.Read.ByteOffset.QuadPart;
    ULONG length = IrpSp->Parameters.Read.Length, pos = 0;
    wl_slot* s = &w->slot[0];
    NTSTATUS Status = STATUS_SUCCESS;
    uint8_t* dst;

    dst = map_irp_buffer_patiently(vol, Irp);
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

    // the bounce buffer only ever contained ciphertext
    return Status;
}

static void process_irp(wl_volume* vol, wl_worker* w, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    PVOID work = Irp->Tail.Overlay.DriverContext[0];
    NTSTATUS Status;
    ULONG_PTR info = 0;

    /* Only wait for the writes of an earlier split write if we need the worker's slots.
     * Decrypting and sending small requests doesn't, and would otherwise have to wait for up to
     * a megabyte of writes. */

    if (work == WORK_READ_DECRYPT) {
        uint8_t* buf = map_irp_buffer_patiently(vol, Irp);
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
        return;     // fast_write_done completes it
    } else if (work == WORK_FORWARD_READ && vol->state != WINLUKS_STATE_DEAD) {
        forward_read(vol, Irp);
        return;     // read_done completes it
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

/* Verifies the medium for the requests being held. If it's still the same, they go back to the
 * workers, including any that were added in the meantime. If the medium has been changed again
 * after that, the device refuses them again. */
static void verify_medium(wl_volume* vol) {
    bool same = vol->state != WINLUKS_STATE_DEAD && wl_same_medium(vol);
    LIST_ENTRY list;
    LONG n = 0;
    KIRQL irql;

    // From here on no more requests can be held. Those that are have rundown references.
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

        // Do quick work first, except for every eighth time, so that the normal queue doesn't get
        // starved.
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

    // the stack gets freed along with the thread, so don't leave any round keys in there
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
    // leave space for lower filters that get attached later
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
                    // this can't fail for a handle that we've just created, but if it did, don't
                    // lose track of the thread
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

    // Allocate the slots for asynchronous fast writes. If this fails because there isn't enough
    // memory, workers do the writes instead.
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
        // Decrypt small and medium reads here if we can use AES-NI, which avoids having to switch
        // to a worker thread.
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

        if (!split_read(vol, Irp, length))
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
    // We need our own stack location plus as many as the lower stack does. The device also has to
    // use the caller's MDL, as one with buffered I/O would expect a system buffer that the IRP
    // doesn't have.
    return (vol->lower_dev->Flags & DO_DIRECT_IO) && Irp->CurrentLocation > vol->lower_dev->StackSize;
}

// Sends a read to the lower device, after which read_done decrypts it. The IRP has already been
// checked and marked as pending, and has an unused stack location.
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

    // as for a disk, this has to be whole sectors within the device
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

    /* If there's already I/O in progress, i.e. a queue of requests, let the workers send small
     * reads and writes. Sending a request to the disk and handling its interrupt takes up time
     * on the CPU that sends it. If a single thread queues many requests, all of this would
     * happen on one CPU. If there's nothing else in progress, send the request immediately and
     * avoid the switch. */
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
 * Volume IOCTLs. We only allow those listed here and refuse all others.
 * ------------------------------------------------------------------------ */

static void fill_geometry(wl_volume* vol, DISK_GEOMETRY* g) {
    g->BytesPerSector = vol->sector_size;
    g->SectorsPerTrack = 63;
    g->TracksPerCylinder = 255;
    g->Cylinders.QuadPart = (LONGLONG)(vol->length / ((uint64_t)vol->sector_size * 63 * 255));
    g->MediaType = FixedMedia;
}

// If the structure has any padding the caller needs to zero it first, as it gets copied as well.
static NTSTATUS answer(PIRP Irp, const void* data, ULONG len) {
    if (IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength < len)
        return wl_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

    RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, data, len);

    return wl_complete(Irp, STATUS_SUCCESS, len);
}

// Returns a storage descriptor. If there's only enough room for its header, the caller gets told
// the size.
static NTSTATUS answer_descriptor(PIRP Irp, const void* d, ULONG len) {
    ULONG room = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength;
    STORAGE_DESCRIPTOR_HEADER* header = Irp->AssociatedIrp.SystemBuffer;

    if (room < sizeof(*header))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (room < len) {
        header->Version = len;
        header->Size = len;

        return wl_complete(Irp, STATUS_SUCCESS, sizeof(*header));
    }

    RtlCopyMemory(header, d, len);

    return wl_complete(Irp, STATUS_SUCCESS, len);
}

static NTSTATUS query_device(PIRP Irp) {
    struct {
        STORAGE_DEVICE_DESCRIPTOR d; // its last field is where the strings start, but we store those separately
        char vendor[sizeof(VOL_VENDOR)], product[sizeof(VOL_PRODUCT)], revision[sizeof(VOL_REVISION)];
    } a;

    RtlZeroMemory(&a, sizeof(a));
    a.d.Version = sizeof(STORAGE_DEVICE_DESCRIPTOR);
    a.d.Size = sizeof(a);
    a.d.DeviceType = 0; // direct access device
    a.d.RemovableMedia = false;
    a.d.BusType = BusTypeVirtual;
    a.d.VendorIdOffset = (ULONG)((uint8_t*)a.vendor - (uint8_t*)&a);
    a.d.ProductIdOffset = (ULONG)((uint8_t*)a.product - (uint8_t*)&a);
    a.d.ProductRevisionOffset = (ULONG)((uint8_t*)a.revision - (uint8_t*)&a);
    RtlCopyMemory(a.vendor, VOL_VENDOR, sizeof(VOL_VENDOR));
    RtlCopyMemory(a.product, VOL_PRODUCT, sizeof(VOL_PRODUCT));
    RtlCopyMemory(a.revision, VOL_REVISION, sizeof(VOL_REVISION));

    return answer_descriptor(Irp, &a, sizeof(a));
}

static NTSTATUS query_adapter(wl_volume* vol, PIRP Irp) {
    STORAGE_ADAPTER_DESCRIPTOR a;

    RtlZeroMemory(&a, sizeof(a));
    a.Version = sizeof(a);
    a.Size = sizeof(a);
    a.MaximumTransferLength = 1024 * 1024;
    a.MaximumPhysicalPages = (1024 * 1024 / PAGE_SIZE) + 1;
    a.AlignmentMask = vol->devobj->AlignmentRequirement;
    a.BusType = BusTypeVirtual;

    return answer_descriptor(Irp, &a, sizeof(a));
}

static NTSTATUS query_alignment(wl_volume* vol, PIRP Irp) {
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR a;

    RtlZeroMemory(&a, sizeof(a));
    a.Version = sizeof(a);
    a.Size = sizeof(a);
    a.BytesPerCacheLine = 64;
    a.BytesPerLogicalSector = vol->sector_size;
    a.BytesPerPhysicalSector = vol->phys_sector_size;

    return answer_descriptor(Irp, &a, sizeof(a));
}

static NTSTATUS query_seek_penalty(wl_volume* vol, PIRP Irp) {
    DEVICE_SEEK_PENALTY_DESCRIPTOR d;

    RtlZeroMemory(&d, sizeof(d));
    d.Version = sizeof(d);
    d.Size = sizeof(d);
    d.IncursSeekPenalty = !vol->lower_no_seek_penalty;

    return answer_descriptor(Irp, &d, sizeof(d));
}

static NTSTATUS query_trim(wl_volume* vol, PIRP Irp) {
    DEVICE_TRIM_DESCRIPTOR d;

    RtlZeroMemory(&d, sizeof(d));
    d.Version = sizeof(d);
    d.Size = sizeof(d);
    d.TrimEnabled = vol->discards && vol->lower_trim && !vol->readonly;

    return answer_descriptor(Irp, &d, sizeof(d));
}

static bool is_known_property(const wl_volume* vol, STORAGE_PROPERTY_ID id) {
    switch (id) {
        case StorageDeviceProperty:
        case StorageAdapterProperty:
        case StorageAccessAlignmentProperty:
        case StorageDeviceTrimProperty:
            return true;

        case StorageDeviceSeekPenaltyProperty:
            return vol->lower_no_seek_penalty_known;

        default:
            return false;
    }
}

static NTSTATUS ioctl_query_property(wl_volume* vol, PIRP Irp) {
    const STORAGE_PROPERTY_QUERY* q = Irp->AssociatedIrp.SystemBuffer;
    ULONG len = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.InputBufferLength;

    if (len < FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (!is_known_property(vol, q->PropertyId))
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    if (q->QueryType == PropertyExistsQuery)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    if (q->QueryType != PropertyStandardQuery)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    switch (q->PropertyId) {
        case StorageDeviceProperty:
            return query_device(Irp);

        case StorageAdapterProperty:
            return query_adapter(vol, Irp);

        case StorageAccessAlignmentProperty:
            return query_alignment(vol, Irp);

        case StorageDeviceSeekPenaltyProperty:
            return query_seek_penalty(vol, Irp);

        default:
            return query_trim(vol, Irp);
    }
}

// Converts a range of the volume that can be discarded to one of the lower device. This only
// includes whole sectors, so that we never touch a neighbouring sector's ciphertext. Returns false
// if there's nothing left.
static bool translate_range(const wl_volume* vol, const DEVICE_DATA_SET_RANGE* range, DEVICE_DATA_SET_RANGE* lower) {
    uint64_t mask = (uint64_t)vol->sector_size - 1, start = (uint64_t)range->StartingOffset, end;

    if (range->StartingOffset < 0 || start >= vol->length)
        return false;

    end = (start + min(range->LengthInBytes, vol->length - start)) & ~mask;
    start = (start + mask) & ~mask;

    if (end <= start)
        return false;

    lower->StartingOffset = (LONGLONG)(start + vol->payload_offset);
    lower->LengthInBytes = end - start;

    return true;
}

// Sends the TRIM to the lower device.
static NTSTATUS trim_lower(wl_volume* vol, PIRP Irp, DEVICE_MANAGE_DATA_SET_ATTRIBUTES* trim) {
    ULONG len = trim->DataSetRangesOffset + trim->DataSetRangesLength;
    NTSTATUS Status;

    if (!ExAcquireRundownProtection(&vol->rundown))
        return dead_status(vol, Irp);

    if (vol->state == WINLUKS_STATE_DEAD) {
        ExReleaseRundownProtection(&vol->rundown);
        return dead_status(vol, Irp);
    }

    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, trim, len, NULL, 0, NULL);

    if (NT_SUCCESS(Status))
        InterlockedIncrement(&vol->trims);
    else
        LOG("volume %lu: TRIM of %lu bytes of ranges failed on the underlying device: %08lx\n", vol->number,
            trim->DataSetRangesLength, Status);

    // TRIM is only a hint, so leave verifying the medium to the next read or write
    if (Status == STATUS_VERIFY_REQUIRED)
        Status = vol->state == WINLUKS_STATE_DEAD ? dead_status(vol, Irp) : STATUS_IO_DEVICE_ERROR;

    ExReleaseRundownProtection(&vol->rundown);

    return Status;
}

// Handles TRIM. If discards are allowed we send it to the lower device. If not, we return success
// without doing anything, as TRIM is only a hint, and we mustn't leak which space is free.
static NTSTATUS ioctl_trim(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    DEVICE_MANAGE_DATA_SET_ATTRIBUTES* dsm = Irp->AssociatedIrp.SystemBuffer;
    ULONG inlen = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    DEVICE_DATA_SET_RANGE whole = { .StartingOffset = 0, .LengthInBytes = vol->length };
    DEVICE_DATA_SET_RANGE* ranges;
    DEVICE_MANAGE_DATA_SET_ATTRIBUTES* out;
    DEVICE_DATA_SET_RANGE* oranges;
    ULONG n, m = 0, ooff, olen;
    NTSTATUS Status = STATUS_SUCCESS;

    if (inlen < sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (dsm->Action != DeviceDsmAction_Trim)
        return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);

    if (vol->readonly)
        return wl_complete(Irp, STATUS_MEDIA_WRITE_PROTECTED, 0);

    /* If a TRIM neither says that its ranges are free, as filesystems do, nor allows later reads
     * to return something other than zeroes, then the caller expects zeroes. We can't provide
     * those whatever the lower device does, as trimmed ciphertext decrypts to garbage. This is
     * the status that Windows uses for this. */
    if (!(dsm->Flags & (DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED | DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT)))
        return wl_complete(Irp, STATUS_TRIM_READ_ZERO_NOT_SUPPORTED, 0);

    if (!vol->discards || !vol->lower_trim)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    if (dsm->Flags & DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE) {
        ranges = &whole;
        n = 1;
    } else {
        if (dsm->DataSetRangesOffset < sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) || dsm->DataSetRangesOffset > inlen ||
            dsm->DataSetRangesLength > inlen - dsm->DataSetRangesOffset ||
            dsm->DataSetRangesLength % sizeof(DEVICE_DATA_SET_RANGE) || dsm->DataSetRangesOffset % 8)
            return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

        ranges = (DEVICE_DATA_SET_RANGE*)((uint8_t*)dsm + dsm->DataSetRangesOffset);
        n = dsm->DataSetRangesLength / sizeof(DEVICE_DATA_SET_RANGE);
        if (n == 0)
            return wl_complete(Irp, STATUS_SUCCESS, 0);
    }

    ooff = (sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES) + 7) & ~7;
    olen = ooff + n * sizeof(DEVICE_DATA_SET_RANGE);

    out = ExAllocatePoolWithTag(PagedPool, olen, WL_TAG);
    if (!out)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    RtlZeroMemory(out, olen);
    oranges = (DEVICE_DATA_SET_RANGE*)((uint8_t*)out + ooff);

    for (ULONG i = 0; i < n; i++)
        if (translate_range(vol, &ranges[i], &oranges[m]))
            m++;

    if (m > 0) {
        out->Size = sizeof(DEVICE_MANAGE_DATA_SET_ATTRIBUTES);
        out->Action = DeviceDsmAction_Trim;
        // as far as the lower disk is concerned, trimmed ranges of the payload are free space that
        // nobody is going to read
        out->Flags = DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED;
        out->DataSetRangesOffset = ooff;
        out->DataSetRangesLength = m * sizeof(DEVICE_DATA_SET_RANGE);

        Status = trim_lower(vol, Irp, out);
    }

    ExFreePoolWithTag(out, WL_TAG);

    return wl_complete(Irp, Status, 0);
}

// Returns data to the mount manager. All of its structures begin with the length as a USHORT, and
// have a variable part beginning at offset. len is the length of that, and fixed is the size of the
// structure.
static NTSTATUS answer_mountdev(PIRP Irp, const void* data, USHORT len, ULONG fixed, ULONG offset) {
    ULONG room = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength;
    uint8_t* out = Irp->AssociatedIrp.SystemBuffer;

    if (room < fixed)
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    RtlZeroMemory(out, fixed);
    *(USHORT*)out = len;

    if (room < offset + len)
        return wl_complete(Irp, STATUS_BUFFER_OVERFLOW, fixed);

    RtlCopyMemory(out + offset, data, len);

    return wl_complete(Irp, STATUS_SUCCESS, offset + len);
}

// Handles requests from the mount manager. It identifies us by name and unique ID, including while
// we're being deleted. Returns false if this isn't one of its requests.
static bool mountdev_ioctl(wl_volume* vol, PIRP Irp, ULONG code, NTSTATUS* Status) {
    switch (code) {
        case IOCTL_MOUNTDEV_QUERY_DEVICE_NAME:
            *Status = answer_mountdev(Irp, vol->devname.Buffer, vol->devname.Length, sizeof(MOUNTDEV_NAME),
                                      FIELD_OFFSET(MOUNTDEV_NAME, Name));
            return true;

        case IOCTL_MOUNTDEV_QUERY_UNIQUE_ID:
            *Status = answer_mountdev(Irp, vol->unique_id, sizeof(vol->unique_id), sizeof(MOUNTDEV_UNIQUE_ID),
                                      FIELD_OFFSET(MOUNTDEV_UNIQUE_ID, UniqueId));
            return true;

        case IOCTL_MOUNTDEV_QUERY_SUGGESTED_LINK_NAME:
        case IOCTL_MOUNTDEV_QUERY_STABLE_GUID:
            *Status = wl_complete(Irp, STATUS_NOT_FOUND, 0);
            return true;

        case IOCTL_MOUNTDEV_LINK_CREATED:
        case IOCTL_MOUNTDEV_LINK_DELETED:
        case WL_IOCTL_MOUNTDEV_LINK_CREATED_RW:
        case WL_IOCTL_MOUNTDEV_LINK_DELETED_RW:
            *Status = wl_complete(Irp, STATUS_SUCCESS, 0);
            return true;
    }

    return false;
}

static NTSTATUS ioctl_geometry_ex(wl_volume* vol, PIRP Irp) {
    DISK_GEOMETRY_EX g;

    RtlZeroMemory(&g, sizeof(g));
    fill_geometry(vol, &g.Geometry);
    g.DiskSize.QuadPart = (LONGLONG)vol->length;

    return answer(Irp, &g, FIELD_OFFSET(DISK_GEOMETRY_EX, Data));
}

static NTSTATUS ioctl_partition_info(wl_volume* vol, PIRP Irp) {
    PARTITION_INFORMATION p;

    RtlZeroMemory(&p, sizeof(p));
    p.PartitionLength.QuadPart = (LONGLONG)vol->length;
    p.PartitionType = PARTITION_IFS;
    p.RecognizedPartition = true;

    return answer(Irp, &p, sizeof(p));
}

static NTSTATUS ioctl_partition_info_ex(wl_volume* vol, PIRP Irp) {
    PARTITION_INFORMATION_EX p;

    RtlZeroMemory(&p, sizeof(p));
    p.PartitionStyle = PARTITION_STYLE_MBR;
    p.PartitionLength.QuadPart = (LONGLONG)vol->length;
    p.Mbr.PartitionType = PARTITION_IFS;
    p.Mbr.RecognizedPartition = true;

    return answer(Irp, &p, sizeof(p));
}

static NTSTATUS ioctl_verify(wl_volume* vol, PIRP Irp) {
    const VERIFY_INFORMATION* v = Irp->AssociatedIrp.SystemBuffer;

    if (IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.InputBufferLength < sizeof(*v))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (v->StartingOffset.QuadPart < 0 || (uint64_t)v->StartingOffset.QuadPart > vol->length ||
        v->Length > vol->length - (uint64_t)v->StartingOffset.QuadPart)
        return wl_complete(Irp, STATUS_NONEXISTENT_SECTOR, 0);

    return wl_complete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS ioctl_check_verify(PIRP Irp) {
    ULONG changes = 0;

    // if there isn't enough room for the media change count, the caller doesn't want it
    if (IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(changes))
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    return answer(Irp, &changes, sizeof(changes));
}

static NTSTATUS ioctl_hotplug_info(wl_volume* vol, PIRP Irp) {
    STORAGE_HOTPLUG_INFO h;

    RtlZeroMemory(&h, sizeof(h));
    h.Size = sizeof(h);
    // Windows never puts a paging file on a hot-pluggable device, and keeps write caching enabled
    // for fixed disks
    h.MediaRemovable = vol->removable;
    h.DeviceHotplug = true;
    h.WriteCacheEnableOverride = !vol->removable;

    return answer(Irp, &h, sizeof(h));
}

static NTSTATUS ioctl_read_capacity(wl_volume* vol, PIRP Irp) {
    STORAGE_READ_CAPACITY c;

    RtlZeroMemory(&c, sizeof(c));
    c.Version = sizeof(c);
    c.Size = sizeof(c);
    c.BlockLength = vol->sector_size;
    c.NumberOfBlocks.QuadPart = (LONGLONG)(vol->length / vol->sector_size);
    c.DiskLength.QuadPart = (LONGLONG)vol->length;

    return answer(Irp, &c, sizeof(c));
}

static NTSTATUS volume_ioctl(wl_volume* vol, PIRP Irp) {
    ULONG code = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.IoControlCode;
    GET_LENGTH_INFORMATION length = { .Length.QuadPart = (LONGLONG)vol->length };
    VOLUME_GET_GPT_ATTRIBUTES_INFORMATION gpt = { 0 };
    BOOLEAN dynamic = false;
    DISK_GEOMETRY geometry;
    NTSTATUS Status;

    if (mountdev_ioctl(vol, Irp, code, &Status))
        return Status;

    if (vol->state == WINLUKS_STATE_DEAD) {
        log_dead(vol, "ioctl", code);
        return wl_complete(Irp, dead_status(vol, Irp), 0);
    }

    switch (code) {
        // ---- disk ----
        case IOCTL_DISK_GET_DRIVE_GEOMETRY:
        case IOCTL_DISK_GET_MEDIA_TYPES:
        case IOCTL_STORAGE_GET_MEDIA_TYPES:
            fill_geometry(vol, &geometry);
            return answer(Irp, &geometry, sizeof(geometry));

        case IOCTL_DISK_GET_DRIVE_GEOMETRY_EX:
            return ioctl_geometry_ex(vol, Irp);

        case IOCTL_DISK_GET_LENGTH_INFO:
            return answer(Irp, &length, sizeof(length));

        case IOCTL_DISK_GET_PARTITION_INFO:
            return ioctl_partition_info(vol, Irp);

        case IOCTL_DISK_GET_PARTITION_INFO_EX:
            return ioctl_partition_info_ex(vol, Irp);

        case IOCTL_DISK_VERIFY:
            return ioctl_verify(vol, Irp);

        // format.com sets the type after formatting, but we don't have a partition table
        case IOCTL_DISK_SET_PARTITION_INFO:
        case IOCTL_DISK_SET_PARTITION_INFO_EX:
        case IOCTL_DISK_IS_WRITABLE:
            return wl_complete(Irp, vol->readonly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS, 0);

        case IOCTL_DISK_CHECK_VERIFY:
        case IOCTL_STORAGE_CHECK_VERIFY:
        case IOCTL_STORAGE_CHECK_VERIFY2:
            return ioctl_check_verify(Irp);

        case IOCTL_DISK_MEDIA_REMOVAL:
        case IOCTL_STORAGE_MEDIA_REMOVAL:
        case IOCTL_DISK_UPDATE_PROPERTIES:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        // ---- storage ----
        case IOCTL_STORAGE_GET_HOTPLUG_INFO:
            return ioctl_hotplug_info(vol, Irp);

        case IOCTL_STORAGE_QUERY_PROPERTY:
            return ioctl_query_property(vol, Irp);

        case IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:
            return ioctl_trim(vol, Irp);

        case IOCTL_STORAGE_READ_CAPACITY:
            return ioctl_read_capacity(vol, Irp);

        // ---- volume ----
        case IOCTL_VOLUME_ONLINE:
        case IOCTL_VOLUME_OFFLINE:
        case IOCTL_VOLUME_POST_ONLINE:
        case IOCTL_VOLUME_IS_IO_CAPABLE:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IOCTL_VOLUME_IS_OFFLINE:
            return wl_complete(Irp, STATUS_UNSUCCESSFUL, 0);   // means that it's not offline

        case IOCTL_VOLUME_GET_GPT_ATTRIBUTES:
            return answer(Irp, &gpt, sizeof(gpt));

        case IOCTL_VOLUME_IS_DYNAMIC:
            return answer(Irp, &dynamic, sizeof(dynamic));

        // We have to refuse these. They would let callers find or address the device containing the
        // ciphertext, and write to it without encryption.
        case IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS:
        case IOCTL_STORAGE_GET_DEVICE_NUMBER:
        // this includes SCSI and ATA pass-through, layout and firmware IOCTLs
        default:
            LOG("volume %lu: refusing IOCTL %08lx\n", vol->number, code);
            return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

/* ------------------------------------------------------------------------
 * Dispatch
 * ------------------------------------------------------------------------ */

/* Handles IRP_MN_QUERY_DEVICE_RELATIONS for TargetDeviceRelation (IoGetRelatedTargetDevice). As
 * we're not a PnP device we return the PDO of the lower device. This receives device
 * notifications for handles, for which Explorer registers with RegisterDeviceNotification, and
 * the filesystem's volume events (FsRtlNotifyVolumeEvent), such as locking and dismounting. It's
 * how Explorer knows to let go of the drive when it's locked for closing or the disk is removed.
 *
 * We only do this if there's a file object. When attaching a virtual disk stored on our volume,
 * vhdmp.sys asks without one and never drops the reference that it gets. For a normal volume
 * that would be an object of the volume manager. In our case it would be the actual disk, whose
 * driver then couldn't be unloaded after the disk is removed. No NVMe disk would start again
 * until the next reboot. */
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

    // the relations now belong to the caller, including the reference to the PDO
    if (NT_SUCCESS(Status) && iosb.Information) {
        Irp->IoStatus.Information = iosb.Information;
        return wl_complete(Irp, STATUS_SUCCESS, iosb.Information);
    }

    Status = Irp->IoStatus.Status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

// If a direct open has any of these granted, it's a program using the raw volume.
#define DATA_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_READ | GENERIC_WRITE | GENERIC_ALL)
// FsContext2 of the file objects that were opened directly, with and without this access
#define WL_DATA_OPEN 0x574c4430
#define WL_OPEN 0x574c4431

NTSTATUS wl_volume_dispatch(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);

    switch (IrpSp->MajorFunction) {
        case IRP_MJ_CREATE: {
            /* This has to work in any state, as the mount manager opens us during teardown to
             * find our mount points. This is a direct device open. Nothing can be mounted at
             * that point (VPB_LOCKED), and reads and writes fail once we're no longer active. */
            LONG n;
            PIO_SECURITY_CONTEXT sc = IrpSp->Parameters.Create.SecurityContext;

            /* Only allow the volume itself to be opened. A name, or an open relative to one of
             * these handles, belongs to a mounted filesystem, and has bypassed it if it gets
             * here. This happens if there's no filesystem mounted, such as during teardown. */
            if (IrpSp->FileObject && (IrpSp->FileObject->FileName.Length > 0 || IrpSp->FileObject->RelatedFileObject))
                return wl_complete(Irp, STATUS_ACCESS_DENIED, 0);

            n = InterlockedIncrement(&vol->direct_opens);

            /* A program wants to read or write the raw volume, while Windows' own opens only ask
             * for attributes. Mark this in the file object, which belongs to us rather than a
             * filesystem, and count it until its cleanup. */
            if (IrpSp->FileObject) {
                ACCESS_MASK access = sc && sc->AccessState
                    ? (sc->AccessState->PreviouslyGrantedAccess | sc->AccessState->RemainingDesiredAccess)
                    : (sc ? sc->DesiredAccess : 0);
                bool data = (access & DATA_ACCESS) != 0;

                IrpSp->FileObject->FsContext2 = (PVOID)(ULONG_PTR)(data ? WL_DATA_OPEN : WL_OPEN);
                if (data)
                    InterlockedIncrement(&vol->data_opens);
            }

            if (vol->state != WINLUKS_STATE_ACTIVE && n <= 64)
                LOG("volume %lu: direct open by process %Iu, access %08lx (%ld open)\n", vol->number, (ULONG_PTR)PsGetCurrentProcessId(),
                    sc ? sc->DesiredAccess : 0, n);
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IRP_MJ_CLEANUP: {
            /* A filesystem that creates a stream file object while mounting causes a cleanup
             * without there ever having been an open, so only count those that we've marked. */
            ULONG_PTR mark = IrpSp->FileObject ? (ULONG_PTR)IrpSp->FileObject->FsContext2 : 0;
            LONG n;

            if (mark != WL_DATA_OPEN && mark != WL_OPEN)
                return wl_complete(Irp, STATUS_SUCCESS, 0);

            IrpSp->FileObject->FsContext2 = NULL;
            n = InterlockedDecrement(&vol->direct_opens);
            if (mark == WL_DATA_OPEN)
                InterlockedDecrement(&vol->data_opens);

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
