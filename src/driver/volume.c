/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Volume lifecycle: open (unlock), close, PnP removal of the underlying device,
 * and child Volume PDO creation/retirement on the WinLUKS PnP Bus. */

#include "winluks.h"
#include "luks_foreign.h"
#include <wdmguid.h>

#define LOCK_RETRIES        20
#define LOCK_RETRY_MS       250

typedef struct {
    UCHAR Revision;
    UCHAR SubAuthorityCount;
    SID_IDENTIFIER_AUTHORITY IdentifierAuthority;
    ULONG SubAuthority[2];
} sid2;

static void sleep_ms(ULONG ms) {
    LARGE_INTEGER t;

    t.QuadPart = -(LONGLONG)ms * 10000;
    KeDelayExecutionThread(KernelMode, FALSE, &t);
}

/* ------------------------------------------------------------------------
 * Security descriptors
 * ------------------------------------------------------------------------ */

// Control/Bus device: SYSTEM and Administrators only.
// Volumes: the same, plus Everyone may open the volume itself to read its attributes (as
// Explorer and others do), but not to read the raw plaintext. This ACL applies to direct
// opens of the volume only; files are protected by the file system's own ACLs.
NTSTATUS wl_set_device_sd(PDEVICE_OBJECT devobj, bool admins_only) {
    static sid2 system_sid = { SID_REVISION, 1, { SECURITY_NT_AUTHORITY }, { SECURITY_LOCAL_SYSTEM_RID, 0 } };
    static sid2 admins_sid = { SID_REVISION, 2, { SECURITY_NT_AUTHORITY }, { SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS } };
    static sid2 world_sid = { SID_REVISION, 1, { SECURITY_WORLD_SID_AUTHORITY }, { SECURITY_WORLD_RID, 0 } };
    SECURITY_DESCRIPTOR sd;
    ULONG acl_size;
    PACL acl;
    HANDLE h;
    NTSTATUS Status;

    acl_size = sizeof(ACL) + (3 * (ULONG)sizeof(ACCESS_ALLOWED_ACE)) + RtlLengthSid(&system_sid) + RtlLengthSid(&admins_sid) +
               RtlLengthSid(&world_sid);

    acl = ExAllocatePoolWithTag(PagedPool, acl_size, WL_TAG);
    if (!acl) {
        LOG("out of memory\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    Status = RtlCreateAcl(acl, acl_size, ACL_REVISION);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, &system_sid);
    if (NT_SUCCESS(Status))
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, &admins_sid);
    if (NT_SUCCESS(Status) && !admins_only)
        Status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE | READ_CONTROL, &world_sid);
    if (NT_SUCCESS(Status))
        Status = RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(Status))
        Status = RtlSetDaclSecurityDescriptor(&sd, TRUE, acl, FALSE);

    if (!NT_SUCCESS(Status)) {
        LOG("building security descriptor failed: %08lx\n", Status);
        ExFreePoolWithTag(acl, WL_TAG);
        return Status;
    }

    Status = ObOpenObjectByPointer(devobj, OBJ_KERNEL_HANDLE, NULL, WRITE_DAC, WL_DEVICE_TYPE, KernelMode, &h);
    if (!NT_SUCCESS(Status)) {
        LOG("ObOpenObjectByPointer returned %08lx\n", Status);
        ExFreePoolWithTag(acl, WL_TAG);
        return Status;
    }

    Status = ZwSetSecurityObject(h, DACL_SECURITY_INFORMATION, &sd);
    if (!NT_SUCCESS(Status))
        LOG("ZwSetSecurityObject returned %08lx\n", Status);

    ZwClose(h);
    ExFreePoolWithTag(acl, WL_TAG);
    return Status;
}

/* ------------------------------------------------------------------------
 * Synchronous requests to lower devices
 * ------------------------------------------------------------------------ */

static NTSTATUS dev_ioctl(PDEVICE_OBJECT dev, PFILE_OBJECT fo, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen,
                          ULONG_PTR* ret_len) {
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    PIRP Irp;
    NTSTATUS Status;

    KeInitializeEvent(&event, NotificationEvent, FALSE);

    Irp = IoBuildDeviceIoControlRequest(code, dev, in, inlen, out, outlen, FALSE, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = fo;

    Status = IoCallDriver(dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        Status = iosb.Status;
    }

    if (ret_len)
        *ret_len = iosb.Information;

    return Status;
}

NTSTATUS wl_lower_ioctl(wl_volume* vol, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen, ULONG_PTR* ret_len) {
    return dev_ioctl(vol->lower_dev, vol->lower_fo, code, in, inlen, out, outlen, ret_len);
}

static NTSTATUS lower_read(wl_volume* vol, uint64_t offset, void* buf, ULONG len) {
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    PIRP Irp;
    LARGE_INTEGER off;
    NTSTATUS Status;

    KeInitializeEvent(&event, NotificationEvent, FALSE);
    off.QuadPart = (LONGLONG)offset;

    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_READ, vol->lower_dev, buf, len, &off, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = vol->lower_fo;
    IoGetNextIrpStackLocation(Irp)->Flags |= SL_OVERRIDE_VERIFY_VOLUME;

    Status = IoCallDriver(vol->lower_dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        Status = iosb.Status;
    }

    if (NT_SUCCESS(Status) && iosb.Information != len)
        Status = STATUS_UNEXPECTED_IO_ERROR;

    return Status;
}

static NTSTATUS lower_flush(wl_volume* vol) {
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    PIRP Irp;
    NTSTATUS Status;

    KeInitializeEvent(&event, NotificationEvent, FALSE);

    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS, vol->lower_dev, NULL, 0, NULL, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = vol->lower_fo;

    Status = IoCallDriver(vol->lower_dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        Status = iosb.Status;
    }

    return Status;
}

/* ------------------------------------------------------------------------
 * PnP notifications on the underlying ciphertext device
 * ------------------------------------------------------------------------ */

typedef struct {
    PIO_WORKITEM work_item;
    wl_volume* vol;
    bool teardown;          // surprise removal: forced teardown
    bool unregister;        // deferred unregistration after a teardown from the callback
    PVOID notify;
} wl_work;

static wl_work* alloc_work(PDEVICE_OBJECT devobj) {
    wl_work* w = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(wl_work), WL_TAG);

    if (!w)
        return NULL;

    w->work_item = IoAllocateWorkItem(devobj);
    if (!w->work_item) {
        ExFreePoolWithTag(w, WL_TAG);
        return NULL;
    }

    return w;
}

static void free_work(wl_work* w) {
    IoFreeWorkItem(w->work_item);
    ExFreePoolWithTag(w, WL_TAG);
}

_Function_class_(IO_WORKITEM_ROUTINE)
static void __stdcall work_routine(PDEVICE_OBJECT DeviceObject, PVOID context) {
    wl_work* w = context;
    wl_volume* vol = w->vol;
    PDEVICE_OBJECT devobj = vol->devobj;

    UNUSED(DeviceObject);

    if (w->teardown) {
        LOG("volume %lu: underlying device removed, tearing down\n", vol->number);
        wl_teardown(vol, true, true, false);
    }

    if (w->unregister && w->notify)
        IoUnregisterPlugPlayNotificationEx(w->notify);

    free_work(w);

    ObDereferenceObject(devobj);
}

static bool queue_work(wl_volume* vol, bool teardown, bool unregister, PVOID notify) {
    wl_work* w = InterlockedExchangePointer(&vol->work, NULL);

    if (!w)
        w = alloc_work(vol->devobj);
    if (!w)
        return false;

    w->vol = vol;
    w->teardown = teardown;
    w->unregister = unregister;
    w->notify = notify;

    ObReferenceObject(vol->devobj);

    IoQueueWorkItem(w->work_item, work_routine, DelayedWorkQueue, w);

    return true;
}

_Function_class_(DRIVER_NOTIFICATION_CALLBACK_ROUTINE)
static NTSTATUS __stdcall pnp_callback(PVOID NotificationStructure, PVOID Context) {
    TARGET_DEVICE_REMOVAL_NOTIFICATION* n = NotificationStructure;
    wl_volume* vol = Context;
    NTSTATUS Status;

    if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_QUERY_REMOVE)) {
        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0)) {
            // A concurrent close may still fail with DEVICE_BUSY; veto if still active/closing.
            return vol->state == WINLUKS_STATE_DEAD ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
        }

        LOG("volume %lu: underlying device query-remove\n", vol->number);

        // Safe removal: allowed only if the file system can be dismounted cleanly.
        Status = wl_teardown(vol, false, false, true);
        if (!NT_SUCCESS(Status)) {
            LOG("volume %lu: vetoing removal (%08lx)\n", vol->number, Status);
            return STATUS_UNSUCCESSFUL;
        }

        return STATUS_SUCCESS;
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_COMPLETE)) {
        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0))
            return STATUS_SUCCESS;

        LOG("volume %lu: underlying device removed without warning\n", vol->number);

        // Surprise removal: fail everything from now on, tear down asynchronously.
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

        if (!queue_work(vol, true, false, NULL))
            LOG("volume %lu: couldn't queue teardown\n", vol->number);
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_CANCELLED)) {
        LOG("volume %lu: underlying device removal cancelled\n", vol->number);
    }

    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Teardown
 * ------------------------------------------------------------------------ */

// Dismounts whatever file system is mounted on the volume. On success *h holds a
// handle that keeps the (now unmounted) volume locked until the caller closes it.
static NTSTATUS dismount_fs(wl_volume* vol, bool force, HANDLE* h) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status, lock_status;
    PVPB vpb;
    KIRQL irql;
    bool mounted;

    *h = NULL;

    // Single atomic VPB spinlock acquisition: either already unmounted (lock VPB now)
    // or mounted (proceed to open + FSCTL_LOCK_VOLUME + FSCTL_DISMOUNT_VOLUME).
    IoAcquireVpbSpinLock(&irql);
    vpb = vol->devobj->Vpb;
    mounted = vpb && (vpb->Flags & VPB_MOUNTED);
    if (!mounted && vpb)
        vpb->Flags |= VPB_LOCKED;
    IoReleaseVpbSpinLock(irql);

    if (!mounted)
        return STATUS_SUCCESS;

    InitializeObjectAttributes(&oa, &vol->devname, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    Status = ZwCreateFile(h, FILE_READ_DATA | (vol->readonly ? 0 : FILE_WRITE_DATA) | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening for dismount failed: %08lx\n", vol->number, Status);
        *h = NULL;
        return force ? STATUS_SUCCESS : Status;
    }

    lock_status = ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(lock_status)) {
        // If the FS dismounted right before ZwCreateFile, we hit the volume device directly
        // and FSCTL_LOCK_VOLUME returned STATUS_INVALID_DEVICE_REQUEST. Check the VPB.
        if (lock_status == STATUS_INVALID_DEVICE_REQUEST) {
            IoAcquireVpbSpinLock(&irql);
            vpb = vol->devobj->Vpb;
            mounted = vpb && (vpb->Flags & VPB_MOUNTED);
            if (!mounted && vpb)
                vpb->Flags |= VPB_LOCKED;
            IoReleaseVpbSpinLock(irql);
            if (!mounted)
                return STATUS_SUCCESS;
        }

        LOG("volume %lu: FSCTL_LOCK_VOLUME returned %08lx%s\n", vol->number, lock_status, force ? ", forcing" : "");

        if (!force) {
            ZwClose(*h);
            *h = NULL;
            return STATUS_DEVICE_BUSY;
        }
    }

    Status = ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: FSCTL_DISMOUNT_VOLUME returned %08lx\n", vol->number, Status);

        if (!force) {
            if (NT_SUCCESS(lock_status))
                ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_UNLOCK_VOLUME, NULL, 0, NULL, 0);

            ZwClose(*h);
            *h = NULL;
            return Status;
        }
    }

    // The file system is gone; keep it from coming back while we tear down.
    IoAcquireVpbSpinLock(&irql);
    vpb = vol->devobj->Vpb;
    if (vpb && !(vpb->Flags & VPB_MOUNTED))
        vpb->Flags |= VPB_LOCKED;
    IoReleaseVpbSpinLock(irql);

    return STATUS_SUCCESS;
}

// Idempotent cleanup of worker threads, key material, lower device handles, and path buffer.
// Safe to call from both wl_teardown (for immediate key wipe) and IRP_MN_REMOVE_DEVICE.
void wl_free_volume_resources(wl_volume* vol) {
    wl_work* w;

    if (InterlockedCompareExchange(&vol->resources_freed, 1, 0) != 0)
        return;

    w = InterlockedExchangePointer(&vol->work, NULL);
    if (w)
        free_work(w);

    wl_stop_workers(vol);

    if (vol->crypto) {
        luks_crypto_wipe(vol->crypto);
        ExFreePoolWithTag(vol->crypto, WL_TAG);
        vol->crypto = NULL;
    }

    if (vol->lock_handle) {
        ZwClose(vol->lock_handle);
        vol->lock_handle = NULL;
    }

    if (vol->lower_fo) {
        ObDereferenceObject(vol->lower_fo);
        vol->lower_fo = NULL;
        vol->lower_dev = NULL;
        vol->lower_base = NULL;
    }

    if (vol->lower_path.Buffer) {
        WCHAR* p = vol->lower_path.Buffer;
        vol->lower_path.Length = 0;
        vol->lower_path.MaximumLength = 0;
        vol->lower_path.Buffer = NULL;
        ExFreePoolWithTag(p, WL_TAG);
    }
}

/* Closes a volume. force: dismount even with open files. device_gone: the underlying
 * device has disappeared. in_pnp_callback: called from our own PnP notification callback
 * on the lower device (cannot unregister itself or wait for PnP re-enumeration inline). */
NTSTATUS wl_teardown(wl_volume* vol, bool force, bool device_gone, bool in_pnp_callback) {
    PDEVICE_OBJECT devobj = vol->devobj;
    HANDLE dismount_handle = NULL;
    PVOID notify;
    NTSTATUS Status;
    bool was_enum = false, already_removed = false;

    if (InterlockedCompareExchange(&vol->teardown_started, 1, 0) != 0)
        return STATUS_DEVICE_BUSY;

    /* A program using the raw volume (no file system in between to refuse the lock) would
     * lose it mid-write: like open files, that keeps a close without --force, and a safe
     * removal, from going ahead. */
    if (!force && !device_gone && vol->data_opens > 0) {
        LOG("volume %lu: in use: %ld handle(s) open on the raw volume\n", vol->number, vol->data_opens);
        InterlockedExchange(&vol->teardown_started, 0);
        return STATUS_DEVICE_BUSY;
    }

    ObReferenceObject(devobj);

    LOG("volume %lu: closing (force %u, device gone %u)\n", vol->number, force, device_gone);

    if (device_gone) {
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
        // Force-dismount any mounted FS on the now-dead volume so it releases the VPB
        // and wakes any pending directory-change notifications (allowing REMOVE_DEVICE).
        dismount_fs(vol, true, &dismount_handle);
    } else {
        InterlockedCompareExchange(&vol->state, WINLUKS_STATE_CLOSING, WINLUKS_STATE_ACTIVE);

        if (in_pnp_callback)
            InterlockedExchange(&vol->in_pnp_query_remove, 1);
        Status = dismount_fs(vol, force, &dismount_handle);
        if (in_pnp_callback)
            InterlockedExchange(&vol->in_pnp_query_remove, 0);
        if (!NT_SUCCESS(Status)) {
            // still in use: back to normal service
            InterlockedCompareExchange(&vol->state, WINLUKS_STATE_ACTIVE, WINLUKS_STATE_CLOSING);
            InterlockedExchange(&vol->teardown_started, 0);
            ObDereferenceObject(devobj);
            return Status;
        }
    }

    // from here on, every data request fails with STATUS_NO_SUCH_DEVICE
    InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

    // Close our dismount handle BEFORE PnP removal so we don't block IRP_MN_REMOVE_DEVICE!
    if (dismount_handle) {
        ZwClose(dismount_handle);
        dismount_handle = NULL;
    }

    // Drain every data/IOCTL IRP in flight on this volume
    ExWaitForRundownProtectionRelease(&vol->rundown);

    // Flush the lower device before releasing it
    if (!device_gone && !vol->readonly && vol->lower_dev)
        lower_flush(vol);

    notify = InterlockedExchangePointer(&vol->pnp_notify, NULL);
    if (notify) {
        if (in_pnp_callback) {
            if (!queue_work(vol, false, true, notify))
                LOG("volume %lu: couldn't queue unregistration\n", vol->number);
        } else
            IoUnregisterPlugPlayNotificationEx(notify);
    }

    // Wipe the volume key and release the underlying disk IMMEDIATELY (don't wait for
    // stray user handles to close before wiping keys or unlocking the ciphertext disk!)
    wl_free_volume_resources(vol);

    // Hide this PDO from BusRelations atomically with bus_query_bus_relations()
    wl_lock_list_exclusive();
    InterlockedExchange(&vol->reported_missing, 1);
    was_enum = (vol->pnp_enumerated != 0);
    already_removed = (vol->pnp_removed != 0);
    if (!IsListEmpty(&vol->list_entry)) {
        RemoveEntryList(&vol->list_entry);
        InitializeListHead(&vol->list_entry);
        if (wl.num_volumes > 0)
            wl.num_volumes--;
    }
    if (was_enum && !already_removed)
        InsertTailList(&wl.dying_volumes, &vol->list_entry);
    wl_unlock_list();

    // Disable GUID_DEVINTERFACE_VOLUME immediately when not inside a PnP callback
    // (critical during S4 hibernation when PnP BusRelations re-enumeration is paused).
    if (!in_pnp_callback)
        wl_pdo_disable_interface(vol);

    if (was_enum && !already_removed) {
        // Tell PnP our child PDO is gone -> sends IRP_MN_SURPRISE_REMOVAL (and
        // IRP_MN_REMOVE_DEVICE once all handles close), which deletes vol->devobj.
        if (vol->bus && vol->bus->pdo)
            IoInvalidateDeviceRelations(vol->bus->pdo, BusRelations);

        // Wait briefly for PnP removal when safe (not inside pnp_callback and not leaving S0).
        // Under normal close with no stray handles, REMOVE_DEVICE completes in milliseconds.
        if (!in_pnp_callback && !InterlockedCompareExchange(&wl.leaving_s0, 0, 0)) {
            LARGE_INTEGER t;
            t.QuadPart = -(LONGLONG)5000 * 10000;   // 5 s
            KeWaitForSingleObject(&vol->remove_event, Executive, KernelMode, FALSE, &t);
        }
    } else if (!was_enum) {
        // PnP never enumerated this PDO: delete it directly.
        if (vol->iface_name.Buffer) {
            RtlFreeUnicodeString(&vol->iface_name);
            vol->iface_name.Buffer = NULL;
            vol->iface_registered = false;
        }
        IoDeleteDevice(devobj);
    }

    LOG("volume %lu: closed\n", vol->number);

    ObDereferenceObject(devobj);

    return STATUS_SUCCESS;
}

// The number of active/open volumes, read under the list lock.
ULONG wl_count_volumes(void) {
    ULONG n;

    wl_lock_list_shared();
    n = wl.num_volumes;
    wl_unlock_list();

    return n;
}

// True if any active OR dying (pending REMOVE_DEVICE) child volume PDO exists.
bool wl_has_any_volumes(void) {
    bool any;

    wl_lock_list_shared();
    any = !IsListEmpty(&wl.volumes) || !IsListEmpty(&wl.dying_volumes);
    wl_unlock_list();

    return any;
}

void wl_close_all(bool force) {
    while (true) {
        wl_volume* vol = NULL;
        LIST_ENTRY* le;
        NTSTATUS Status;

        wl_lock_list_shared();

        for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
            wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

            if (!v->teardown_started) {
                vol = v;
                ObReferenceObject(vol->devobj);
                break;
            }
        }

        wl_unlock_list();

        if (!vol)
            break;

        {
            PDEVICE_OBJECT devobj = vol->devobj;

            Status = wl_teardown(vol, force, false, false);
            ObDereferenceObject(devobj);
        }

        if (!NT_SUCCESS(Status) && !force)
            break;
    }

    // wait for teardowns started elsewhere (PnP work items)
    for (int i = 0; i < 300; i++) {
        bool empty;

        wl_lock_list_shared();
        empty = IsListEmpty(&wl.volumes);
        wl_unlock_list();

        if (empty)
            break;

        sleep_ms(100);
    }
}

void wl_flush_all_lower(void) {
    LIST_ENTRY* le;

    wl_lock_list_shared();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* vol = CONTAINING_RECORD(le, wl_volume, list_entry);

        if (vol->state != WINLUKS_STATE_DEAD && !vol->readonly && ExAcquireRundownProtection(&vol->rundown)) {
            if (vol->state != WINLUKS_STATE_DEAD && vol->lower_dev) {
                NTSTATUS Status = lower_flush(vol);

                if (!NT_SUCCESS(Status))
                    LOG("volume %lu: flush returned %08lx\n", vol->number, Status);
            }
            ExReleaseRundownProtection(&vol->rundown);
        }
    }

    wl_unlock_list();
}

/* ------------------------------------------------------------------------
 * Open
 * ------------------------------------------------------------------------ */

static bool valid_key_len(uint32_t mode, uint32_t len) {
    if (mode == WINLUKS_MODE_XTS_PLAIN64)
        return len == 32 || len == 48 || len == 64;

    return len == 16 || len == 24 || len == 32;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// LUKS headers keep the UUID as text: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
static bool parse_uuid(const uint8_t* s, uint8_t* uuid) {
    unsigned int i, j = 0;

    for (i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return false;
            continue;
        }

        if (hexval(s[i]) < 0)
            return false;

        if (j % 2 == 0)
            uuid[j / 2] = (uint8_t)(hexval(s[i]) << 4);
        else
            uuid[j / 2] |= (uint8_t)hexval(s[i]);

        j++;
    }

    return s[36] == 0;
}

static NTSTATUS check_header(wl_volume* vol, uint64_t offset) {
    ULONG len = vol->lower_sector_size > 4096 ? vol->lower_sector_size : 4096;
    uint8_t* buf;
    uint8_t uuid[16];
    NTSTATUS Status;
    static const uint8_t magic1[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };
    static const uint8_t magic2[6] = { 'S', 'K', 'U', 'L', 0xba, 0xbe };

    if (offset % vol->lower_sector_size || offset + len > vol->lower_length)
        return STATUS_INVALID_PARAMETER;

    buf = ExAllocatePoolWithTag(NonPagedPoolNx, len, WL_TAG);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;

    Status = lower_read(vol, offset, buf, len);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: reading the header returned %08lx\n", vol->number, Status);
        goto end;
    }

    if (RtlCompareMemory(buf, magic1, 6) != 6 && !(vol->luks_version == 2 && RtlCompareMemory(buf, magic2, 6) == 6)) {
        LOG("volume %lu: no LUKS header at %I64x\n", vol->number, offset);
        Status = STATUS_UNRECOGNIZED_VOLUME;
        goto end;
    }

    if (((uint32_t)buf[6] << 8 | buf[7]) != vol->luks_version) {
        LOG("volume %lu: LUKS version mismatch\n", vol->number);
        Status = STATUS_UNRECOGNIZED_VOLUME;
        goto end;
    }

    if (!parse_uuid(buf + 168, uuid) || RtlCompareMemory(uuid, vol->uuid, 16) != 16) {
        LOG("volume %lu: LUKS UUID mismatch\n", vol->number);
        Status = STATUS_UNRECOGNIZED_VOLUME;
        goto end;
    }

    Status = STATUS_SUCCESS;

end:
    ExFreePoolWithTag(buf, WL_TAG);
    return Status;
}

// A detached header: the device must not hold anything but ciphertext (see luks_foreign.h)
static NTSTATUS check_not_foreign(wl_volume* vol) {
    ULONG len = LUKS_FOREIGN_PROBE_BYTES;
    const char* what;
    uint8_t* buf;
    NTSTATUS Status;

    if (len % vol->lower_sector_size)
        len = vol->lower_sector_size;
    if (len > vol->lower_length)
        len = (ULONG)(vol->lower_length - vol->lower_length % vol->lower_sector_size);
    if (len < 512)
        return STATUS_SUCCESS;

    buf = ExAllocatePoolWithTag(NonPagedPoolNx, len, WL_TAG);
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;

    Status = lower_read(vol, 0, buf, len);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: reading the device's start returned %08lx\n", vol->number, Status);
    } else if ((what = luks_foreign_signature(buf, len, vol->lower_sector_size, vol->lower_length, vol->uuid))) {
        LOG("volume %lu: the device holds %s, not the data of this container: refusing\n", vol->number, what);
        Status = STATUS_UNRECOGNIZED_VOLUME;
    }

    ExFreePoolWithTag(buf, WL_TAG);
    return Status;
}

static void query_lower(wl_volume* vol) {
    STORAGE_PROPERTY_QUERY q;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR aad;
    DEVICE_SEEK_PENALTY_DESCRIPTOR sp;
    DEVICE_TRIM_DESCRIPTOR td;
    DISK_GEOMETRY geom;
    STORAGE_HOTPLUG_INFO hp;
    ULONG_PTR ret;
    NTSTATUS Status;

    vol->lower_sector_size = 512;
    vol->lower_phys_sector_size = 0;

    RtlZeroMemory(&q, sizeof(q));
    q.PropertyId = StorageAccessAlignmentProperty;
    q.QueryType = PropertyStandardQuery;
    RtlZeroMemory(&aad, sizeof(aad));

    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &aad, sizeof(aad), &ret);
    if (NT_SUCCESS(Status) && ret >= FIELD_OFFSET(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesOffsetForSectorAlignment) &&
        aad.BytesPerLogicalSector >= 512) {
        vol->lower_sector_size = aad.BytesPerLogicalSector;
        vol->lower_phys_sector_size = aad.BytesPerPhysicalSector;
    } else {
        Status = wl_lower_ioctl(vol, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geom, sizeof(geom), &ret);
        if (NT_SUCCESS(Status) && ret >= sizeof(geom) && geom.BytesPerSector >= 512)
            vol->lower_sector_size = geom.BytesPerSector;
    }

    if (vol->lower_phys_sector_size < vol->lower_sector_size)
        vol->lower_phys_sector_size = vol->lower_sector_size;

    q.PropertyId = StorageDeviceSeekPenaltyProperty;
    RtlZeroMemory(&sp, sizeof(sp));
    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &sp, sizeof(sp), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(sp)) {
        vol->lower_no_seek_penalty_known = true;
        vol->lower_no_seek_penalty = !sp.IncursSeekPenalty;
    }

    q.PropertyId = StorageDeviceTrimProperty;
    RtlZeroMemory(&td, sizeof(td));
    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &td, sizeof(td), &ret);
    vol->lower_trim = NT_SUCCESS(Status) && ret >= sizeof(td) && td.TrimEnabled;

    vol->removable = (vol->lower_base->Characteristics & FILE_REMOVABLE_MEDIA) != 0;
    RtlZeroMemory(&hp, sizeof(hp));
    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_GET_HOTPLUG_INFO, NULL, 0, &hp, sizeof(hp), &ret);
    if (NT_SUCCESS(Status) && ret >= sizeof(hp) && (hp.MediaRemovable || hp.DeviceHotplug))
        vol->removable = true;

    Status = wl_lower_ioctl(vol, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL);
    if (Status == STATUS_MEDIA_WRITE_PROTECTED) {
        LOG("volume %lu: underlying device is write-protected\n", vol->number);
        vol->readonly = true;
    }
}

/* Makes the underlying device ours alone with an exclusive (share-nothing) open. That
 * mounts RAW on it, so every other open that could read or write data fails with a
 * sharing violation, and a format or "diskpart clean" can't lock it. */
static NTSTATUS lock_lower(wl_volume* vol) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    HANDLE h = NULL;
    ACCESS_MASK access = vol->readonly ? (GENERIC_READ | SYNCHRONIZE) : (GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE);
    int i;

    InitializeObjectAttributes(&oa, &vol->lower_path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    for (i = 0; i < LOCK_RETRIES; i++) {
        Status = ZwCreateFile(&h, access, &oa, &iosb, NULL, 0, 0, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);

        if ((Status == STATUS_MEDIA_WRITE_PROTECTED || Status == STATUS_ACCESS_DENIED) && (access & GENERIC_WRITE)) {
            access = GENERIC_READ | SYNCHRONIZE;
            i--;
            continue;
        }

        if (Status != STATUS_SHARING_VIOLATION)
            break;

        sleep_ms(LOCK_RETRY_MS);
    }

    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening the underlying device exclusively returned %08lx\n", vol->number, Status);
        return Status == STATUS_SHARING_VIOLATION ? STATUS_DEVICE_BUSY : Status;
    }

    {
        PFILE_OBJECT lfo;

        Status = ObReferenceObjectByHandle(h, 0, WL_FILE_TYPE, KernelMode, (void**)&lfo, NULL);
        if (NT_SUCCESS(Status)) {
            if (lfo->DeviceObject != vol->lower_base) {
                LOG("volume %lu: %wZ is a different device now\n", vol->number, &vol->lower_path);
                Status = STATUS_MEDIA_CHANGED;
            }
            ObDereferenceObject(lfo);
        }
        if (!NT_SUCCESS(Status)) {
            ZwClose(h);
            return Status;
        }
    }

    if (!(access & GENERIC_WRITE) && !vol->readonly) {
        LOG("volume %lu: the underlying device is write-protected: opening read-only\n", vol->number);
        vol->readonly = true;
    }

    vol->lock_handle = h;

    return STATUS_SUCCESS;
}

static void format_number_w(ULONG number, WCHAR* buf) {
    WCHAR digits[12];
    ULONG n = number, i = 0, len = 0;

    do {
        digits[i++] = (WCHAR)(L'0' + n % 10);
        n /= 10;
    } while (n);

    while (i > 0)
        buf[len++] = digits[--i];

    buf[len] = 0;
}

static void format_devname(ULONG number, WCHAR* buf, PUNICODE_STRING us) {
    static const WCHAR prefix[] = WINLUKS_VOLUME_PREFIX;
    ULONG len = (sizeof(prefix) / sizeof(WCHAR)) - 1;

    RtlCopyMemory(buf, prefix, sizeof(prefix) - sizeof(WCHAR));
    format_number_w(number, buf + len);

    while (buf[len])
        len++;

    us->Buffer = buf;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = WINLUKS_MAX_DEVNAME * sizeof(WCHAR);
}

NTSTATUS wl_ioctl_open(wl_bus_fdo* bus, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    winluks_open_request* req;
    winluks_open_reply* reply;
    wl_volume* vol = NULL;
    PDEVICE_OBJECT devobj = NULL;
    PFILE_OBJECT fo = NULL;
    PDEVICE_OBJECT lower_dev = NULL;
    UNICODE_STRING path = { 0 };
    UNICODE_STRING devname;
    WCHAR devname_buf[WINLUKS_MAX_DEVNAME];
    GET_LENGTH_INFORMATION gli;
    ULONG_PTR ret;
    NTSTATUS Status;
    ULONG path_len, number, lsec;
    bool inserted = false;
    bool hold_ref = false;
    LIST_ENTRY* le;

    if (IrpSp->Parameters.DeviceIoControl.InputBufferLength != sizeof(winluks_open_request) ||
        IrpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(winluks_open_reply)) {
        RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    // copy the request (it holds the key) out of the system buffer and wipe that
    req = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(winluks_open_request), WL_TAG);
    if (!req) {
        RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, sizeof(winluks_open_request));
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    RtlCopyMemory(req, Irp->AssociatedIrp.SystemBuffer, sizeof(winluks_open_request));
    RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, sizeof(winluks_open_request));

    Status = wl_ensure_selftest();
    if (!NT_SUCCESS(Status))
        goto end;

    if (bus->pnp_state != WL_PNP_STARTED) {
        Status = STATUS_DEVICE_NOT_READY;
        goto end;
    }

    if (InterlockedCompareExchange(&wl.leaving_s0, 0, 0) || wl_fast_startup_on()) {
        Status = STATUS_POWER_STATE_INVALID;
        goto end;
    }

    // validate everything user mode told us
    if (req->abi_version != WINLUKS_ABI_VERSION) {
        Status = STATUS_REVISION_MISMATCH;
        goto end;
    }

    if ((req->flags & ~WINLUKS_OPEN_VALID_FLAGS) || (req->luks_version != 1 && req->luks_version != 2) ||
        req->cipher != WINLUKS_CIPHER_AES ||
        (req->mode != WINLUKS_MODE_XTS_PLAIN64 && req->mode != WINLUKS_MODE_CBC_ESSIV_SHA256 && req->mode != WINLUKS_MODE_CBC_PLAIN64) ||
        (req->sector_size != 512 && req->sector_size != 1024 && req->sector_size != 2048 && req->sector_size != 4096) ||
        !valid_key_len(req->mode, req->key_len) || req->payload_offset % 512 || req->payload_length % 512) {
        Status = STATUS_INVALID_PARAMETER;
        goto end;
    }

    for (path_len = 0; path_len < WINLUKS_MAX_PATH && req->device_path[path_len]; path_len++) {
    }

    if (path_len == 0 || path_len == WINLUKS_MAX_PATH || req->device_path[0] != L'\\') {
        Status = STATUS_OBJECT_NAME_INVALID;
        goto end;
    }

    path.Buffer = ExAllocatePoolWithTag(PagedPool, path_len * sizeof(WCHAR), WL_TAG);
    if (!path.Buffer) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto end;
    }

    RtlCopyMemory(path.Buffer, req->device_path, path_len * sizeof(WCHAR));
    path.Length = path.MaximumLength = (USHORT)(path_len * sizeof(WCHAR));

    // direct device open: no file system gets mounted for this one
    Status = IoGetDeviceObjectPointer(&path, FILE_READ_ATTRIBUTES, &fo, &lower_dev);
    if (!NT_SUCCESS(Status)) {
        LOG("IoGetDeviceObjectPointer(%wZ) returned %08lx\n", &path, Status);
        goto end;
    }

    if (fo->DeviceObject->DriverObject == wl.drvobj) {
        LOG("refusing to stack on our own device\n");
        Status = STATUS_INVALID_DEVICE_REQUEST;
        goto end;
    }

    // Fast duplicate check before taking lock_lower (avoids 5s sharing-violation stall)
    wl_lock_list_shared();
    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);
        if (v->lower_base == fo->DeviceObject) {
            Status = STATUS_DEVICE_BUSY;
            break;
        }
        if (RtlCompareMemory(v->uuid, req->uuid, 16) == 16) {
            Status = STATUS_OBJECT_NAME_COLLISION;
            break;
        }
    }
    wl_unlock_list();
    if (!NT_SUCCESS(Status))
        goto end;

    number = (ULONG)InterlockedIncrement(&wl.next_number);
    format_devname(number, devname_buf, &devname);

    /* Child PnP Volume PDO: no FILE_DEVICE_SECURE_OPEN (like Windows' own volumes) so
     * standard users can access files on the mounted file system. Direct opens of the
     * volume device itself are governed by wl_set_device_sd(). */
    Status = IoCreateDevice(wl.drvobj, sizeof(wl_volume), &devname, FILE_DEVICE_DISK,
                            (req->flags & WINLUKS_OPEN_READONLY) ? FILE_READ_ONLY_DEVICE : 0, FALSE, &devobj);
    if (!NT_SUCCESS(Status)) {
        LOG("IoCreateDevice returned %08lx\n", Status);
        goto end;
    }

    vol = devobj->DeviceExtension;
    RtlZeroMemory(vol, sizeof(wl_volume));
    vol->type = WL_TYPE_VOLUME_PDO;
    vol->bus = bus;
    vol->devobj = devobj;
    vol->number = number;
    vol->state = WINLUKS_STATE_ACTIVE;
    vol->pnp_state = WL_PNP_NOT_STARTED;
    vol->prev_pnp_state = WL_PNP_NOT_STARTED;
    vol->sys_power = PowerSystemWorking;
    vol->dev_power = PowerDeviceD0;
    KeInitializeEvent(&vol->start_event, NotificationEvent, FALSE);
    KeInitializeEvent(&vol->surprise_event, NotificationEvent, FALSE);
    KeInitializeEvent(&vol->remove_event, NotificationEvent, FALSE);
    ExInitializeRundownProtection(&vol->rundown);
    InitializeListHead(&vol->list_entry);
    format_devname(number, vol->devname_buf, &vol->devname);
    format_number_w(number, vol->instance_id);

    vol->lower_path = path;
    path.Buffer = NULL;
    vol->lower_fo = fo;
    fo = NULL;
    vol->lower_dev = lower_dev;
    vol->lower_base = vol->lower_fo->DeviceObject;

    RtlCopyMemory(vol->uuid, req->uuid, 16);
    vol->luks_version = req->luks_version;
    vol->cipher = req->cipher;
    vol->mode = req->mode;
    vol->enc_sector_size = req->sector_size;
    vol->iv_tweak = req->iv_tweak;
    vol->iv32 = (req->flags & WINLUKS_OPEN_IV_32BIT) != 0;
    vol->readonly = (req->flags & WINLUKS_OPEN_READONLY) != 0;
    vol->discards = (req->flags & WINLUKS_OPEN_ALLOW_DISCARDS) != 0;
    vol->detached_header = (req->flags & WINLUKS_OPEN_DETACHED_HEADER) != 0;
    vol->hw_aes = wl.hw_aes;
    RtlCopyMemory(vol->unique_id, "WINLUKS:", 8);
    RtlCopyMemory(vol->unique_id + 8, vol->uuid, 16);

    Status = wl_lower_ioctl(vol, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof(gli), &ret);
    if (!NT_SUCCESS(Status) || ret < sizeof(gli)) {
        LOG("volume %lu: IOCTL_DISK_GET_LENGTH_INFO returned %08lx\n", vol->number, Status);
        if (NT_SUCCESS(Status))
            Status = STATUS_INVALID_DEVICE_REQUEST;
        goto end;
    }

    vol->lower_length = (uint64_t)gli.Length.QuadPart;

    query_lower(vol);

    lsec = vol->enc_sector_size > vol->lower_sector_size ? vol->enc_sector_size : vol->lower_sector_size;
    if (lsec > 4096 || (lsec & (lsec - 1))) {
        LOG("volume %lu: unsupported sector size %lu\n", vol->number, lsec);
        Status = STATUS_INVALID_PARAMETER;
        goto end;
    }

    vol->sector_size = lsec;
    vol->phys_sector_size = vol->lower_phys_sector_size > lsec ? vol->lower_phys_sector_size : lsec;
    if (vol->phys_sector_size > 65536)
        vol->phys_sector_size = lsec;

    vol->payload_offset = req->payload_offset;

    if (vol->payload_offset % lsec || vol->payload_offset >= vol->lower_length) {
        LOG("volume %lu: payload offset %I64x not aligned or beyond the device\n", vol->number, vol->payload_offset);
        Status = STATUS_INVALID_PARAMETER;
        goto end;
    }

    if (req->payload_length == 0)
        vol->length = vol->lower_length - vol->payload_offset;
    else {
        if (req->payload_length > vol->lower_length - vol->payload_offset) {
            LOG("volume %lu: payload runs beyond the end of the device\n", vol->number);
            Status = STATUS_INVALID_PARAMETER;
            goto end;
        }

        vol->length = req->payload_length;
    }

    vol->length -= vol->length % lsec;

    if (vol->length == 0) {
        Status = STATUS_INVALID_PARAMETER;
        goto end;
    }

    if (!(req->flags & WINLUKS_OPEN_NO_LOCK)) {
        Status = lock_lower(vol);
        if (!NT_SUCCESS(Status))
            goto end;
    }

    if (vol->readonly)
        devobj->Characteristics |= FILE_READ_ONLY_DEVICE;

    if (!vol->detached_header)
        Status = check_header(vol, req->header_offset);
    else
        Status = check_not_foreign(vol);
    if (!NT_SUCCESS(Status))
        goto end;

    vol->work = alloc_work(devobj);
    vol->crypto = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(luks_crypto_ctx), WL_TAG);
    if (!vol->work || !vol->crypto) {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto end;
    }

    {
        KIRQL irql;
        int r;

        KeRaiseIrql(DISPATCH_LEVEL, &irql);
        r = luks_crypto_init(vol->crypto, LUKS_CIPHER_AES, req->mode, req->sector_size, req->key, req->key_len);
        KeLowerIrql(irql);

        if (r != LUKS_CRYPTO_OK) {
            Status = STATUS_INVALID_PARAMETER;
            goto end;
        }
    }

    vol->key_bits = vol->crypto->key_bits;

    // the AES-NI and the software paths must agree on this key, too
    if (vol->hw_aes) {
        uint8_t* t = ExAllocatePoolWithTag(NonPagedPoolNx, 3 * 4096, WL_TAG);

        if (t) {
            for (int i = 0; i < 4096; i++)
                t[i] = (uint8_t)(i * 31 + 5);

            wl_crypt(vol, true, 1234 << 9, t, t + 8192, 4096);
            wl_crypt_iv(vol, true, 1234 + vol->iv_tweak, t, t + 4096, 4096, false);

            if (RtlCompareMemory(t + 4096, t + 8192, 4096) != 4096) {
                LOG("volume %lu: AES-NI result differs from software: using software\n", vol->number);
                vol->hw_aes = false;
            }

            RtlSecureZeroMemory(t, 3 * 4096);
            ExFreePoolWithTag(t, WL_TAG);
        } else
            vol->hw_aes = false;
    }

    devobj->Flags |= DO_DIRECT_IO | DO_POWER_PAGABLE;
    devobj->AlignmentRequirement = vol->lower_dev->AlignmentRequirement;
    devobj->StackSize = (CCHAR)(vol->lower_dev->StackSize + 1);
    devobj->SectorSize = (USHORT)vol->sector_size;

    Status = wl_set_device_sd(devobj, false);
    if (!NT_SUCCESS(Status))
        goto end;

    Status = wl_start_workers(vol);
    if (!NT_SUCCESS(Status))
        goto end;

    // Mandatory WDM rule: clear DO_DEVICE_INITIALIZING BEFORE BusRelations can see the PDO.
    devobj->Flags &= ~DO_DEVICE_INITIALIZING;

    wl_lock_list_exclusive();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

        if (v->lower_base == vol->lower_base) {
            Status = STATUS_DEVICE_BUSY;
            break;
        }

        if (RtlCompareMemory(v->uuid, vol->uuid, 16) == 16) {
            Status = STATUS_OBJECT_NAME_COLLISION;
            break;
        }
    }

    if (NT_SUCCESS(Status) && (wl.shutting_down || bus->pnp_state != WL_PNP_STARTED))
        Status = STATUS_SYSTEM_SHUTDOWN;

    if (NT_SUCCESS(Status) && InterlockedCompareExchange(&wl.leaving_s0, 0, 0))
        Status = STATUS_POWER_STATE_INVALID;

    if (NT_SUCCESS(Status)) {
        // Hold our own reference across PnP registration and startup so concurrent teardown
        // cannot free devobj/vol while wl_ioctl_open is still running.
        ObReferenceObject(devobj);
        hold_ref = true;
        InsertTailList(&wl.volumes, &vol->list_entry);
        wl.num_volumes++;
        inserted = true;
    }

    wl_unlock_list();

    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: not opened (%08lx)\n", vol->number, Status);
        goto end;
    }

    {
        PVOID notify = NULL;

        Status = IoRegisterPlugPlayNotification(EventCategoryTargetDeviceChange, 0, vol->lower_fo, wl.drvobj, pnp_callback, vol,
                                                &notify);
        if (!NT_SUCCESS(Status)) {
            LOG("volume %lu: IoRegisterPlugPlayNotification returned %08lx\n", vol->number, Status);
        } else {
            InterlockedExchangePointer(&vol->pnp_notify, notify);
            // If teardown raced ahead before we stored pnp_notify, unregister it now.
            if (InterlockedCompareExchange(&vol->teardown_started, 0, 0)) {
                PVOID n2 = InterlockedExchangePointer(&vol->pnp_notify, NULL);
                if (n2)
                    IoUnregisterPlugPlayNotificationEx(n2);
                Status = STATUS_DEVICE_REMOVED;
            }
        }
    }

    if (NT_SUCCESS(Status)) {
        LARGE_INTEGER timeout;

        // Ask PnP Manager to enumerate our new child Volume PDO -> installs volume.sys +
        // volsnap -> sends IRP_MN_START_DEVICE -> enables GUID_DEVINTERFACE_VOLUME.
        IoInvalidateDeviceRelations(bus->pdo, BusRelations);

        timeout.QuadPart = -(LONGLONG)20000 * 10000;    // 20 s
        Status = KeWaitForSingleObject(&vol->start_event, Executive, KernelMode, FALSE, &timeout);
        if (Status == STATUS_TIMEOUT) {
            LOG("volume %lu: timed out waiting for PnP START_DEVICE\n", vol->number);
            Status = STATUS_IO_TIMEOUT;
        } else if (vol->pnp_state != WL_PNP_STARTED || vol->state != WINLUKS_STATE_ACTIVE) {
            LOG("volume %lu: PDO failed to start (pnp=%ld state=%ld)\n", vol->number, vol->pnp_state, vol->state);
            Status = STATUS_UNSUCCESSFUL;
        } else {
            Status = STATUS_SUCCESS;
        }
    }

    if (!NT_SUCCESS(Status)) {
        NTSTATUS open_status = Status;

        Status = wl_teardown(vol, true, false, false);
        if (!NT_SUCCESS(Status))
            LOG("volume %lu: undoing the open: %08lx\n", vol->number, Status);

        Status = open_status;
        goto end;
    }

    LOG("volume %lu: opened %wZ: LUKS%u, mode %u, %u-bit key, %lu/%lu-byte sectors, payload %I64x+%I64x%s%s%s%s\n", vol->number,
        &vol->lower_path, vol->luks_version, vol->mode, vol->key_bits, vol->enc_sector_size, vol->sector_size, vol->payload_offset,
        vol->length, vol->readonly ? ", read-only" : "", vol->discards ? (vol->lower_trim ? ", discards" : ", discards (the disk has no TRIM)") : "", vol->lock_handle ? ", locked" : "",
        vol->hw_aes ? ", AES-NI" : "");

    reply = Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(reply, sizeof(winluks_open_reply));
    reply->volume_number = vol->number;
    reply->sector_size = vol->sector_size;
    reply->length = vol->length;
    RtlCopyMemory(reply->device_name, vol->devname.Buffer, vol->devname.Length);

    ObDereferenceObject(devobj);
    hold_ref = false;

    RtlSecureZeroMemory(req, sizeof(winluks_open_request));
    ExFreePoolWithTag(req, WL_TAG);

    luks_burn_stack();

    return wl_complete(Irp, STATUS_SUCCESS, sizeof(winluks_open_reply));

end:
    if (hold_ref)
        ObDereferenceObject(devobj);

    if (vol && !inserted) {
        wl_free_volume_resources(vol);
        IoDeleteDevice(devobj);
    }

    if (fo)
        ObDereferenceObject(fo);

    if (path.Buffer)
        ExFreePoolWithTag(path.Buffer, WL_TAG);

    RtlSecureZeroMemory(req, sizeof(winluks_open_request));
    ExFreePoolWithTag(req, WL_TAG);

    luks_burn_stack();

    return wl_complete(Irp, Status, 0);
}

/* ------------------------------------------------------------------------
 * Close / list
 * ------------------------------------------------------------------------ */

NTSTATUS wl_ioctl_close(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    winluks_close_request* req = Irp->AssociatedIrp.SystemBuffer;
    wl_volume* vol = NULL;
    PDEVICE_OBJECT devobj = NULL;
    LIST_ENTRY* le;
    NTSTATUS Status;

    if (IrpSp->Parameters.DeviceIoControl.InputBufferLength < sizeof(winluks_close_request))
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    if (req->abi_version != WINLUKS_ABI_VERSION)
        return wl_complete(Irp, STATUS_REVISION_MISMATCH, 0);

    if (req->flags & ~WINLUKS_CLOSE_VALID_FLAGS)
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);

    wl_lock_list_shared();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

        if (req->by_uuid ? RtlCompareMemory(v->uuid, req->uuid, 16) == 16 : v->number == req->volume_number) {
            vol = v;
            devobj = v->devobj;
            ObReferenceObject(devobj);
            break;
        }
    }

    wl_unlock_list();

    if (!vol)
        return wl_complete(Irp, STATUS_NOT_FOUND, 0);

    Status = wl_teardown(vol, (req->flags & WINLUKS_CLOSE_FORCE) != 0, false, false);

    ObDereferenceObject(devobj);

    return wl_complete(Irp, Status, 0);
}

NTSTATUS wl_ioctl_list(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG outlen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;
    winluks_list_reply* r = Irp->AssociatedIrp.SystemBuffer;
    ULONG max_entries, n = 0;
    LIST_ENTRY* le;

    if (outlen < FIELD_OFFSET(winluks_list_reply, volumes))
        return wl_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

    max_entries = (outlen - FIELD_OFFSET(winluks_list_reply, volumes)) / sizeof(winluks_volume_info);

    wl_lock_list_shared();

    r->count = wl.num_volumes;

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);
        winluks_volume_info* e;
        USHORT plen;

        if (n >= max_entries)
            break;

        e = &r->volumes[n];
        RtlZeroMemory(e, sizeof(winluks_volume_info));

        e->volume_number = v->number;
        e->state = (uint32_t)v->state;
        e->vflags = (v->readonly ? WINLUKS_VFLAG_READONLY : 0) | (v->discards ? WINLUKS_VFLAG_DISCARDS : 0) |
                    (v->lock_handle ? WINLUKS_VFLAG_LOCKED_LOWER : 0) | (v->removable ? WINLUKS_VFLAG_REMOVABLE : 0) |
                    (v->hw_aes ? WINLUKS_VFLAG_HW_AES : 0) | (v->detached_header ? WINLUKS_VFLAG_DETACHED_HEADER : 0) |
                    (v->lower_trim ? WINLUKS_VFLAG_LOWER_TRIM : 0);
        e->luks_version = v->luks_version;
        e->cipher = v->cipher;
        e->mode = v->mode;
        e->enc_sector_size = v->enc_sector_size;
        e->sector_size = v->sector_size;
        e->key_bits = v->key_bits;
        e->trims = (uint32_t)v->trims;
        e->length = v->length;
        e->payload_offset = v->payload_offset;
        e->reads = (uint64_t)v->reads;
        e->writes = (uint64_t)v->writes;
        e->flushes = (uint64_t)v->flushes;
        e->errors = (uint64_t)v->errors;
        e->bytes_read = (uint64_t)v->bytes_read;
        e->bytes_written = (uint64_t)v->bytes_written;
        RtlCopyMemory(e->uuid, v->uuid, 16);
        RtlCopyMemory(e->device_name, v->devname.Buffer, v->devname.Length);

        if (v->lower_path.Buffer) {
            plen = v->lower_path.Length;
            if (plen > (WINLUKS_MAX_PATH - 1) * sizeof(WCHAR))
                plen = (WINLUKS_MAX_PATH - 1) * sizeof(WCHAR);
            RtlCopyMemory(e->underlying, v->lower_path.Buffer, plen);
        }

        n++;
    }

    wl_unlock_list();

    r->returned = n;

    return wl_complete(Irp, STATUS_SUCCESS, FIELD_OFFSET(winluks_list_reply, volumes) + n * sizeof(winluks_volume_info));
}
