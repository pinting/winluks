/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Volume lifecycle: open (unlock), close, PnP removal of the underlying device,
 * mount manager registration. */

#include "winluks.h"
#include "luks_foreign.h"
#include <initguid.h>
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
    KeDelayExecutionThread(KernelMode, false, &t);
}

static void lock_list_exclusive(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&wl.lock, true);
}

static void lock_list_shared(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&wl.lock, true);
}

static void unlock_list(void) {
    ExReleaseResourceLite(&wl.lock);
    KeLeaveCriticalRegion();
}

/* ------------------------------------------------------------------------
 * Security descriptors
 * ------------------------------------------------------------------------ */

// Control device: SYSTEM and Administrators only.
// Volumes: the same, plus Everyone may open the volume itself to read its attributes (as
// Explorer and others do), but not to read the raw plaintext. This ACL applies to direct
// opens of the volume only; files are protected by the file system's own ACLs.
// A device whose ACL couldn't be set must not be used: the default lets everyone read it.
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
        Status = RtlSetDaclSecurityDescriptor(&sd, true, acl, false);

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
 * Synchronous requests to other devices
 * ------------------------------------------------------------------------ */

static NTSTATUS dev_ioctl(PDEVICE_OBJECT dev, PFILE_OBJECT fo, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen,
                          ULONG_PTR* ret_len) {
    KEVENT event;
    IO_STATUS_BLOCK iosb;
    PIRP Irp;
    NTSTATUS Status;

    KeInitializeEvent(&event, NotificationEvent, false);

    Irp = IoBuildDeviceIoControlRequest(code, dev, in, inlen, out, outlen, false, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = fo;

    Status = IoCallDriver(dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, false, NULL);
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

    KeInitializeEvent(&event, NotificationEvent, false);
    off.QuadPart = (LONGLONG)offset;

    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_READ, vol->lower_dev, buf, len, &off, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = vol->lower_fo;
    IoGetNextIrpStackLocation(Irp)->Flags |= SL_OVERRIDE_VERIFY_VOLUME;

    Status = IoCallDriver(vol->lower_dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, false, NULL);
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

    KeInitializeEvent(&event, NotificationEvent, false);

    Irp = IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS, vol->lower_dev, NULL, 0, NULL, &event, &iosb);
    if (!Irp)
        return STATUS_INSUFFICIENT_RESOURCES;

    IoGetNextIrpStackLocation(Irp)->FileObject = vol->lower_fo;

    Status = IoCallDriver(vol->lower_dev, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, false, NULL);
        Status = iosb.Status;
    }

    return Status;
}

static NTSTATUS mountmgr_ioctl(ULONG code, void* in, ULONG inlen, void* out, ULONG outlen, ULONG_PTR* ret_len) {
    UNICODE_STRING name;
    PFILE_OBJECT fo;
    PDEVICE_OBJECT dev;
    NTSTATUS Status;

    RtlInitUnicodeString(&name, MOUNTMGR_DEVICE_NAME);

    Status = IoGetDeviceObjectPointer(&name, FILE_READ_ATTRIBUTES, &fo, &dev);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = dev_ioctl(dev, fo, code, in, inlen, out, outlen, ret_len);

    ObDereferenceObject(fo);

    return Status;
}

static NTSTATUS mountmgr_arrival(wl_volume* vol) {
    ULONG len = FIELD_OFFSET(MOUNTMGR_TARGET_NAME, DeviceName) + vol->devname.Length;
    MOUNTMGR_TARGET_NAME* tn = ExAllocatePoolWithTag(PagedPool, len, WL_TAG);
    NTSTATUS Status;

    if (!tn)
        return STATUS_INSUFFICIENT_RESOURCES;

    tn->DeviceNameLength = vol->devname.Length;
    RtlCopyMemory(tn->DeviceName, vol->devname.Buffer, vol->devname.Length);

    Status = mountmgr_ioctl(IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION, tn, len, NULL, 0, NULL);

    ExFreePoolWithTag(tn, WL_TAG);

    return Status;
}

// Removes every mount point (drive letters, Volume{GUID}, folder mounts) of the volume.
static NTSTATUS mountmgr_delete_points(wl_volume* vol) {
    ULONG inlen = sizeof(MOUNTMGR_MOUNT_POINT) + vol->devname.Length;
    ULONG outlen = 16384;
    MOUNTMGR_MOUNT_POINT* mp;
    void* out = NULL;
    NTSTATUS Status;
    int tries;

    mp = ExAllocatePoolWithTag(PagedPool, inlen, WL_TAG);
    if (!mp)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(mp, sizeof(MOUNTMGR_MOUNT_POINT));
    mp->DeviceNameOffset = sizeof(MOUNTMGR_MOUNT_POINT);
    mp->DeviceNameLength = vol->devname.Length;
    RtlCopyMemory((uint8_t*)mp + sizeof(MOUNTMGR_MOUNT_POINT), vol->devname.Buffer, vol->devname.Length);

    for (tries = 0; tries < 3; tries++) {
        ULONG_PTR ret = 0;

        out = ExAllocatePoolWithTag(PagedPool, outlen, WL_TAG);
        if (!out) {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        Status = mountmgr_ioctl(IOCTL_MOUNTMGR_DELETE_POINTS, mp, inlen, out, outlen, &ret);

        if (Status == STATUS_BUFFER_OVERFLOW && ret >= sizeof(ULONG) && ((MOUNTMGR_MOUNT_POINTS*)out)->Size > outlen) {
            outlen = ((MOUNTMGR_MOUNT_POINTS*)out)->Size + 1024;
            ExFreePoolWithTag(out, WL_TAG);
            out = NULL;
            continue;
        }

        break;
    }

    if (out)
        ExFreePoolWithTag(out, WL_TAG);
    ExFreePoolWithTag(mp, WL_TAG);

    return Status;
}

/* ------------------------------------------------------------------------
 * PnP notifications on the underlying device
 * ------------------------------------------------------------------------ */

typedef struct {
    PIO_WORKITEM work_item;
    wl_volume* vol;
    bool teardown;          // surprise removal: forced teardown
    bool unregister;        // deferred unregistration after a teardown from the callback
    PVOID notify;
} wl_work;

static wl_work* alloc_work(void) {
    wl_work* w = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(wl_work), WL_TAG);

    if (!w)
        return NULL;

    w->work_item = IoAllocateWorkItem(wl.ctldev);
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

/* Queues the volume's work item, allocated when it was opened: the two PnP paths that need it
 * (teardown after a surprise removal; unregistering the notification after a teardown from the
 * callback) must not fail for want of memory, and a volume takes at most one of them (a teardown
 * makes later notifications return early). */
static bool queue_work(wl_volume* vol, bool teardown, bool unregister, PVOID notify) {
    wl_work* w = InterlockedExchangePointer(&vol->work, NULL);

    if (!w)
        w = alloc_work();       // not expected: the preallocated one is used at most once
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

/* The lower device wanted its medium verified, and it's gone or another one (wl_same_medium).
 * Like a surprise removal: no request may reach it any more.
 * Called at up to DISPATCH_LEVEL by a request in flight, whose rundown reference keeps a
 * teardown from going past the point where it clears DO_VERIFY_VOLUME. */
void wl_medium_lost(wl_volume* vol) {
    LONG known;

    if (vol->state == WINLUKS_STATE_DEAD)
        return;

    // first of all: a close under way that fails looks at it (teardown_failed)
    known = InterlockedExchange(&vol->device_gone, 1);

    vol->devobj->Flags |= DO_VERIFY_VOLUME;
    InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

    if (known || InterlockedCompareExchange(&vol->teardown_started, 0, 0))
        return;

    LOG("volume %lu: the underlying device lost its medium\n", vol->number);

    if (!queue_work(vol, true, false, NULL))
        LOG("volume %lu: couldn't queue teardown\n", vol->number);
}

_Function_class_(DRIVER_NOTIFICATION_CALLBACK_ROUTINE)
static NTSTATUS __stdcall pnp_callback(PVOID NotificationStructure, PVOID Context) {
    TARGET_DEVICE_REMOVAL_NOTIFICATION* n = NotificationStructure;
    wl_volume* vol = Context;
    NTSTATUS Status;

    if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_QUERY_REMOVE)) {
        // a close under way may still fail (files in use) and leave the volume open
        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0))
            return vol->state == WINLUKS_STATE_DEAD ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;

        LOG("volume %lu: underlying device query-remove\n", vol->number);

        // Safe removal: allowed only if the file system can be dismounted cleanly.
        Status = wl_teardown(vol, false, false, true);
        if (!NT_SUCCESS(Status)) {
            LOG("volume %lu: vetoing removal (%08lx)\n", vol->number, Status);
            return STATUS_UNSUCCESSFUL;
        }

        return STATUS_SUCCESS;
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_COMPLETE)) {
        // first of all: a close under way that fails looks at it (teardown_failed)
        InterlockedExchange(&vol->device_gone, 1);

        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0))
            return STATUS_SUCCESS;

        LOG("volume %lu: underlying device removed without warning\n", vol->number);

        /* Surprise removal: fail everything from now on, tear down asynchronously. The flag
         * first, so that no request is refused as if the volume had just been closed (see
         * dead_status in io.c). */
        vol->devobj->Flags |= DO_VERIFY_VOLUME;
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
// handle that keeps the (now unmounted) volume locked until the device is deleted.
// *stuck (optional): forced, but the file system is mounted still.
static NTSTATUS dismount_fs(wl_volume* vol, bool force, HANDLE* h, bool* stuck) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status, lock_status;
    PVPB vpb;
    KIRQL irql;
    bool mounted;

    *h = NULL;
    if (stuck)
        *stuck = false;

    // nothing mounted: make sure nothing can mount from now on. In one go: a file system that
    // mounted in between would lose its volume without being dismounted.
    IoAcquireVpbSpinLock(&irql);
    vpb = vol->devobj->Vpb;
    mounted = vpb && (vpb->Flags & VPB_MOUNTED);
    if (vpb && !mounted)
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
        if (stuck)
            *stuck = true;
        return force ? STATUS_SUCCESS : Status;
    }

    lock_status = ZwFsControlFile(*h, NULL, NULL, NULL, &iosb, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0);
    if (!NT_SUCCESS(lock_status)) {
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
    else if (vpb && !NT_SUCCESS(Status) && stuck)
        *stuck = true;
    IoReleaseVpbSpinLock(irql);

    return STATUS_SUCCESS;
}

/* Nothing mounts on the volume any more (or may again: the close didn't go ahead). What PnP
 * does to the volume of a device that is being removed; a file system that dismounts keeps it.
 * VPB_LOCKED alone leaves gaps: it can be set only once the dismount is over, and a mount that
 * follows a failed verification (IoVerifyVolume: the RAW file system takes any device) doesn't
 * look at it. A mount on a device that is deleted keeps it for good, and Windows crashes when
 * it shuts down (PopFlushVolumes finds the device in its list of volumes). */
static void forbid_mounts(PDEVICE_OBJECT devobj, bool forbid) {
    KIRQL irql;

    IoAcquireVpbSpinLock(&irql);
    if (devobj->Vpb) {
        if (forbid)
            devobj->Vpb->Flags |= VPB_REMOVE_PENDING;
        else
            devobj->Vpb->Flags &= ~VPB_REMOVE_PENDING;
    }
    IoReleaseVpbSpinLock(irql);
}

/* Has exFAT and FAT forget the volume for good, with what they couldn't write to it.
 * To a file system, a volume whose medium has gone may come back: Windows' cache manager goes
 * on trying to write a file's last pages, once a second and for ever (exFAT tells it
 * STATUS_WRONG_VOLUME), and keeps the file, with it the device, and the driver can't unload.
 * A device that PnP removes is known not to come back; ours isn't one of PnP's. This also
 * finds volumes the file system has dismounted and only keeps for open files: after "fsutil
 * volume dismount" exFAT often keeps the old one, until its device is removed. */
static void invalidate_fs(wl_volume* vol, HANDLE volume) {
    static const WCHAR* const names[] = { L"\\ExFat", L"\\Fat" };
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    UNICODE_STRING us;
    NTSTATUS Status;
    HANDLE fs;

    for (unsigned int i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        RtlInitUnicodeString(&us, names[i]);
        InitializeObjectAttributes(&oa, &us, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        Status = ZwCreateFile(&fs, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
        if (!NT_SUCCESS(Status))
            continue;       // not loaded

        Status = ZwFsControlFile(fs, NULL, NULL, NULL, &iosb, FSCTL_INVALIDATE_VOLUMES, &volume, sizeof(volume), NULL, 0);
        if (!NT_SUCCESS(Status))
            LOG("volume %lu: FSCTL_INVALIDATE_VOLUMES (%S) returned %08lx\n", vol->number, names[i], Status);
        ZwClose(fs);
    }
}

// A handle for invalidate_fs, or NULL: for the attributes only, a direct open, which doesn't reach (or mount) a file system.
static HANDLE open_to_invalidate(wl_volume* vol) {
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS Status;
    HANDLE h;

    InitializeObjectAttributes(&oa, &vol->devname, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening to invalidate failed: %08lx\n", vol->number, Status);
        return NULL;
    }

    return h;
}

// Whether the file system mounted on the device is one that invalidate_fs is for.
static bool is_fat_mounted(PDEVICE_OBJECT devobj) {
    static const WCHAR* const names[] = { L"\\FileSystem\\exfat", L"\\FileSystem\\fastfat" };
    PDRIVER_OBJECT driver = NULL;
    UNICODE_STRING us;
    bool found = false;
    KIRQL irql;

    IoAcquireVpbSpinLock(&irql);
    if (devobj->Vpb && (devobj->Vpb->Flags & VPB_MOUNTED) && devobj->Vpb->DeviceObject) {
        driver = devobj->Vpb->DeviceObject->DriverObject;
        ObReferenceObject(driver);
    }
    IoReleaseVpbSpinLock(irql);

    if (!driver)
        return false;

    for (unsigned int i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        RtlInitUnicodeString(&us, names[i]);
        found = found || RtlEqualUnicodeString(&driver->DriverName, &us, TRUE);
    }
    ObDereferenceObject(driver);

    return found;
}

/* After a removal exFAT still has the files that were read: it lets go of them within some
 * seconds, but then doesn't look whether the volume can go too, before it mounts another one. So
 * it is told again half a second after it has let go of some, until nobody but us has the device
 * open. While a program has files open they don't go: 30 s at most. The volume is closed by then,
 * and the disk may be back already: only the device waits for this. */
static void invalidate_until_gone(wl_volume* vol, HANDLE volume) {
    LONG told = vol->devobj->ReferenceCount;    // how many there were when it was told last

    for (int tries = 0; tries < 60 && vol->devobj->ReferenceCount > 1; tries++) {
        LONG before = vol->devobj->ReferenceCount;

        sleep_ms(500);

        if (vol->devobj->ReferenceCount == before && before < told) {
            invalidate_fs(vol, volume);
            told = before;
        }
    }

    if (vol->devobj->ReferenceCount > 1)
        LOG("volume %lu: the file system still has it: %ld reference(s)\n", vol->number, vol->devobj->ReferenceCount - 1);
}

/* The last thing before the device is deleted: nothing is mounted on it, unless the file
 * system won't let go, and nothing will be. The I/O manager mounts and verifies with the
 * DeviceLock held: waits out the one that does so now, and keeps others away until the device
 * is deleted (end_mounts_done). *h: the handle of the dismount. Returns whether it has the lock. */
static bool end_mounts(wl_volume* vol, HANDLE* h) {
    PDEVICE_OBJECT devobj = vol->devobj;

    for (int tries = 0;; tries++) {
        LARGE_INTEGER timeout;
        bool locked, mounted;
        HANDLE again;
        KIRQL irql;

        timeout.QuadPart = -10LL * 10000000;    // (it can't be held that long: nothing reaches the disk)
        KeEnterCriticalRegion();
        locked = KeWaitForSingleObject(&devobj->DeviceLock, Executive, KernelMode, FALSE, &timeout) == STATUS_SUCCESS;

        forbid_mounts(devobj, true);
        IoAcquireVpbSpinLock(&irql);
        mounted = devobj->Vpb && (devobj->Vpb->Flags & VPB_MOUNTED);
        IoReleaseVpbSpinLock(irql);

        if (!mounted || tries == 3) {
            if (mounted || !locked)
                LOG("volume %lu: still mounted: %u, locked: %u\n", vol->number, mounted, locked);
            return locked;
        }

        if (locked)
            KeSetEvent(&devobj->DeviceLock, IO_NO_INCREMENT, FALSE);
        KeLeaveCriticalRegion();

        LOG("volume %lu: mounted still, or again\n", vol->number);
        dismount_fs(vol, true, &again, NULL);
        if (*h)
            ZwClose(*h);
        *h = again;
        sleep_ms(100);
    }
}

static void end_mounts_done(PDEVICE_OBJECT devobj, bool locked) {
    if (locked)
        KeSetEvent(&devobj->DeviceLock, IO_NO_INCREMENT, FALSE);
    KeLeaveCriticalRegion();
}

static void free_volume_resources(wl_volume* vol) {
    wl_work* w = InterlockedExchangePointer(&vol->work, NULL);

    if (w)
        free_work(w);           // not needed (a work item in flight has taken it already)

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
        ExFreePoolWithTag(vol->lower_path.Buffer, WL_TAG);
        vol->lower_path.Buffer = NULL;
    }
}

/* A close that didn't go ahead (the volume is in use): it can be tried again. The device may
 * have been removed meanwhile, and its notification ignored because of that close: then the
 * volume is torn down after all. */
static void teardown_failed(wl_volume* vol) {
    InterlockedExchange(&vol->teardown_started, 0);

    if (InterlockedCompareExchange(&vol->device_gone, 0, 0)) {
        vol->devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
        if (!queue_work(vol, true, false, NULL))
            LOG("volume %lu: couldn't queue teardown\n", vol->number);
    }
}

/* Closes a volume. force: dismount even with open files. device_gone: the
 * underlying device has disappeared. in_pnp_callback: called from our own PnP
 * notification callback, which can't unregister itself. */
NTSTATUS wl_teardown(wl_volume* vol, bool force, bool device_gone, bool in_pnp_callback) {
    PDEVICE_OBJECT devobj = vol->devobj;
    HANDLE dismount_handle = NULL, volume;
    PVOID notify;
    NTSTATUS Status;
    bool stuck = false, locked, fat;

    if (InterlockedCompareExchange(&vol->teardown_started, 1, 0) != 0)
        return STATUS_DEVICE_BUSY;

    fat = is_fat_mounted(vol->devobj);

    // a failed close may be followed at once by another that succeeds: vol must outlive ours
    ObReferenceObject(devobj);

    /* A program using the raw volume (no file system in between to refuse the lock) would
     * lose it mid-write: like open files, that keeps a close without --force, and a safe
     * removal, from going ahead. */
    if (!force && !device_gone && vol->data_opens > 0) {
        LOG("volume %lu: in use: %ld handle(s) open on the raw volume\n", vol->number, vol->data_opens);
        teardown_failed(vol);
        ObDereferenceObject(devobj);
        return STATUS_DEVICE_BUSY;
    }

    LOG("volume %lu: closing (force %u, device gone %u)\n", vol->number, force, device_gone);

    /* The file system announces the lock and dismount to whoever registered for notifications
     * on its handles, through our target device (the underlying PDO). While a PnP event on
     * that PDO is being processed (we're in its callback, or it's gone), a synchronous
     * notification to it could wait for that very event: from now on, have none. */
    if (in_pnp_callback || device_gone)
        InterlockedExchange(&vol->no_target_relation, 1);

    if (device_gone) {
        // like a removed medium: the file system verifies, fails and lets go (see dead_status)
        devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
    } else
        InterlockedCompareExchange(&vol->state, WINLUKS_STATE_CLOSING, WINLUKS_STATE_ACTIVE);

    forbid_mounts(devobj, true);
    Status = dismount_fs(vol, force, &dismount_handle, &stuck);
    if (NT_SUCCESS(Status) && stuck && !device_gone) {
        /* The file system couldn't write what a dismount has to (the disk was pulled out
         * during the close, say) and is mounted still. It would keep the deleted device, and
         * the driver could never unload: take the way of a removed medium, which lets go
         * without writing. */
        LOG("volume %lu: still mounted: closing as after a removal\n", vol->number);
        if (dismount_handle)
            ZwClose(dismount_handle);
        dismount_handle = NULL;
        device_gone = true;
        InterlockedExchange(&vol->no_target_relation, 1);
        devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
        Status = dismount_fs(vol, true, &dismount_handle, NULL);
    }
    if (!NT_SUCCESS(Status)) {
        // still in use: back to normal service
        forbid_mounts(devobj, false);
        if (!device_gone)
            InterlockedExchange(&vol->no_target_relation, 0);
        InterlockedCompareExchange(&vol->state, WINLUKS_STATE_ACTIVE, WINLUKS_STATE_CLOSING);
        teardown_failed(vol);
        ObDereferenceObject(devobj);
        return Status;
    }

    // from here on, every request fails
    InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

    // a drive letter left behind would point at nothing: retry while memory is short
    for (int tries = 0; ; tries++) {
        Status = mountmgr_delete_points(vol);
        if (NT_SUCCESS(Status) || Status != STATUS_INSUFFICIENT_RESOURCES || tries == 39)
            break;
        sleep_ms(50);
    }
    if (!NT_SUCCESS(Status))
        LOG("volume %lu: IOCTL_MOUNTMGR_DELETE_POINTS returned %08lx\n", vol->number, Status);

    ExWaitForRundownProtectionRelease(&vol->rundown);

    volume = open_to_invalidate(vol);
    if (volume)
        invalidate_fs(vol, volume);

    if (volume && !(fat && device_gone)) {
        ZwClose(volume);
        volume = NULL;
    }

    locked = end_mounts(vol, &dismount_handle);

    /* The file system has verified the volume by now (dismount_fs opens it). Once the device is
     * deleted nobody can open it to do so any more, and what is left of the file system's cache
     * would be retried for as long as the flag is set. */
    devobj->Flags &= ~DO_VERIFY_VOLUME;

    // new opens fail with STATUS_NO_SUCH_DEVICE once the device is delete-pending
    IoDeleteDevice(devobj);
    end_mounts_done(devobj, locked);

    if (dismount_handle)
        ZwClose(dismount_handle);

    // flush the lower device: dismount already did, but be sure before we let go
    if (!device_gone && !vol->readonly)
        lower_flush(vol);

    notify = vol->pnp_notify;
    vol->pnp_notify = NULL;

    lock_list_exclusive();
    RemoveEntryList(&vol->list_entry);
    wl.num_volumes--;
    wl_update_unload();
    unlock_list();

    if (notify) {
        if (in_pnp_callback) {
            // the callback can't unregister itself; vol stays alive until the work item ran
            if (!queue_work(vol, false, true, notify))
                LOG("volume %lu: couldn't queue unregistration\n", vol->number);
        } else
            IoUnregisterPlugPlayNotificationEx(notify);
    }

    free_volume_resources(vol);

    LOG("volume %lu: closed\n", vol->number);

    if (volume) {
        invalidate_until_gone(vol, volume);
        ZwClose(volume);
    }

    ObDereferenceObject(devobj);

    return STATUS_SUCCESS;
}

// The number of open volumes, read under the list lock (opens insert under it).
ULONG wl_count_volumes(void) {
    ULONG n;

    lock_list_shared();
    n = wl.num_volumes;
    unlock_list();

    return n;
}

void wl_close_all(bool force) {
    while (true) {
        wl_volume* vol = NULL;
        LIST_ENTRY* le;
        NTSTATUS Status;

        lock_list_shared();

        for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
            wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

            if (!v->teardown_started) {
                vol = v;
                ObReferenceObject(vol->devobj);
                break;
            }
        }

        unlock_list();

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

        lock_list_shared();
        empty = IsListEmpty(&wl.volumes);
        unlock_list();

        if (empty)
            break;

        sleep_ms(100);
    }
}

void wl_flush_all_lower(void) {
    LIST_ENTRY* le;

    lock_list_shared();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* vol = CONTAINING_RECORD(le, wl_volume, list_entry);

        if (vol->state != WINLUKS_STATE_DEAD && !vol->readonly && ExAcquireRundownProtection(&vol->rundown)) {
            NTSTATUS Status = lower_flush(vol);

            if (!NT_SUCCESS(Status))
                LOG("volume %lu: flush returned %08lx\n", vol->number, Status);

            ExReleaseRundownProtection(&vol->rundown);
        }
    }

    unlock_list();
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

static ULONG64 now_ms(void) {
    return KeQueryInterruptTime() / 10000;
}

/* The lower device wants its medium verified (STATUS_VERIFY_REQUIRED). Windows' disk driver
 * says so of a removable disk, a USB stick say, whenever something went wrong that a change of
 * the medium could explain: a request that timed out and the reset of the device after it are
 * enough. So is the medium still the one the volume was opened on? If it is, its LUKS header
 * is there, and the requests that were refused are sent again (io.c). What the file systems do
 * for a volume of theirs, but this one is ours.
 *
 * A container with a detached header can't be told from another. Called by a worker, at
 * PASSIVE_LEVEL; a request in flight keeps the volume from being freed. */
bool wl_same_medium(wl_volume* vol) {
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    ULONG64 now = now_ms();
    PDEVICE_OBJECT dev;

    if (vol->detached_header)
        return false;

    // a device that wants it again and again doesn't get anywhere
    vol->verify_burst = now - vol->verify_time > 1000 ? 1 : vol->verify_burst + 1;
    vol->verify_time = now;
    if (vol->verify_burst > 100) {
        LOG("volume %lu: the underlying device wants its medium verified all the time\n", vol->number);
        return false;
    }

    /* after a reset the device may need a moment; one that is being removed says so */
    for (int tries = 0; tries < 12 && !vol->device_gone; tries++) {
        Status = check_header(vol, vol->header_offset);
        if (NT_SUCCESS(Status) || Status == STATUS_UNRECOGNIZED_VOLUME || Status == STATUS_NO_SUCH_DEVICE ||
            Status == STATUS_DEVICE_DOES_NOT_EXIST || Status == STATUS_DELETE_PENDING || Status == STATUS_DEVICE_REMOVED ||
            Status == STATUS_DEVICE_NOT_CONNECTED || Status == STATUS_NO_MEDIA_IN_DEVICE)
            break;
        sleep_ms(250);
    }
    if (!NT_SUCCESS(Status) || vol->device_gone)
        return false;

    /* It is. The device that insists on it (DO_VERIFY_VOLUME) is told, as a file system does
     * that has verified its volume: usually the one the name opened, on which RAW is mounted
     * (lock_lower). Otherwise the one that refused a request. */
    vol->lower_base->Flags &= ~DO_VERIFY_VOLUME;
    dev = InterlockedExchangePointer((PVOID*)&vol->verify_dev, NULL);
    if (dev)
        dev->Flags &= ~DO_VERIFY_VOLUME;

    LOG("volume %lu: the underlying device wanted its medium verified: it's the same one\n", vol->number);
    return true;
}

static void query_lower(wl_volume* vol) {
    STORAGE_PROPERTY_QUERY q;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR aad;
    DEVICE_SEEK_PENALTY_DESCRIPTOR sp;
    DEVICE_TRIM_DESCRIPTOR td;
    DISK_GEOMETRY geom;
    STORAGE_HOTPLUG_INFO hp;
    STORAGE_DEVICE_DESCRIPTOR dd;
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

    vol->unpluggable = vol->removable;
    q.PropertyId = StorageDeviceProperty;
    RtlZeroMemory(&dd, sizeof(dd));
    Status = wl_lower_ioctl(vol, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &dd, sizeof(dd), &ret);
    if (NT_SUCCESS(Status) && ret >= FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, RawPropertiesLength) &&
        (dd.BusType == BusTypeUsb || dd.BusType == BusType1394))
        vol->unpluggable = true;

    Status = wl_lower_ioctl(vol, IOCTL_DISK_IS_WRITABLE, NULL, 0, NULL, 0, NULL);
    if (Status == STATUS_MEDIA_WRITE_PROTECTED) {
        LOG("volume %lu: underlying device is write-protected\n", vol->number);
        vol->readonly = true;
    }
}

/* Containers on USB and removable disks are only opened if the administrator chose so when
 * installing ("winluks install --allow-removable"): pulling a disk out from under a mounted
 * file system loses what wasn't written yet, and is where Windows itself is at its weakest. */
static bool removable_allowed(void) {
    ULONG v = 0;

    return wl_read_dword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\winluks\\Parameters",
                         L"" WINLUKS_ALLOW_REMOVABLE, &v) && v != 0;
}

/* Makes the underlying device ours alone with an exclusive (share-nothing) open. That
 * mounts RAW on it, so every other open that could read or write data fails with a
 * sharing violation, and a format or "diskpart clean" can't lock it.
 *
 * Not FSCTL_LOCK_VOLUME: when a locked RAW handle is closed, RAW reports the unlock with
 * a synchronous IoReportTargetDeviceChange, which deadlocks if the close happens during
 * PnP query-remove processing (safe removal of the disk). */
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

        if ((Status == STATUS_MEDIA_WRITE_PROTECTED || Status == STATUS_ACCESS_DENIED) && access & GENERIC_WRITE) {
            access = GENERIC_READ | SYNCHRONIZE;
            i--;
            continue;
        }

        // someone else has it open (the shell, an indexer, a previous user of the disk): wait a bit
        if (Status != STATUS_SHARING_VIOLATION)
            break;

        sleep_ms(LOCK_RETRY_MS);
    }

    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening the underlying device exclusively returned %08lx\n", vol->number, Status);
        return Status == STATUS_SHARING_VIOLATION ? STATUS_DEVICE_BUSY : Status;
    }

    /* The lock is taken by name, the I/O goes to the device the name resolved to when the
     * volume was created: both must be the same device, or a name rebound in between
     * (hot-plug, renumbering) would lock one disk and write to another. */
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

static void format_devname(ULONG number, WCHAR* buf, PUNICODE_STRING us) {
    static const WCHAR prefix[] = WINLUKS_VOLUME_PREFIX;
    ULONG n = number, len, i;
    WCHAR digits[12];

    RtlCopyMemory(buf, prefix, sizeof(prefix) - sizeof(WCHAR));
    len = (sizeof(prefix) / sizeof(WCHAR)) - 1;

    i = 0;
    do {
        digits[i++] = (WCHAR)(L'0' + n % 10);
        n /= 10;
    } while (n);

    while (i > 0)
        buf[len++] = digits[--i];

    buf[len] = 0;

    us->Buffer = buf;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = WINLUKS_MAX_DEVNAME * sizeof(WCHAR);
}

/* ------------------------------------------------------------------------
 * Open
 * ------------------------------------------------------------------------ */

// everything user mode told us
static NTSTATUS check_request(const winluks_open_request* req) {
    bool known_mode = req->mode == WINLUKS_MODE_XTS_PLAIN64 || req->mode == WINLUKS_MODE_CBC_ESSIV_SHA256 ||
                      req->mode == WINLUKS_MODE_CBC_PLAIN64;
    bool known_sector = req->sector_size == 512 || req->sector_size == 1024 || req->sector_size == 2048 ||
                        req->sector_size == 4096;

    if (req->abi_version != WINLUKS_ABI_VERSION)
        return STATUS_REVISION_MISMATCH;

    if ((req->flags & ~WINLUKS_OPEN_VALID_FLAGS) || (req->luks_version != 1 && req->luks_version != 2))
        return STATUS_INVALID_PARAMETER;

    if (req->cipher != WINLUKS_CIPHER_AES || !known_mode || !known_sector || !valid_key_len(req->mode, req->key_len))
        return STATUS_INVALID_PARAMETER;

    if (req->payload_offset % 512 || req->payload_length % 512)
        return STATUS_INVALID_PARAMETER;

    return STATUS_SUCCESS;
}

static NTSTATUS copy_path(const winluks_open_request* req, PUNICODE_STRING path) {
    ULONG len = 0;

    while (len < WINLUKS_MAX_PATH && req->device_path[len])
        len++;

    if (len == 0 || len == WINLUKS_MAX_PATH || req->device_path[0] != L'\\')
        return STATUS_OBJECT_NAME_INVALID;

    path->Buffer = ExAllocatePoolWithTag(PagedPool, len * sizeof(WCHAR), WL_TAG);
    if (!path->Buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(path->Buffer, req->device_path, len * sizeof(WCHAR));
    path->Length = path->MaximumLength = (USHORT)(len * sizeof(WCHAR));

    return STATUS_SUCCESS;
}

// the list's lock is held
static bool is_open_already(PDEVICE_OBJECT lower) {
    for (LIST_ENTRY* le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink)
        if (CONTAINING_RECORD(le, wl_volume, list_entry)->lower_base == lower)
            return true;

    return false;
}

// Whether it's a device that a volume may be put on. (That it isn't open is found again under the lock that inserts;
// here it spares the caller the seconds lock_lower waits for our own exclusive handle.)
static NTSTATUS check_lower(PFILE_OBJECT fo) {
    bool open;

    if (fo->DeviceObject->DriverObject == wl.drvobj) {
        LOG("refusing to stack on our own device\n");
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    lock_list_shared();
    open = is_open_already(fo->DeviceObject);
    unlock_list();

    return open ? STATUS_DEVICE_BUSY : STATUS_SUCCESS;
}

// The volume's device, with what the request says about it. It takes over the path and the file object.
static NTSTATUS create_volume(const winluks_open_request* req, UNICODE_STRING* path, PFILE_OBJECT* fo,
                              PDEVICE_OBJECT lower_dev, wl_volume** created) {
    ULONG number = (ULONG)InterlockedIncrement(&wl.next_number);
    WCHAR devname_buf[WINLUKS_MAX_DEVNAME];
    UNICODE_STRING devname;
    PDEVICE_OBJECT devobj;
    wl_volume* vol;
    NTSTATUS Status;

    format_devname(number, devname_buf, &devname);

    /* No FILE_DEVICE_SECURE_OPEN (like Windows' own volumes): with it, the I/O manager checks
     * the device's ACL on every file open through the mounted file system as well, so standard
     * users couldn't write their files. The device ACL (wl_set_device_sd) then governs direct
     * opens of the volume, and named opens that reach us instead of a file system are refused
     * in wl_volume_dispatch. */
    Status = IoCreateDevice(wl.drvobj, sizeof(wl_volume), &devname, FILE_DEVICE_DISK,
                            (req->flags & WINLUKS_OPEN_READONLY) ? FILE_READ_ONLY_DEVICE : 0, false, &devobj);
    if (!NT_SUCCESS(Status)) {
        LOG("IoCreateDevice returned %08lx\n", Status);
        return Status;
    }

    vol = devobj->DeviceExtension;
    RtlZeroMemory(vol, sizeof(wl_volume));
    vol->type = WL_TYPE_VOLUME;
    vol->devobj = devobj;
    vol->number = number;
    vol->state = WINLUKS_STATE_ACTIVE;
    ExInitializeRundownProtection(&vol->rundown);
    InitializeListHead(&vol->list_entry);
    format_devname(number, vol->devname_buf, &vol->devname);

    vol->lower_path = *path;
    path->Buffer = NULL;
    vol->lower_fo = *fo;
    *fo = NULL;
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
    vol->header_offset = req->header_offset;
    vol->hw_aes = wl.hw_aes;
    RtlCopyMemory(vol->unique_id, "WINLUKS:", 8);
    RtlCopyMemory(vol->unique_id + 8, vol->uuid, 16);

    *created = vol;

    return STATUS_SUCCESS;
}

// what the disk is like
static NTSTATUS look_at_lower(wl_volume* vol) {
    GET_LENGTH_INFORMATION gli;
    ULONG_PTR ret;
    NTSTATUS Status;

    Status = wl_lower_ioctl(vol, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof(gli), &ret);
    if (!NT_SUCCESS(Status) || ret < sizeof(gli)) {
        LOG("volume %lu: IOCTL_DISK_GET_LENGTH_INFO returned %08lx\n", vol->number, Status);
        return NT_SUCCESS(Status) ? STATUS_INVALID_DEVICE_REQUEST : Status;
    }

    vol->lower_length = (uint64_t)gli.Length.QuadPart;

    query_lower(vol);

    if (vol->unpluggable && !removable_allowed()) {
        LOG("volume %lu: refusing to open a container on a USB or removable disk\n", vol->number);
        return STATUS_ACCESS_DISABLED_BY_POLICY_DEFAULT;
    }

    return STATUS_SUCCESS;
}

// the volume's sectors, and which part of the disk it is
static NTSTATUS lay_out(wl_volume* vol, const winluks_open_request* req) {
    // the file system never sends us less than one encryption sector, so there is
    // never a read-modify-write cycle
    ULONG lsec = max(vol->enc_sector_size, vol->lower_sector_size);
    uint64_t room;

    if (lsec > 4096 || (lsec & (lsec - 1))) {
        LOG("volume %lu: unsupported sector size %lu\n", vol->number, lsec);
        return STATUS_INVALID_PARAMETER;
    }

    vol->sector_size = lsec;
    vol->phys_sector_size = max(vol->lower_phys_sector_size, lsec);
    if (vol->phys_sector_size > 65536)
        vol->phys_sector_size = lsec;

    vol->payload_offset = req->payload_offset;

    if (vol->payload_offset % lsec || vol->payload_offset >= vol->lower_length) {
        LOG("volume %lu: payload offset %I64x not aligned or beyond the device\n", vol->number, vol->payload_offset);
        return STATUS_INVALID_PARAMETER;
    }

    room = vol->lower_length - vol->payload_offset;

    if (req->payload_length > room) {
        LOG("volume %lu: payload runs beyond the end of the device\n", vol->number);
        return STATUS_INVALID_PARAMETER;
    }

    vol->length = req->payload_length ? req->payload_length : room;
    vol->length -= vol->length % lsec;

    return vol->length ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* Exclusive first, then the identity checks through the device we will write to: what is
 * checked can't change before the volume exists. */
static NTSTATUS claim_lower(wl_volume* vol, const winluks_open_request* req) {
    if (!(req->flags & WINLUKS_OPEN_NO_LOCK)) {
        NTSTATUS Status = lock_lower(vol);

        if (!NT_SUCCESS(Status))
            return Status;
    }

    return vol->detached_header ? check_not_foreign(vol) : check_header(vol, vol->header_offset);
}

// the AES-NI and the software paths must agree on this key, too
static bool hardware_agrees(wl_volume* vol) {
    uint8_t* t = ExAllocatePoolWithTag(NonPagedPoolNx, 3 * 4096, WL_TAG);
    bool same;

    if (!t)
        return false;

    for (int i = 0; i < 4096; i++)
        t[i] = (uint8_t)(i * 31 + 5);

    wl_crypt(vol, true, 1234 << 9, t, t + 8192, 4096);

    // wl_crypt adds iv_tweak; compare against the software result with the same IV
    wl_crypt_iv(vol, true, 1234 + vol->iv_tweak, t, t + 4096, 4096, false);

    same = RtlCompareMemory(t + 4096, t + 8192, 4096) == 4096;
    if (!same)
        LOG("volume %lu: AES-NI result differs from software: using software\n", vol->number);

    RtlSecureZeroMemory(t, 3 * 4096);
    ExFreePoolWithTag(t, WL_TAG);

    return same;
}

static NTSTATUS set_up_crypto(wl_volume* vol, const winluks_open_request* req) {
    bool on;
    int r;

    vol->work = alloc_work();
    vol->crypto = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(luks_crypto_ctx), WL_TAG);
    if (!vol->work || !vol->crypto)
        return STATUS_INSUFFICIENT_RESOURCES;

    // no interrupts during the key schedule either, for the reason wl_crypt_iv gives
    on = wl_stop_interrupts();
    r = luks_crypto_init(vol->crypto, LUKS_CIPHER_AES, req->mode, req->sector_size, req->key, req->key_len);
    wl_allow_interrupts(on);

    if (r != LUKS_CRYPTO_OK)
        return STATUS_INVALID_PARAMETER;

    vol->key_bits = vol->crypto->key_bits;
    vol->hw_aes = vol->hw_aes && hardware_agrees(vol);

    return STATUS_SUCCESS;
}

// everything before others can see the volume
static NTSTATUS prepare_volume(wl_volume* vol, const winluks_open_request* req) {
    PDEVICE_OBJECT devobj = vol->devobj;
    NTSTATUS Status;

    Status = look_at_lower(vol);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = lay_out(vol, req);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = claim_lower(vol, req);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = set_up_crypto(vol, req);
    if (!NT_SUCCESS(Status))
        return Status;

    devobj->Flags |= DO_DIRECT_IO;
    devobj->AlignmentRequirement = vol->lower_dev->AlignmentRequirement;
    devobj->StackSize = (CCHAR)(vol->lower_dev->StackSize + 1);
    devobj->SectorSize = (USHORT)vol->sector_size;

    Status = wl_set_device_sd(devobj, false);
    if (!NT_SUCCESS(Status))
        return Status;

    return wl_start_workers(vol);
}

// Whether the volume may join those in the list, whose lock is held. The same container twice (or two clones with one
// UUID) would confuse the mount manager.
static NTSTATUS check_joining(const wl_volume* vol) {
    if (is_open_already(vol->lower_base))
        return STATUS_DEVICE_BUSY;

    for (LIST_ENTRY* le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink)
        if (RtlCompareMemory(CONTAINING_RECORD(le, wl_volume, list_entry)->uuid, vol->uuid, 16) == 16)
            return STATUS_OBJECT_NAME_COLLISION;

    if (wl.shutting_down)
        return STATUS_SYSTEM_SHUTDOWN;

    // power.c sets leaving_s0 before it looks at the list: one of us sees the other
    if (InterlockedCompareExchange(&wl.leaving_s0, 0, 0))
        return STATUS_POWER_STATE_INVALID;

    return STATUS_SUCCESS;
}

/* After this a close, a power transition or a removal can find the volume. Its teardown waits until the open is done
 * with it (the rundown), and the object outlives a teardown of our own (the reference). */
static NTSTATUS join_list(wl_volume* vol) {
    NTSTATUS Status;

    lock_list_exclusive();

    Status = check_joining(vol);
    if (NT_SUCCESS(Status)) {
        ObReferenceObject(vol->devobj);
        ExAcquireRundownProtection(&vol->rundown);
        InsertTailList(&wl.volumes, &vol->list_entry);
        wl.num_volumes++;
        wl_update_unload();
    }

    unlock_list();

    if (!NT_SUCCESS(Status))
        LOG("volume %lu: not opened (%08lx)\n", vol->number, Status);

    return Status;
}

/* An open either works fully or not at all: without the PnP notification removing the disk
 * wouldn't be handled; without the mount manager knowing the volume it would have no drive
 * letter or volume name. Both can fail for want of memory: the open is undone then. */
static NTSTATUS announce_volume(wl_volume* vol) {
    NTSTATUS Status;

    Status = IoRegisterPlugPlayNotification(EventCategoryTargetDeviceChange, 0, vol->lower_fo, wl.drvobj, pnp_callback, vol,
                                            &vol->pnp_notify);
    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: IoRegisterPlugPlayNotification returned %08lx\n", vol->number, Status);
        vol->pnp_notify = NULL;

        return Status;
    }

    for (int tries = 0; ; tries++) {
        Status = mountmgr_arrival(vol);
        if (NT_SUCCESS(Status) || Status != STATUS_INSUFFICIENT_RESOURCES || tries == 9)
            break;
        sleep_ms(50);
    }

    if (!NT_SUCCESS(Status))
        LOG("volume %lu: IOCTL_MOUNTMGR_VOLUME_ARRIVAL_NOTIFICATION returned %08lx\n", vol->number, Status);

    return Status;
}

static void log_opened(const wl_volume* vol) {
    const char* discards = !vol->discards ? "" : vol->lower_trim ? ", discards" : ", discards (the disk has no TRIM)";

    LOG("volume %lu: opened %wZ: LUKS%u, mode %u, %u-bit key, %lu/%lu-byte sectors, payload %I64x+%I64x%s%s%s%s\n",
        vol->number, &vol->lower_path, vol->luks_version, vol->mode, vol->key_bits, vol->enc_sector_size, vol->sector_size,
        vol->payload_offset, vol->length, vol->readonly ? ", read-only" : "", discards, vol->lock_handle ? ", locked" : "",
        vol->hw_aes ? ", AES-NI" : "");
}

// The volume is in the list. After an error it's gone.
static NTSTATUS finish_open(wl_volume* vol, winluks_open_reply* reply) {
    PDEVICE_OBJECT devobj = vol->devobj;
    NTSTATUS Status, undone;

    devobj->Flags &= ~DO_DEVICE_INITIALIZING;

    Status = announce_volume(vol);
    if (NT_SUCCESS(Status)) {
        log_opened(vol);

        RtlZeroMemory(reply, sizeof(winluks_open_reply));
        reply->volume_number = vol->number;
        reply->sector_size = vol->sector_size;
        reply->length = vol->length;
        RtlCopyMemory(reply->device_name, vol->devname.Buffer, vol->devname.Length);
    }

    ExReleaseRundownProtection(&vol->rundown);

    if (!NT_SUCCESS(Status)) {
        // nothing is mounted yet, so a forced teardown doesn't fail; vol is gone afterwards
        undone = wl_teardown(vol, true, false, false);
        if (!NT_SUCCESS(undone))
            LOG("undoing the open: %08lx\n", undone);
    }

    ObDereferenceObject(devobj);

    return Status;
}

static NTSTATUS open_volume(const winluks_open_request* req, winluks_open_reply* reply) {
    PFILE_OBJECT fo = NULL;
    PDEVICE_OBJECT lower_dev = NULL, devobj;
    UNICODE_STRING path = { 0 };
    wl_volume* vol = NULL;
    NTSTATUS Status;

    Status = wl_ensure_selftest();
    if (!NT_SUCCESS(Status))
        return Status;

    /* Not while Windows can hibernate (fast startup, whose "shut down" hibernates the kernel,
     * needs that too): the volume would stay mounted, and its key would be written to the
     * hibernation file. Nothing overrides this; that volumes are closed before a hibernation
     * (power.c) is for one that is turned on while they're open. And no opens while the system is on
     * its way out of S0 (power.c closes everything then). */
    if (InterlockedCompareExchange(&wl.leaving_s0, 0, 0) || wl_hibernation_possible())
        return STATUS_POWER_STATE_INVALID;

    Status = check_request(req);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = copy_path(req, &path);
    if (!NT_SUCCESS(Status))
        return Status;

    // direct device open: no file system gets mounted for this one
    Status = IoGetDeviceObjectPointer(&path, FILE_READ_ATTRIBUTES, &fo, &lower_dev);
    if (NT_SUCCESS(Status)) {
        Status = check_lower(fo);
        if (NT_SUCCESS(Status))
            Status = create_volume(req, &path, &fo, lower_dev, &vol);
    } else
        LOG("IoGetDeviceObjectPointer(%wZ) returned %08lx\n", &path, Status);

    // (what the volume hasn't taken over)
    if (fo)
        ObDereferenceObject(fo);

    if (path.Buffer)
        ExFreePoolWithTag(path.Buffer, WL_TAG);

    if (!NT_SUCCESS(Status))
        return Status;

    Status = prepare_volume(vol, req);
    if (NT_SUCCESS(Status))
        Status = join_list(vol);

    if (!NT_SUCCESS(Status)) {
        devobj = vol->devobj;
        free_volume_resources(vol);
        IoDeleteDevice(devobj);

        return Status;
    }

    return finish_open(vol, reply);
}

NTSTATUS wl_ioctl_open(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG len = IrpSp->Parameters.DeviceIoControl.InputBufferLength;
    void* buf = Irp->AssociatedIrp.SystemBuffer;
    winluks_open_request* req;
    NTSTATUS Status;

    if (len != sizeof(winluks_open_request) ||
        IrpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(winluks_open_reply)) {
        RtlSecureZeroMemory(buf, len);
        return wl_complete(Irp, STATUS_INVALID_PARAMETER, 0);
    }

    // copy the request (it holds the key) out of the system buffer and wipe that
    req = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(winluks_open_request), WL_TAG);
    if (req)
        RtlCopyMemory(req, buf, sizeof(winluks_open_request));

    RtlSecureZeroMemory(buf, sizeof(winluks_open_request));

    if (!req)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    Status = open_volume(req, buf);

    RtlSecureZeroMemory(req, sizeof(winluks_open_request));
    ExFreePoolWithTag(req, WL_TAG);

    // the key schedule and the AES-NI check ran on this (the caller's) stack
    luks_burn_stack();

    return wl_complete(Irp, Status, NT_SUCCESS(Status) ? sizeof(winluks_open_reply) : 0);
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

    lock_list_shared();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

        if (req->by_uuid ? RtlCompareMemory(v->uuid, req->uuid, 16) == 16 : v->number == req->volume_number) {
            vol = v;
            devobj = v->devobj;
            ObReferenceObject(devobj);
            break;
        }
    }

    unlock_list();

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

    lock_list_shared();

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
        e->trims = (uint32_t)v->trims;
        e->luks_version = v->luks_version;
        e->cipher = v->cipher;
        e->mode = v->mode;
        e->enc_sector_size = v->enc_sector_size;
        e->sector_size = v->sector_size;
        e->key_bits = v->key_bits;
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

    r->returned = n;

    unlock_list();

    return wl_complete(Irp, STATUS_SUCCESS, FIELD_OFFSET(winluks_list_reply, volumes) + n * sizeof(winluks_volume_info));
}
