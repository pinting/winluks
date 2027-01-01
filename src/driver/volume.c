/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Volumes from beginning to end: unlocking, closing, dealing with the removal of the lower
 * device, and registering with the mount manager. */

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

// The control device is only accessible to SYSTEM and Administrators. For volumes, everybody else
// can also open the volume itself to read its attributes, as Explorer does, but not to read the
// plaintext. This ACL only applies when opening the volume directly, as files are protected by the
// filesystem's ACLs. If setting the ACL fails we can't use the device, as by default everybody
// would be able to read it.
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

// Removes all mount points of the volume, i.e. drive letters, Volume{GUID} names and mounts in
// directories.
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
 * PnP notifications for the lower device
 * ------------------------------------------------------------------------ */

typedef struct {
    PIO_WORKITEM work_item;
    wl_volume* vol;
    bool teardown;          // force a teardown after a surprise removal
    bool unregister;        // unregister the notification, after a teardown that was started by its callback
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
    ExReleaseRundownProtection(&wl.work_rundown);
}

/* Queues the volume's work item, which was allocated when opening it. This is used for teardown
 * after a surprise removal, and for unregistering the notification after a teardown from its
 * callback. Neither of these can be allowed to fail because of memory. A volume only ever needs
 * one of them, as after a teardown any later notifications return early. */
static bool queue_work(wl_volume* vol, bool teardown, bool unregister, PVOID notify) {
    wl_work* w = InterlockedExchangePointer(&vol->work, NULL);

    if (!w)
        w = alloc_work();       // This shouldn't happen, as the one allocated in advance is only used once.
    if (!w)
        return false;

    if (!ExAcquireRundownProtection(&wl.work_rundown)) {
        free_work(w);
        return false;
    }

    w->vol = vol;
    w->teardown = teardown;
    w->unregister = unregister;
    w->notify = notify;

    ObReferenceObject(vol->devobj);

    IoQueueWorkItem(w->work_item, work_routine, DelayedWorkQueue, w);

    return true;
}

/* Called if the lower device wanted us to verify its medium, and it's gone or has been changed
 * (wl_same_medium). As with a surprise removal, we can't send any more requests to it. Can be
 * called at up to DISPATCH_LEVEL by a request in progress. Its rundown reference prevents a
 * teardown from getting past the point where it clears DO_VERIFY_VOLUME. */
void wl_medium_lost(wl_volume* vol) {
    LONG known;

    if (vol->state == WINLUKS_STATE_DEAD)
        return;

    // do this first, as teardown_failed checks it if a close in progress fails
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
    NTSTATUS Status = STATUS_SUCCESS;

    if (!ExAcquireRundownProtection(&wl.work_rundown))
        return STATUS_SUCCESS;

    if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_QUERY_REMOVE)) {
        // A close that's in progress might still fail because of open files, leaving the volume
        // open.
        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0)) {
            Status = vol->state == WINLUKS_STATE_DEAD ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            goto out;
        }

        LOG("volume %lu: underlying device query-remove\n", vol->number);

        // Only allow a safe removal if the filesystem can be dismounted cleanly.
        Status = wl_teardown(vol, false, false, true);
        if (!NT_SUCCESS(Status)) {
            LOG("volume %lu: vetoing removal (%08lx)\n", vol->number, Status);
            Status = STATUS_UNSUCCESSFUL;
            goto out;
        }

        Status = STATUS_SUCCESS;
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_COMPLETE)) {
        // do this first, as teardown_failed checks it if a close in progress fails
        InterlockedExchange(&vol->device_gone, 1);

        if (InterlockedCompareExchange(&vol->teardown_started, 0, 0))
            goto out;

        LOG("volume %lu: underlying device removed without warning\n", vol->number);

        /* This is a surprise removal, so make all requests fail from now on, and do the teardown
         * asynchronously. Set the flag first, as otherwise requests could be refused as if the
         * volume had just been closed, see dead_status in io.c. */
        vol->devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

        if (!queue_work(vol, true, false, NULL))
            LOG("volume %lu: couldn't queue teardown\n", vol->number);
    } else if (IsEqualGUID(&n->Event, &GUID_TARGET_DEVICE_REMOVE_CANCELLED)) {
        LOG("volume %lu: underlying device removal cancelled\n", vol->number);
    }

out:
    ExReleaseRundownProtection(&wl.work_rundown);

    return Status;
}

/* ------------------------------------------------------------------------
 * Teardown
 * ------------------------------------------------------------------------ */

// Whether a filesystem has refused to be locked because some data couldn't be written. WinExt4 and
// WinBtrfsFork do so. This has to be told apart from open files, as the caller might just try again
// for those. The next attempt succeeds, and nobody would know that there's data missing.
static bool is_lost_write(NTSTATUS Status) {
    return Status == STATUS_IO_DEVICE_ERROR || Status == STATUS_DEVICE_DATA_ERROR || Status == STATUS_CRC_ERROR ||
           Status == STATUS_DISK_FULL || Status == STATUS_IO_TIMEOUT || Status == STATUS_MEDIA_WRITE_PROTECTED;
}

// Dismounts any filesystem on the volume. On success, *h is a handle that keeps the unmounted
// volume locked until the device is deleted. *stuck is optional, and is set if a forced dismount
// has left the filesystem mounted.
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

    // If nothing is mounted, make sure that nothing can be from now on. Do this in one step, as a
    // filesystem getting mounted in between would lose its volume without being dismounted.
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
            return is_lost_write(lock_status) ? lock_status : STATUS_DEVICE_BUSY;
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

    // The filesystem has been dismounted, so prevent it from being mounted again during the
    // teardown.
    IoAcquireVpbSpinLock(&irql);
    vpb = vol->devobj->Vpb;
    if (vpb && !(vpb->Flags & VPB_MOUNTED))
        vpb->Flags |= VPB_LOCKED;
    else if (vpb && !NT_SUCCESS(Status) && stuck)
        *stuck = true;
    IoReleaseVpbSpinLock(irql);

    return STATUS_SUCCESS;
}

/* Prevents mounts on the volume, or allows them again if it's not being closed after all. PnP
 * does the same to volumes on a device that's being removed, and dismounting doesn't clear it.
 *
 * VPB_LOCKED isn't enough for this. It can only be set once the dismount is over, and a mount
 * following a failed verification doesn't check it (IoVerifyVolume, where RAW accepts any
 * device). If something is mounted on a device when it's deleted, the device never goes away.
 * Windows then crashes when shutting down, as PopFlushVolumes finds it in the list of volumes. */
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

/* Makes exFAT and FAT give up on the volume, along with any data that they couldn't write.
 *
 * If a volume's medium is gone, filesystems assume that it might come back. The cache manager
 * keeps trying to write a file's last pages once a second (exFAT returns STATUS_WRONG_VOLUME for
 * these), and holds on to the file. This in turn keeps the device, and the driver can't be
 * unloaded. For devices that are removed by PnP, filesystems know that they're not coming back,
 * but ours isn't a PnP device. This also finds volumes that have already been dismounted, but
 * which the filesystem has kept because of open files. exFAT often does this after "fsutil
 * volume dismount", until the device is removed. */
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
            continue;       // the driver isn't loaded

        Status = ZwFsControlFile(fs, NULL, NULL, NULL, &iosb, FSCTL_INVALIDATE_VOLUMES, &volume, sizeof(volume), NULL, 0);
        if (!NT_SUCCESS(Status))
            LOG("volume %lu: FSCTL_INVALIDATE_VOLUMES (%S) returned %08lx\n", vol->number, names[i], Status);
        ZwClose(fs);
    }
}

// Opens a handle for invalidate_fs, or returns NULL. This is a direct open for attributes only, so
// that it doesn't involve or mount a filesystem.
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

// Whether the filesystem on the device is one that needs invalidate_fs.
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

/* After a removal, exFAT holds on to files that have been read, and lets go of them within a few
 * seconds. But it then only checks whether it can free the volume the next time it mounts
 * another one. So whenever it has let go of some files, call it again half a second later, until
 * nobody but us has the device open. If a program has files open these don't go away, so stop
 * after 30 seconds. The volume has already been closed at this point and the disk might have
 * been plugged back in, so it's only the device that has to wait. */
static void invalidate_until_gone(wl_volume* vol, HANDLE volume) {
    LONG told = vol->devobj->ReferenceCount;    // the reference count when we last called it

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

/* This is the last step before deleting the device. Afterwards nothing is mounted on it, unless
 * the filesystem has refused to dismount, and nothing can be. The I/O manager holds the
 * DeviceLock while mounting and verifying. By taking it, we wait for anybody doing so at the
 * moment, and keep others out until the device has been deleted (end_mounts_done). *h is the
 * handle from the dismount. Returns true if we've got the lock. */
static bool end_mounts(wl_volume* vol, HANDLE* h) {
    PDEVICE_OBJECT devobj = vol->devobj;

    for (int tries = 0;; tries++) {
        LARGE_INTEGER timeout;
        bool locked, mounted;
        HANDLE again;
        KIRQL irql;

        // nothing can legitimately hold it for this long, as there's no way to reach the disk
        timeout.QuadPart = -10LL * 10000000;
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
        free_work(w);           // we don't need it, and if it were in use it would no longer be here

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

/* Called if a close has failed because the volume is in use, so that it can be tried again. The
 * device might have been removed in the meantime, with the notification being ignored because of
 * the close. In that case, tear down the volume after all. */
static void teardown_failed(wl_volume* vol) {
    InterlockedExchange(&vol->teardown_started, 0);

    if (InterlockedCompareExchange(&vol->device_gone, 0, 0)) {
        vol->devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
        if (!queue_work(vol, true, false, NULL))
            LOG("volume %lu: couldn't queue teardown\n", vol->number);
    }
}

/* Closes a volume. force means to dismount even if there are open files. device_gone means that
 * the lower device no longer exists. in_pnp_callback means that we've been called by our own PnP
 * notification callback, and so can't unregister it. */
NTSTATUS wl_teardown(wl_volume* vol, bool force, bool device_gone, bool in_pnp_callback) {
    PDEVICE_OBJECT devobj = vol->devobj;
    HANDLE dismount_handle = NULL, volume;
    PVOID notify;
    NTSTATUS Status;
    bool stuck = false, locked, fat;

    if (InterlockedCompareExchange(&vol->teardown_started, 1, 0) != 0)
        return STATUS_DEVICE_BUSY;

    fat = is_fat_mounted(vol->devobj);

    // if this fails, another close could succeed straight after, so make sure that vol stays valid
    ObReferenceObject(devobj);

    /* If a program is using the raw volume, there's no filesystem to refuse the lock, and it
     * would lose the volume in the middle of writing. So treat this like open files, which
     * prevent a safe removal and a close without --force. */
    if (!force && !device_gone && vol->data_opens > 0) {
        LOG("volume %lu: in use: %ld handle(s) open on the raw volume\n", vol->number, vol->data_opens);
        teardown_failed(vol);
        ObDereferenceObject(devobj);
        return STATUS_DEVICE_BUSY;
    }

    LOG("volume %lu: closing (force %u, device gone %u)\n", vol->number, force, device_gone);

    /* When locking and dismounting, the filesystem notifies everybody who has registered for
     * this on its handles. It does so using our target device, i.e. the lower PDO. If a PnP
     * event for that PDO is being processed, because we're in its callback or it's gone, a
     * synchronous notification could end up waiting for that event. So don't return a target
     * device from now on. */
    if (in_pnp_callback || device_gone)
        InterlockedExchange(&vol->no_target_relation, 1);

    if (device_gone) {
        // As for a removed medium, the filesystem verifies the volume, fails and lets go of it, see
        // dead_status.
        devobj->Flags |= DO_VERIFY_VOLUME;
        InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
    } else
        InterlockedCompareExchange(&vol->state, WINLUKS_STATE_CLOSING, WINLUKS_STATE_ACTIVE);

    forbid_mounts(devobj, true);
    Status = dismount_fs(vol, force, &dismount_handle, &stuck);
    if (NT_SUCCESS(Status) && stuck && !device_gone) {
        /* The filesystem couldn't write what it needs to for a dismount, for instance because
         * the disk was pulled out during the close, and it's still mounted. It would hold on to
         * the deleted device, and the driver could never be unloaded. So treat this as a removed
         * medium instead, in which case it lets go without writing anything. */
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
        // the volume is still in use, so carry on as normal
        forbid_mounts(devobj, false);
        if (!device_gone)
            InterlockedExchange(&vol->no_target_relation, 0);
        InterlockedCompareExchange(&vol->state, WINLUKS_STATE_ACTIVE, WINLUKS_STATE_CLOSING);
        teardown_failed(vol);
        ObDereferenceObject(devobj);
        return Status;
    }

    // all requests fail from here on
    InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);

    // Wait for finish_open (including mountmgr_arrival) and all in-flight I/O before deleting
    // mount points, so mountmgr_arrival can't race ahead and leave an orphaned drive letter.
    ExWaitForRundownProtectionRelease(&vol->rundown);

    // A leftover drive letter wouldn't refer to anything, so if memory is low, keep trying.
    for (int tries = 0; ; tries++) {
        Status = mountmgr_delete_points(vol);
        if (NT_SUCCESS(Status) || Status != STATUS_INSUFFICIENT_RESOURCES || tries == 39)
            break;
        sleep_ms(50);
    }
    if (!NT_SUCCESS(Status))
        LOG("volume %lu: IOCTL_MOUNTMGR_DELETE_POINTS returned %08lx\n", vol->number, Status);

    volume = open_to_invalidate(vol);
    if (volume)
        invalidate_fs(vol, volume);

    if (volume && !(fat && device_gone)) {
        ZwClose(volume);
        volume = NULL;
    }

    locked = end_mounts(vol, &dismount_handle);

    /* The filesystem has already verified the volume, as dismount_fs opens it. Once the device
     * is deleted nobody can open it to do so again, and for as long as the flag is set the cache
     * manager would keep retrying anything left in the cache. */
    devobj->Flags &= ~DO_VERIFY_VOLUME;

    // once the device is marked for deletion, opening it returns STATUS_NO_SUCH_DEVICE
    IoDeleteDevice(devobj);
    end_mounts_done(devobj, locked);

    if (dismount_handle)
        ZwClose(dismount_handle);

    // Flush the lower device. Dismounting has already done this, but make sure of it before letting
    // go.
    if (!device_gone && !vol->readonly)
        lower_flush(vol);

    notify = vol->pnp_notify;
    vol->pnp_notify = NULL;

    if (notify) {
        if (in_pnp_callback) {
            // the callback can't unregister itself, and vol stays valid until the work item has run
            if (!queue_work(vol, false, true, notify))
                LOG("volume %lu: couldn't queue unregistration\n", vol->number);
        } else
            IoUnregisterPlugPlayNotificationEx(notify);
    }

    // Stop workers, wipe keys, and release lower handles before unlinking from wl.volumes and
    // allowing DriverUnload. Keep lower_path.Buffer until after unlinking so wl_ioctl_list can
    // still read it safely under wl.lock.
    {
        PWCH lower_buf = vol->lower_path.Buffer;

        vol->lower_path.Buffer = NULL;
        free_volume_resources(vol);
        vol->lower_path.Buffer = lower_buf;
    }

    lock_list_exclusive();
    RemoveEntryList(&vol->list_entry);
    wl.num_volumes--;
    wl_update_unload();
    unlock_list();

    if (vol->lower_path.Buffer) {
        ExFreePoolWithTag(vol->lower_path.Buffer, WL_TAG);
        vol->lower_path.Buffer = NULL;
    }

    LOG("volume %lu: closed\n", vol->number);

    if (volume) {
        invalidate_until_gone(vol, volume);
        ZwClose(volume);
    }

    ObDereferenceObject(devobj);

    return STATUS_SUCCESS;
}

// Returns the number of open volumes. This uses the lock for the list, which is also held when
// adding one.
ULONG wl_count_volumes(void) {
    ULONG n;

    lock_list_shared();
    n = wl.num_volumes;
    unlock_list();

    return n;
}

void wl_close_all(bool force) {
    // Re-scan after waiting so that if a concurrent non-forced teardown fails (e.g. open files)
    // and resets teardown_started, we still tear the volume down with force.
    for (int waits = 0; waits < 300; ) {
        wl_volume* vol = NULL;
        bool empty;
        LIST_ENTRY* le;
        NTSTATUS Status;

        lock_list_shared();
        empty = IsListEmpty(&wl.volumes);

        for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
            wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);

            if (!InterlockedCompareExchange(&v->teardown_started, 0, 0)) {
                vol = v;
                ObReferenceObject(vol->devobj);
                break;
            }
        }

        unlock_list();

        if (empty)
            break;

        if (!vol) {
            sleep_ms(100);
            waits++;
            continue;
        }

        {
            PDEVICE_OBJECT devobj = vol->devobj;

            Status = wl_teardown(vol, force, false, false);
            ObDereferenceObject(devobj);
        }

        if (!NT_SUCCESS(Status) && !force)
            break;

        waits = 0;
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

// LUKS headers contain the UUID as text: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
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

    if (offset % vol->lower_sector_size || offset > vol->lower_length || len > vol->lower_length - offset)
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

// With a detached header, the device has to contain nothing but ciphertext, see luks_foreign.h.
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

/* The lower device wants us to verify its medium (STATUS_VERIFY_REQUIRED). For removable disks
 * such as USB sticks, the Windows disk driver does this whenever there's a problem that could be
 * explained by a change of medium. It's enough for a request to time out, and the device to be
 * reset after that. So check whether it's still the medium on which the volume was opened. If
 * the LUKS header is still there, the requests that were refused are sent again, see io.c.
 * Filesystems do the same for their own volumes, but this one belongs to us.
 *
 * If the container has a detached header, we have no way of telling its device from another one.
 * Called by a worker at PASSIVE_LEVEL. There's a request in progress, which prevents the volume
 * from being freed. */
bool wl_same_medium(wl_volume* vol) {
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    ULONG64 now = now_ms();
    PDEVICE_OBJECT dev;

    if (vol->detached_header)
        return false;

    // give up if a device keeps asking for this
    vol->verify_burst = now - vol->verify_time > 1000 ? 1 : vol->verify_burst + 1;
    vol->verify_time = now;
    if (vol->verify_burst > 100) {
        LOG("volume %lu: the underlying device wants its medium verified all the time\n", vol->number);
        return false;
    }

    /* After a reset the device might need some time. If it's being removed, we get told. */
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

    /* It's the same medium, so clear the flag on the device that asked for this
     * (DO_VERIFY_VOLUME), as a filesystem does after verifying its volume. This is usually the
     * one that we opened by name, with RAW mounted on it (lock_lower). Otherwise it's the one
     * that refused a request. */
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

/* Containers on USB and removable disks can only be opened if the administrator has allowed this
 * during installation ("install.bat --allow-removable"). If a disk is pulled out while a
 * filesystem is mounted, anything not yet written is lost, and Windows itself doesn't handle
 * this well. */
static bool removable_allowed(void) {
    ULONG v = 0;

    return wl_read_dword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\winluks\\Parameters",
                         L"" WINLUKS_ALLOW_REMOVABLE, &v) && v != 0;
}

/* Gets exclusive access to the lower device, by opening it without sharing. This causes RAW to
 * be mounted on it. Any other open for reading or writing data then fails with a sharing
 * violation, and neither a format nor "diskpart clean" can lock it.
 *
 * We don't use FSCTL_LOCK_VOLUME for this. When a locked RAW handle is closed, RAW calls
 * IoReportTargetDeviceChange synchronously to report that the volume has been unlocked. If that
 * happens while PnP is processing a query-remove, i.e. during safe removal of the disk, this
 * causes a deadlock. */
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

        // Somebody else has it open, such as the shell, an indexer or a previous user of the disk,
        // so wait for a bit.
        if (Status != STATUS_SHARING_VIOLATION)
            break;

        sleep_ms(LOCK_RETRY_MS);
    }

    if (!NT_SUCCESS(Status)) {
        LOG("volume %lu: opening the underlying device exclusively returned %08lx\n", vol->number, Status);
        return Status == STATUS_SHARING_VIOLATION ? STATUS_DEVICE_BUSY : Status;
    }

    /* We lock the device by name, but send I/O to the device that the name referred to when the
     * volume was created. Check that these are the same. If disks were plugged in or renumbered
     * in between, we could otherwise lock one disk and write to another. */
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

// Checks everything that was passed in from user mode.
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

// Called with the lock for the list held.
static bool is_open_already(PDEVICE_OBJECT lower) {
    for (LIST_ENTRY* le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink)
        if (CONTAINING_RECORD(le, wl_volume, list_entry)->lower_base == lower)
            return true;

    return false;
}

// Checks whether this is a device that we can put a volume on. Whether it's already open is checked
// again later, while holding the lock used for adding it. Checking here as well means that the
// caller doesn't have to wait for several seconds while lock_lower tries to get past our own
// exclusive handle.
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

// Creates the volume's device and fills it in from the request. This takes ownership of the path
// and the file object.
static NTSTATUS create_volume(const winluks_open_request* req, UNICODE_STRING* path, PFILE_OBJECT* fo,
                              PDEVICE_OBJECT lower_dev, wl_volume** created) {
    ULONG number = (ULONG)InterlockedIncrement(&wl.next_number);
    WCHAR devname_buf[WINLUKS_MAX_DEVNAME];
    UNICODE_STRING devname;
    PDEVICE_OBJECT devobj;
    wl_volume* vol;
    NTSTATUS Status;

    format_devname(number, devname_buf, &devname);

    /* Don't use FILE_DEVICE_SECURE_OPEN, and neither does Windows for its own volumes. It would
     * make the I/O manager check the device's ACL whenever a file is opened on the mounted
     * filesystem, so standard users couldn't write to their files. The device's ACL
     * (wl_set_device_sd) only applies when opening the volume directly. If an open with a name
     * reaches us instead of a filesystem, wl_volume_dispatch refuses it. */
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

// Finds out about the properties of the disk.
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

// Works out the volume's sector size, and which part of the disk it uses.
static NTSTATUS lay_out(wl_volume* vol, const winluks_open_request* req) {
    // the filesystem never sends anything smaller than an encryption sector, so there's no need for
    // read-modify-write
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

/* Get exclusive access first, and then check the device's identity through the same device that
 * we're going to write to. This way nothing can change between the checks and the volume being
 * created. */
static NTSTATUS claim_lower(wl_volume* vol, const winluks_open_request* req) {
    if (!(req->flags & WINLUKS_OPEN_NO_LOCK)) {
        NTSTATUS Status = lock_lower(vol);

        if (!NT_SUCCESS(Status))
            return Status;
    }

    return vol->detached_header ? check_not_foreign(vol) : check_header(vol, vol->header_offset);
}

// Checks that AES-NI and the software cipher produce the same result with this key.
static bool hardware_agrees(wl_volume* vol) {
    uint8_t* t = ExAllocatePoolWithTag(NonPagedPoolNx, 3 * 4096, WL_TAG);
    bool same;

    if (!t)
        return false;

    for (int i = 0; i < 4096; i++)
        t[i] = (uint8_t)(i * 31 + 5);

    wl_crypt(vol, true, 1234 << 9, t, t + 8192, 4096);

    // wl_crypt adds iv_tweak, so use the same IV for the software cipher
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

    // disable interrupts for the key schedule as well, see wl_crypt_iv
    on = wl_stop_interrupts();
    r = luks_crypto_init(vol->crypto, LUKS_CIPHER_AES, req->mode, req->sector_size, req->key, req->key_len);
    wl_allow_interrupts(on);

    if (r != LUKS_CRYPTO_OK)
        return STATUS_INVALID_PARAMETER;

    vol->key_bits = vol->crypto->key_bits;
    vol->hw_aes = vol->hw_aes && hardware_agrees(vol);

    return STATUS_SUCCESS;
}

// Does everything that's needed before the volume becomes visible to others.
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

// Checks whether the volume can be added to the list, whose lock is held. The mount manager would
// get confused if the same container were open twice, or two clones with the same UUID.
static NTSTATUS check_joining(const wl_volume* vol) {
    if (is_open_already(vol->lower_base))
        return STATUS_DEVICE_BUSY;

    for (LIST_ENTRY* le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink)
        if (RtlCompareMemory(CONTAINING_RECORD(le, wl_volume, list_entry)->uuid, vol->uuid, 16) == 16)
            return STATUS_OBJECT_NAME_COLLISION;

    if (wl.shutting_down)
        return STATUS_SYSTEM_SHUTDOWN;

    // power.c sets leaving_s0 before looking at the list, so one of us always notices the other
    if (InterlockedCompareExchange(&wl.leaving_s0, 0, 0))
        return STATUS_POWER_STATE_INVALID;

    return STATUS_SUCCESS;
}

/* Adds the volume to the list. After this it can be found when closing volumes, for power
 * transitions and for removals. A teardown waits until we've finished opening it, because of the
 * rundown reference. The reference to the device object keeps that valid, in case we do a
 * teardown ourselves. */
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

/* Registers for PnP notifications and with the mount manager. Without the former we couldn't
 * handle the disk being removed, and without the latter the volume would have neither a drive
 * letter nor a volume name. As either can fail if there isn't enough memory, the caller undoes
 * the open in that case. */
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

// Completes opening a volume that has been added to the list. If there's an error, the volume no
// longer exists.
static NTSTATUS finish_open(wl_volume* vol, winluks_open_reply* reply) {
    PDEVICE_OBJECT devobj = vol->devobj;
    NTSTATUS Status, undone;
    bool torn_down = false;

    devobj->Flags &= ~DO_DEVICE_INITIALIZING;

    Status = announce_volume(vol);
    if (NT_SUCCESS(Status)) {
        if (InterlockedCompareExchange(&vol->state, 0, 0) == WINLUKS_STATE_DEAD) {
            Status = STATUS_DEVICE_REMOVED;
            torn_down = true;
        } else {
            log_opened(vol);

            RtlZeroMemory(reply, sizeof(winluks_open_reply));
            reply->volume_number = vol->number;
            reply->sector_size = vol->sector_size;
            reply->length = vol->length;
            RtlCopyMemory(reply->device_name, vol->devname.Buffer, vol->devname.Length);
        }
    }

    ExReleaseRundownProtection(&vol->rundown);

    if (!NT_SUCCESS(Status) && !torn_down) {
        // nothing is mounted yet, so a forced teardown can't fail, and vol is no longer valid after
        // this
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

    /* Don't open volumes if Windows can hibernate, which is also needed for fast startup, where
     * shutting down hibernates the kernel. The volume would stay mounted, and its key would be
     * written to the hibernation file. There's no way to override this. power.c closes volumes
     * before hibernating, but that's for the case where hibernation is enabled while they're
     * open. Also refuse this while the system is leaving S0, as power.c is closing everything. */
    if (InterlockedCompareExchange(&wl.leaving_s0, 0, 0) || wl_hibernation_possible())
        return STATUS_POWER_STATE_INVALID;

    Status = check_request(req);
    if (!NT_SUCCESS(Status))
        return Status;

    Status = copy_path(req, &path);
    if (!NT_SUCCESS(Status))
        return Status;

    // open the device directly, so that no filesystem gets mounted for this
    Status = IoGetDeviceObjectPointer(&path, FILE_READ_ATTRIBUTES, &fo, &lower_dev);
    if (NT_SUCCESS(Status)) {
        Status = check_lower(fo);
        if (NT_SUCCESS(Status))
            Status = create_volume(req, &path, &fo, lower_dev, &vol);
    } else
        LOG("IoGetDeviceObjectPointer(%wZ) returned %08lx\n", &path, Status);

    // anything that the volume hasn't taken ownership of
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

    // The request contains the key, so copy it and then wipe the system buffer.
    req = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(winluks_open_request), WL_TAG);
    if (req)
        RtlCopyMemory(req, buf, sizeof(winluks_open_request));

    RtlSecureZeroMemory(buf, sizeof(winluks_open_request));

    if (!req)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    Status = open_volume(req, buf);

    RtlSecureZeroMemory(req, sizeof(winluks_open_request));
    ExFreePoolWithTag(req, WL_TAG);

    // the key schedule and the AES-NI check used this stack, which belongs to the caller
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
