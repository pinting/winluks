/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Driver entry, the control device, dispatch routines, the log's ring buffer, unload and
 * shutdown. */

#include "winluks.h"
#include <stdarg.h>

int __cdecl _vsnprintf(char* buffer, size_t count, const char* format, va_list argptr);

wl_globals wl;

static KSPIN_LOCK log_lock;
static char* log_buf;
static ULONG log_pos;
static bool log_wrapped;

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD wl_unload;
static DRIVER_DISPATCH wl_dispatch;

void wl_log(const char* fmt, ...) {
    char line[320];
    va_list ap;
    int n, pre;
    KIRQL irql;
    LARGE_INTEGER t;

    KeQuerySystemTime(&t);

    // Seconds and milliseconds since about boot time. This is good enough for telling the order of
    // events.
    pre = 0;
    {
        uint64_t ms = (uint64_t)(KeQueryInterruptTime() / 10000);
        char tmp[32];
        int i = 0, j;
        uint64_t v = ms / 1000;

        do {
            tmp[i++] = (char)('0' + (v % 10));
            v /= 10;
        } while (v && i < 20);

        for (j = i - 1; j >= 0; j--)
            line[pre++] = tmp[j];

        line[pre++] = '.';
        line[pre++] = (char)('0' + (ms % 1000) / 100);
        line[pre++] = (char)('0' + (ms % 100) / 10);
        line[pre++] = (char)('0' + ms % 10);
        line[pre++] = ' ';
    }

    va_start(ap, fmt);
    n = _vsnprintf(line + pre, sizeof(line) - pre - 2, fmt, ap);
    va_end(ap);

    if (n < 0 || n > (int)(sizeof(line) - pre - 2))
        n = (int)(sizeof(line) - pre - 2);

    n += pre;
    if (n > 0 && line[n - 1] != '\n')
        line[n++] = '\n';

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "winluks: %.*s", n, line);

    KeAcquireSpinLock(&log_lock, &irql);

    if (log_buf) {
        for (int i = 0; i < n; i++) {
            log_buf[log_pos++] = line[i];

            if (log_pos == WL_LOG_SIZE) {
                log_pos = 0;
                log_wrapped = true;
            }
        }
    }

    KeReleaseSpinLock(&log_lock, irql);
}

static ULONG log_copy(char* out, ULONG outlen) {
    KIRQL irql;
    ULONG done = 0, start, total;

    KeAcquireSpinLock(&log_lock, &irql);

    if (!log_buf) {
        KeReleaseSpinLock(&log_lock, irql);
        return 0;
    }

    total = log_wrapped ? WL_LOG_SIZE : log_pos;
    start = log_wrapped ? log_pos : 0;

    // If the buffer is too small, skip the oldest messages, as the latest ones are more important.
    if (total > outlen) {
        start = (start + (total - outlen)) % WL_LOG_SIZE;
        total = outlen;
    }

    while (done < total) {
        out[done++] = log_buf[start++];
        if (start == WL_LOG_SIZE)
            start = 0;
    }

    KeReleaseSpinLock(&log_lock, irql);

    return done;
}

NTSTATUS wl_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR information) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    return Status;
}

// We only have a DriverUnload while there are no volumes, so that "sc stop" can't take away a
// volume that a filesystem is using.
void wl_update_unload(void) {
    wl.drvobj->DriverUnload = (wl.num_volumes == 0 && !wl.shutting_down) ? wl.unload : NULL;
}

static NTSTATUS ioctl_version(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    winluks_version_reply* r = Irp->AssociatedIrp.SystemBuffer;

    if (IrpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(winluks_version_reply))
        return wl_complete(Irp, STATUS_BUFFER_TOO_SMALL, 0);

    RtlZeroMemory(r, sizeof(winluks_version_reply));
    r->abi_version = WINLUKS_ABI_VERSION;
    r->driver_version = (WINLUKS_VERSION_MAJOR << 16) | (WINLUKS_VERSION_MINOR << 8) | WINLUKS_VERSION_PATCH;
    r->hw_aes = wl.hw_aes;
    r->selftest_ok = wl.selftest == WL_SELFTEST_PASSED;
    r->selftest_failed = wl.selftest == WL_SELFTEST_FAILED;
    r->power_closes = (uint32_t)wl.power_closes;
    r->num_volumes = wl.num_volumes;

    return wl_complete(Irp, STATUS_SUCCESS, sizeof(winluks_version_reply));
}

static NTSTATUS ioctl_log(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    ULONG outlen = IrpSp->Parameters.DeviceIoControl.OutputBufferLength;

    if (outlen == 0 || !log_buf)
        return wl_complete(Irp, STATUS_SUCCESS, 0);

    return wl_complete(Irp, STATUS_SUCCESS, log_copy(Irp->AssociatedIrp.SystemBuffer, outlen));
}

static bool have_manage_volume_privilege(PIRP Irp) {
    LUID luid = RtlConvertLongToLuid(SE_MANAGE_VOLUME_PRIVILEGE);

    return SeSinglePrivilegeCheck(luid, Irp->RequestorMode);
}

static NTSTATUS control_dispatch(PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    switch (IrpSp->MajorFunction) {
        case IRP_MJ_CREATE:
        case IRP_MJ_CLEANUP:
        case IRP_MJ_CLOSE:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_SHUTDOWN:
            // The last call during shutdown. The filesystems have already written everything
            // through us.
            LOG("system shutdown: flushing lower devices\n");
            InterlockedExchange(&wl.shutting_down, 1);
            wl_flush_all_lower();
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_DEVICE_CONTROL:
            break;

        default:
            return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }

    if (!ExAcquireRundownProtection(&wl.ctl_rundown))
        return wl_complete(Irp, STATUS_DEVICE_NOT_READY, 0);

    switch (IrpSp->Parameters.DeviceIoControl.IoControlCode) {
        case IOCTL_WINLUKS_VERSION:
            Status = ioctl_version(Irp);
            break;

        case IOCTL_WINLUKS_LIST:
            Status = wl_ioctl_list(Irp);
            break;

        case IOCTL_WINLUKS_LOG:
            Status = ioctl_log(Irp);
            break;

        case IOCTL_WINLUKS_OPEN:
            if (!have_manage_volume_privilege(Irp)) {
                // the request contains a key, so don't leave it in the system buffer
                RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
                Status = wl_complete(Irp, STATUS_PRIVILEGE_NOT_HELD, 0);
            } else if (wl.shutting_down) {
                RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
                Status = wl_complete(Irp, STATUS_SYSTEM_SHUTDOWN, 0);
            } else
                Status = wl_ioctl_open(Irp);
            break;

        case IOCTL_WINLUKS_CLOSE:
            if (!have_manage_volume_privilege(Irp))
                Status = wl_complete(Irp, STATUS_PRIVILEGE_NOT_HELD, 0);
            else
                Status = wl_ioctl_close(Irp);
            break;

        default:
            Status = wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
            break;
    }

    ExReleaseRundownProtection(&wl.ctl_rundown);

    return Status;
}

_Function_class_(DRIVER_DISPATCH)
static NTSTATUS __stdcall wl_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    ULONG type = DeviceObject->DeviceExtension ? *(ULONG*)DeviceObject->DeviceExtension : 0;

    if (type == WL_TYPE_CONTROL)
        return control_dispatch(Irp);

    if (type == WL_TYPE_VOLUME)
        return wl_volume_dispatch(DeviceObject->DeviceExtension, Irp);

    return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* The names of volume devices (\Device\WinLuksVolumeN) can't be reused before the next restart,
 * even if the driver is unloaded and loaded again for an update. As our volumes aren't PnP
 * devices, the mount manager never gets told that one has been removed, and still knows the
 * names of closed volumes. If a new volume uses one of these names, the mount manager mistakes
 * it for the old one and doesn't give it a volume GUID name (\??\Volume{...}). Anything that
 * needs one then fails, such as "fsutil volume dismount", which says that it "requires a local
 * volume". So we store the last number used in a volatile key below the service's key, which
 * Windows deletes at the next restart. */
#define WL_STATE_VALUE L"LastVolumeNumber"

static void boot_state_open(PUNICODE_STRING RegistryPath) {
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING sub, value;
    HANDLE svc;
    NTSTATUS Status;
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    KEY_VALUE_PARTIAL_INFORMATION* kv = (KEY_VALUE_PARTIAL_INFORMATION*)buf;
    ULONG len;

    InitializeObjectAttributes(&oa, RegistryPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = ZwOpenKey(&svc, KEY_CREATE_SUB_KEY, &oa);
    if (!NT_SUCCESS(Status)) {
        LOG("opening the service key: %08lx\n", Status);
        return;
    }
    RtlInitUnicodeString(&sub, L"BootState");
    InitializeObjectAttributes(&oa, &sub, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, svc, NULL);
    Status = ZwCreateKey(&wl.state_key, KEY_QUERY_VALUE | KEY_SET_VALUE, &oa, 0, NULL, REG_OPTION_VOLATILE, NULL);
    ZwClose(svc);
    if (!NT_SUCCESS(Status)) {
        LOG("creating the volatile state key: %08lx\n", Status);
        wl.state_key = NULL;
        return;
    }
    RtlInitUnicodeString(&value, WL_STATE_VALUE);
    Status = ZwQueryValueKey(wl.state_key, &value, KeyValuePartialInformation, kv, sizeof(buf), &len);
    if (NT_SUCCESS(Status) && kv->Type == REG_DWORD && kv->DataLength == sizeof(ULONG)) {
        wl.next_number = (LONG)*(ULONG*)kv->Data;
        LOG("volume numbers continue after %lu\n", (ULONG)wl.next_number);
    }
}

static void boot_state_close(void) {
    UNICODE_STRING value;
    ULONG n = (ULONG)wl.next_number;

    if (!wl.state_key)
        return;
    RtlInitUnicodeString(&value, WL_STATE_VALUE);
    ZwSetValueKey(wl.state_key, &value, 0, REG_DWORD, &n, sizeof(n));
    ZwClose(wl.state_key);
    wl.state_key = NULL;
}

_Function_class_(DRIVER_UNLOAD)
static void __stdcall wl_unload(PDRIVER_OBJECT DriverObject) {
    UNUSED(DriverObject);

    LOG("unloading\n");

    InterlockedExchange(&wl.shutting_down, 1);

    // after this there are no control requests in progress, and no new ones can start
    ExWaitForRundownProtectionRelease(&wl.ctl_rundown);

    // there can only be volumes if one was opened at the same time as the unload request
    wl_close_all(true);

    wl_power_uninit();

    // wait for any PnP callbacks, surprise-removal teardowns, or notification unregistrations
    ExWaitForRundownProtectionRelease(&wl.work_rundown);

    IoUnregisterShutdownNotification(wl.ctldev);
    IoDeleteSymbolicLink(&wl.link_name);
    IoDeleteDevice(wl.ctldev);

    /* When a completion routine drops its reference to the volume, it still has a few
     * instructions left before it returns. Nothing else waits for these, and their code is about
     * to be unloaded. */
    KeFlushQueuedDpcs();
    {
        LARGE_INTEGER t;

        t.QuadPart = -100 * 10000;
        KeDelayExecutionThread(KernelMode, false, &t);
    }

    ExDeleteResourceLite(&wl.lock);

    boot_state_close();

    {
        KIRQL irql;
        char* old;

        KeAcquireSpinLock(&log_lock, &irql);
        old = log_buf;
        log_buf = NULL;
        KeReleaseSpinLock(&log_lock, irql);

        if (old)
            ExFreePoolWithTag(old, WL_TAG);
    }
}

// Runs the known-answer tests, first for the software AES and then for AES-NI if the CPU has it.
// Called with selftest_lock held. If a test produces the wrong result that's final, as we can't
// unlock anything if the encryption doesn't work. If we couldn't get the memory for it, the next
// open tries again.
static void run_selftest(void) {
    uint8_t* scratch = ExAllocatePoolWithTag(NonPagedPoolNx, LUKS_SELFTEST_SCRATCH, WL_TAG);
    luks_crypto_ctx* ctx = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(luks_crypto_ctx), WL_TAG);
    bool hw = false;
    int r;

    if (!scratch || !ctx) {
        LOG("out of memory: the self-test will run again at the next open\n");
        goto end;
    }

    r = luks_crypto_selftest(false, scratch, ctx);
    if (r != 0) {
        LOG("software AES self-test FAILED (case %d): refusing to unlock anything\n", r - 1);
        wl.selftest = WL_SELFTEST_FAILED;
        goto end;
    }

    luks_crypto_detect_cpu();

    if (luks_crypto_have_hw()) {
        XSTATE_SAVE xs;

        if (NT_SUCCESS(KeSaveExtendedProcessorState(WL_XSTATE_MASK_CRYPT, &xs))) {
            r = luks_crypto_selftest(true, scratch, ctx);
            KeRestoreExtendedProcessorState(&xs);

            if (r == 0)
                hw = true;
            else
                LOG("AES-NI self-test FAILED (case %d): using the software implementation\n", r - 1);
        }
    }

    wl.hw_aes = hw;
    wl.selftest = WL_SELFTEST_PASSED;
    LOG("crypto self-test passed, AES-NI %s\n", !hw ? "not available" : luks_crypto_have_wide() ? "in use, with VAES" : "in use");

end:
    if (scratch)
        ExFreePoolWithTag(scratch, WL_TAG);
    if (ctx)
        ExFreePoolWithTag(ctx, WL_TAG);
}

// Called when opening a volume, at PASSIVE_LEVEL. Returns STATUS_SUCCESS if the self-test has
// passed, STATUS_INTERNAL_ERROR if it failed, and STATUS_INSUFFICIENT_RESOURCES if there still
// isn't enough memory to run it, in which case it can be tried again later.
NTSTATUS wl_ensure_selftest(void) {
    LONG st = *(volatile LONG*)&wl.selftest;

    if (st == WL_SELFTEST_NOT_RUN) {
        ExAcquireFastMutex(&wl.selftest_lock);
        if (wl.selftest == WL_SELFTEST_NOT_RUN)
            run_selftest();
        st = wl.selftest;
        ExReleaseFastMutex(&wl.selftest_lock);
    }

    return st == WL_SELFTEST_PASSED ? STATUS_SUCCESS :
           st == WL_SELFTEST_FAILED ? STATUS_INTERNAL_ERROR : STATUS_INSUFFICIENT_RESOURCES;
}

_Function_class_(DRIVER_INITIALIZE)
NTSTATUS __stdcall DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNICODE_STRING name;
    NTSTATUS Status;
    wl_control_ext* ext;
    ULONG i;

    RtlZeroMemory(&wl, sizeof(wl));
    wl.drvobj = DriverObject;
    wl.unload = wl_unload;
    InitializeListHead(&wl.volumes);
    ExInitializeRundownProtection(&wl.ctl_rundown);
    ExInitializeRundownProtection(&wl.work_rundown);

    KeInitializeSpinLock(&log_lock);
    log_buf = ExAllocatePoolWithTag(NonPagedPoolNx, WL_LOG_SIZE, WL_TAG);

    Status = ExInitializeResourceLite(&wl.lock);
    if (!NT_SUCCESS(Status)) {
        if (log_buf)
            ExFreePoolWithTag(log_buf, WL_TAG);
        log_buf = NULL;
        return Status;
    }

    LOG("WinLUKS %u.%u.%u loading\n", WINLUKS_VERSION_MAJOR, WINLUKS_VERSION_MINOR, WINLUKS_VERSION_PATCH);
    boot_state_open(RegistryPath);

    wl.selftest = WL_SELFTEST_NOT_RUN;
    ExInitializeFastMutex(&wl.selftest_lock);
    ExAcquireFastMutex(&wl.selftest_lock);
    run_selftest();
    ExReleaseFastMutex(&wl.selftest_lock);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = wl_dispatch;

    RtlInitUnicodeString(&name, WINLUKS_CONTROL_DEVICE);

    Status = IoCreateDevice(DriverObject, sizeof(wl_control_ext), &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                            false, &wl.ctldev);
    if (!NT_SUCCESS(Status)) {
        LOG("IoCreateDevice returned %08lx\n", Status);
        goto fail;
    }

    ext = wl.ctldev->DeviceExtension;
    ext->type = WL_TYPE_CONTROL;

    // the control device can unlock volumes, so only allow SYSTEM and Administrators
    Status = wl_set_device_sd(wl.ctldev, true);
    if (!NT_SUCCESS(Status)) {
        IoDeleteDevice(wl.ctldev);
        goto fail;
    }

    // Without this, a volume key could be written to disk by hibernation, so don't load the driver
    // if it fails.
    Status = wl_power_init();
    if (!NT_SUCCESS(Status)) {
        LOG("wl_power_init returned %08lx\n", Status);
        IoDeleteDevice(wl.ctldev);
        goto fail;
    }

    RtlInitUnicodeString(&wl.link_name, WINLUKS_CONTROL_LINK);

    Status = IoCreateSymbolicLink(&wl.link_name, &name);
    if (!NT_SUCCESS(Status)) {
        LOG("IoCreateSymbolicLink returned %08lx\n", Status);
        wl_power_uninit();
        IoDeleteDevice(wl.ctldev);
        goto fail;
    }

    Status = IoRegisterLastChanceShutdownNotification(wl.ctldev);
    if (!NT_SUCCESS(Status))
        LOG("IoRegisterLastChanceShutdownNotification returned %08lx\n", Status);

    wl.ctldev->Flags &= ~DO_DEVICE_INITIALIZING;

    wl_update_unload();

    return STATUS_SUCCESS;

fail:
    ExDeleteResourceLite(&wl.lock);
    boot_state_close();
    if (log_buf)
        ExFreePoolWithTag(log_buf, WL_TAG);
    log_buf = NULL;

    return Status;
}
