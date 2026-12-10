/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Driver entry, Bus FDO control dispatch, IRP routing, log ring, and unload. */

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

void wl_lock_list_exclusive(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&wl.lock, TRUE);
}

void wl_lock_list_shared(void) {
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&wl.lock, TRUE);
}

void wl_unlock_list(void) {
    ExReleaseResourceLite(&wl.lock);
    KeLeaveCriticalRegion();
}

void wl_log(const char* fmt, ...) {
    char line[320];
    va_list ap;
    int n, pre;
    KIRQL irql;

    // seconds.milliseconds since boot-ish: good enough to order events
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

    if (!log_buf)
        return;

    KeAcquireSpinLock(&log_lock, &irql);

    for (int i = 0; i < n; i++) {
        log_buf[log_pos++] = line[i];

        if (log_pos == WL_LOG_SIZE) {
            log_pos = 0;
            log_wrapped = true;
        }
    }

    KeReleaseSpinLock(&log_lock, irql);
}

static ULONG log_copy(char* out, ULONG outlen) {
    KIRQL irql;
    ULONG done = 0, start, total;

    KeAcquireSpinLock(&log_lock, &irql);

    total = log_wrapped ? WL_LOG_SIZE : log_pos;
    start = log_wrapped ? log_pos : 0;

    // newest data matters most: skip the oldest if the buffer is small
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
    r->num_volumes = wl_count_volumes();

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

NTSTATUS wl_bus_control_dispatch(wl_bus_fdo* bus, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    switch (IrpSp->MajorFunction) {
        case IRP_MJ_PNP:
            return wl_bus_pnp(bus, Irp);

        case IRP_MJ_POWER:
            return wl_bus_power(bus, Irp);

        case IRP_MJ_SYSTEM_CONTROL:
            return wl_bus_wmi(bus, Irp);

        case IRP_MJ_CREATE:
            Status = IoAcquireRemoveLock(&bus->remove_lock, Irp);
            if (!NT_SUCCESS(Status))
                return wl_complete(Irp, Status, 0);
            if (bus->pnp_state != WL_PNP_STARTED) {
                IoReleaseRemoveLock(&bus->remove_lock, Irp);
                return wl_complete(Irp, STATUS_DEVICE_NOT_READY, 0);
            }
            IoReleaseRemoveLock(&bus->remove_lock, Irp);
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_CLEANUP:
        case IRP_MJ_CLOSE:
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_SHUTDOWN:
            InterlockedExchange(&wl.shutting_down, 1);
            if (wl_hibernation_possible()) {
                // Fast Startup / hybrid shutdown: close and wipe every volume while filesystems
                // and lower disks are still active, before Windows writes hiberfil.sys.
                InterlockedExchange(&wl.leaving_s0, 1);
                wl_power_close_volumes("shutdown");
            } else {
                LOG("system shutdown: flushing lower devices\n");
                wl_flush_all_lower();
            }
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MJ_DEVICE_CONTROL:
            break;

        default:
            return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }

    Status = IoAcquireRemoveLock(&bus->remove_lock, Irp);
    if (!NT_SUCCESS(Status)) {
        if (IrpSp->Parameters.DeviceIoControl.IoControlCode == (ULONG)IOCTL_WINLUKS_OPEN && Irp->AssociatedIrp.SystemBuffer)
            RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
        return wl_complete(Irp, STATUS_DEVICE_NOT_READY, 0);
    }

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
                RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
                Status = wl_complete(Irp, STATUS_PRIVILEGE_NOT_HELD, 0);
            } else if (wl.shutting_down) {
                RtlSecureZeroMemory(Irp->AssociatedIrp.SystemBuffer, IrpSp->Parameters.DeviceIoControl.InputBufferLength);
                Status = wl_complete(Irp, STATUS_SYSTEM_SHUTDOWN, 0);
            } else
                Status = wl_ioctl_open(bus, Irp);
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

    IoReleaseRemoveLock(&bus->remove_lock, Irp);

    return Status;
}

_Function_class_(DRIVER_DISPATCH)
static NTSTATUS __stdcall wl_dispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    ULONG type = DeviceObject->DeviceExtension ? *(ULONG*)DeviceObject->DeviceExtension : 0;

    if (type == WL_TYPE_BUS_FDO)
        return wl_bus_control_dispatch(DeviceObject->DeviceExtension, Irp);

    if (type == WL_TYPE_VOLUME_PDO)
        return wl_volume_dispatch(DeviceObject->DeviceExtension, Irp);

    return wl_complete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

_Function_class_(DRIVER_UNLOAD)
static void __stdcall wl_unload(PDRIVER_OBJECT DriverObject) {
    UNUSED(DriverObject);

    LOG("unloading\n");

    InterlockedExchange(&wl.shutting_down, 1);

    // PnP guarantees the bus FDO and all child PDOs were removed before DriverUnload runs.
    ExDeleteResourceLite(&wl.lock);

    if (log_buf) {
        ExFreePoolWithTag(log_buf, WL_TAG);
        log_buf = NULL;
    }
}

// Runs the known-answer tests (software AES, then AES-NI if the CPU has it). Called with
// selftest_lock held. A test that gives wrong results is final (nothing may be unlocked with
// broken crypto); not getting the memory to run it isn't: the next open tries again.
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

// For opens: STATUS_SUCCESS once the self-test has passed; STATUS_INTERNAL_ERROR if it failed;
// STATUS_INSUFFICIENT_RESOURCES if it still can't run (try again later). PASSIVE_LEVEL.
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
    NTSTATUS Status;
    ULONG i;

    UNUSED(RegistryPath);

    RtlZeroMemory(&wl, sizeof(wl));
    wl.drvobj = DriverObject;
    InitializeListHead(&wl.volumes);
    InitializeListHead(&wl.dying_volumes);
    RtlInitUnicodeString(&wl.link_name, WINLUKS_CONTROL_LINK);

    KeInitializeSpinLock(&log_lock);
    log_buf = ExAllocatePoolWithTag(NonPagedPoolNx, WL_LOG_SIZE, WL_TAG);

    Status = ExInitializeResourceLite(&wl.lock);
    if (!NT_SUCCESS(Status)) {
        if (log_buf)
            ExFreePoolWithTag(log_buf, WL_TAG);
        log_buf = NULL;
        return Status;
    }

    LOG("WinLUKS %u.%u.%u loading (PnP bus)\n", WINLUKS_VERSION_MAJOR, WINLUKS_VERSION_MINOR, WINLUKS_VERSION_PATCH);

    wl.selftest = WL_SELFTEST_NOT_RUN;
    ExInitializeFastMutex(&wl.selftest_lock);
    ExAcquireFastMutex(&wl.selftest_lock);
    run_selftest();
    ExReleaseFastMutex(&wl.selftest_lock);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = wl_dispatch;

    DriverObject->DriverExtension->AddDevice = wl_add_device;
    DriverObject->DriverUnload = wl_unload;

    return STATUS_SUCCESS;
}
