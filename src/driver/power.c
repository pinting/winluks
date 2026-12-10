/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WinLUKS: system power transitions.
 *
 * Nothing of an open volume may end up in the hibernation file: neither its volume key nor
 * a mounted file system whose state Windows would resume while the disk may have been
 * changed in between (Linux on a dual-boot machine). So:
 *
 * - Opens are refused while Windows' fast startup is in effect (HiberbootEnabled with
 *   hibernation available): "shut down" would then hibernate the kernel with the volume
 *   mounted.
 * - Before the system leaves S0, if it can write a hibernation file at all, every volume
 *   is closed (forcibly: flushed, dismounted, its key wiped). A non-PnP driver isn't told
 *   whether the target is S3 or S4, but that is the right rule anyway: hybrid sleep writes
 *   the hibernation file on the way into S3 too, and S3 can turn into S4 later
 *   ("hibernate after"). With hibernation off nothing reaches the disk, and the volumes stay
 *   open across sleep, as on Linux.
 *
 * \Callback\PowerState's PO_CB_SYSTEM_STATE_LOCK arrives at PASSIVE_LEVEL, before any device
 * is told about the transition and before the power manager takes the PnP lock, while the
 * disks are still running. The closing runs in a worker thread that the callback waits
 * for, with a time limit: the transition must not hang on us.
 */

#include "winluks.h"

#define CLOSE_TIMEOUT_S     120

static PCALLBACK_OBJECT cb_obj;
static PVOID cb_reg;
static PIO_WORKITEM close_work;
static KEVENT close_done;
static FAST_MUTEX close_lock;       // protects the two below and the state of close_done
static bool close_running;
static bool close_again;            // another transition began while the closing ran

// SYSTEM_POWER_CAPABILITIES, which the kernel headers don't declare
typedef struct {
    BOOLEAN PowerButtonPresent;
    BOOLEAN SleepButtonPresent;
    BOOLEAN LidPresent;
    BOOLEAN SystemS1;
    BOOLEAN SystemS2;
    BOOLEAN SystemS3;
    BOOLEAN SystemS4;
    BOOLEAN SystemS5;
    BOOLEAN HiberFilePresent;
    BOOLEAN FullWake;
    BOOLEAN VideoDimPresent;
    BOOLEAN ApmPresent;
    BOOLEAN UpsPresent;
    BOOLEAN ThermalControl;
    BOOLEAN ProcessorThrottle;
    UCHAR ProcessorMinThrottle;
    UCHAR ProcessorMaxThrottle;
    BOOLEAN FastSystemS4;
    BOOLEAN Hiberboot;
    BOOLEAN WakeAlarmPresent;
    BOOLEAN AoAc;
    BOOLEAN DiskSpinDown;
    UCHAR HiberFileType;
    BOOLEAN AoAcConnectivitySupported;
    UCHAR spare3[6];
    BOOLEAN SystemBatteriesPresent;
    BOOLEAN BatteriesAreShortTerm;
    struct {
        ULONG Granularity;
        ULONG Capacity;
    } BatteryScale[3];
    SYSTEM_POWER_STATE AcOnLineWake;
    SYSTEM_POWER_STATE SoftLidWake;
    SYSTEM_POWER_STATE RtcWake;
    SYSTEM_POWER_STATE MinDeviceWakeState;
    SYSTEM_POWER_STATE DefaultLowLatencyWake;
} wl_power_caps;

// Whether Windows can write a hibernation file now. If we can't tell, assume it can.
bool wl_hibernation_possible(void) {
    wl_power_caps caps;
    NTSTATUS Status;

    RtlZeroMemory(&caps, sizeof(caps));

    Status = ZwPowerInformation(SystemPowerCapabilities, NULL, 0, &caps, sizeof(caps));
    if (!NT_SUCCESS(Status)) {
        LOG("ZwPowerInformation returned %08lx: assuming hibernation is possible\n", Status);
        return true;
    }

    return caps.SystemS4 && caps.HiberFilePresent;
}

// Reads a REG_DWORD; false if it isn't there (or isn't a DWORD). No pool allocations.
static bool read_dword(const WCHAR* key, const WCHAR* value, ULONG* out) {
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    HANDLE h;
    NTSTATUS Status;
    ULONG len;
    union {
        KEY_VALUE_PARTIAL_INFORMATION kvpi;
        UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    } u;

    RtlInitUnicodeString(&us, key);
    InitializeObjectAttributes(&oa, &us, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    Status = ZwOpenKey(&h, KEY_QUERY_VALUE, &oa);
    if (!NT_SUCCESS(Status))
        return false;

    RtlInitUnicodeString(&us, value);
    Status = ZwQueryValueKey(h, &us, KeyValuePartialInformation, &u, sizeof(u), &len);
    ZwClose(h);

    if (!NT_SUCCESS(Status) || u.kvpi.Type != REG_DWORD || u.kvpi.DataLength != sizeof(ULONG))
        return false;

    *out = *(ULONG*)u.kvpi.Data;
    return true;
}

// Fast startup ("hybrid shutdown") is in effect: shutting down would hibernate the kernel.
bool wl_fast_startup_on(void) {
    ULONG v = 0;

    // Windows' default is on: a missing value counts as on
    if (read_dword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", L"HiberbootEnabled", &v) &&
        v == 0)
        return false;

    return wl_hibernation_possible();
}

_Function_class_(IO_WORKITEM_ROUTINE)
static void __stdcall close_routine(PDEVICE_OBJECT DeviceObject, PVOID context) {
    bool again;

    UNUSED(DeviceObject);
    UNUSED(context);

    do {
        ULONG before = wl_count_volumes(), after;

        wl_close_all(true);

        after = wl_count_volumes();
        InterlockedAdd(&wl.power_closes, (LONG)(before - after));
        LOG("closed %lu volume(s) before the power transition%s\n", before - after, after ? "; some are still open" : "");

        ExAcquireFastMutex(&close_lock);
        again = close_again;
        close_again = false;
        if (!again) {
            close_running = false;
            KeSetEvent(&close_done, IO_NO_INCREMENT, false);
        }
        ExReleaseFastMutex(&close_lock);
    } while (again);
}

_Function_class_(CALLBACK_FUNCTION)
static void __stdcall power_callback(PVOID context, PVOID arg1, PVOID arg2) {
    LARGE_INTEGER timeout;
    NTSTATUS Status;
    ULONG n;

    UNUSED(context);

    if ((ULONG_PTR)arg1 != PO_CB_SYSTEM_STATE_LOCK)
        return;

    if (arg2) {
        InterlockedExchange(&wl.leaving_s0, 0);
        LOG("back in S0\n");
        return;
    }

    // from here until we are back in S0, no new opens
    InterlockedExchange(&wl.leaving_s0, 1);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        LOG("leaving S0 at IRQL %u: can't close volumes here\n", KeGetCurrentIrql());
        return;
    }

    // under the list lock, after leaving_s0 is set: an open either is counted or sees the flag
    n = wl_count_volumes();
    if (n == 0)
        return;

    if (!wl_hibernation_possible()) {
        LOG("leaving S0; hibernation is off, so the %lu open volume(s) stay open\n", n);
        return;
    }

    LOG("leaving S0, and Windows may write the hibernation file: closing %lu volume(s)\n", n);

    // close_done is only set by a run that started after this point
    ExAcquireFastMutex(&close_lock);
    KeClearEvent(&close_done);
    if (close_running)
        close_again = true;
    else {
        close_running = true;
        IoQueueWorkItem(close_work, close_routine, DelayedWorkQueue, NULL);
    }
    ExReleaseFastMutex(&close_lock);

    timeout.QuadPart = -(LONGLONG)CLOSE_TIMEOUT_S * 10000000;
    Status = KeWaitForSingleObject(&close_done, Executive, KernelMode, false, &timeout);
    if (Status == STATUS_TIMEOUT)
        LOG("closing the volumes takes more than %u s: letting the transition go on\n", CLOSE_TIMEOUT_S);
}

NTSTATUS wl_power_init(void) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    NTSTATUS Status;

    KeInitializeEvent(&close_done, NotificationEvent, true);
    ExInitializeFastMutex(&close_lock);
    close_running = close_again = false;

    close_work = IoAllocateWorkItem(wl.ctldev);
    if (!close_work)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlInitUnicodeString(&name, L"\\Callback\\PowerState");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ExCreateCallback(&cb_obj, &oa, false, true);
    if (!NT_SUCCESS(Status)) {
        LOG("ExCreateCallback returned %08lx\n", Status);
        goto fail;
    }

    cb_reg = ExRegisterCallback(cb_obj, power_callback, NULL);
    if (!cb_reg) {
        LOG("ExRegisterCallback failed\n");
        ObDereferenceObject(cb_obj);
        cb_obj = NULL;
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }

    return STATUS_SUCCESS;

fail:
    IoFreeWorkItem(close_work);
    close_work = NULL;
    return Status;
}

void wl_power_uninit(void) {
    LARGE_INTEGER timeout;

    if (cb_reg) {
        ExUnregisterCallback(cb_reg);
        cb_reg = NULL;
    }

    if (cb_obj) {
        ObDereferenceObject(cb_obj);
        cb_obj = NULL;
    }

    // a close started by the callback may still be finishing
    timeout.QuadPart = -(LONGLONG)CLOSE_TIMEOUT_S * 10000000;
    KeWaitForSingleObject(&close_done, Executive, KernelMode, false, &timeout);

    if (close_work) {
        IoFreeWorkItem(close_work);
        close_work = NULL;
    }
}
