/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WinLUKS: system power transitions.
 *
 * The hibernation file mustn't contain anything from an open volume. This includes the volume
 * key, but also the state of a mounted filesystem, as the disk could have been changed before
 * Windows resumes (Linux on a dual-boot machine). So:
 * - We refuse to open volumes while Windows' fast startup is active, i.e. HiberbootEnabled is
 *   set and hibernation is available. Shutting down would then hibernate the kernel with the
 *   volume mounted.
 * - If the system can write a hibernation file at all, we close every volume before it leaves
 *   S0. This is forced, and flushes and dismounts the volume and wipes its key. As this isn't a
 *   PnP driver, we don't get told whether the system is entering S3 or S4. We would have to do
 *   this for both anyway. Hybrid sleep also writes the hibernation file when entering S3, and S3
 *   can turn into S4 later ("hibernate after"). If hibernation is disabled nothing gets written
 *   to disk, and volumes stay open during sleep, as on Linux.
 *
 * We get PO_CB_SYSTEM_STATE_LOCK from \Callback\PowerState. This is at PASSIVE_LEVEL, before any
 * devices are told about the transition and before the power manager takes the PnP lock, with
 * the disks still running. The closing is done by a worker thread. The callback waits for this,
 * but only for a limited time, so that we can't block the transition. */

#include "winluks.h"

#define CLOSE_TIMEOUT_S     120

static PCALLBACK_OBJECT cb_obj;
static PVOID cb_reg;
static PIO_WORKITEM close_work;
static KEVENT close_done;
static FAST_MUTEX close_lock;       // protects the next two variables and the state of close_done
static bool close_running;
static bool close_again;            // another transition started while we were closing volumes

// SYSTEM_POWER_CAPABILITIES, which is missing from the kernel headers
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

// Whether Windows can currently write a hibernation file. If we can't tell, assume that it can.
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

// Reads a REG_DWORD. Returns false if it doesn't exist or has a different type. This doesn't
// allocate any memory.
bool wl_read_dword(const WCHAR* key, const WCHAR* value, ULONG* out) {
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

    ExReleaseRundownProtection(&wl.work_rundown);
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

    // no new opens from here until we're back in S0
    InterlockedExchange(&wl.leaving_s0, 1);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        LOG("leaving S0 at IRQL %u: can't close volumes here\n", KeGetCurrentIrql());
        return;
    }

    // This uses the list's lock, and leaving_s0 is already set. So anybody opening a volume is
    // either counted here or sees the flag.
    n = wl_count_volumes();
    if (n == 0)
        return;

    if (!wl_hibernation_possible()) {
        LOG("leaving S0; hibernation is off, so the %lu open volume(s) stay open\n", n);
        return;
    }

    LOG("leaving S0, and Windows may write the hibernation file: closing %lu volume(s)\n", n);

    // make sure that close_done only gets set by a run that starts after this
    ExAcquireFastMutex(&close_lock);
    if (close_running) {
        KeClearEvent(&close_done);
        close_again = true;
    } else if (ExAcquireRundownProtection(&wl.work_rundown)) {
        KeClearEvent(&close_done);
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
    if (cb_reg) {
        ExUnregisterCallback(cb_reg);
        cb_reg = NULL;
    }

    if (cb_obj) {
        ObDereferenceObject(cb_obj);
        cb_obj = NULL;
    }

    // a close started by the callback might still be in progress; wait until it has finished
    // releasing close_lock
    KeWaitForSingleObject(&close_done, Executive, KernelMode, false, NULL);
    ExAcquireFastMutex(&close_lock);
    ExReleaseFastMutex(&close_lock);

    if (close_work) {
        IoFreeWorkItem(close_work);
        close_work = NULL;
    }
}
