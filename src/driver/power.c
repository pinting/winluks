/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WinLUKS: system power transitions.
 *
 * As a WDM PnP bus driver, WinLUKS receives real IRP_MJ_POWER (IRP_MN_QUERY_POWER and
 * IRP_MN_SET_POWER) with the exact target SystemPowerState and ShutdownType:
 *
 * - Plain S3 sleep (PowerSystemSleeping1..3 with ShutdownType != PowerActionHibernate):
 *   nothing reaches the hibernation file, so lower devices are flushed and open volumes
 *   stay open across sleep.
 * - S4 hibernation, Fast Startup hybrid shutdown, or Hybrid Sleep (PowerSystemHibernate
 *   or ShutdownType == PowerActionHibernate): every volume is forcibly flushed, dismounted,
 *   and its key wiped before the transition proceeds, so no key or mounted FS state can
 *   reach hiberfil.sys.
 * - \Callback\PowerState (PO_CB_SYSTEM_STATE_LOCK) still guards leaving_s0 so no new
 *   volumes can open while a power transition is underway, and acts as an early close hook
 *   when hibernation is enabled on S4/hybrid transitions if QUERY_POWER isn't sent before
 *   the lower disks power down.
 */

#include "winluks.h"

#define CLOSE_TIMEOUT_S     120

static PCALLBACK_OBJECT cb_obj;
static PVOID cb_reg;
static KEVENT close_done;
static volatile LONG close_in_progress;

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

// Closes all open volumes synchronously for an S4 / hybrid-shutdown / hybrid-sleep transition.
// Serialized with close_in_progress / close_done (fixes the old clear-before-set race).
void wl_power_close_volumes(const char* reason) {
    ULONG before = wl_count_volumes(), after;

    if (before == 0)
        return;

    if (InterlockedCompareExchange(&close_in_progress, 1, 0) != 0) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -(LONGLONG)CLOSE_TIMEOUT_S * 10000000;
        KeWaitForSingleObject(&close_done, Executive, KernelMode, FALSE, &timeout);
        return;
    }

    KeClearEvent(&close_done);

    LOG("leaving S0 (%s), and Windows may write the hibernation file: closing %lu volume(s)\n", reason, before);

    wl_close_all(true);

    after = wl_count_volumes();
    InterlockedAdd(&wl.power_closes, (LONG)(before - after));
    LOG("closed %lu volume(s) before the power transition%s\n", before - after, after ? "; some are still open" : "");

    // Set event BEFORE releasing close_in_progress so a racing caller cannot clear close_done
    // before we signal it.
    KeSetEvent(&close_done, IO_NO_INCREMENT, FALSE);
    InterlockedExchange(&close_in_progress, 0);
}

_Function_class_(CALLBACK_FUNCTION)
static void __stdcall power_callback(PVOID context, PVOID arg1, PVOID arg2) {
    UNUSED(context);

    if ((ULONG_PTR)arg1 != PO_CB_SYSTEM_STATE_LOCK)
        return;

    if (arg2) {
        InterlockedExchange(&wl.leaving_s0, 0);
        InterlockedExchange(&wl.shutting_down, 0);
        LOG("back in S0\n");
        return;
    }

    // Block new opens while leaving S0; actual S3 vs S4 decision happens in wl_bus_power
    // (IRP_MN_QUERY_POWER / IRP_MN_SET_POWER) where SystemPowerState and ShutdownType are known.
    InterlockedExchange(&wl.leaving_s0, 1);
    LOG("leaving S0: blocking new opens until power transition finishes\n");
}

NTSTATUS wl_power_init(void) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    NTSTATUS Status;

    KeInitializeEvent(&close_done, NotificationEvent, TRUE);
    close_in_progress = 0;

    RtlInitUnicodeString(&name, L"\\Callback\\PowerState");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ExCreateCallback(&cb_obj, &oa, FALSE, TRUE);
    if (!NT_SUCCESS(Status)) {
        LOG("ExCreateCallback returned %08lx\n", Status);
        return Status;
    }

    cb_reg = ExRegisterCallback(cb_obj, power_callback, NULL);
    if (!cb_reg) {
        LOG("ExRegisterCallback failed\n");
        ObDereferenceObject(cb_obj);
        cb_obj = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    return STATUS_SUCCESS;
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

    timeout.QuadPart = -(LONGLONG)CLOSE_TIMEOUT_S * 10000000;
    KeWaitForSingleObject(&close_done, Executive, KernelMode, FALSE, &timeout);
}
