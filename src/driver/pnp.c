/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* WDM PnP and Power state machines for the WinLUKS Bus FDO (ROOT\WINLUKS)
 * and its child Volume PDOs (\Device\WinLuksVolume<N>). */

#include <initguid.h>
#include "winluks.h"
#include <wdmguid.h>

// Custom bus type GUID for WinLUKS child volume PDOs:
// {7C3B1A40-9E52-4F81-B6D4-3E2A1F0C89B5}
DEFINE_GUID(GUID_BUS_TYPE_WINLUKS,
    0x7c3b1a40, 0x9e52, 0x4f81, 0xb6, 0xd4, 0x3e, 0x2a, 0x1f, 0x0c, 0x89, 0xb5);

/* ------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------ */

static IO_COMPLETION_ROUTINE sync_completion;

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall sync_completion(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context) {
    UNUSED(DeviceObject);

    if (Irp->PendingReturned)
        KeSetEvent((PKEVENT)Context, IO_NO_INCREMENT, FALSE);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS forward_sync(PDEVICE_OBJECT lower, PIRP Irp) {
    KEVENT ev;
    NTSTATUS Status;

    KeInitializeEvent(&ev, NotificationEvent, FALSE);
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, sync_completion, &ev, TRUE, TRUE, TRUE);

    Status = IoCallDriver(lower, Irp);
    if (Status == STATUS_PENDING) {
        KeWaitForSingleObject(&ev, Executive, KernelMode, FALSE, NULL);
        Status = Irp->IoStatus.Status;
    }

    return Status;
}

static NTSTATUS forward_and_forget(wl_bus_fdo* bus, PIRP Irp) {
    NTSTATUS Status;

    IoSkipCurrentIrpStackLocation(Irp);
    Status = IoCallDriver(bus->lower_dev, Irp);
    IoReleaseRemoveLock(&bus->remove_lock, Irp);
    return Status;
}

static WCHAR* dup_paged_wstr(const WCHAR* src, size_t wchars_with_nuls) {
    size_t bytes = wchars_with_nuls * sizeof(WCHAR);
    WCHAR* dst = ExAllocatePoolWithTag(PagedPool, bytes, WL_TAG);

    if (dst)
        RtlCopyMemory(dst, src, bytes);

    return dst;
}

/* ------------------------------------------------------------------------
 * Bus FDO: AddDevice
 * ------------------------------------------------------------------------ */

_Function_class_(DRIVER_ADD_DEVICE)
NTSTATUS __stdcall wl_add_device(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDeviceObject) {
    UNICODE_STRING devname;
    PDEVICE_OBJECT fdo = NULL;
    wl_bus_fdo* bus;
    NTSTATUS Status;

    LOG("AddDevice for PDO %p\n", PhysicalDeviceObject);

    wl_lock_list_exclusive();
    if (wl.bus != NULL) {
        wl_unlock_list();
        LOG("refusing duplicate bus FDO\n");
        return STATUS_DEVICE_ALREADY_ATTACHED;
    }
    wl_unlock_list();

    RtlInitUnicodeString(&devname, WINLUKS_CONTROL_DEVICE);

    Status = IoCreateDevice(DriverObject, sizeof(wl_bus_fdo), &devname, FILE_DEVICE_BUS_EXTENDER,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &fdo);
    if (!NT_SUCCESS(Status)) {
        LOG("IoCreateDevice(%wZ) returned %08lx\n", &devname, Status);
        return Status;
    }

    Status = wl_set_device_sd(fdo, true);
    if (!NT_SUCCESS(Status)) {
        LOG("wl_set_device_sd failed: %08lx\n", Status);
        IoDeleteDevice(fdo);
        return Status;
    }

    bus = fdo->DeviceExtension;
    RtlZeroMemory(bus, sizeof(wl_bus_fdo));
    bus->type = WL_TYPE_BUS_FDO;
    bus->self = fdo;
    bus->pdo = PhysicalDeviceObject;
    bus->pnp_state = WL_PNP_NOT_STARTED;
    bus->prev_pnp_state = WL_PNP_NOT_STARTED;
    bus->sys_power = PowerSystemWorking;
    bus->dev_power = PowerDeviceD0;
    IoInitializeRemoveLock(&bus->remove_lock, WL_TAG, 0, 0);

    bus->lower_dev = IoAttachDeviceToDeviceStack(fdo, PhysicalDeviceObject);
    if (!bus->lower_dev) {
        LOG("IoAttachDeviceToDeviceStack failed\n");
        IoDeleteDevice(fdo);
        return STATUS_NO_SUCH_DEVICE;
    }

    if (bus->lower_dev->Flags & DO_POWER_PAGABLE)
        fdo->Flags |= DO_POWER_PAGABLE;

    Status = wl_power_init();
    if (!NT_SUCCESS(Status)) {
        LOG("wl_power_init returned %08lx\n", Status);
        IoDetachDevice(bus->lower_dev);
        IoDeleteDevice(fdo);
        return Status;
    }

    wl_lock_list_exclusive();
    if (wl.bus != NULL) {
        wl_unlock_list();
        wl_power_uninit();
        IoDetachDevice(bus->lower_dev);
        IoDeleteDevice(fdo);
        return STATUS_DEVICE_ALREADY_ATTACHED;
    }
    wl.bus = bus;
    wl_unlock_list();

    fdo->Flags &= ~DO_DEVICE_INITIALIZING;

    LOG("bus FDO %p attached to %p\n", fdo, bus->lower_dev);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Bus FDO: PnP dispatch
 * ------------------------------------------------------------------------ */

static NTSTATUS bus_query_bus_relations(wl_bus_fdo* bus, PIRP Irp) {
    PDEVICE_RELATIONS old_rels = (PDEVICE_RELATIONS)Irp->IoStatus.Information;
    PDEVICE_RELATIONS rels;
    ULONG old_count = old_rels ? old_rels->Count : 0;
    ULONG count = 0, i;
    LIST_ENTRY* le;

    wl_lock_list_exclusive();

    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);
        if (!v->reported_missing)
            count++;
    }

    rels = ExAllocatePoolWithTag(PagedPool,
        FIELD_OFFSET(DEVICE_RELATIONS, Objects) + (old_count + count) * sizeof(PDEVICE_OBJECT), WL_TAG);
    if (!rels) {
        wl_unlock_list();
        IoReleaseRemoveLock(&bus->remove_lock, Irp);
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    rels->Count = old_count + count;
    for (i = 0; i < old_count; i++)
        rels->Objects[i] = old_rels->Objects[i];

    i = old_count;
    for (le = wl.volumes.Flink; le != &wl.volumes; le = le->Flink) {
        wl_volume* v = CONTAINING_RECORD(le, wl_volume, list_entry);
        if (!v->reported_missing) {
            v->pnp_enumerated = 1;
            ObReferenceObject(v->devobj);
            rels->Objects[i++] = v->devobj;
        }
    }

    wl_unlock_list();

    if (old_rels)
        ExFreePool(old_rels);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = (ULONG_PTR)rels;

    return forward_and_forget(bus, Irp);
}

static void bus_cleanup_control_links(wl_bus_fdo* bus) {
    if (bus->shutdown_registered) {
        IoUnregisterShutdownNotification(bus->self);
        bus->shutdown_registered = false;
    }
    if (bus->symlink_created) {
        IoDeleteSymbolicLink(&wl.link_name);
        bus->symlink_created = false;
    }
}

NTSTATUS wl_bus_pnp(wl_bus_fdo* bus, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    Status = IoAcquireRemoveLock(&bus->remove_lock, Irp);
    if (!NT_SUCCESS(Status))
        return wl_complete(Irp, Status, 0);

    switch (IrpSp->MinorFunction) {
        case IRP_MN_START_DEVICE: {
            UNICODE_STRING devname;
            POWER_STATE ps;

            Status = forward_sync(bus->lower_dev, Irp);
            if (!NT_SUCCESS(Status)) {
                IoReleaseRemoveLock(&bus->remove_lock, Irp);
                return wl_complete(Irp, Status, 0);
            }

            if (!bus->symlink_created) {
                RtlInitUnicodeString(&devname, WINLUKS_CONTROL_DEVICE);
                Status = IoCreateSymbolicLink(&wl.link_name, &devname);
                if (!NT_SUCCESS(Status)) {
                    LOG("IoCreateSymbolicLink returned %08lx\n", Status);
                    IoReleaseRemoveLock(&bus->remove_lock, Irp);
                    return wl_complete(Irp, Status, 0);
                }
                bus->symlink_created = true;
            }

            if (!bus->shutdown_registered) {
                /* Phase-0 shutdown notification fires while mounted filesystems and lower disks
                 * are still active in D0, so hybrid shutdown (Fast Startup) can cleanly flush,
                 * dismount, and wipe volume keys before hiberfil.sys is written. */
                NTSTATUS sh = IoRegisterShutdownNotification(bus->self);
                if (NT_SUCCESS(sh))
                    bus->shutdown_registered = true;
                else
                    LOG("IoRegisterShutdownNotification returned %08lx\n", sh);
            }

            bus->dev_power = PowerDeviceD0;
            bus->sys_power = PowerSystemWorking;
            ps.DeviceState = PowerDeviceD0;
            PoSetPowerState(bus->self, DevicePowerState, ps);

            bus->prev_pnp_state = bus->pnp_state;
            bus->pnp_state = WL_PNP_STARTED;

            LOG("bus FDO started\n");
            IoReleaseRemoveLock(&bus->remove_lock, Irp);
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IRP_MN_QUERY_STOP_DEVICE:
            if (wl_has_any_volumes()) {
                LOG("refusing bus stop while volumes exist\n");
                IoReleaseRemoveLock(&bus->remove_lock, Irp);
                return wl_complete(Irp, STATUS_DEVICE_BUSY, 0);
            }
            bus->prev_pnp_state = bus->pnp_state;
            bus->pnp_state = WL_PNP_STOP_PENDING;
            Irp->IoStatus.Status = STATUS_SUCCESS;
            return forward_and_forget(bus, Irp);

        case IRP_MN_CANCEL_STOP_DEVICE:
            Status = forward_sync(bus->lower_dev, Irp);
            if (bus->pnp_state == WL_PNP_STOP_PENDING)
                bus->pnp_state = bus->prev_pnp_state;
            IoReleaseRemoveLock(&bus->remove_lock, Irp);
            return wl_complete(Irp, Status, Irp->IoStatus.Information);

        case IRP_MN_STOP_DEVICE:
            bus->pnp_state = WL_PNP_STOPPED;
            Irp->IoStatus.Status = STATUS_SUCCESS;
            return forward_and_forget(bus, Irp);

        case IRP_MN_QUERY_REMOVE_DEVICE:
            if (wl_has_any_volumes()) {
                LOG("refusing bus removal while volumes exist\n");
                IoReleaseRemoveLock(&bus->remove_lock, Irp);
                return wl_complete(Irp, STATUS_DEVICE_BUSY, 0);
            }
            bus->prev_pnp_state = bus->pnp_state;
            bus->pnp_state = WL_PNP_REMOVE_PENDING;
            Irp->IoStatus.Status = STATUS_SUCCESS;
            return forward_and_forget(bus, Irp);

        case IRP_MN_CANCEL_REMOVE_DEVICE:
            Status = forward_sync(bus->lower_dev, Irp);
            if (bus->pnp_state == WL_PNP_REMOVE_PENDING)
                bus->pnp_state = bus->prev_pnp_state;
            IoReleaseRemoveLock(&bus->remove_lock, Irp);
            return wl_complete(Irp, Status, Irp->IoStatus.Information);

        case IRP_MN_SURPRISE_REMOVAL:
            LOG("bus FDO surprise removal\n");
            bus->pnp_state = WL_PNP_SURPRISE_REMOVED;
            bus_cleanup_control_links(bus);
            wl_close_all(true);
            Irp->IoStatus.Status = STATUS_SUCCESS;
            return forward_and_forget(bus, Irp);

        case IRP_MN_REMOVE_DEVICE:
            LOG("bus FDO removing\n");
            bus->pnp_state = WL_PNP_DELETED;
            bus_cleanup_control_links(bus);

            // Wait for every control/PnP/power IRP on the bus FDO to finish
            IoReleaseRemoveLockAndWait(&bus->remove_lock, Irp);

            wl_close_all(true);
            wl_power_uninit();

            // Any child PDO that PnP hasn't removed yet (should be none after remove_lock):
            // clean up our global pointer so no new opens can target this FDO.
            wl_lock_list_exclusive();
            if (wl.bus == bus)
                wl.bus = NULL;
            wl_unlock_list();

            Irp->IoStatus.Status = STATUS_SUCCESS;
            IoSkipCurrentIrpStackLocation(Irp);
            Status = IoCallDriver(bus->lower_dev, Irp);

            IoDetachDevice(bus->lower_dev);
            IoDeleteDevice(bus->self);
            return Status;

        case IRP_MN_QUERY_DEVICE_RELATIONS:
            if (IrpSp->Parameters.QueryDeviceRelations.Type == BusRelations)
                return bus_query_bus_relations(bus, Irp);
            return forward_and_forget(bus, Irp);

        case IRP_MN_QUERY_CAPABILITIES:
            Status = forward_sync(bus->lower_dev, Irp);
            if (NT_SUCCESS(Status) && IrpSp->Parameters.DeviceCapabilities.Capabilities)
                IrpSp->Parameters.DeviceCapabilities.Capabilities->SilentInstall = 1;
            IoReleaseRemoveLock(&bus->remove_lock, Irp);
            return wl_complete(Irp, Status, Irp->IoStatus.Information);

        default:
            return forward_and_forget(bus, Irp);
    }
}

/* ------------------------------------------------------------------------
 * Bus FDO: Power dispatch (real S3 vs S4 / hybrid-shutdown awareness)
 * ------------------------------------------------------------------------ */

static bool is_hibernate_transition(SYSTEM_POWER_STATE sys, POWER_ACTION action) {
    /* S4 hibernation and Hybrid Sleep (S3 + PowerActionHibernate) always write hiberfil.sys.
     * Fast Startup / hybrid shutdown (shutdown /s /hybrid) arrives as PowerSystemShutdown (S5)
     * with PowerActionShutdownOff while hibernation is enabled, so treat S5 with hibernation
     * possible as a hibernation transition as well (ordinary S5 with hibernation off still
     * skips forced teardown). Plain S3 sleep (action != PowerActionHibernate) stays open. */
    if (sys == PowerSystemHibernate || action == PowerActionHibernate)
        return true;
    if (sys == PowerSystemShutdown && wl_hibernation_possible())
        return true;
    return false;
}

static bool is_sleep_transition(SYSTEM_POWER_STATE sys, POWER_ACTION action) {
    return (sys >= PowerSystemSleeping1 && sys <= PowerSystemSleeping3) && action != PowerActionHibernate;
}

typedef struct {
    wl_bus_fdo* bus;
    PIRP sys_irp;
    bool forward_down;
} bus_power_ctx;

static REQUEST_POWER_COMPLETE bus_d_irp_done;

_Function_class_(REQUEST_POWER_COMPLETE)
static void __stdcall bus_d_irp_done(PDEVICE_OBJECT DeviceObject, UCHAR MinorFunction, POWER_STATE PowerState,
                                     PVOID Context, PIO_STATUS_BLOCK IoStatus) {
    bus_power_ctx* ctx = Context;
    wl_bus_fdo* bus = ctx->bus;
    PIRP sys_irp = ctx->sys_irp;
    bool forward_down = ctx->forward_down;

    UNUSED(DeviceObject);
    UNUSED(MinorFunction);
    UNUSED(PowerState);
    UNUSED(IoStatus);

    ExFreePoolWithTag(ctx, WL_TAG);

    PoStartNextPowerIrp(sys_irp);
    if (forward_down) {
        IoSkipCurrentIrpStackLocation(sys_irp);
        PoCallDriver(bus->lower_dev, sys_irp);
    } else {
        IoCompleteRequest(sys_irp, IO_NO_INCREMENT);
    }
    IoReleaseRemoveLock(&bus->remove_lock, sys_irp);
}

static IO_COMPLETION_ROUTINE bus_s_up_done;

_Function_class_(IO_COMPLETION_ROUTINE)
static NTSTATUS __stdcall bus_s_up_done(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context) {
    wl_bus_fdo* bus = Context;
    POWER_STATE dev_ps;
    bus_power_ctx* ctx;
    NTSTATUS Status;

    UNUSED(DeviceObject);

    if (!NT_SUCCESS(Irp->IoStatus.Status)) {
        PoStartNextPowerIrp(Irp);
        IoReleaseRemoveLock(&bus->remove_lock, Irp);
        return STATUS_CONTINUE_COMPLETION;
    }

    dev_ps.DeviceState = PowerDeviceD0;
    ctx = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(bus_power_ctx), WL_TAG);
    if (!ctx) {
        bus->dev_power = PowerDeviceD0;
        PoSetPowerState(bus->self, DevicePowerState, dev_ps);
        PoStartNextPowerIrp(Irp);
        IoReleaseRemoveLock(&bus->remove_lock, Irp);
        return STATUS_CONTINUE_COMPLETION;
    }

    ctx->bus = bus;
    ctx->sys_irp = Irp;
    ctx->forward_down = false;

    Status = PoRequestPowerIrp(bus->pdo, IRP_MN_SET_POWER, dev_ps, bus_d_irp_done, ctx, NULL);
    if (!NT_SUCCESS(Status)) {
        ExFreePoolWithTag(ctx, WL_TAG);
        PoStartNextPowerIrp(Irp);
        IoReleaseRemoveLock(&bus->remove_lock, Irp);
        return STATUS_CONTINUE_COMPLETION;
    }

    return STATUS_MORE_PROCESSING_REQUIRED;
}

NTSTATUS wl_bus_power(wl_bus_fdo* bus, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    Status = IoAcquireRemoveLock(&bus->remove_lock, Irp);
    if (!NT_SUCCESS(Status)) {
        PoStartNextPowerIrp(Irp);
        return wl_complete(Irp, Status, 0);
    }

    if (IrpSp->MinorFunction == IRP_MN_QUERY_POWER &&
        IrpSp->Parameters.Power.Type == SystemPowerState) {
        SYSTEM_POWER_STATE sys = IrpSp->Parameters.Power.State.SystemState;
        POWER_ACTION act = IrpSp->Parameters.Power.ShutdownType;

        LOG("bus QUERY_POWER: S%u action=%u\n", (unsigned)sys - 1, (unsigned)act);

        if (is_hibernate_transition(sys, act)) {
            InterlockedExchange(&wl.leaving_s0, 1);
            wl_power_close_volumes("QUERY_POWER hibernate");
        } else if (is_sleep_transition(sys, act)) {
            LOG("S%u sleep (no hibernate): flushing lower devices, keeping volumes open\n", (unsigned)sys - 1);
            wl_flush_all_lower();
        }
    } else if (IrpSp->MinorFunction == IRP_MN_SET_POWER) {
        if (IrpSp->Parameters.Power.Type == SystemPowerState) {
            SYSTEM_POWER_STATE sys = IrpSp->Parameters.Power.State.SystemState;
            POWER_ACTION act = IrpSp->Parameters.Power.ShutdownType;

            LOG("bus SET_POWER: S%u action=%u\n", (unsigned)sys - 1, (unsigned)act);
            bus->sys_power = sys;

            if (sys == PowerSystemWorking) {
                InterlockedExchange(&wl.leaving_s0, 0);
                InterlockedExchange(&wl.shutting_down, 0);
                IoMarkIrpPending(Irp);
                IoCopyCurrentIrpStackLocationToNext(Irp);
                IoSetCompletionRoutine(Irp, bus_s_up_done, bus, TRUE, TRUE, TRUE);
                PoCallDriver(bus->lower_dev, Irp);
                return STATUS_PENDING;
            }

            if (is_hibernate_transition(sys, act)) {
                InterlockedExchange(&wl.leaving_s0, 1);
                wl_power_close_volumes("SET_POWER hibernate");
            } else if (is_sleep_transition(sys, act) || sys == PowerSystemShutdown) {
                wl_flush_all_lower();
            }

            // Powering down: transition FDO to D3 first, then pass S-IRP down
            {
                POWER_STATE dev_ps;
                bus_power_ctx* ctx = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(bus_power_ctx), WL_TAG);
                dev_ps.DeviceState = PowerDeviceD3;

                if (ctx) {
                    ctx->bus = bus;
                    ctx->sys_irp = Irp;
                    ctx->forward_down = true;
                    IoMarkIrpPending(Irp);
                    Status = PoRequestPowerIrp(bus->pdo, IRP_MN_SET_POWER, dev_ps, bus_d_irp_done, ctx, NULL);
                    if (NT_SUCCESS(Status))
                        return STATUS_PENDING;
                    ExFreePoolWithTag(ctx, WL_TAG);
                }
            }
        } else if (IrpSp->Parameters.Power.Type == DevicePowerState) {
            bus->dev_power = IrpSp->Parameters.Power.State.DeviceState;
            PoSetPowerState(bus->self, DevicePowerState, IrpSp->Parameters.Power.State);
        }
    }

    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    Status = PoCallDriver(bus->lower_dev, Irp);
    IoReleaseRemoveLock(&bus->remove_lock, Irp);
    return Status;
}

NTSTATUS wl_bus_wmi(wl_bus_fdo* bus, PIRP Irp) {
    NTSTATUS Status = IoAcquireRemoveLock(&bus->remove_lock, Irp);

    if (!NT_SUCCESS(Status))
        return wl_complete(Irp, Status, 0);

    return forward_and_forget(bus, Irp);
}

/* ------------------------------------------------------------------------
 * Child Volume PDO: Device Interface helper
 * ------------------------------------------------------------------------ */

void wl_pdo_disable_interface(wl_volume* vol) {
    if (InterlockedExchange(&vol->iface_enabled, 0) == 1 && vol->iface_registered && vol->iface_name.Buffer) {
        NTSTATUS Status = IoSetDeviceInterfaceState(&vol->iface_name, FALSE);
        if (!NT_SUCCESS(Status))
            LOG("volume %lu: IoSetDeviceInterfaceState(FALSE) returned %08lx\n", vol->number, Status);
    }
}

/* ------------------------------------------------------------------------
 * Child Volume PDO: PnP dispatch
 * ------------------------------------------------------------------------ */

static NTSTATUS pdo_pass_unmodified(PIRP Irp) {
    NTSTATUS Status = Irp->IoStatus.Status;

    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS pdo_query_id(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    WCHAR* buf = NULL;

    switch (IrpSp->Parameters.QueryId.IdType) {
        case BusQueryDeviceID: {
            static const WCHAR id[] = L"WinLUKS\\Volume";
            buf = dup_paged_wstr(id, sizeof(id) / sizeof(WCHAR));
            break;
        }

        case BusQueryInstanceID: {
            size_t len = 0;
            while (vol->instance_id[len])
                len++;
            buf = dup_paged_wstr(vol->instance_id, len + 1);
            break;
        }

        case BusQueryHardwareIDs: {
            // MULTI_SZ: double-NUL terminated
            static const WCHAR ids[] = L"WinLUKS\\Volume\0";
            buf = dup_paged_wstr(ids, sizeof(ids) / sizeof(WCHAR));
            break;
        }

        case BusQueryCompatibleIDs: {
            // MULTI_SZ: matches Windows' volume.inf (volume.sys + volsnap)
            static const WCHAR ids[] = L"STORAGE\\Volume\0";
            buf = dup_paged_wstr(ids, sizeof(ids) / sizeof(WCHAR));
            break;
        }

        default:
            return pdo_pass_unmodified(Irp);
    }

    if (!buf)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    return wl_complete(Irp, STATUS_SUCCESS, (ULONG_PTR)buf);
}

static NTSTATUS pdo_query_text(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    WCHAR* buf = NULL;

    UNUSED(vol);

    switch (IrpSp->Parameters.QueryDeviceText.DeviceTextType) {
        case DeviceTextDescription: {
            static const WCHAR desc[] = L"WinLUKS Encrypted Volume";
            buf = dup_paged_wstr(desc, sizeof(desc) / sizeof(WCHAR));
            break;
        }

        case DeviceTextLocationInformation: {
            static const WCHAR loc[] = L"WinLUKS Bus";
            buf = dup_paged_wstr(loc, sizeof(loc) / sizeof(WCHAR));
            break;
        }

        default:
            return pdo_pass_unmodified(Irp);
    }

    if (!buf)
        return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    return wl_complete(Irp, STATUS_SUCCESS, (ULONG_PTR)buf);
}

static NTSTATUS pdo_query_capabilities(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_CAPABILITIES caps = IrpSp->Parameters.DeviceCapabilities.Capabilities;

    if (!caps || caps->Version != 1 || caps->Size < sizeof(DEVICE_CAPABILITIES))
        return wl_complete(Irp, STATUS_UNSUCCESSFUL, 0);

    caps->LockSupported = 0;
    caps->EjectSupported = 0;
    caps->Removable = vol->removable ? 1 : 0;
    caps->DockDevice = 0;
    caps->UniqueID = 1;
    caps->SilentInstall = 1;
    caps->RawDeviceOK = 1;
    caps->SurpriseRemovalOK = 1;
    caps->HardwareDisabled = 0;
    caps->NoDisplayInUI = 0;
    caps->Address = vol->number;
    caps->UINumber = vol->number;

    caps->SystemWake = PowerSystemUnspecified;
    caps->DeviceWake = PowerDeviceUnspecified;
    caps->DeviceState[PowerSystemWorking] = PowerDeviceD0;
    for (int s = PowerSystemSleeping1; s < PowerSystemMaximum; s++)
        caps->DeviceState[s] = PowerDeviceD3;

    return wl_complete(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS wl_pdo_pnp(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    switch (IrpSp->MinorFunction) {
        case IRP_MN_START_DEVICE: {
            POWER_STATE ps;

            vol->prev_pnp_state = vol->pnp_state;
            vol->pnp_state = WL_PNP_STARTED;
            vol->dev_power = PowerDeviceD0;
            vol->sys_power = PowerSystemWorking;
            ps.DeviceState = PowerDeviceD0;
            PoSetPowerState(vol->devobj, DevicePowerState, ps);

            if (!vol->iface_registered) {
                Status = IoRegisterDeviceInterface(vol->devobj, &MOUNTDEV_MOUNTED_DEVICE_GUID, NULL, &vol->iface_name);
                if (!NT_SUCCESS(Status)) {
                    LOG("volume %lu: IoRegisterDeviceInterface returned %08lx\n", vol->number, Status);
                    KeSetEvent(&vol->start_event, IO_NO_INCREMENT, FALSE);
                    return wl_complete(Irp, Status, 0);
                }
                vol->iface_registered = true;
            }

            if (!vol->reported_missing && vol->state != WINLUKS_STATE_DEAD) {
                Status = IoSetDeviceInterfaceState(&vol->iface_name, TRUE);
                if (!NT_SUCCESS(Status)) {
                    LOG("volume %lu: IoSetDeviceInterfaceState(TRUE) returned %08lx\n", vol->number, Status);
                    KeSetEvent(&vol->start_event, IO_NO_INCREMENT, FALSE);
                    return wl_complete(Irp, Status, 0);
                }
                InterlockedExchange(&vol->iface_enabled, 1);
            }

            /* PnP sets FILE_DEVICE_SECURE_OPEN on named PDOs when applying default device
             * properties, which causes IopParseDevice to apply the raw-volume DACL (admin-only
             * data access) even to filesystem opens on mounted volumes. Clear it here like
             * Windows' own volume PDOs so mounted filesystems enforce file/directory ACLs while
             * direct raw-volume opens (RemainingName == "") still enforce wl_set_device_sd(). */
            vol->devobj->Characteristics &= ~FILE_DEVICE_SECURE_OPEN;
            LOG("volume %lu: PDO started (interface enabled)\n", vol->number);
            KeSetEvent(&vol->start_event, IO_NO_INCREMENT, FALSE);
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        case IRP_MN_QUERY_STOP_DEVICE:
            vol->prev_pnp_state = vol->pnp_state;
            vol->pnp_state = WL_PNP_STOP_PENDING;
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_CANCEL_STOP_DEVICE:
            if (vol->pnp_state == WL_PNP_STOP_PENDING)
                vol->pnp_state = vol->prev_pnp_state;
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_STOP_DEVICE:
            vol->pnp_state = WL_PNP_STOPPED;
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_QUERY_REMOVE_DEVICE:
            if (!vol->reported_missing && vol->state == WINLUKS_STATE_ACTIVE && vol->data_opens > 0)
                return wl_complete(Irp, STATUS_DEVICE_BUSY, 0);
            vol->prev_pnp_state = vol->pnp_state;
            vol->pnp_state = WL_PNP_REMOVE_PENDING;
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_CANCEL_REMOVE_DEVICE:
            if (vol->pnp_state == WL_PNP_REMOVE_PENDING)
                vol->pnp_state = vol->prev_pnp_state;
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_SURPRISE_REMOVAL:
            LOG("volume %lu: PDO surprise removal\n", vol->number);
            vol->pnp_state = WL_PNP_SURPRISE_REMOVED;
            InterlockedExchange(&vol->state, WINLUKS_STATE_DEAD);
            wl_pdo_disable_interface(vol);
            KeSetEvent(&vol->start_event, IO_NO_INCREMENT, FALSE);
            KeSetEvent(&vol->surprise_event, IO_NO_INCREMENT, FALSE);
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_REMOVE_DEVICE:
            LOG("volume %lu: PDO remove (reported_missing=%ld)\n", vol->number, vol->reported_missing);
            wl_pdo_disable_interface(vol);
            KeSetEvent(&vol->start_event, IO_NO_INCREMENT, FALSE);
            KeSetEvent(&vol->surprise_event, IO_NO_INCREMENT, FALSE);

            if (!vol->reported_missing) {
                // Still reported in BusRelations: PnP forbids deleting the PDO here.
                vol->pnp_state = WL_PNP_NOT_STARTED;
                return wl_complete(Irp, STATUS_SUCCESS, 0);
            }

            vol->pnp_state = WL_PNP_DELETED;
            InterlockedExchange(&vol->pnp_removed, 1);

            wl_lock_list_exclusive();
            if (!IsListEmpty(&vol->list_entry)) {
                RemoveEntryList(&vol->list_entry);
                InitializeListHead(&vol->list_entry);
            }
            wl_unlock_list();

            wl_free_volume_resources(vol);

            if (vol->iface_name.Buffer) {
                RtlFreeUnicodeString(&vol->iface_name);
                vol->iface_name.Buffer = NULL;
                vol->iface_registered = false;
            }

            {
                PDEVICE_OBJECT devobj = vol->devobj;

                // Take a ref so signaling remove_event after IoDeleteDevice is safe
                ObReferenceObject(devobj);
                wl_complete(Irp, STATUS_SUCCESS, 0);
                IoDeleteDevice(devobj);
                KeSetEvent(&vol->remove_event, IO_NO_INCREMENT, FALSE);
                ObDereferenceObject(devobj);
                return STATUS_SUCCESS;
            }

        case IRP_MN_QUERY_DEVICE_RELATIONS:
            if (IrpSp->Parameters.QueryDeviceRelations.Type == TargetDeviceRelation) {
                if (InterlockedCompareExchange(&vol->in_pnp_query_remove, 0, 0) != 0)
                    return pdo_pass_unmodified(Irp);

                PDEVICE_RELATIONS rels = ExAllocatePoolWithTag(PagedPool, sizeof(DEVICE_RELATIONS), WL_TAG);
                if (!rels)
                    return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

                rels->Count = 1;
                rels->Objects[0] = vol->devobj;
                ObReferenceObject(vol->devobj);
                return wl_complete(Irp, STATUS_SUCCESS, (ULONG_PTR)rels);
            }
            return pdo_pass_unmodified(Irp);

        case IRP_MN_QUERY_ID:
            return pdo_query_id(vol, Irp);

        case IRP_MN_QUERY_DEVICE_TEXT:
            return pdo_query_text(vol, Irp);

        case IRP_MN_QUERY_CAPABILITIES:
            return pdo_query_capabilities(vol, Irp);

        case IRP_MN_QUERY_BUS_INFORMATION: {
            PPNP_BUS_INFORMATION info = ExAllocatePoolWithTag(PagedPool, sizeof(PNP_BUS_INFORMATION), WL_TAG);
            if (!info)
                return wl_complete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

            info->BusTypeGuid = GUID_BUS_TYPE_WINLUKS;
            info->LegacyBusType = PNPBus;
            info->BusNumber = 0;
            return wl_complete(Irp, STATUS_SUCCESS, (ULONG_PTR)info);
        }

        case IRP_MN_QUERY_PNP_DEVICE_STATE: {
            PNP_DEVICE_STATE st = (PNP_DEVICE_STATE)Irp->IoStatus.Information;

            if (vol->state == WINLUKS_STATE_DEAD || vol->reported_missing)
                st |= PNP_DEVICE_REMOVED;

            return wl_complete(Irp, STATUS_SUCCESS, (ULONG_PTR)st);
        }

        case IRP_MN_DEVICE_USAGE_NOTIFICATION: {
            DEVICE_USAGE_NOTIFICATION_TYPE t = IrpSp->Parameters.UsageNotification.Type;

            if (IrpSp->Parameters.UsageNotification.InPath &&
                (t == DeviceUsageTypePaging || t == DeviceUsageTypeHibernation || t == DeviceUsageTypeDumpFile)) {
                LOG("volume %lu: refusing paging/hibernation/dump file (type %u)\n", vol->number, t);
                return wl_complete(Irp, STATUS_NOT_SUPPORTED, 0);
            }
            return wl_complete(Irp, STATUS_SUCCESS, 0);
        }

        default:
            return pdo_pass_unmodified(Irp);
    }
}

/* ------------------------------------------------------------------------
 * Child Volume PDO: Power & WMI dispatch
 * ------------------------------------------------------------------------ */

NTSTATUS wl_pdo_power(wl_volume* vol, PIRP Irp) {
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS Status;

    switch (IrpSp->MinorFunction) {
        case IRP_MN_QUERY_POWER:
            PoStartNextPowerIrp(Irp);
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        case IRP_MN_SET_POWER:
            if (IrpSp->Parameters.Power.Type == DevicePowerState) {
                vol->dev_power = IrpSp->Parameters.Power.State.DeviceState;
                PoSetPowerState(vol->devobj, DevicePowerState, IrpSp->Parameters.Power.State);
            } else if (IrpSp->Parameters.Power.Type == SystemPowerState) {
                vol->sys_power = IrpSp->Parameters.Power.State.SystemState;
            }
            PoStartNextPowerIrp(Irp);
            return wl_complete(Irp, STATUS_SUCCESS, 0);

        default:
            Status = Irp->IoStatus.Status;
            PoStartNextPowerIrp(Irp);
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return Status;
    }
}

NTSTATUS wl_pdo_wmi(wl_volume* vol, PIRP Irp) {
    UNUSED(vol);
    return pdo_pass_unmodified(Irp);
}
