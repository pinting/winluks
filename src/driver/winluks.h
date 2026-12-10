/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* winluks.sys internals: WDM PnP root-enumerated bus driver with child volume PDOs. */

#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <ntdddisk.h>
#include <ntddstor.h>
#include <ntddvol.h>
#include <mountdev.h>
#include <mountmgr.h>
#include <stdint.h>
#include <stdbool.h>
#include "winluks_ioctl.h"
#include "luks_crypto.h"

#define WINLUKS_VERSION_MAJOR   0
#define WINLUKS_VERSION_MINOR   2
#define WINLUKS_VERSION_PATCH   0

#define WL_TAG                  0x6b756c57  // "Wluk"

#define WL_TYPE_BUS_FDO         0x30464257  // "WBF0"
#define WL_TYPE_VOLUME_PDO      0x30505657  // "WVP0"

// PnP device states (WDM state machine for both Bus FDO and Child Volume PDOs)
#define WL_PNP_NOT_STARTED      0
#define WL_PNP_STARTED          1
#define WL_PNP_STOP_PENDING     2
#define WL_PNP_STOPPED          3
#define WL_PNP_REMOVE_PENDING   4
#define WL_PNP_SURPRISE_REMOVED 5
#define WL_PNP_DELETED          6

#define WL_MAX_WORKERS          8
#define WL_SLOTS                2           // write pipelining depth per worker
#define WL_CHUNK                (512 * 1024)
#define WL_SPLIT_MIN            (128 * 1024) // a write from this size up is shared out between the workers
#define WL_SPLIT_ALIGN          (64 * 1024)  // pieces start on this (a multiple of any sector size)
#define WL_INLINE_READ_MAX      (64 * 1024)
/* crypto on a borrowed stack (inline read decryption, fast writes) needs this much of it
 * left: the cipher and the burn of its leftovers after it (LUKS_BURN_STACK_BYTES) */
#define WL_BORROWED_STACK_MIN   (10 * 1024)
#define WL_FAST_WRITE_CHUNK     (64 * 1024)
#define WL_FAST_SLOTS           32
#define WL_LOG_SIZE             (64 * 1024)

#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute     0x40000000
#endif

#define UNUSED(x) (void)(x)

// MinGW's ntddk.h spells this with an MSVC-only integer suffix
#define WL_XSTATE_MASK_LEGACY   3ULL
// what the AES-NI path needs saved: the AVX state too when it uses VAES for XTS
#define WL_XSTATE_MASK_CRYPT    (luks_crypto_have_wide() ? (WL_XSTATE_MASK_LEGACY | 4ULL) : WL_XSTATE_MASK_LEGACY)

// what current Windows sends (MinGW's mountdev.h has the FILE_ANY_ACCESS variants)
#define WL_IOCTL_MOUNTDEV_LINK_CREATED_RW CTL_CODE(MOUNTDEVCONTROLTYPE, 4, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define WL_IOCTL_MOUNTDEV_LINK_DELETED_RW CTL_CODE(MOUNTDEVCONTROLTYPE, 5, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#ifndef DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT
#define DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT    0x40000000
#endif
#ifndef STATUS_TRIM_READ_ZERO_NOT_SUPPORTED
#define STATUS_TRIM_READ_ZERO_NOT_SUPPORTED ((NTSTATUS)0xC0000472L)
#endif

/* The kernel's object types. ntoskrnl exports variables holding them (IoFileObjectType, ...);
 * MinGW-w64's DDK headers declare those dllimport *and* as POBJECT_TYPE*, so *IoFileObjectType
 * reads one level too deep: the first field of the type object, its TypeList.Flink. That is
 * the type object itself only while the type's object list is empty, which it isn't when
 * Windows maintains the lists (Driver Verifier does): then ObReferenceObjectByHandle gets a
 * bogus type. These read the import slots, which hold the variables' addresses. */
extern POBJECT_TYPE* __imp_IoFileObjectType;
extern POBJECT_TYPE* __imp_IoDeviceObjectType;
extern POBJECT_TYPE* __imp_PsThreadType;
#define WL_FILE_TYPE   (*__imp_IoFileObjectType)
#define WL_DEVICE_TYPE (*__imp_IoDeviceObjectType)
#define WL_THREAD_TYPE (*__imp_PsThreadType)

#ifndef IOCTL_VOLUME_SUPPORTS_ONLINE_OFFLINE
#define IOCTL_VOLUME_SUPPORTS_ONLINE_OFFLINE CTL_CODE(IOCTL_VOLUME_BASE, 1, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef IOCTL_VOLUME_IS_PARTITION
#define IOCTL_VOLUME_IS_PARTITION            CTL_CODE(IOCTL_VOLUME_BASE, 10, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef IOCTL_VOLUME_IS_DYNAMIC
#define IOCTL_VOLUME_IS_DYNAMIC              CTL_CODE(IOCTL_VOLUME_BASE, 18, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef IOCTL_VOLUME_PREPARE_FOR_CRITICAL_IO
#define IOCTL_VOLUME_PREPARE_FOR_CRITICAL_IO CTL_CODE(IOCTL_VOLUME_BASE, 19, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif
#ifndef IOCTL_VOLUME_POST_ONLINE
#define IOCTL_VOLUME_POST_ONLINE             CTL_CODE(IOCTL_VOLUME_BASE, 25, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

void wl_log(const char* fmt, ...);
#define LOG(fmt, ...) wl_log("%s: " fmt, __func__, ##__VA_ARGS__)

typedef struct _wl_bus_fdo wl_bus_fdo;
typedef struct _wl_worker wl_worker;
typedef struct _wl_split wl_split;
typedef struct _wl_volume wl_volume;

typedef struct {
    uint8_t* buf;               // WL_CHUNK bytes, non-paged
    PMDL full_mdl;              // describes buf
    PMDL part_mdl;              // partial MDL for one chunk
    PIRP irp;                   // preallocated lower IRP
    KEVENT done;
    IO_STATUS_BLOCK iosb;
    bool busy;
    uint64_t offset;            // lower offset of the I/O in flight
    ULONG length;
    wl_split* split;            // the I/O in flight carries part of this split write (io.c)
} wl_slot;

typedef struct _wl_fast_slot {
    LIST_ENTRY link;
    wl_volume* vol;
    PIRP orig_irp;
    uint8_t* buf;               // WL_FAST_WRITE_CHUNK bytes, non-paged
    PMDL full_mdl;
    PMDL part_mdl;
    PIRP irp;
    uint64_t offset;
    ULONG length;
} wl_fast_slot;

// a large write shared out between the workers, a piece each (io.c)
struct _wl_split {
    wl_volume* vol;
    PIRP irp;
    uint8_t* src;               // the caller's buffer, mapped once
    volatile LONG left;         // bytes not written yet: the lower write that ends it completes the IRP
    volatile LONG status;       // the first failure
};

typedef struct _wl_piece {
    LIST_ENTRY link;            // in wl_volume.pieces
    wl_split* split;
    ULONG pos, end;             // bytes of the IRP
} wl_piece;

struct _wl_worker {
    wl_volume* vol;
    PKTHREAD thread;
    wl_slot slot[WL_SLOTS];
};

// Root-enumerated PnP Bus FDO (ROOT\WINLUKS), also serving control IOCTLs (\Device\WinLuks).
struct _wl_bus_fdo {
    ULONG type;                 // WL_TYPE_BUS_FDO
    PDEVICE_OBJECT self;
    PDEVICE_OBJECT pdo;         // root enumerator's PDO
    PDEVICE_OBJECT lower_dev;   // IoAttachDeviceToDeviceStack(self, pdo)
    IO_REMOVE_LOCK remove_lock;
    volatile LONG pnp_state;    // WL_PNP_*
    LONG prev_pnp_state;
    SYSTEM_POWER_STATE sys_power;
    DEVICE_POWER_STATE dev_power;
    bool symlink_created;
    bool shutdown_registered;
};

// Child PnP Volume PDO (\Device\WinLuksVolume<N>), exposing GUID_DEVINTERFACE_VOLUME.
struct _wl_volume {
    ULONG type;                 // WL_TYPE_VOLUME_PDO
    wl_bus_fdo* bus;
    LIST_ENTRY list_entry;      // in wl.volumes (active) or wl.dying_volumes (awaiting REMOVE_DEVICE)
    PDEVICE_OBJECT devobj;      // self (child PDO)
    ULONG number;
    volatile LONG state;        // WINLUKS_STATE_*
    volatile LONG pnp_state;    // WL_PNP_*
    LONG prev_pnp_state;
    volatile LONG pnp_enumerated;    // 1 once BusRelations returned this PDO to PnP
    volatile LONG reported_missing;  // 1 once omitted from BusRelations (PnP will remove it)
    volatile LONG pnp_removed;       // 1 once REMOVE_DEVICE deleted/retired this PDO
    volatile LONG in_pnp_query_remove; // 1 while pnp_callback is running FSCTL_LOCK_VOLUME on PnpDeviceEventThread
    KEVENT start_event;         // signaled when START_DEVICE completes (or on removal)
    KEVENT surprise_event;      // signaled when GUID_DEVINTERFACE_VOLUME is disabled
    KEVENT remove_event;        // signaled when REMOVE_DEVICE finishes and deletes PDO
    UNICODE_STRING iface_name;  // GUID_DEVINTERFACE_VOLUME symbolic link
    bool iface_registered;
    volatile LONG iface_enabled;
    SYSTEM_POWER_STATE sys_power;
    DEVICE_POWER_STATE dev_power;
    WCHAR instance_id[16];      // decimal number, unique per PDO

    LONG dead_refusals;         // diagnostics: requests refused after teardown
    LONG trims;                 // TRIM requests passed down
    LONG direct_opens;          // diagnostics: handles opened on the volume device itself
    volatile LONG data_opens;   // raw-volume opens with read/write access (veto close & safe removal)
    PVOID work;                 // preallocated work item for teardown from a PnP callback
    EX_RUNDOWN_REF rundown;     // held by every data/ioctl IRP in flight
    volatile LONG teardown_started;
    volatile LONG resources_freed;

    // underlying device
    UNICODE_STRING lower_path;
    PFILE_OBJECT lower_fo;      // direct device open (no file system); referenced
    PDEVICE_OBJECT lower_dev;   // top of the lower stack (IoGetRelatedDeviceObject)
    PDEVICE_OBJECT lower_base;  // lower_fo->DeviceObject, for duplicate detection
    HANDLE lock_handle;         // exclusive share-0 handle on underlying device, or NULL
    PVOID pnp_notify;
    uint64_t lower_length;
    ULONG lower_sector_size;
    ULONG lower_phys_sector_size;
    bool lower_trim;
    bool lower_no_seek_penalty_known, lower_no_seek_penalty;

    // geometry
    uint64_t payload_offset;    // bytes
    uint64_t length;            // bytes exposed
    uint64_t iv_tweak;          // 512-byte units
    ULONG sector_size;          // logical sector size we expose
    ULONG phys_sector_size;
    ULONG enc_sector_size;

    // LUKS
    uint8_t uuid[16];
    uint32_t luks_version;
    uint32_t cipher, mode, key_bits;
    bool iv32;
    luks_crypto_ctx* crypto;    // non-paged
    bool hw_aes;

    // flags
    bool readonly;
    bool discards;
    bool removable;
    bool detached_header;

    WCHAR devname_buf[WINLUKS_MAX_DEVNAME];
    UNICODE_STRING devname;
    uint8_t unique_id[24];      // "WINLUKS:" + uuid

    // workers
    KSPIN_LOCK queue_lock;
    LIST_ENTRY queue;
    LIST_ENTRY quick;           // quick work (WORK_FAST_WRITE, WORK_FORWARD_READ): taken first
    LIST_ENTRY pieces;          // pieces of split writes (wl_piece): taken next
    KSEMAPHORE queue_sem;
    volatile LONG quit;
    ULONG num_workers;
    wl_worker workers[WL_MAX_WORKERS];

    // inline async write fast-path slots (<= WL_FAST_WRITE_CHUNK)
    KSPIN_LOCK fast_lock;
    volatile LONG inflight;     // reads and fast writes sent down and not back yet
    LIST_ENTRY fast_free;
    ULONG num_fast_slots;
    wl_fast_slot fast_slots[WL_FAST_SLOTS];

    // statistics
    volatile LONG64 reads, writes, flushes, errors, bytes_read, bytes_written;
};

typedef struct {
    PDRIVER_OBJECT drvobj;
    wl_bus_fdo* bus;            // singleton root bus FDO, protected by lock
    ERESOURCE lock;             // protects volumes, dying_volumes, num_volumes, bus
    LIST_ENTRY volumes;         // active/closing volumes
    LIST_ENTRY dying_volumes;   // volumes removed from BusRelations awaiting REMOVE_DEVICE
    ULONG num_volumes;
    volatile LONG next_number;  // monotonically increasing within this driver load
    bool hw_aes;
    LONG selftest;              // WL_SELFTEST_*; written under selftest_lock
    FAST_MUTEX selftest_lock;
    volatile LONG shutting_down;
    volatile LONG leaving_s0;    // blocks new opens during S4/hybrid-shutdown transition
    volatile LONG power_closes;  // volumes closed before a power transition since load
    UNICODE_STRING link_name;
} wl_globals;

// crypto self-test outcome: until it has run (it needs memory), opens retry it; a failure is final
#define WL_SELFTEST_NOT_RUN     0
#define WL_SELFTEST_PASSED      1
#define WL_SELFTEST_FAILED      2

extern wl_globals wl;

// main.c
NTSTATUS wl_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR information);
NTSTATUS wl_ensure_selftest(void);
NTSTATUS wl_bus_control_dispatch(wl_bus_fdo* bus, PIRP Irp);
void wl_lock_list_exclusive(void);
void wl_lock_list_shared(void);
void wl_unlock_list(void);

// pnp.c
DRIVER_ADD_DEVICE wl_add_device;
NTSTATUS wl_bus_pnp(wl_bus_fdo* bus, PIRP Irp);
NTSTATUS wl_bus_power(wl_bus_fdo* bus, PIRP Irp);
NTSTATUS wl_bus_wmi(wl_bus_fdo* bus, PIRP Irp);
NTSTATUS wl_pdo_pnp(wl_volume* vol, PIRP Irp);
NTSTATUS wl_pdo_power(wl_volume* vol, PIRP Irp);
NTSTATUS wl_pdo_wmi(wl_volume* vol, PIRP Irp);
void wl_pdo_disable_interface(wl_volume* vol);

// power.c
NTSTATUS wl_power_init(void);
void wl_power_uninit(void);
bool wl_hibernation_possible(void);
bool wl_fast_startup_on(void);
void wl_power_close_volumes(const char* reason);

// volume.c
NTSTATUS wl_ioctl_open(wl_bus_fdo* bus, PIRP Irp);
ULONG wl_count_volumes(void);
bool wl_has_any_volumes(void);
NTSTATUS wl_ioctl_close(PIRP Irp);
NTSTATUS wl_ioctl_list(PIRP Irp);
NTSTATUS wl_teardown(wl_volume* vol, bool force, bool device_gone, bool in_pnp_callback);
void wl_free_volume_resources(wl_volume* vol);
void wl_close_all(bool force);
void wl_flush_all_lower(void);
NTSTATUS wl_lower_ioctl(wl_volume* vol, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen, ULONG_PTR* ret_len);
NTSTATUS wl_lower_sync_io(wl_volume* vol, UCHAR major, uint64_t offset, ULONG length, PMDL mdl, PIRP irp, UCHAR sl_flags);
NTSTATUS wl_set_device_sd(PDEVICE_OBJECT devobj, bool admins_only);

// io.c
NTSTATUS wl_start_workers(wl_volume* vol);
void wl_stop_workers(wl_volume* vol);
NTSTATUS wl_volume_dispatch(wl_volume* vol, PIRP Irp);
void wl_crypt(wl_volume* vol, bool encrypt, uint64_t payload_pos, const uint8_t* in, uint8_t* out, ULONG len);
void wl_crypt_iv(wl_volume* vol, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out, ULONG len, bool hw);
