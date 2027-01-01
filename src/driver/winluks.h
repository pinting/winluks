/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Internal declarations of winluks.sys. */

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
#define WINLUKS_VERSION_MINOR   1
#define WINLUKS_VERSION_PATCH   0

#define WL_TAG                  0x6b756c57  // "Wluk"

#define WL_TYPE_CONTROL         0x4c43574c  // "LWCL"
#define WL_TYPE_VOLUME          0x4f56574c  // "LWVO"

#define WL_MAX_WORKERS          8
#define WL_SLOTS                2           // number of writes that each worker can have in progress
#define WL_CHUNK                (512 * 1024)
#define WL_SPLIT_MIN            (128 * 1024) // size of the pieces when large requests are split between the workers
#define WL_SPLIT_ALIGN          (64 * 1024)  // alignment of the pieces, a multiple of any sector size
#define WL_INLINE_READ_MAX      (64 * 1024)
/* Minimum amount of stack that has to be left for encrypting on a stack that isn't ours
 * (decrypting reads in place and fast writes). This is for the cipher, and for overwriting what
 * it leaves behind (LUKS_BURN_STACK_BYTES). */
#define WL_BORROWED_STACK_MIN   (10 * 1024)
#define WL_FAST_WRITE_CHUNK     (64 * 1024)
#define WL_FAST_SLOTS           32
#define WL_LOG_SIZE             (64 * 1024)

#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute     0x40000000
#endif

#define UNUSED(x) (void)(x)

// MinGW's ntddk.h defines this with an integer suffix that only MSVC supports
#define WL_XSTATE_MASK_LEGACY   3ULL
// The state that has to be saved for AES-NI. This includes the AVX state if we use VAES for XTS.
#define WL_XSTATE_MASK_CRYPT    (luks_crypto_have_wide() ? (WL_XSTATE_MASK_LEGACY | 4ULL) : WL_XSTATE_MASK_LEGACY)

// This is what current versions of Windows send. MinGW's mountdev.h has the FILE_ANY_ACCESS
// versions.
#define WL_IOCTL_MOUNTDEV_LINK_CREATED_RW CTL_CODE(MOUNTDEVCONTROLTYPE, 4, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define WL_IOCTL_MOUNTDEV_LINK_DELETED_RW CTL_CODE(MOUNTDEVCONTROLTYPE, 5, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#ifndef DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT
#define DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT    0x40000000
#endif
#ifndef STATUS_TRIM_READ_ZERO_NOT_SUPPORTED
#define STATUS_TRIM_READ_ZERO_NOT_SUPPORTED ((NTSTATUS)0xC0000472L)
#endif

/* The kernel's object types. ntoskrnl exports variables such as IoFileObjectType which contain
 * these. MinGW-w64's DDK headers declare them both as dllimport and as POBJECT_TYPE*. This is
 * one level of indirection too many, so *IoFileObjectType returns the first field of the type
 * object, TypeList.Flink. This only points back to the type object while its list of objects is
 * empty. If Windows maintains these lists, as it does with Driver Verifier, the list isn't empty
 * and ObReferenceObjectByHandle gets an invalid type. So read the import slots, which contain
 * the addresses of the variables. */
extern POBJECT_TYPE* __imp_IoFileObjectType;
extern POBJECT_TYPE* __imp_IoDeviceObjectType;
extern POBJECT_TYPE* __imp_PsThreadType;
#define WL_FILE_TYPE   (*__imp_IoFileObjectType)
#define WL_DEVICE_TYPE (*__imp_IoDeviceObjectType)
#define WL_THREAD_TYPE (*__imp_PsThreadType)

#ifndef IOCTL_VOLUME_IS_DYNAMIC
#define IOCTL_VOLUME_IS_DYNAMIC     CTL_CODE(IOCTL_VOLUME_BASE, 18, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef IOCTL_VOLUME_POST_ONLINE
#define IOCTL_VOLUME_POST_ONLINE    CTL_CODE(IOCTL_VOLUME_BASE, 25, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

void wl_log(const char* fmt, ...);
#define LOG(fmt, ...) wl_log("%s: " fmt, __func__, ##__VA_ARGS__)

typedef struct _wl_worker wl_worker;
typedef struct _wl_split wl_split;

typedef struct {
    uint8_t* buf;               // WL_CHUNK bytes, nonpaged
    PMDL full_mdl;              // describes buf
    PMDL part_mdl;              // partial MDL for one chunk
    PIRP irp;                   // IRP for the lower device, allocated in advance
    KEVENT done;
    IO_STATUS_BLOCK iosb;
    bool busy;
    uint64_t offset;            // offset on the lower device of the I/O in progress
    ULONG length;
    wl_split* split;            // if the I/O in progress is part of a split write, this is the write (io.c)
} wl_slot;

typedef struct _wl_volume wl_volume;

typedef struct _wl_fast_slot {
    LIST_ENTRY link;
    wl_volume* vol;
    PIRP orig_irp;
    uint8_t* buf;               // WL_FAST_WRITE_CHUNK bytes, nonpaged
    PMDL full_mdl;
    PMDL part_mdl;
    PIRP irp;
    uint64_t offset;
    ULONG length;
} wl_fast_slot;

// A large read or write that has been split between the workers, with one piece for each (io.c).
struct _wl_split {
    wl_volume* vol;
    PIRP irp;
    uint8_t* src;               // the caller's buffer, which is mapped only once
    volatile LONG left;         // number of bytes not yet done, after the last of which the IRP is completed
    volatile LONG status;       // the first error
};

typedef struct _wl_piece {
    LIST_ENTRY link;            // entry in wl_volume.pieces
    wl_split* split;
    ULONG pos, end;             // range in bytes within the IRP
} wl_piece;

struct _wl_worker {
    wl_volume* vol;
    PKTHREAD thread;
    wl_slot slot[WL_SLOTS];
};

struct _wl_volume {
    ULONG type;                 // WL_TYPE_VOLUME
    LIST_ENTRY list_entry;      // entry in wl_globals.volumes
    PDEVICE_OBJECT devobj;
    ULONG number;
    volatile LONG state;        // WINLUKS_STATE_*
    // number of requests refused after teardown, for diagnostics (only the first ones are logged)
    LONG dead_refusals;
    LONG trims;                 // number of TRIM requests sent to the lower device
    // don't return the lower PDO as our target device, set for a teardown caused by PnP
    volatile LONG no_target_relation;
    // number of handles to the volume device itself rather than to a filesystem, for diagnostics
    LONG direct_opens;
    // Number of these with read or write access, i.e. programs using the raw volume. They prevent a
    // safe removal and a close without --force.
    volatile LONG data_opens;
    PVOID work;                 // work item for teardown from a PnP callback, allocated in advance (volume.c)
    EX_RUNDOWN_REF rundown;     // held by every IRP in progress
    volatile LONG teardown_started;
    // the lower device has been removed, which can also happen while the volume is being closed
    volatile LONG device_gone;

    // the lower device
    UNICODE_STRING lower_path;
    PFILE_OBJECT lower_fo;      // direct open of the device without a filesystem, with a reference
    PDEVICE_OBJECT lower_dev;   // top of the lower device stack (IoGetRelatedDeviceObject)
    PDEVICE_OBJECT lower_base;  // lower_fo->DeviceObject, for finding duplicates
    HANDLE lock_handle;         // handle to the locked RAW volume for exclusive access, or NULL
    PVOID pnp_notify;
    uint64_t lower_length;
    ULONG lower_sector_size;
    ULONG lower_phys_sector_size;
    bool lower_trim;
    bool lower_no_seek_penalty_known, lower_no_seek_penalty;

    // geometry
    uint64_t payload_offset;    // in bytes
    uint64_t length;            // size of the volume in bytes
    uint64_t iv_tweak;          // in units of 512 bytes
    ULONG sector_size;          // logical sector size of the volume
    ULONG phys_sector_size;
    ULONG enc_sector_size;

    // LUKS
    uint8_t uuid[16];
    uint32_t luks_version;
    uint32_t cipher, mode, key_bits;
    bool iv32;
    luks_crypto_ctx* crypto;    // nonpaged
    bool hw_aes;

    // flags
    bool readonly;
    bool discards;
    bool removable;
    bool unpluggable;               // removable, or connected by a bus which allows devices to be plugged in and out
    bool detached_header;
    uint64_t header_offset;     // offset of the LUKS header that it was opened with, which can be the second one

    WCHAR devname_buf[WINLUKS_MAX_DEVNAME];
    UNICODE_STRING devname;
    uint8_t unique_id[24];      // "WINLUKS:" followed by the UUID

    // workers
    KSPIN_LOCK queue_lock;
    LIST_ENTRY queue;
    LIST_ENTRY quick;           // quick work (WORK_FAST_WRITE and WORK_FORWARD_READ), which is done first
    LIST_ENTRY pieces;          // pieces of split reads and writes (wl_piece), which are done next
    LIST_ENTRY held;            // requests waiting for the medium to be verified (io.c)
    bool verify_wanted;         // a worker has to verify the medium
    bool verifying;             // a worker is verifying it now
    PDEVICE_OBJECT verify_dev;  // the device that asked for this, for a request sent by a worker
    ULONG verify_burst;         // number of verifications in a row (volume.c)
    ULONG64 verify_time;        // time when the last one started
    KSEMAPHORE queue_sem;
    volatile LONG quit;
    // number of items dequeued so far (queue_lock), so that the normal queue gets a turn
    // occasionally
    ULONG turn;
    ULONG num_workers;
    wl_worker workers[WL_MAX_WORKERS];

    // slots for asynchronous fast writes of up to WL_FAST_WRITE_CHUNK
    KSPIN_LOCK fast_lock;
    volatile LONG inflight;     // number of reads and fast writes that the lower device hasn't completed yet
    LIST_ENTRY fast_free;
    ULONG num_fast_slots;
    wl_fast_slot fast_slots[WL_FAST_SLOTS];

    // statistics
    volatile LONG64 reads, writes, flushes, errors, bytes_read, bytes_written;
};

typedef struct {
    ULONG type;                 // WL_TYPE_CONTROL
} wl_control_ext;

typedef struct {
    PDRIVER_OBJECT drvobj;
    PDEVICE_OBJECT ctldev;
    ERESOURCE lock;             // protects volumes / num_volumes
    LIST_ENTRY volumes;
    ULONG num_volumes;
    volatile LONG next_number;  // last volume number used since the system was started, see boot_state in main.c
    HANDLE state_key;           // volatile registry key which keeps next_number when the driver is loaded again
    EX_RUNDOWN_REF ctl_rundown; // held by control IOCTLs in progress
    EX_RUNDOWN_REF work_rundown; // held by PnP callbacks and async work items in progress
    bool hw_aes;
    LONG selftest;              // WL_SELFTEST_*, only changed with selftest_lock held
    FAST_MUTEX selftest_lock;
    volatile LONG shutting_down;
    volatile LONG leaving_s0;    // set between PO_CB_SYSTEM_STATE_LOCK being FALSE and TRUE (power.c)
    volatile LONG power_closes;  // number of volumes closed because of a power transition since the driver was loaded
    UNICODE_STRING link_name;
    PDRIVER_UNLOAD unload;
} wl_globals;

// Result of the self-test. If there wasn't enough memory to run it, the next open tries again. A
// failure is final.
#define WL_SELFTEST_NOT_RUN     0
#define WL_SELFTEST_PASSED      1
#define WL_SELFTEST_FAILED      2

extern wl_globals wl;

// main.c
NTSTATUS wl_complete(PIRP Irp, NTSTATUS Status, ULONG_PTR information);
void wl_update_unload(void);
NTSTATUS wl_ensure_selftest(void);

// power.c
NTSTATUS wl_power_init(void);
void wl_power_uninit(void);
bool wl_hibernation_possible(void);
bool wl_read_dword(const WCHAR* key, const WCHAR* value, ULONG* out);

// volume.c
NTSTATUS wl_ioctl_open(PIRP Irp);
ULONG wl_count_volumes(void);
NTSTATUS wl_ioctl_close(PIRP Irp);
NTSTATUS wl_ioctl_list(PIRP Irp);
NTSTATUS wl_teardown(wl_volume* vol, bool force, bool device_gone, bool in_pnp_callback);
void wl_medium_lost(wl_volume* vol);
bool wl_same_medium(wl_volume* vol);
void wl_close_all(bool force);
void wl_flush_all_lower(void);
NTSTATUS wl_lower_ioctl(wl_volume* vol, ULONG code, void* in, ULONG inlen, void* out, ULONG outlen, ULONG_PTR* ret_len);
NTSTATUS wl_set_device_sd(PDEVICE_OBJECT devobj, bool admins_only);

// io.c
NTSTATUS wl_start_workers(wl_volume* vol);
void wl_stop_workers(wl_volume* vol);
NTSTATUS wl_volume_dispatch(wl_volume* vol, PIRP Irp);
void wl_crypt(wl_volume* vol, bool encrypt, uint64_t payload_pos, const uint8_t* in, uint8_t* out, ULONG len);
void wl_crypt_iv(wl_volume* vol, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out, ULONG len, bool hw);

// Only use this for a few microseconds, and for code and data that can't be paged out. Returns the
// value to pass to wl_allow_interrupts.
static __inline bool wl_stop_interrupts(void) {
    uint64_t flags;

    // Put the flags in a register, as GCC's __readeflags pops them to the stack and then reads from
    // an address that's off by 8 bytes.
    __asm__ __volatile__("pushfq\n\tpopq %0\n\tcli" : "=r"(flags) :: "memory");

    return (flags & 0x200) != 0;
}

static __inline void wl_allow_interrupts(bool on) {
    if (on)
        __asm__ __volatile__("sti" ::: "memory");
}
