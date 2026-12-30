/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Windows-specific functions for winluks.exe. These return Win32 error codes. */

#pragma once

#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdbool.h>
#include "winluks_ioctl.h"

// ---- driver ----

DWORD wl_enable_privilege(const WCHAR* name);
// Opens \\.\WinLuks. If the service is installed but not running, this starts it.
DWORD wl_open_control(HANDLE* h);
DWORD wl_driver_version(HANDLE ctl, winluks_version_reply* r);
bool wl_hibernation_on(void);
bool wl_removable_refused(HANDLE h);
// *out has to be freed by the caller
DWORD wl_driver_list(HANDLE ctl, winluks_list_reply** out);
DWORD wl_driver_open(HANDLE ctl, winluks_open_request* req, winluks_open_reply* reply);
DWORD wl_driver_close(HANDLE ctl, uint32_t number, const uint8_t* uuid, uint32_t flags);
// *text has to be freed by the caller
DWORD wl_driver_log(HANDLE ctl, char** text, DWORD* len);

// ---- service ----

DWORD wl_service_install(const WCHAR* sys_path, bool allow_removable);
DWORD wl_service_uninstall(void);
DWORD wl_service_start(void);
bool wl_service_installed(void);
DWORD wl_service_state(void);       // SERVICE_RUNNING etc., or 0 if it isn't installed

// ---- devices ----

typedef struct {
    WCHAR nt_path[96];          // \Device\HarddiskN\PartitionM, with M being 0 for the whole disk
    WCHAR name[24];             // diskNpM or diskN
    DWORD disk, partition;
    uint64_t length;
    bool gpt;
    GUID gpt_type;
    GUID gpt_id;                // GUID of the partition itself (PARTUUID=)
    BYTE mbr_type;
    bool accessible;            // whether we were able to read the header
    bool is_luks;
    int luks_version;
    uint8_t uuid[16];
    char label[49];
} wl_device;

// Lists all disks and partitions, whether they contain LUKS or not. *devs has to be freed by the
// caller.
DWORD wl_enum_devices(wl_device** devs, size_t* n);
// Converts "diskNpM", "diskN", "\\.\PhysicalDriveN", "\Device\..." or "UUID=..." to an NT path.
DWORD wl_resolve_device(const WCHAR* arg, WCHAR* nt_path, size_t chars, wl_device* info);

// Reads whole sectors from a device (NT path) or file. Can be used as a luks_read_fn.
typedef struct {
    HANDLE h;
    uint64_t size;
    DWORD sector;
    DWORD last_error;
} wl_reader;

DWORD wl_reader_open_device(const WCHAR* nt_path, wl_reader* r);
DWORD wl_reader_open_file(const WCHAR* path, wl_reader* r);
int wl_reader_read(void* ctx, uint64_t offset, void* buf, size_t len);
void wl_reader_close(wl_reader* r);

// ---- mount manager ----

// Returns the symbolic links of a device, such as \DosDevices\L: and \??\Volume{...}. *links and
// all of the strings in it have to be freed by the caller.
DWORD wl_mm_query_links(const WCHAR* devname, WCHAR*** links, size_t* n);
void wl_mm_free_links(WCHAR** links, size_t n);
DWORD wl_mm_create_point(const WCHAR* link, const WCHAR* devname);
DWORD wl_mm_delete_point(const WCHAR* link);
// Returns the drive letter that c stands for (L'A' to L'Z'), or 0. To iswalpha, letters such as e with
// an accent are fine as well.
WCHAR wl_drive_letter(WCHAR c);
// Returns the drive letter of a device (L'A' to L'Z'), or 0. If volname isn't NULL it's set to
// \\?\Volume{...}\.
WCHAR wl_device_letter(const WCHAR* devname, WCHAR* volname, size_t chars);
WCHAR wl_first_free_letter(void);
void wl_notify_shell(WCHAR letter, bool arrival);
void wl_notify_remove_pending(WCHAR letter);
