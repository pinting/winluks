/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Drive letters and the mount manager, notifications for the shell, and checking for
 * hibernation. */

#include "winapi.h"
#include <dbt.h>
#include <powerbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// ---- mount manager definitions (from mountmgr.h, which is DDK-only in MinGW) ----

#define MOUNTMGRCONTROLTYPE                 0x0000006D
#define IOCTL_MOUNTMGR_CREATE_POINT         CTL_CODE(MOUNTMGRCONTROLTYPE, 0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_MOUNTMGR_DELETE_POINTS        CTL_CODE(MOUNTMGRCONTROLTYPE, 1, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_MOUNTMGR_QUERY_POINTS         CTL_CODE(MOUNTMGRCONTROLTYPE, 2, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct {
    ULONG SymbolicLinkNameOffset;
    USHORT SymbolicLinkNameLength;
    USHORT Reserved1;
    ULONG UniqueIdOffset;
    USHORT UniqueIdLength;
    USHORT Reserved2;
    ULONG DeviceNameOffset;
    USHORT DeviceNameLength;
    USHORT Reserved3;
} MM_MOUNT_POINT;

typedef struct {
    ULONG Size;
    ULONG NumberOfMountPoints;
    MM_MOUNT_POINT MountPoints[1];
} MM_MOUNT_POINTS;

typedef struct {
    USHORT SymbolicLinkNameOffset;
    USHORT SymbolicLinkNameLength;
    USHORT DeviceNameOffset;
    USHORT DeviceNameLength;
} MM_CREATE_POINT_INPUT;


/* ------------------------------------------------------------------------
 * Mount manager
 * ------------------------------------------------------------------------ */

static HANDLE open_mountmgr(void) {
    return CreateFileW(L"\\\\.\\MountPointManager", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
}

DWORD wl_mm_query_links(const WCHAR* devname, WCHAR*** links, size_t* n) {
    HANDLE mm;
    size_t dlen = wcslen(devname) * sizeof(WCHAR);
    DWORD inlen = (DWORD)(sizeof(MM_MOUNT_POINT) + dlen), outlen = 8192, ret;
    MM_MOUNT_POINT* in;
    MM_MOUNT_POINTS* out = NULL;
    DWORD err = ERROR_SUCCESS, i;

    *links = NULL;
    *n = 0;

    mm = open_mountmgr();
    if (mm == INVALID_HANDLE_VALUE)
        return GetLastError();

    in = calloc(1, inlen);
    if (!in) {
        CloseHandle(mm);
        return ERROR_OUTOFMEMORY;
    }

    in->DeviceNameOffset = sizeof(MM_MOUNT_POINT);
    in->DeviceNameLength = (USHORT)dlen;
    memcpy((uint8_t*)in + sizeof(MM_MOUNT_POINT), devname, dlen);

    while (true) {
        out = malloc(outlen);
        if (!out) {
            err = ERROR_OUTOFMEMORY;
            break;
        }

        if (DeviceIoControl(mm, IOCTL_MOUNTMGR_QUERY_POINTS, in, inlen, out, outlen, &ret, NULL))
            break;

        err = GetLastError();
        if (err == ERROR_MORE_DATA && out->Size > outlen) {
            outlen = out->Size + 256;
            free(out);
            out = NULL;
            err = ERROR_SUCCESS;
            continue;
        }

        free(out);
        out = NULL;
        break;
    }

    if (out) {
        *links = calloc(out->NumberOfMountPoints + 1, sizeof(WCHAR*));

        for (i = 0; *links && i < out->NumberOfMountPoints; i++) {
            MM_MOUNT_POINT* mp = &out->MountPoints[i];
            WCHAR* s;

            if (!mp->SymbolicLinkNameLength)
                continue;

            s = calloc(mp->SymbolicLinkNameLength / sizeof(WCHAR) + 1, sizeof(WCHAR));
            if (!s)
                break;

            memcpy(s, (uint8_t*)out + mp->SymbolicLinkNameOffset, mp->SymbolicLinkNameLength);
            (*links)[(*n)++] = s;
        }

        free(out);
    }

    free(in);
    CloseHandle(mm);

    return err;
}

void wl_mm_free_links(WCHAR** links, size_t n) {
    size_t i;

    for (i = 0; i < n; i++)
        free(links[i]);
    free(links);
}

DWORD wl_mm_create_point(const WCHAR* link, const WCHAR* devname) {
    HANDLE mm;
    size_t llen = wcslen(link) * sizeof(WCHAR), dlen = wcslen(devname) * sizeof(WCHAR);
    DWORD inlen = (DWORD)(sizeof(MM_CREATE_POINT_INPUT) + llen + dlen), ret, err = ERROR_SUCCESS;
    MM_CREATE_POINT_INPUT* in;

    mm = open_mountmgr();
    if (mm == INVALID_HANDLE_VALUE)
        return GetLastError();

    in = calloc(1, inlen);
    if (!in) {
        CloseHandle(mm);
        return ERROR_OUTOFMEMORY;
    }

    in->SymbolicLinkNameOffset = sizeof(MM_CREATE_POINT_INPUT);
    in->SymbolicLinkNameLength = (USHORT)llen;
    in->DeviceNameOffset = (USHORT)(sizeof(MM_CREATE_POINT_INPUT) + llen);
    in->DeviceNameLength = (USHORT)dlen;
    memcpy((uint8_t*)in + in->SymbolicLinkNameOffset, link, llen);
    memcpy((uint8_t*)in + in->DeviceNameOffset, devname, dlen);

    if (!DeviceIoControl(mm, IOCTL_MOUNTMGR_CREATE_POINT, in, inlen, NULL, 0, &ret, NULL))
        err = GetLastError();

    free(in);
    CloseHandle(mm);

    return err;
}

DWORD wl_mm_delete_point(const WCHAR* link) {
    HANDLE mm;
    size_t llen = wcslen(link) * sizeof(WCHAR);
    DWORD inlen = (DWORD)(sizeof(MM_MOUNT_POINT) + llen), outlen = 8192, ret, err = ERROR_SUCCESS;
    MM_MOUNT_POINT* in;
    void* out;

    mm = open_mountmgr();
    if (mm == INVALID_HANDLE_VALUE)
        return GetLastError();

    in = calloc(1, inlen);
    out = malloc(outlen);
    if (!in || !out) {
        free(in);
        free(out);
        CloseHandle(mm);
        return ERROR_OUTOFMEMORY;
    }

    in->SymbolicLinkNameOffset = sizeof(MM_MOUNT_POINT);
    in->SymbolicLinkNameLength = (USHORT)llen;
    memcpy((uint8_t*)in + sizeof(MM_MOUNT_POINT), link, llen);

    if (!DeviceIoControl(mm, IOCTL_MOUNTMGR_DELETE_POINTS, in, inlen, out, outlen, &ret, NULL))
        err = GetLastError();

    free(in);
    free(out);
    CloseHandle(mm);

    return err;
}

WCHAR wl_drive_letter(WCHAR c) {
    if (c >= L'a' && c <= L'z')
        c -= L'a' - L'A';

    return c >= L'A' && c <= L'Z' ? c : 0;
}

static bool is_drive_link(const WCHAR* s, WCHAR* letter) {
    // \DosDevices\X:
    if (wcslen(s) == 14 && !_wcsnicmp(s, L"\\DosDevices\\", 12) && s[13] == L':' && wl_drive_letter(s[12])) {
        *letter = wl_drive_letter(s[12]);
        return true;
    }

    return false;
}

WCHAR wl_device_letter(const WCHAR* devname, WCHAR* volname, size_t chars) {
    WCHAR** links;
    size_t n, i;
    WCHAR letter = 0;

    if (volname && chars)
        volname[0] = 0;

    if (wl_mm_query_links(devname, &links, &n) != ERROR_SUCCESS)
        return 0;

    for (i = 0; i < n; i++) {
        WCHAR l;

        if (!letter && is_drive_link(links[i], &l))
            letter = l;
        else if (volname && !_wcsnicmp(links[i], L"\\??\\Volume{", 11)) {
            // convert the NT path to a Win32 one, adding the trailing backslash needed for volume
            // GUID paths
            _snwprintf(volname, chars, L"\\\\?\\%ls\\", links[i] + 4);
            volname[chars - 1] = 0;
        }
    }

    wl_mm_free_links(links, n);

    return letter;
}

WCHAR wl_first_free_letter(void) {
    DWORD used = GetLogicalDrives();
    WCHAR l;

    for (l = L'D'; l <= L'Z'; l++) {
        WCHAR root[4] = { l, L':', 0, 0 }, target[64];

        if (used & (1u << (l - L'A')))
            continue;

        // also skip letters that have been defined but don't show up as drives yet
        if (QueryDosDeviceW(root, target, 64))
            continue;

        return l;
    }

    return 0;
}

void wl_notify_shell(WCHAR letter, bool arrival) {
    DEV_BROADCAST_VOLUME dbv;
    DWORD_PTR r;
    WCHAR root[4] = { letter, L':', L'\\', 0 };

    if (!letter)
        return;

    memset(&dbv, 0, sizeof(dbv));
    dbv.dbcv_size = sizeof(dbv);
    dbv.dbcv_devicetype = DBT_DEVTYP_VOLUME;
    dbv.dbcv_unitmask = 1u << (letter - L'A');

    SendMessageTimeoutW(HWND_BROADCAST, WM_DEVICECHANGE, arrival ? DBT_DEVICEARRIVAL : DBT_DEVICEREMOVECOMPLETE, (LPARAM)&dbv,
                        SMTO_ABORTIFHUNG, 500, &r);
    SHChangeNotify(arrival ? SHCNE_DRIVEADD : SHCNE_DRIVEREMOVED, SHCNF_PATHW, root, NULL);
}

void wl_notify_remove_pending(WCHAR letter) {
    DEV_BROADCAST_VOLUME dbv;
    DWORD_PTR r;

    if (!letter)
        return;

    memset(&dbv, 0, sizeof(dbv));
    dbv.dbcv_size = sizeof(dbv);
    dbv.dbcv_devicetype = DBT_DEVTYP_VOLUME;
    dbv.dbcv_unitmask = 1u << (letter - L'A');

    // tell Explorer and other programs to close their handles before the volume is dismounted
    SendMessageTimeoutW(HWND_BROADCAST, WM_DEVICECHANGE, DBT_DEVICEREMOVEPENDING, (LPARAM)&dbv, SMTO_ABORTIFHUNG, 1000, &r);
}

/* Whether Windows can hibernate, which is also needed for fast startup. In this case the driver
 * refuses to open volumes. Checking this here as well allows for a better error message. */
bool wl_hibernation_on(void) {
    SYSTEM_POWER_CAPABILITIES caps;

    if (CallNtPowerInformation(SystemPowerCapabilities, NULL, 0, &caps, sizeof(caps)) != 0)
        return true;

    return caps.SystemS4 && caps.HiberFilePresent;
}

/* Whether this disk or partition is on a USB or removable disk, and this installation doesn't
 * allow containers on those. The driver also checks this (volume.c), but this way we can tell
 * the user before asking for the passphrase. */
bool wl_removable_refused(HANDLE h) {
    STORAGE_PROPERTY_QUERY q;
    STORAGE_HOTPLUG_INFO hp;
    STORAGE_DEVICE_DESCRIPTOR dd;
    DWORD v = 0, len = sizeof(v), ret;

    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\" WINLUKS_SERVICE_NAME L"\\Parameters",
                     L"" WINLUKS_ALLOW_REMOVABLE, RRF_RT_REG_DWORD, NULL, &v, &len) == ERROR_SUCCESS && v != 0)
        return false;

    if (DeviceIoControl(h, IOCTL_STORAGE_GET_HOTPLUG_INFO, NULL, 0, &hp, sizeof(hp), &ret, NULL) && ret >= sizeof(hp) &&
        (hp.MediaRemovable || hp.DeviceHotplug))
        return true;

    memset(&q, 0, sizeof(q));
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    return DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &dd, sizeof(dd), &ret, NULL) &&
           ret >= FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, RawPropertiesLength) &&
           (dd.BusType == BusTypeUsb || dd.BusType == BusType1394);
}
