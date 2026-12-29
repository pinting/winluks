/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Lists disks and partitions, looks for LUKS headers on them, and converts device names. */

#include "winapi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------------
 * Devices
 * ------------------------------------------------------------------------ */

static int hexval(WCHAR c) {
    if (c >= L'0' && c <= L'9')
        return c - L'0';
    if (c >= L'a' && c <= L'f')
        return c - L'a' + 10;
    if (c >= L'A' && c <= L'F')
        return c - L'A' + 10;
    return -1;
}

static bool parse_uuid_ascii(const uint8_t* s, uint8_t* uuid) {
    unsigned int i, j = 0;

    for (i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return false;
            continue;
        }

        if (hexval(s[i]) < 0)
            return false;

        if (j % 2 == 0)
            uuid[j / 2] = (uint8_t)(hexval(s[i]) << 4);
        else
            uuid[j / 2] |= (uint8_t)hexval(s[i]);
        j++;
    }

    return true;
}

static bool parse_uuid_w(const WCHAR* s, uint8_t* uuid) {
    uint8_t a[37];
    unsigned int i;

    if (wcslen(s) != 36)
        return false;

    for (i = 0; i < 36; i++) {
        if (s[i] > 0x7f)
            return false;
        a[i] = (uint8_t)s[i];
    }

    return parse_uuid_ascii(a, uuid);
}

static void probe_luks(wl_device* d) {
    wl_reader r;
    uint8_t hdr[592];
    static const uint8_t magic1[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };

    if (wl_reader_open_device(d->nt_path, &r) != ERROR_SUCCESS)
        return;

    if (!d->length)
        d->length = r.size;

    if (r.size >= 4096 && wl_reader_read(&r, 0, hdr, sizeof(hdr)) == 0) {
        d->accessible = true;

        if (!memcmp(hdr, magic1, 6)) {
            int ver = hdr[6] << 8 | hdr[7];

            if ((ver == 1 || ver == 2) && parse_uuid_ascii(hdr + 168, d->uuid)) {
                d->is_luks = true;
                d->luks_version = ver;

                if (ver == 2) {
                    memcpy(d->label, hdr + 24, 48);
                    d->label[48] = 0;
                }
            }
        }
    }

    wl_reader_close(&r);
}

static DWORD add_device(wl_device** devs, size_t* n, size_t* cap, const wl_device* d) {
    if (*n == *cap) {
        size_t more = *cap ? *cap * 2 : 16;
        wl_device* t = realloc(*devs, more * sizeof(wl_device));

        if (!t)
            return ERROR_OUTOFMEMORY;
        *devs = t;
        *cap = more;
    }

    (*devs)[(*n)++] = *d;

    return ERROR_SUCCESS;
}

DWORD wl_enum_devices(wl_device** devs, size_t* n) {
    size_t cap = 0;
    DWORD disk;

    *devs = NULL;
    *n = 0;

    for (disk = 0; disk < 64; disk++) {
        WCHAR path[64];
        HANDLE h;
        DWORD ret, size = 64 * 1024, i;
        DRIVE_LAYOUT_INFORMATION_EX* layout;
        wl_device d;
        unsigned int parts = 0;

        _snwprintf(path, 64, L"\\\\.\\PhysicalDrive%lu", disk);

        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE)
            continue;

        layout = malloc(size);
        if (layout && DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, NULL, 0, layout, size, &ret, NULL)) {
            for (i = 0; i < layout->PartitionCount; i++) {
                PARTITION_INFORMATION_EX* p = &layout->PartitionEntry[i];

                if (p->PartitionNumber == 0 || p->PartitionLength.QuadPart == 0)
                    continue;

                if (layout->PartitionStyle == PARTITION_STYLE_MBR &&
                    (p->Mbr.PartitionType == PARTITION_EXTENDED || p->Mbr.PartitionType == PARTITION_XINT13_EXTENDED))
                    continue;

                memset(&d, 0, sizeof(d));
                d.disk = disk;
                d.partition = p->PartitionNumber;
                d.length = (uint64_t)p->PartitionLength.QuadPart;
                d.gpt = layout->PartitionStyle == PARTITION_STYLE_GPT;
                if (d.gpt) {
                    d.gpt_type = p->Gpt.PartitionType;
                    d.gpt_id = p->Gpt.PartitionId;
                }
                else
                    d.mbr_type = p->Mbr.PartitionType;
                _snwprintf(d.nt_path, 96, L"\\Device\\Harddisk%lu\\Partition%lu", disk, p->PartitionNumber);
                _snwprintf(d.name, 24, L"disk%lup%lu", disk, p->PartitionNumber);

                probe_luks(&d);
                add_device(devs, n, &cap, &d);
                parts++;
            }
        }

        free(layout);
        CloseHandle(h);

        // Also check the whole disk, as it could be a container without a partition table.
        memset(&d, 0, sizeof(d));
        d.disk = disk;
        d.partition = 0;
        _snwprintf(d.nt_path, 96, L"\\Device\\Harddisk%lu\\Partition0", disk);
        _snwprintf(d.name, 24, L"disk%lu", disk);
        probe_luks(&d);

        if (d.is_luks || parts == 0)
            add_device(devs, n, &cap, &d);
    }

    return ERROR_SUCCESS;
}

DWORD wl_resolve_device(const WCHAR* arg, WCHAR* nt_path, size_t chars, wl_device* info) {
    DWORD disk, part;
    WCHAR tail[8];
    wl_device* devs;
    size_t n, i;

    if (info)
        memset(info, 0, sizeof(*info));

    if (!_wcsnicmp(arg, L"UUID=", 5)) {
        uint8_t uuid[16];
        bool found = false;

        if (!parse_uuid_w(arg + 5, uuid))
            return ERROR_INVALID_PARAMETER;

        wl_enum_devices(&devs, &n);

        for (i = 0; i < n; i++) {
            if (devs[i].is_luks && !memcmp(devs[i].uuid, uuid, 16)) {
                if (found) {
                    free(devs);
                    return ERROR_DUP_NAME;   // two containers have the same UUID, so one of them might be a clone
                }

                wcsncpy(nt_path, devs[i].nt_path, chars);
                nt_path[chars - 1] = 0;
                if (info)
                    *info = devs[i];
                found = true;
            }
        }

        free(devs);

        return found ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
    }

    if (!_wcsnicmp(arg, L"PARTUUID=", 9)) {
        const WCHAR* g = arg + 9;
        bool found = false;

        if (*g == L'{')
            g++;
        if (wcslen(g) < 36 || (g[36] && !(g[36] == L'}' && !g[37])))
            return ERROR_INVALID_PARAMETER;

        wl_enum_devices(&devs, &n);

        for (i = 0; i < n; i++) {
            WCHAR s[40];

            if (!devs[i].gpt || StringFromGUID2(&devs[i].gpt_id, s, 40) != 39)
                continue;
            if (!_wcsnicmp(s + 1, g, 36)) {   // StringFromGUID2 puts braces around it
                wcsncpy(nt_path, devs[i].nt_path, chars);
                nt_path[chars - 1] = 0;
                if (info)
                    *info = devs[i];
                found = true;
                break;
            }
        }

        free(devs);

        return found ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
    }

    if (arg[0] == L'\\' && arg[1] != L'\\') {
        wcsncpy(nt_path, arg, chars);
        nt_path[chars - 1] = 0;
        return ERROR_SUCCESS;
    }

    if (swscanf(arg, L"\\\\.\\PhysicalDrive%lu%7ls", &disk, tail) == 1 || swscanf(arg, L"\\\\.\\PHYSICALDRIVE%lu%7ls", &disk, tail) == 1) {
        _snwprintf(nt_path, chars, L"\\Device\\Harddisk%lu\\Partition0", disk);
        return ERROR_SUCCESS;
    }

    if (swscanf(arg, L"disk%lup%lu%7ls", &disk, &part, tail) == 2) {
        _snwprintf(nt_path, chars, L"\\Device\\Harddisk%lu\\Partition%lu", disk, part);
        return ERROR_SUCCESS;
    }

    if (swscanf(arg, L"disk%lu%7ls", &disk, tail) == 1) {
        _snwprintf(nt_path, chars, L"\\Device\\Harddisk%lu\\Partition0", disk);
        return ERROR_SUCCESS;
    }

    return ERROR_INVALID_PARAMETER;
}

