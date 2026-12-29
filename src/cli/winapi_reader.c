/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Reads LUKS headers and keyslots from devices, in whole sectors, and from files. */

#include "winapi.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------------
 * Readers
 * ------------------------------------------------------------------------ */

static void nt_to_win32(const WCHAR* nt_path, WCHAR* out, size_t chars) {
    // \Device\... can be accessed as \\?\GLOBALROOT\Device\...
    _snwprintf(out, chars, L"\\\\?\\GLOBALROOT%ls", nt_path);
    out[chars - 1] = 0;
}

DWORD wl_reader_open_device(const WCHAR* nt_path, wl_reader* r) {
    WCHAR path[MAX_PATH];
    GET_LENGTH_INFORMATION gli;
    DISK_GEOMETRY geom;
    STORAGE_PROPERTY_QUERY q;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR aad;
    DWORD ret;

    memset(r, 0, sizeof(*r));
    nt_to_win32(nt_path, path, MAX_PATH);

    r->h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);
    if (r->h == INVALID_HANDLE_VALUE)
        return GetLastError();

    if (!DeviceIoControl(r->h, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &gli, sizeof(gli), &ret, NULL)) {
        DWORD err = GetLastError();
        CloseHandle(r->h);
        return err;
    }

    r->size = (uint64_t)gli.Length.QuadPart;
    r->sector = 512;

    memset(&q, 0, sizeof(q));
    q.PropertyId = StorageAccessAlignmentProperty;
    q.QueryType = PropertyStandardQuery;

    if (DeviceIoControl(r->h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &aad, sizeof(aad), &ret, NULL) &&
        ret >= offsetof(STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, BytesOffsetForSectorAlignment) && aad.BytesPerLogicalSector >= 512)
        r->sector = aad.BytesPerLogicalSector;
    else if (DeviceIoControl(r->h, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &geom, sizeof(geom), &ret, NULL) && geom.BytesPerSector >= 512)
        r->sector = geom.BytesPerSector;

    return ERROR_SUCCESS;
}

DWORD wl_reader_open_file(const WCHAR* path, wl_reader* r) {
    LARGE_INTEGER size;

    memset(r, 0, sizeof(*r));

    r->h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (r->h == INVALID_HANDLE_VALUE)
        return GetLastError();

    if (!GetFileSizeEx(r->h, &size)) {
        DWORD err = GetLastError();
        CloseHandle(r->h);
        return err;
    }

    r->size = (uint64_t)size.QuadPart;
    r->sector = 1;

    return ERROR_SUCCESS;
}

int wl_reader_read(void* ctx, uint64_t offset, void* buf, size_t len) {
    wl_reader* r = ctx;
    uint64_t start, end;
    size_t alen;
    uint8_t* tmp;
    uint64_t pos;
    int ret = 0;

    if (len == 0)
        return 0;

    if (offset > r->size || len > r->size - offset) {
        r->last_error = ERROR_HANDLE_EOF;
        return -1;
    }

    if (r->sector <= 1) {
        // this is a file, so we can read it normally
        OVERLAPPED ov;
        DWORD done;

        memset(&ov, 0, sizeof(ov));
        ov.Offset = (DWORD)offset;
        ov.OffsetHigh = (DWORD)(offset >> 32);

        if (!ReadFile(r->h, buf, (DWORD)len, &done, &ov) || done != len) {
            r->last_error = GetLastError();
            return -1;
        }

        return 0;
    }

    start = offset - offset % r->sector;
    end = offset + len;
    end = (end + r->sector - 1) / r->sector * r->sector;
    alen = (size_t)(end - start);

    tmp = VirtualAlloc(NULL, alen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!tmp) {
        r->last_error = ERROR_OUTOFMEMORY;
        return -1;
    }

    for (pos = 0; pos < alen;) {
        OVERLAPPED ov;
        DWORD chunk = alen - pos > 4 * 1024 * 1024 ? 4 * 1024 * 1024 : (DWORD)(alen - pos), done;
        uint64_t o = start + pos;

        memset(&ov, 0, sizeof(ov));
        ov.Offset = (DWORD)o;
        ov.OffsetHigh = (DWORD)(o >> 32);

        if (!ReadFile(r->h, tmp + pos, chunk, &done, &ov) || done != chunk) {
            r->last_error = GetLastError();
            ret = -1;
            break;
        }

        pos += chunk;
    }

    if (ret == 0)
        memcpy(buf, tmp + (offset - start), len);

    // headers contain key material
    SecureZeroMemory(tmp, alen);
    VirtualFree(tmp, 0, MEM_RELEASE);

    return ret;
}

void wl_reader_close(wl_reader* r) {
    if (r->h && r->h != INVALID_HANDLE_VALUE)
        CloseHandle(r->h);
    r->h = NULL;
}

