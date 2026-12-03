/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Windows plumbing for winluks.exe. */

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
 * Driver
 * ------------------------------------------------------------------------ */

DWORD wl_enable_privilege(const WCHAR* name) {
    HANDLE token;
    TOKEN_PRIVILEGES tp;
    DWORD err;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return GetLastError();

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) {
        err = GetLastError();
        CloseHandle(token);
        return err;
    }

    // "succeeds" with ERROR_NOT_ALL_ASSIGNED if we don't hold the privilege
    AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL);
    err = GetLastError();
    CloseHandle(token);

    return err == ERROR_NOT_ALL_ASSIGNED ? ERROR_PRIVILEGE_NOT_HELD : err;
}

DWORD wl_open_control(HANDLE* h) {
    DWORD err, state, start_err = ERROR_SUCCESS;

    // Demand start: if the control device doesn't exist, start the service. A previous
    // stop may still be finishing (STOP_PENDING until the image is unloaded), during which
    // StartService says "already running", or right after it reports STOPPED, "file not
    // found"; wait that out rather than failing.
    for (int attempt = 0; attempt < 30; attempt++) {
        *h = CreateFileW(WINLUKS_CONTROL_WIN32, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0,
                         NULL);
        if (*h != INVALID_HANDLE_VALUE)
            return ERROR_SUCCESS;

        err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND)
            return err;

        state = wl_service_state();
        if (state == 0)
            return ERROR_SERVICE_DOES_NOT_EXIST;

        if (state == SERVICE_STOPPED) {
            err = wl_service_start();
            if (err == ERROR_SUCCESS)
                continue;
            if (err != ERROR_SERVICE_ALREADY_RUNNING && err != ERROR_FILE_NOT_FOUND)
                return err;
            start_err = err;
        }

        Sleep(500);
    }

    if (wl_service_state() == SERVICE_STOP_PENDING)
        return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;

    return start_err != ERROR_SUCCESS ? start_err : ERROR_SERVICE_REQUEST_TIMEOUT;
}

// The service's current state (SERVICE_RUNNING, ...), or 0 if it isn't installed.
DWORD wl_service_state(void) {
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    DWORD state = 0;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return 0;

    svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (svc) {
        state = QueryServiceStatus(svc, &st) ? st.dwCurrentState : SERVICE_STOPPED;
        CloseServiceHandle(svc);
    }

    CloseServiceHandle(scm);

    return state;
}

DWORD wl_driver_version(HANDLE ctl, winluks_version_reply* r) {
    DWORD ret;

    if (!DeviceIoControl(ctl, IOCTL_WINLUKS_VERSION, NULL, 0, r, sizeof(*r), &ret, NULL))
        return GetLastError();

    return ERROR_SUCCESS;
}

DWORD wl_driver_list(HANDLE ctl, winluks_list_reply** out) {
    DWORD size = sizeof(winluks_list_reply) + 8 * sizeof(winluks_volume_info), ret;

    while (true) {
        winluks_list_reply* r = malloc(size);

        if (!r)
            return ERROR_OUTOFMEMORY;

        if (!DeviceIoControl(ctl, IOCTL_WINLUKS_LIST, NULL, 0, r, size, &ret, NULL)) {
            DWORD err = GetLastError();
            free(r);
            return err;
        }

        if (r->returned >= r->count) {
            *out = r;
            return ERROR_SUCCESS;
        }

        size = sizeof(winluks_list_reply) + (r->count + 4) * sizeof(winluks_volume_info);
        free(r);
    }
}

DWORD wl_driver_open(HANDLE ctl, winluks_open_request* req, winluks_open_reply* reply) {
    // METHOD_BUFFERED: one buffer for both, so the reply must not be smaller
    union {
        winluks_open_request req;
        winluks_open_reply reply;
    }* buf;
    DWORD ret, err = ERROR_SUCCESS;

    buf = VirtualAlloc(NULL, sizeof(*buf), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf)
        return ERROR_OUTOFMEMORY;

    VirtualLock(buf, sizeof(*buf));
    memcpy(&buf->req, req, sizeof(*req));

    if (!DeviceIoControl(ctl, IOCTL_WINLUKS_OPEN, &buf->req, sizeof(buf->req), &buf->reply, sizeof(buf->reply), &ret, NULL))
        err = GetLastError();
    else
        memcpy(reply, &buf->reply, sizeof(*reply));

    SecureZeroMemory(buf, sizeof(*buf));
    VirtualUnlock(buf, sizeof(*buf));
    VirtualFree(buf, 0, MEM_RELEASE);

    return err;
}

DWORD wl_driver_close(HANDLE ctl, uint32_t number, const uint8_t* uuid, uint32_t flags) {
    winluks_close_request req;
    DWORD ret;

    memset(&req, 0, sizeof(req));
    req.abi_version = WINLUKS_ABI_VERSION;
    req.flags = flags;
    req.volume_number = number;

    if (uuid) {
        req.by_uuid = 1;
        memcpy(req.uuid, uuid, 16);
    }

    if (!DeviceIoControl(ctl, IOCTL_WINLUKS_CLOSE, &req, sizeof(req), NULL, 0, &ret, NULL))
        return GetLastError();

    return ERROR_SUCCESS;
}

DWORD wl_driver_log(HANDLE ctl, char** text, DWORD* len) {
    DWORD size = 128 * 1024;
    char* buf = malloc(size + 1);

    if (!buf)
        return ERROR_OUTOFMEMORY;

    if (!DeviceIoControl(ctl, IOCTL_WINLUKS_LOG, NULL, 0, buf, size, len, NULL)) {
        DWORD err = GetLastError();
        free(buf);
        return err;
    }

    buf[*len] = 0;
    *text = buf;

    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------------
 * Service
 * ------------------------------------------------------------------------ */

bool wl_service_installed(void) {
    SC_HANDLE scm, svc;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return false;

    svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_QUERY_STATUS);
    if (svc)
        CloseServiceHandle(svc);

    CloseServiceHandle(scm);

    return svc != NULL;
}

DWORD wl_service_start(void) {
    SC_HANDLE scm, svc;
    DWORD err = ERROR_SUCCESS;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return GetLastError();

    svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        err = GetLastError();
        CloseServiceHandle(scm);
        return err;
    }

    if (!StartServiceW(svc, 0, NULL))
        err = GetLastError();

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    return err;
}

DWORD wl_service_install(const WCHAR* sys_path) {
    WCHAR dest[MAX_PATH];
    SC_HANDLE scm, svc;
    DWORD err = ERROR_SUCCESS;

    if (!GetSystemDirectoryW(dest, MAX_PATH - 32))
        return GetLastError();

    wcscat(dest, L"\\drivers\\winluks.sys");

    if (_wcsicmp(dest, sys_path) && !CopyFileW(sys_path, dest, FALSE))
        return GetLastError();

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm)
        return GetLastError();

    svc = CreateServiceW(scm, WINLUKS_SERVICE_NAME, L"WinLUKS block-level LUKS decryption", SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                         SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, L"System32\\drivers\\winluks.sys", NULL, NULL, NULL, NULL, NULL);
    if (!svc) {
        err = GetLastError();

        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_CHANGE_CONFIG);
            if (svc) {
                if (ChangeServiceConfigW(svc, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                         L"System32\\drivers\\winluks.sys", NULL, NULL, NULL, NULL, NULL, NULL))
                    err = ERROR_SUCCESS;
                else
                    err = GetLastError();
            } else
                err = GetLastError();
        }
    }

    if (svc)
        CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    return err;
}

/* Writes out modified pages and drops the standby list. Pages that the memory manager still
 * caches for files of a closed (dismounted) volume keep those files' objects, and with them
 * the volume's device object, alive; the driver can't unload until they're gone. Only done
 * when the driver is being stopped and the stop is pending. */
static void release_cached_pages(void) {
    typedef LONG (NTAPI *nt_set_system_information)(ULONG, PVOID, ULONG);
    nt_set_system_information fn;
    ULONG cmd;

    fn = (nt_set_system_information)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetSystemInformation");
    if (!fn || wl_enable_privilege(L"SeProfileSingleProcessPrivilege") != ERROR_SUCCESS)
        return;

    cmd = 3;    // MemoryFlushModifiedList
    fn(80, &cmd, sizeof(cmd));   // SystemMemoryListInformation
    cmd = 4;    // MemoryPurgeStandbyList
    fn(80, &cmd, sizeof(cmd));
}

DWORD wl_service_uninstall(void) {
    SC_HANDLE scm, svc;
    SERVICE_STATUS ss;
    DWORD err = ERROR_SUCCESS;
    WCHAR path[MAX_PATH];
    int i;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return GetLastError();

    svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        err = GetLastError();
        CloseServiceHandle(scm);
        return err;
    }

    if (!ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
        err = GetLastError();

        if (err != ERROR_SERVICE_NOT_ACTIVE) {
            // the driver refuses to unload while volumes are open
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return err;
        }

        err = ERROR_SUCCESS;
    }

    for (i = 0; i < 150; i++) {
        if (!QueryServiceStatus(svc, &ss) || ss.dwCurrentState == SERVICE_STOPPED)
            break;
        if (i == 50)
            release_cached_pages();
        Sleep(100);
    }

    if (!DeleteService(svc))
        err = GetLastError();
    else if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED)
        err = ERROR_SUCCESS_REBOOT_REQUIRED;     // removed, but the image stays loaded for now

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if ((err == ERROR_SUCCESS || err == ERROR_SUCCESS_REBOOT_REQUIRED) && GetSystemDirectoryW(path, MAX_PATH - 32)) {
        wcscat(path, L"\\drivers\\winluks.sys");
        DeleteFileW(path);
    }

    return err;
}

/* ------------------------------------------------------------------------
 * Readers
 * ------------------------------------------------------------------------ */

static void nt_to_win32(const WCHAR* nt_path, WCHAR* out, size_t chars) {
    // \Device\... is reachable as \\?\GLOBALROOT\Device\...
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
        // file: plain reads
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

    // headers hold key material
    SecureZeroMemory(tmp, alen);
    VirtualFree(tmp, 0, MEM_RELEASE);

    return ret;
}

void wl_reader_close(wl_reader* r) {
    if (r->h && r->h != INVALID_HANDLE_VALUE)
        CloseHandle(r->h);
    r->h = NULL;
}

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
        wl_device* t;

        *cap = *cap ? *cap * 2 : 16;
        t = realloc(*devs, *cap * sizeof(wl_device));
        if (!t)
            return ERROR_OUTOFMEMORY;
        *devs = t;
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

        // the whole disk: a container without a partition table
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
                    return ERROR_DUP_NAME;   // two containers with one UUID (a clone?)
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
            if (!_wcsnicmp(s + 1, g, 36)) {   // StringFromGUID2 gives {...}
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

static bool is_drive_link(const WCHAR* s, WCHAR* letter) {
    // \DosDevices\X:
    if (wcslen(s) == 14 && !_wcsnicmp(s, L"\\DosDevices\\", 12) && s[13] == L':' && iswalpha(s[12])) {
        *letter = towupper(s[12]);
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
            // NT form to Win32 form, with the trailing backslash that volume GUID paths need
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

        // also skip letters that are defined but not (yet) visible as drives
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

    // lets Explorer and others close their handles before the dismount
    SendMessageTimeoutW(HWND_BROADCAST, WM_DEVICECHANGE, DBT_DEVICEREMOVEPENDING, (LPARAM)&dbv, SMTO_ABORTIFHUNG, 1000, &r);
}

/* Windows' fast startup is in effect: HiberbootEnabled (on unless set to 0) and hibernation
 * available. The driver refuses opens then; this is the same rule, for a better message. */
bool wl_fast_startup_on(void) {
    SYSTEM_POWER_CAPABILITIES caps;
    DWORD v = 1, len = sizeof(v);

    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power", L"HiberbootEnabled",
                     RRF_RT_REG_DWORD, NULL, &v, &len) == ERROR_SUCCESS && v == 0)
        return false;

    if (CallNtPowerInformation(SystemPowerCapabilities, NULL, 0, &caps, sizeof(caps)) != 0)
        return true;

    return caps.SystemS4 && caps.HiberFilePresent;
}
