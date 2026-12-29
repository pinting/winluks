/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Requests to the driver's control device, and installing and starting its service. */

#include "winapi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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

    // if we don't have the privilege, this returns success but with ERROR_NOT_ALL_ASSIGNED
    AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL);
    err = GetLastError();
    CloseHandle(token);

    return err == ERROR_NOT_ALL_ASSIGNED ? ERROR_PRIVILEGE_NOT_HELD : err;
}

DWORD wl_open_control(HANDLE* h) {
    DWORD err, state, start_err = ERROR_SUCCESS;

    // If the control device doesn't exist, start the service. It might still be stopping, as it
    // stays in STOP_PENDING until the driver has been unloaded. During that time StartService
    // returns "already running", or "file not found" just after it has changed to STOPPED. So keep
    // trying rather than returning an error.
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

// Returns the current state of the service (SERVICE_RUNNING etc.), or 0 if it isn't installed.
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
    // METHOD_BUFFERED uses the same buffer for both, so the reply can't be smaller than the request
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

/* Writes modified pages to disk and empties the standby list. After a volume has been closed,
 * the memory manager can still have pages of its files in memory. These hold on to the file
 * objects, which in turn hold on to the volume's device, and the driver can't be unloaded until
 * they're gone. We only do this if we're stopping the driver and it's still in STOP_PENDING. */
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

static bool same_file_contents(const WCHAR* a, const WCHAR* b) {
    HANDLE ha = CreateFileW(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hb = CreateFileW(b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    static char ba[65536], bb[65536];
    bool same = ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE;

    while (same) {
        DWORD na = 0, nb = 0;
        if (!ReadFile(ha, ba, sizeof(ba), &na, NULL) || !ReadFile(hb, bb, sizeof(bb), &nb, NULL) || na != nb ||
            memcmp(ba, bb, na))
            same = false;
        else if (na == 0)
            break;
    }
    if (ha != INVALID_HANDLE_VALUE)
        CloseHandle(ha);
    if (hb != INVALID_HANDLE_VALUE)
        CloseHandle(hb);
    return same;
}

/* Stops the driver so that its file can be replaced. Returns true if it's stopped, or wasn't
 * running. This fails if there are open volumes. If something still has a reference to a closed
 * volume, the driver stays loaded until the next restart (STOP_PENDING). */
static bool stop_running_driver(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), svc = NULL;
    SERVICE_STATUS ss;
    bool stopped = true;

    if (scm)
        svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (svc && QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
        if (!ControlService(svc, SERVICE_CONTROL_STOP, &ss) && GetLastError() != ERROR_SERVICE_NOT_ACTIVE)
            stopped = false;
        else {
            stopped = false;
            for (int i = 0; i < 150; i++) {
                if (!QueryServiceStatus(svc, &ss) || ss.dwCurrentState == SERVICE_STOPPED) {
                    stopped = true;
                    break;
                }
                if (i == 50)
                    release_cached_pages();
                Sleep(100);
            }
        }
    }
    if (svc)
        CloseServiceHandle(svc);
    if (scm)
        CloseServiceHandle(scm);
    return stopped;
}

/* Copies the driver to System32\drivers and registers the service. If a different version of the
 * driver is loaded, we try to stop it first. This might not be possible because there are open
 * volumes, or because something still has a reference to a closed one. A loaded driver can't be
 * overwritten but it can be renamed. So we rename it, mark it for deletion at the next restart,
 * and put the new one in its place. In this case we return ERROR_SUCCESS_REBOOT_REQUIRED, as the
 * new driver gets loaded at the next restart. */
DWORD wl_service_install(const WCHAR* sys_path, bool allow_removable) {
    WCHAR dest[MAX_PATH], old[MAX_PATH + 64];
    SC_HANDLE scm, svc;
    DWORD err = ERROR_SUCCESS;
    bool reboot = false;

    if (!GetSystemDirectoryW(dest, MAX_PATH - 32))
        return GetLastError();

    wcscat(dest, L"\\drivers\\winluks.sys");

    if (_wcsicmp(dest, sys_path) && !same_file_contents(sys_path, dest)) {
        if (GetFileAttributesW(dest) != INVALID_FILE_ATTRIBUTES)
            stop_running_driver();
        if (!CopyFileW(sys_path, dest, FALSE)) {
            err = GetLastError();
            if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED && err != ERROR_USER_MAPPED_FILE)
                return err;
            swprintf(old, sizeof(old) / sizeof(old[0]), L"%ls.old-%08lx", dest, GetTickCount());
            if (!MoveFileExW(dest, old, MOVEFILE_REPLACE_EXISTING))
                return err;
            MoveFileExW(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            if (!CopyFileW(sys_path, dest, FALSE)) {
                err = GetLastError();
                MoveFileExW(old, dest, 0);  /* restore the old one */
                return err;
            }
            err = ERROR_SUCCESS;
            reboot = true;
        }
    }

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

    // This is set by every installation. The driver reads it whenever a volume is opened.
    if (err == ERROR_SUCCESS) {
        DWORD v = allow_removable;

        err = RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\" WINLUKS_SERVICE_NAME L"\\Parameters",
                              L"" WINLUKS_ALLOW_REMOVABLE, REG_DWORD, &v, sizeof(v));
    }

    return err == ERROR_SUCCESS && reboot ? ERROR_SUCCESS_REBOOT_REQUIRED : err;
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
            // the driver refuses to unload while there are open volumes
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
        err = ERROR_SUCCESS_REBOOT_REQUIRED;     // it has been removed, but the driver is still loaded

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if ((err == ERROR_SUCCESS || err == ERROR_SUCCESS_REBOOT_REQUIRED) && GetSystemDirectoryW(path, MAX_PATH - 32)) {
        wcscat(path, L"\\drivers\\winluks.sys");
        DeleteFileW(path);
    }

    return err;
}

