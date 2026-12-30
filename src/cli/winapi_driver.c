/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Requests to the driver's control device, and starting its service. */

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
