/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Driver control device IOCTLs and PnP bus (ROOT\WINLUKS) installation/management. */

#include "winapi.h"
#include <initguid.h>
#include <devguid.h>
#include <setupapi.h>
#include <newdev.h>
#include <wincrypt.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define WINLUKS_HWID L"ROOT\\WINLUKS"

/* ------------------------------------------------------------------------
 * Driver control I/O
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

static bool hwid_matches(const WCHAR* multi_sz, const WCHAR* want) {
    for (const WCHAR* p = multi_sz; *p; p += wcslen(p) + 1) {
        if (!_wcsicmp(p, want))
            return true;
    }
    return false;
}

static bool has_bus_devnode(bool* disabled_out) {
    HDEVINFO hdev;
    SP_DEVINFO_DATA did;
    bool found = false;

    if (disabled_out)
        *disabled_out = false;

    hdev = SetupDiGetClassDevsW(&GUID_DEVCLASS_SYSTEM, L"ROOT", NULL, 0);
    if (hdev == INVALID_HANDLE_VALUE)
        return false;

    did.cbSize = sizeof(did);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(hdev, idx, &did); idx++) {
        WCHAR hwids[256];
        memset(hwids, 0, sizeof(hwids));
        if (SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_HARDWAREID, NULL, (PBYTE)hwids,
                                              sizeof(hwids) - 2 * sizeof(WCHAR), NULL) &&
            hwid_matches(hwids, WINLUKS_HWID)) {
            found = true;
            if (disabled_out) {
                ULONG status = 0, problem = 0;
                if (CM_Get_DevNode_Status(&status, &problem, did.DevInst, 0) == CR_SUCCESS &&
                    (status & DN_HAS_PROBLEM) && problem == CM_PROB_DISABLED)
                    *disabled_out = true;
            }
            break;
        }
    }

    SetupDiDestroyDeviceInfoList(hdev);
    return found;
}

DWORD wl_open_control(HANDLE* h) {
    DWORD err = ERROR_FILE_NOT_FOUND;

    // If PnP is still starting ROOT\WINLUKS right after boot or install, wait briefly.
    for (int attempt = 0; attempt < 20; attempt++) {
        *h = CreateFileW(WINLUKS_CONTROL_WIN32, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, 0, NULL);
        if (*h != INVALID_HANDLE_VALUE)
            return ERROR_SUCCESS;

        err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_NOT_READY)
            return err;

        bool disabled = false;
        if (!has_bus_devnode(&disabled))
            return ERROR_SERVICE_DOES_NOT_EXIST;
        if (disabled)
            return ERROR_SERVICE_DISABLED;

        Sleep(250);
    }

    return err;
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
 * PnP Bus Driver Installation & Removal (ROOT\WINLUKS)
 * ------------------------------------------------------------------------ */

bool wl_service_installed(void) {
    return has_bus_devnode(NULL) || wl_service_state() != 0;
}

static DWORD set_bus_devnode_enabled(bool enable) {
    HDEVINFO hdev;
    SP_DEVINFO_DATA did;
    SP_PROPCHANGE_PARAMS pcp;
    DWORD err = ERROR_SERVICE_DOES_NOT_EXIST;

    hdev = SetupDiGetClassDevsW(&GUID_DEVCLASS_SYSTEM, L"ROOT", NULL, 0);
    if (hdev == INVALID_HANDLE_VALUE)
        return GetLastError();

    did.cbSize = sizeof(did);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(hdev, idx, &did); idx++) {
        WCHAR hwids[256];
        memset(hwids, 0, sizeof(hwids));
        if (SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_HARDWAREID, NULL, (PBYTE)hwids,
                                              sizeof(hwids) - 2 * sizeof(WCHAR), NULL) &&
            hwid_matches(hwids, WINLUKS_HWID)) {
            memset(&pcp, 0, sizeof(pcp));
            pcp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
            pcp.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            pcp.StateChange = enable ? DICS_ENABLE : DICS_DISABLE;
            pcp.Scope = DICS_FLAG_GLOBAL;
            pcp.HwProfile = 0;

            if (!SetupDiSetClassInstallParamsW(hdev, &did, &pcp.ClassInstallHeader, sizeof(pcp)) ||
                !SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, hdev, &did)) {
                err = GetLastError();
            } else {
                SP_DEVINSTALL_PARAMS_W dip;
                dip.cbSize = sizeof(dip);
                if (SetupDiGetDeviceInstallParamsW(hdev, &did, &dip) &&
                    (dip.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART)))
                    err = ERROR_SUCCESS_REBOOT_REQUIRED;
                else
                    err = ERROR_SUCCESS;
            }
            break;
        }
    }

    SetupDiDestroyDeviceInfoList(hdev);
    return err;
}

DWORD wl_service_start(void) {
    HANDLE ctl;
    DWORD err = set_bus_devnode_enabled(true);
    if (err != ERROR_SUCCESS && err != ERROR_SUCCESS_REBOOT_REQUIRED)
        return err;
    if (wl_open_control(&ctl) == ERROR_SUCCESS) {
        CloseHandle(ctl);
        return ERROR_SUCCESS;
    }
    return ERROR_SUCCESS;
}

// Imports a sibling winluks.cer into LocalMachine\Root and LocalMachine\TrustedPublisher
// so Windows accepts our test-signed PnP catalog non-interactively.
static void trust_sibling_cert(const WCHAR* inf_path) {
    WCHAR cer_path[MAX_PATH];
    WCHAR* slash;
    HANDLE f;
    BYTE buf[8192];
    DWORD n = 0;

    wcsncpy(cer_path, inf_path, MAX_PATH - 1);
    cer_path[MAX_PATH - 1] = 0;
    slash = wcsrchr(cer_path, L'\\');
    if (!slash)
        return;
    wcsncpy(slash + 1, L"winluks.cer", (size_t)(MAX_PATH - (slash + 1 - cer_path) - 1));

    f = CreateFileW(cer_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE)
        return;
    if (!ReadFile(f, buf, sizeof(buf), &n, NULL) || n == 0) {
        CloseHandle(f);
        return;
    }
    CloseHandle(f);

    static const WCHAR* stores[] = { L"Root", L"TrustedPublisher" };
    for (int i = 0; i < 2; i++) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                      CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG, stores[i]);
        if (!st)
            st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, stores[i]);
        if (st) {
            CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, buf, n, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
            CertCloseStore(st, 0);
        }
    }
}

// Stops and deletes any pre-PnP legacy SCM service before registering the PnP bus.
static void cleanup_legacy_service(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS ss;

    if (!scm)
        return;

    svc = OpenServiceW(scm, WINLUKS_SERVICE_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
            for (int i = 0; i < 50; i++) {
                if (!QueryServiceStatus(svc, &ss) || ss.dwCurrentState == SERVICE_STOPPED)
                    break;
                Sleep(100);
            }
        }
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

static DWORD create_bus_devnode(void) {
    HDEVINFO hdev;
    SP_DEVINFO_DATA did;
    static const WCHAR hwid[] = L"ROOT\\WINLUKS\0";
    DWORD err = ERROR_SUCCESS;

    hdev = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_SYSTEM, NULL);
    if (hdev == INVALID_HANDLE_VALUE)
        return GetLastError();

    did.cbSize = sizeof(did);
    if (!SetupDiCreateDeviceInfoW(hdev, L"WINLUKS", &GUID_DEVCLASS_SYSTEM, L"WinLUKS Virtual Volume Bus", NULL,
                                  DICD_GENERATE_ID, &did)) {
        err = GetLastError();
        SetupDiDestroyDeviceInfoList(hdev);
        return err;
    }

    if (!SetupDiSetDeviceRegistryPropertyW(hdev, &did, SPDRP_HARDWAREID, (const BYTE*)hwid, sizeof(hwid)) ||
        !SetupDiCallClassInstaller(DIF_REGISTERDEVICE, hdev, &did)) {
        err = GetLastError();
    }

    SetupDiDestroyDeviceInfoList(hdev);
    return err;
}

static void uninstall_oem_infs(void) {
    WCHAR win_inf[MAX_PATH], pattern[MAX_PATH], full[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE hf;

    if (!GetWindowsDirectoryW(win_inf, MAX_PATH - 32))
        return;
    wcscat(win_inf, L"\\INF");
    _snwprintf(pattern, MAX_PATH, L"%ls\\oem*.inf", win_inf);
    pattern[MAX_PATH - 1] = 0;

    hf = FindFirstFileW(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE)
        return;

    do {
        _snwprintf(full, MAX_PATH, L"%ls\\%ls", win_inf, fd.cFileName);
        full[MAX_PATH - 1] = 0;

        // Check if this OEM INF mentions ROOT\WINLUKS
        FILE* fp = _wfopen(full, L"rb");
        if (fp) {
            char chunk[4096];
            size_t got = fread(chunk, 1, sizeof(chunk) - 1, fp);
            fclose(fp);
            chunk[got] = 0;
            if (strstr(chunk, "ROOT\\WINLUKS") || strstr(chunk, "root\\winluks"))
                SetupUninstallOEMInfW(fd.cFileName, SUOI_FORCEDELETE, NULL);
        }
    } while (FindNextFileW(hf, &fd));

    FindClose(hf);
}

/* Installs or updates the root-enumerated WinLUKS PnP bus driver (ROOT\WINLUKS).
 * `path` may point to winluks.inf or winluks.sys (sibling winluks.inf is resolved). */
DWORD wl_service_install(const WCHAR* path) {
    WCHAR inf_path[MAX_PATH];
    BOOL reboot = FALSE;
    DWORD err;
    size_t len;

    wcsncpy(inf_path, path, MAX_PATH - 1);
    inf_path[MAX_PATH - 1] = 0;
    len = wcslen(inf_path);
    if (len >= 4 && !_wcsicmp(inf_path + len - 4, L".sys")) {
        wcscpy(inf_path + len - 4, L".inf");
    }

    if (GetFileAttributesW(inf_path) == INVALID_FILE_ATTRIBUTES)
        return ERROR_FILE_NOT_FOUND;

    trust_sibling_cert(inf_path);

    bool disabled = false;
    bool need_enable = false;
    bool existed = has_bus_devnode(&disabled);
    if (!existed) {
        // Migrating from a pre-PnP legacy service if present
        if (wl_service_state() != 0)
            cleanup_legacy_service();

        err = create_bus_devnode();
        if (err != ERROR_SUCCESS)
            return err;
    } else {
        // Upgrade path: if no containers are open, stop the running driver and clear stale
        // DriverStore OEM INFs so UpdateDriverForPlugAndPlayDevicesW always installs the
        // new winluks.sys binary even when DriverVer is unchanged.
        bool busy = false;
        HANDLE ctl = CreateFileW(WINLUKS_CONTROL_WIN32, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (ctl != INVALID_HANDLE_VALUE) {
            winluks_version_reply vr;
            busy = (wl_driver_version(ctl, &vr) == ERROR_SUCCESS && vr.num_volumes > 0);
            CloseHandle(ctl);
        }

        if (!busy) {
            if (!disabled) {
                set_bus_devnode_enabled(false);
                for (int i = 0; i < 40; i++) {
                    DWORD st = wl_service_state();
                    if (st == 0 || st == SERVICE_STOPPED)
                        break;
                    Sleep(125);
                }
            }
            uninstall_oem_infs();
            WCHAR sys_path[MAX_PATH];
            if (GetSystemDirectoryW(sys_path, MAX_PATH - 32)) {
                wcscat(sys_path, L"\\drivers\\winluks.sys");
                DeleteFileW(sys_path);
            }
            need_enable = true;
        } else if (disabled) {
            need_enable = true;
        }
    }

    if (!UpdateDriverForPlugAndPlayDevicesW(NULL, WINLUKS_HWID, inf_path,
                                             INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE, &reboot)) {
        err = GetLastError();
        if (need_enable)
            set_bus_devnode_enabled(true);
        return err;
    }

    if (need_enable)
        set_bus_devnode_enabled(true);

    if (reboot)
        return ERROR_SUCCESS_REBOOT_REQUIRED;

    // Wait briefly for the Bus FDO's START_DEVICE to expose \\.\WinLuks
    for (int i = 0; i < 40; i++) {
        HANDLE ctl = CreateFileW(WINLUKS_CONTROL_WIN32, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (ctl != INVALID_HANDLE_VALUE) {
            CloseHandle(ctl);
            break;
        }
        Sleep(250);
    }

    return ERROR_SUCCESS;
}

DWORD wl_service_uninstall(void) {
    HDEVINFO hdev;
    SP_DEVINFO_DATA did;
    bool found = false;
    bool reboot = false;
    HANDLE ctl;
    DWORD err = ERROR_SUCCESS;

    // Refuse cleanly if any container is currently open (exit code 4)
    ctl = CreateFileW(WINLUKS_CONTROL_WIN32, GENERIC_READ | GENERIC_WRITE,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (ctl != INVALID_HANDLE_VALUE) {
        winluks_version_reply vr;
        bool busy = (wl_driver_version(ctl, &vr) == ERROR_SUCCESS && vr.num_volumes > 0);
        CloseHandle(ctl);
        if (busy)
            return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    }

    hdev = SetupDiGetClassDevsW(&GUID_DEVCLASS_SYSTEM, L"ROOT", NULL, 0);
    if (hdev != INVALID_HANDLE_VALUE) {
        did.cbSize = sizeof(did);
        for (DWORD idx = 0; SetupDiEnumDeviceInfo(hdev, idx, &did); idx++) {
            WCHAR hwids[256];
            memset(hwids, 0, sizeof(hwids));
            if (SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_HARDWAREID, NULL, (PBYTE)hwids,
                                                  sizeof(hwids) - 2 * sizeof(WCHAR), NULL) &&
                hwid_matches(hwids, WINLUKS_HWID)) {
                found = true;
                if (!SetupDiCallClassInstaller(DIF_REMOVE, hdev, &did)) {
                    err = GetLastError();
                    SetupDiDestroyDeviceInfoList(hdev);
                    return err;
                }
                SP_DEVINSTALL_PARAMS_W dip;
                dip.cbSize = sizeof(dip);
                if (SetupDiGetDeviceInstallParamsW(hdev, &did, &dip) &&
                    (dip.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART)))
                    reboot = true;
            }
        }
        SetupDiDestroyDeviceInfoList(hdev);
    }

    if (!found && wl_service_state() == 0)
        return ERROR_SERVICE_DOES_NOT_EXIST;

    uninstall_oem_infs();
    cleanup_legacy_service();

    {
        WCHAR path[MAX_PATH];
        if (GetSystemDirectoryW(path, MAX_PATH - 32)) {
            wcscat(path, L"\\drivers\\winluks.sys");
            if (!DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND)
                MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }

    return reboot ? ERROR_SUCCESS_REBOOT_REQUIRED : ERROR_SUCCESS;
}
