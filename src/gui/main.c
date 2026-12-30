/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The entry point of the WinLUKS tray program, its icon and menu, and elevation using UAC. */

#include "tray.h"
#include <shlobj.h>
#include <stdio.h>
#include <wchar.h>

#define WM_TRAYICON     (WM_APP + 1)
#define WM_OPEN_MENU    (WM_APP + 2)
#define TRAY_UID        1
#define TRAY_TIMER      1

#define ID_EXIT         1001
#define ID_UNLOCK_BASE  2000
#define ID_OPEN_BASE    3000
#define ID_LOCK_BASE    4000

static HINSTANCE g_inst;
static HWND g_hwnd;
static HANDLE g_mutex;
static NOTIFYICONDATAW g_nid;
static UINT g_taskbar_msg;
static UINT g_show_msg;
static WCHAR g_winluks_exe[MAX_PATH];
static tray_drive g_drives[TRAY_MAX_DRIVES];
static int g_num_drives;
static bool g_is_admin;

static HICON load_tray_icon(void) {
    SHSTOCKICONINFO sii;
    ZeroMemory(&sii, sizeof(sii));
    sii.cbSize = sizeof(sii);
    if (SUCCEEDED(SHGetStockIconInfo(SIID_LOCK, SHGSI_ICON | SHGSI_SMALLICON, &sii)) && sii.hIcon)
        return sii.hIcon;
    return LoadIconW(NULL, IDI_SHIELD);
}

/* Adds the icon, or updates it if it's there. This fails if the taskbar doesn't exist yet or doesn't
 * answer, which is common right after logging on. So keep trying until it works. */
static void show_icon(void) {
    if (Shell_NotifyIconW(NIM_MODIFY, &g_nid) || Shell_NotifyIconW(NIM_ADD, &g_nid))
        KillTimer(g_hwnd, TRAY_TIMER);
    else
        SetTimer(g_hwnd, TRAY_TIMER, 1000, NULL);
}

static bool request_elevation(void) {
    WCHAR self[MAX_PATH];
    if (GetModuleFileNameW(NULL, self, MAX_PATH) == 0)
        return false;

    if (g_mutex) {
        CloseHandle(g_mutex);
        g_mutex = NULL;
    }

    HINSTANCE r = ShellExecuteW(NULL, L"runas", self, L"--open-menu", NULL, SW_SHOWNORMAL);
    if ((INT_PTR)r > 32) {
        DestroyWindow(g_hwnd);
        return true;
    }

    g_mutex = CreateMutexW(NULL, TRUE, L"Local\\WinLuksTrayMutex");
    return false;
}

static void show_tray_menu(HWND hwnd) {
    if (!g_is_admin) {
        request_elevation();
        return;
    }

    char buf[65536];
    DWORD rc = 0;
    g_num_drives = 0;
    if (tray_run_winluks(g_winluks_exe, L"list --json", NULL, 0, buf, sizeof(buf), NULL, 0, &rc) && rc == 0)
        g_num_drives = tray_parse_list_json(buf, g_drives, TRAY_MAX_DRIVES);

    HMENU menu = CreatePopupMenu();
    bool has_open = false, has_locked = false;

    for (int i = 0; i < g_num_drives; i++) {
        if (!g_drives[i].is_open)
            continue;
        has_open = true;
        WCHAR item[256];
        if (g_drives[i].letter) {
            _snwprintf(item, ARRAYSIZE(item), L"Open %lc:\\  (%ls, %ls)", g_drives[i].letter, g_drives[i].device, g_drives[i].size);
            item[ARRAYSIZE(item) - 1] = 0;
            AppendMenuW(menu, MF_STRING, (UINT_PTR)(ID_OPEN_BASE + i), item);
            _snwprintf(item, ARRAYSIZE(item), L"Lock %lc:  (%ls)", g_drives[i].letter, g_drives[i].device);
            item[ARRAYSIZE(item) - 1] = 0;
            AppendMenuW(menu, MF_STRING, (UINT_PTR)(ID_LOCK_BASE + i), item);
        } else {
            _snwprintf(item, ARRAYSIZE(item), L"Lock volume %u  (%ls, %ls)", g_drives[i].vol_num, g_drives[i].device, g_drives[i].size);
            item[ARRAYSIZE(item) - 1] = 0;
            AppendMenuW(menu, MF_STRING, (UINT_PTR)(ID_LOCK_BASE + i), item);
        }
    }

    if (has_open)
        AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    for (int i = 0; i < g_num_drives; i++) {
        if (g_drives[i].is_open)
            continue;
        has_locked = true;
        WCHAR item[256];
        if (g_drives[i].label[0])
            _snwprintf(item, ARRAYSIZE(item), L"Unlock %ls  \"%ls\" (%ls, %ls)",
                       g_drives[i].device, g_drives[i].label, g_drives[i].size, g_drives[i].type);
        else
            _snwprintf(item, ARRAYSIZE(item), L"Unlock %ls  (%ls, %ls)",
                       g_drives[i].device, g_drives[i].size, g_drives[i].type);
        item[ARRAYSIZE(item) - 1] = 0;
        AppendMenuW(menu, MF_STRING, (UINT_PTR)(ID_UNLOCK_BASE + i), item);
    }

    if (!has_open && !has_locked)
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, L"(No LUKS drives found)");

    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_EXIT, L"Exit");

    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, NULL);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

static LRESULT CALLBACK tray_wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if ((msg == g_taskbar_msg && g_taskbar_msg != 0) || (msg == g_show_msg && g_show_msg != 0)) {
        show_icon();
        return 0;
    }

    switch (msg) {
        case WM_TIMER:
            if (wParam == TRAY_TIMER)
                show_icon();
            return 0;

        case WM_TRAYICON:
            if (lParam == WM_LBUTTONUP || lParam == WM_RBUTTONUP)
                show_tray_menu(hwnd);
            return 0;

        case WM_OPEN_MENU:
            show_tray_menu(hwnd);
            return 0;

        case WM_COMMAND: {
            UINT id = LOWORD(wParam);
            tray_drive d;   // Make a copy, as clicking on the icon while a dialog is open updates the list of drives.
            if (id == ID_EXIT) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (id >= ID_UNLOCK_BASE && id < ID_UNLOCK_BASE + (UINT)g_num_drives) {
                d = g_drives[id - ID_UNLOCK_BASE];
                tray_do_unlock(g_inst, g_winluks_exe, &g_nid, &d);
                return 0;
            }
            if (id >= ID_OPEN_BASE && id < ID_OPEN_BASE + (UINT)g_num_drives) {
                d = g_drives[id - ID_OPEN_BASE];
                if (d.letter) {
                    WCHAR root[4] = { d.letter, L':', L'\\', 0 };
                    ShellExecuteW(NULL, L"open", root, NULL, NULL, SW_SHOWNORMAL);
                }
                return 0;
            }
            if (id >= ID_LOCK_BASE && id < ID_LOCK_BASE + (UINT)g_num_drives) {
                d = g_drives[id - ID_LOCK_BASE];
                tray_do_lock(g_winluks_exe, &g_nid, &d);
                return 0;
            }
            break;
        }

        case WM_DESTROY:
            Shell_NotifyIconW(NIM_DELETE, &g_nid);
            if (g_nid.hIcon)
                DestroyIcon(g_nid.hIcon);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmdLine, int nShow) {
    (void)hPrev;
    (void)nShow;
    g_inst = hInst;
    g_is_admin = IsUserAnAdmin() != FALSE;

    g_show_msg = RegisterWindowMessageW(L"WinLuksTrayShow");
    g_mutex = CreateMutexW(NULL, TRUE, L"Local\\WinLuksTrayMutex");
    if (!g_mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        // it's running already, so make sure that its icon is there
        PostMessageW(HWND_BROADCAST, g_show_msg, 0, 0);
        if (g_mutex) CloseHandle(g_mutex);
        return 0;
    }

    tray_find_winluks_exe(g_winluks_exe, ARRAYSIZE(g_winluks_exe));
    g_taskbar_msg = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = tray_wnd_proc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"WinLuksTrayWnd";
    if (!RegisterClassW(&wc)) {
        CloseHandle(g_mutex);
        return 1;
    }

    g_hwnd = CreateWindowExW(0, L"WinLuksTrayWnd", L"WinLUKS", 0, 0, 0, 0, 0, NULL, NULL, hInst, NULL);
    if (!g_hwnd) {
        CloseHandle(g_mutex);
        return 1;
    }

    // We run as administrator, but Explorer doesn't. Without this Windows would keep the message from us
    // that says that there's a new taskbar, which has no icons yet.
    ChangeWindowMessageFilterEx(g_hwnd, g_taskbar_msg, MSGFLT_ALLOW, NULL);
    ChangeWindowMessageFilterEx(g_hwnd, g_show_msg, MSGFLT_ALLOW, NULL);

    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = TRAY_UID;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    g_nid.hIcon = load_tray_icon();
    wcscpy(g_nid.szTip, g_is_admin ? L"WinLUKS" : L"WinLUKS (click to unlock as Administrator)");
    show_icon();

    if (cmdLine && wcsstr(cmdLine, L"--open-menu"))
        PostMessageW(g_hwnd, WM_OPEN_MENU, 0, 0);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (g_mutex)
        CloseHandle(g_mutex);
    return 0;
}
