/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* A simple modal dialog for entering the passphrase. */

#include "tray.h"

#define IDC_PASS_EDIT 101

typedef struct {
    WCHAR* out;
    size_t out_cap;
    bool accepted;
    bool done;
    HWND edit;
} pass_dlg_state;

static LRESULT CALLBACK pass_dlg_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    pass_dlg_state* st = (pass_dlg_state*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW* cs = (CREATESTRUCTW*)lParam;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(wParam) == IDOK && st) {
                GetWindowTextW(st->edit, st->out, (int)st->out_cap);
                SetWindowTextW(st->edit, L"");
                st->accepted = true;
                st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (LOWORD(wParam) == IDCANCEL && st) {
                SetWindowTextW(st->edit, L"");
                st->accepted = false;
                st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_CLOSE:
            if (st) {
                SetWindowTextW(st->edit, L"");
                st->accepted = false;
                st->done = true;
            }
            DestroyWindow(hwnd);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool tray_prompt_password(HINSTANCE inst, const WCHAR* prompt_text, WCHAR* out, size_t out_cap) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSW wc;
        ZeroMemory(&wc, sizeof(wc));
        wc.lpfnWndProc = pass_dlg_proc;
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"WinLuksPassDlg";
        RegisterClassW(&wc);
        registered = true;
    }

    pass_dlg_state st = { out, out_cap, false, false, NULL };
    int w = 400, h = 155;
    RECT wa;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int x = wa.left + ((wa.right - wa.left) - w) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - h) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_TOPMOST, L"WinLuksPassDlg", L"WinLUKS - Unlock Drive",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, x, y, w, h, NULL, NULL, inst, &st);
    if (!dlg)
        return false;

    NONCLIENTMETRICSW ncm;
    ZeroMemory(&ncm, sizeof(ncm));
    ncm.cbSize = sizeof(ncm);
    HFONT font = NULL;
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0))
        font = CreateFontIndirectW(&ncm.lfMessageFont);
    if (!font)
        font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    HWND lbl = CreateWindowExW(0, L"STATIC", prompt_text, WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                               14, 14, w - 40, 22, dlg, NULL, inst, NULL);
    st.edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                              WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                              14, 40, w - 40, 24, dlg, (HMENU)IDC_PASS_EDIT, inst, NULL);
    HWND ok_btn = CreateWindowExW(0, L"BUTTON", L"Unlock", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                                  w - 200, 78, 86, 28, dlg, (HMENU)IDOK, inst, NULL);
    HWND cancel_btn = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                                      w - 106, 78, 80, 28, dlg, (HMENU)IDCANCEL, inst, NULL);

    SendMessageW(lbl, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(st.edit, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(ok_btn, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(cancel_btn, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(st.edit, EM_SETLIMITTEXT, (WPARAM)(out_cap - 1), 0);

    ShowWindow(dlg, SW_SHOW);
    SetForegroundWindow(dlg);
    SetFocus(st.edit);

    MSG msg;
    while (!st.done) {
        if (GetMessageW(&msg, NULL, 0, 0) <= 0) {
            // If the user chose "Exit" from the tray menu in the meantime, pass this on to the main
            // loop, as otherwise the process would keep running.
            DestroyWindow(dlg);
            PostQuitMessage(0);
            break;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (font && font != GetStockObject(DEFAULT_GUI_FONT))
        DeleteObject(font);
    return st.accepted;
}
