/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Runs winluks.exe with a hidden window, and pipes for stdin, stdout and stderr. */

#include "tray.h"
#include <stdio.h>
#include <wchar.h>

// It's always in our own folder. Without a path Windows would also look in the current one, which could
// have somebody else's program of this name, and we run as administrator.
void tray_find_winluks_exe(WCHAR* out, size_t out_cap) {
    WCHAR dir[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, dir, MAX_PATH);
    WCHAR* slash = n > 0 && n < MAX_PATH ? wcsrchr(dir, L'\\') : NULL;

    out[0] = 0;

    if (slash) {
        slash[1] = 0;
        if (wcslen(dir) + 12 < out_cap) {
            wcscpy(out, dir);
            wcscat(out, L"winluks.exe");
        }
    }
}

void tray_utf8_to_wide(const char* src, WCHAR* dst, int dst_cap) {
    if (!src || !src[0]) {
        if (dst_cap > 0) dst[0] = 0;
        return;
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, dst_cap);
    if (n <= 0 && dst_cap > 0)
        dst[0] = 0;
}

bool tray_run_winluks(const WCHAR* exe, const WCHAR* args, const char* stdin_data, size_t stdin_len,
                      char* out, size_t out_cap, char* err_out, size_t err_cap, DWORD* exit_code) {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[1024];
    DWORD pos = 0, epos = 0, got, code = 5;
    bool ok = false;

    if (out && out_cap) out[0] = 0;
    if (err_out && err_cap) err_out[0] = 0;

    if (!exe[0])
        return false;

    if (!CreatePipe(&out_r, &out_w, &sa, 0))
        return false;
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    if (err_out) {
        if (!CreatePipe(&err_r, &err_w, &sa, 0))
            goto cleanup;
        SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0);
    }

    if (stdin_data) {
        if (!CreatePipe(&in_r, &in_w, &sa, 0))
            goto cleanup;
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    }

    _snwprintf(cmd, ARRAYSIZE(cmd), L"\"%ls\" %ls", exe, args);
    cmd[ARRAYSIZE(cmd) - 1] = 0;

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdin_data ? in_r : GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = out_w;
    si.hStdError = err_w ? err_w : out_w;
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        goto cleanup;

    CloseHandle(out_w); out_w = NULL;
    if (err_w) { CloseHandle(err_w); err_w = NULL; }
    if (in_r) { CloseHandle(in_r); in_r = NULL; }

    if (in_w) {
        DWORD written = 0;
        if (stdin_len > 0)
            WriteFile(in_w, stdin_data, (DWORD)stdin_len, &written, NULL);
        CloseHandle(in_w);
        in_w = NULL;
    }

    while (out && out_cap > 1 && ReadFile(out_r, out + pos, (DWORD)(out_cap - 1 - pos), &got, NULL) && got > 0) {
        pos += got;
        if (pos >= out_cap - 1)
            break;
    }
    if (out && out_cap) out[pos] = 0;
    // The output is too large. Close the pipe, so that winluks.exe doesn't wait for somebody to
    // read the rest.
    CloseHandle(out_r); out_r = NULL;

    if (err_r && err_out && err_cap > 1) {
        while (ReadFile(err_r, err_out + epos, (DWORD)(err_cap - 1 - epos), &got, NULL) && got > 0) {
            epos += got;
            if (epos >= err_cap - 1)
                break;
        }
        err_out[epos] = 0;
        CloseHandle(err_r); err_r = NULL;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    ok = true;

cleanup:
    if (in_r) CloseHandle(in_r);
    if (in_w) CloseHandle(in_w);
    if (out_r) CloseHandle(out_r);
    if (out_w) CloseHandle(out_w);
    if (err_r) CloseHandle(err_r);
    if (err_w) CloseHandle(err_w);
    if (exit_code) *exit_code = code;
    return ok;
}
