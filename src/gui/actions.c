/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Unlocking and locking volumes, and showing balloon notifications. */

#include "tray.h"
#include <stdio.h>
#include <wchar.h>

void tray_show_balloon(const NOTIFYICONDATAW* base_nid, const WCHAR* title, const WCHAR* msg, DWORD flags) {
    NOTIFYICONDATAW nid = *base_nid;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = flags;
    wcsncpy(nid.szInfoTitle, title, ARRAYSIZE(nid.szInfoTitle) - 1);
    nid.szInfoTitle[ARRAYSIZE(nid.szInfoTitle) - 1] = 0;
    wcsncpy(nid.szInfo, msg, ARRAYSIZE(nid.szInfo) - 1);
    nid.szInfo[ARRAYSIZE(nid.szInfo) - 1] = 0;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void tray_do_unlock(HINSTANCE inst, const WCHAR* exe, const NOTIFYICONDATAW* nid, const tray_drive* d) {
    WCHAR prompt[256];
    if (d->label[0])
        _snwprintf(prompt, ARRAYSIZE(prompt), L"Passphrase for %ls (\"%ls\", %ls):", d->device, d->label, d->size);
    else
        _snwprintf(prompt, ARRAYSIZE(prompt), L"Passphrase for %ls (%ls, %ls):", d->device, d->type, d->size);
    prompt[ARRAYSIZE(prompt) - 1] = 0;

    for (;;) {
        WCHAR wpass[TRAY_MAX_PASS_CHARS + 1];
        char upass[TRAY_MAX_PASS_CHARS * 4 + 2];
        ZeroMemory(wpass, sizeof(wpass));
        ZeroMemory(upass, sizeof(upass));

        if (!tray_prompt_password(inst, prompt, wpass, ARRAYSIZE(wpass)))
            return;

        int ulen = WideCharToMultiByte(CP_UTF8, 0, wpass, -1, upass, sizeof(upass) - 2, NULL, NULL);
        SecureZeroMemory(wpass, sizeof(wpass));
        if (ulen <= 0) {
            SecureZeroMemory(upass, sizeof(upass));
            return;
        }
        upass[ulen - 1] = '\n';
        size_t send_len = (size_t)ulen;

        WCHAR args[128];
        if (d->uuid[0])
            _snwprintf(args, ARRAYSIZE(args), L"open UUID=%ls --json", d->uuid);
        else
            _snwprintf(args, ARRAYSIZE(args), L"open %ls --json", d->device);
        args[ARRAYSIZE(args) - 1] = 0;

        char out[2048], errbuf[2048];
        DWORD rc = 5;
        bool ran = tray_run_winluks(exe, args, upass, send_len, out, sizeof(out), errbuf, sizeof(errbuf), &rc);
        SecureZeroMemory(upass, sizeof(upass));

        if (!ran) {
            MessageBoxW(NULL, L"Failed to start winluks.exe.", L"WinLUKS", MB_OK | MB_ICONERROR);
            return;
        }

        if (rc == 0) {
            WCHAR letter = 0, fs[64] = L"", msg[192];
            tray_parse_open_json(out, &letter, fs, ARRAYSIZE(fs));
            if (letter && fs[0])
                _snwprintf(msg, ARRAYSIZE(msg), L"Unlocked %ls as %lc:\\ (%ls).", d->device, letter, fs);
            else if (letter)
                _snwprintf(msg, ARRAYSIZE(msg), L"Unlocked %ls as %lc:\\.", d->device, letter);
            else
                _snwprintf(msg, ARRAYSIZE(msg), L"Unlocked %ls.", d->device);
            msg[ARRAYSIZE(msg) - 1] = 0;
            tray_show_balloon(nid, L"WinLUKS - Drive Unlocked", msg, NIIF_INFO);
            return;
        }
        if (rc == 2) {
            if (MessageBoxW(NULL, L"Wrong passphrase. Try again?", L"WinLUKS", MB_RETRYCANCEL | MB_ICONWARNING) == IDRETRY)
                continue;
            return;
        }

        WCHAR werr[2048];
        tray_utf8_to_wide(errbuf[0] ? errbuf : out, werr, ARRAYSIZE(werr));
        MessageBoxW(NULL, werr[0] ? werr : L"Could not unlock drive.", L"WinLUKS", MB_OK | MB_ICONERROR);
        return;
    }
}

void tray_do_lock(const WCHAR* exe, const NOTIFYICONDATAW* nid, const tray_drive* d) {
    WCHAR target[32], args[128];
    if (d->letter)
        _snwprintf(target, ARRAYSIZE(target), L"%lc:", d->letter);
    else
        _snwprintf(target, ARRAYSIZE(target), L"%u", d->vol_num);
    target[ARRAYSIZE(target) - 1] = 0;

    _snwprintf(args, ARRAYSIZE(args), L"close %ls", target);
    args[ARRAYSIZE(args) - 1] = 0;

    char out[2048], errbuf[2048];
    DWORD rc = 5;
    if (!tray_run_winluks(exe, args, NULL, 0, out, sizeof(out), errbuf, sizeof(errbuf), &rc)) {
        MessageBoxW(NULL, L"Failed to start winluks.exe.", L"WinLUKS", MB_OK | MB_ICONERROR);
        return;
    }

    if (rc == 4) {
        WCHAR q[256];
        _snwprintf(q, ARRAYSIZE(q), L"Drive %ls is in use. Force close?\n(Open files may lose unsaved changes.)", target);
        q[ARRAYSIZE(q) - 1] = 0;
        if (MessageBoxW(NULL, q, L"WinLUKS", MB_YESNO | MB_ICONWARNING) == IDYES) {
            _snwprintf(args, ARRAYSIZE(args), L"close %ls --force", target);
            args[ARRAYSIZE(args) - 1] = 0;
            tray_run_winluks(exe, args, NULL, 0, out, sizeof(out), errbuf, sizeof(errbuf), &rc);
        } else {
            return;
        }
    }

    if (rc == 0) {
        WCHAR msg[128];
        _snwprintf(msg, ARRAYSIZE(msg), L"Locked %ls (%ls).", target, d->device);
        msg[ARRAYSIZE(msg) - 1] = 0;
        tray_show_balloon(nid, L"WinLUKS - Drive Locked", msg, NIIF_INFO);
    } else {
        WCHAR werr[2048];
        tray_utf8_to_wide(errbuf[0] ? errbuf : out, werr, ARRAYSIZE(werr));
        MessageBoxW(NULL, werr[0] ? werr : L"Could not lock drive.", L"WinLUKS", MB_OK | MB_ICONERROR);
    }
}
