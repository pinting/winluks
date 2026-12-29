/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Reading passphrases and key files. */

#include "cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------------
 * Passphrases and key files
 * ------------------------------------------------------------------------ */

static bool stdin_is_console(void) {
    DWORD mode;

    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
}

// Reads a passphrase as UTF-8 without the newline. This is either from the console with echo turned
// off, or one line from a pipe.
int cli_read_passphrase(const char* prompt, uint8_t* out, size_t* outlen) {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);

    if (stdin_is_console()) {
        WCHAR* buf = luks_secure_alloc((MAX_PASSPHRASE + 2) * sizeof(WCHAR));
        DWORD mode, got = 0;
        int n;

        if (!buf)
            return -1;

        fprintf(stderr, "%s", prompt);
        fflush(stderr);

        GetConsoleMode(in, &mode);
        SetConsoleMode(in, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);

        if (!ReadConsoleW(in, buf, MAX_PASSPHRASE + 1, &got, NULL))
            got = 0;

        SetConsoleMode(in, mode);
        fprintf(stderr, "\n");

        while (got > 0 && (buf[got - 1] == L'\n' || buf[got - 1] == L'\r'))
            got--;

        n = got ? WideCharToMultiByte(CP_UTF8, 0, buf, (int)got, (char*)out, MAX_PASSPHRASE * 4, NULL, NULL) : 0;
        luks_secure_free(buf, (MAX_PASSPHRASE + 2) * sizeof(WCHAR));

        if (got && n <= 0)
            return -1;

        *outlen = (size_t)n;
        return 0;
    } else {
        // This isn't a console, so read everything up to the first newline, as cryptsetup does.
        size_t n = 0;
        DWORD got;
        uint8_t c;

        while (n < MAX_PASSPHRASE * 4) {
            if (!ReadFile(in, &c, 1, &got, NULL) || got == 0)
                break;
            if (c == '\n')
                break;
            out[n++] = c;
        }

        if (n > 0 && out[n - 1] == '\r')
            n--;

        *outlen = n;
        return 0;
    }
}

// Reads a key file. As in cryptsetup these are raw bytes including any newlines, and "-" means
// stdin.
int cli_read_keyfile(const WCHAR* path, uint64_t offset, uint64_t size, uint8_t* out, size_t* outlen) {
    HANDLE h;
    size_t n = 0;
    uint64_t skipped = 0;
    bool close = false;
    uint64_t limit = size ? size : MAX_KEYFILE;

    if (limit > MAX_KEYFILE)
        limit = MAX_KEYFILE;

    if (!wcscmp(path, L"-"))
        h = GetStdHandle(STD_INPUT_HANDLE);
    else {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            cli_print_error("can't open the key file", GetLastError());
            return -1;
        }
        close = true;
    }

    while (skipped < offset) {
        uint8_t tmp[4096];
        DWORD want = offset - skipped > sizeof(tmp) ? sizeof(tmp) : (DWORD)(offset - skipped), got;

        if (!ReadFile(h, tmp, want, &got, NULL) || got == 0)
            break;
        skipped += got;
    }

    while (n < limit) {
        DWORD want = limit - n > 65536 ? 65536 : (DWORD)(limit - n), got;

        if (!ReadFile(h, out + n, want, &got, NULL) || got == 0)
            break;
        n += got;
    }

    if (close)
        CloseHandle(h);

    if (skipped < offset || (size && n < size)) {
        fprintf(stderr, "winluks: the key file is too short\n");
        return -1;
    }

    *outlen = n;
    return 0;
}

/* ------------------------------------------------------------------------
 * Commands
 * ------------------------------------------------------------------------ */

