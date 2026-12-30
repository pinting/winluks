/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Helpers for formatting, JSON output, the control device and reading headers. */

#include "cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void cli_print_error(const char* what, DWORD err) {
    WCHAR msg[512];

    if (!FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, err, 0, msg, 512, NULL))
        msg[0] = 0;

    // remove the newline added by FormatMessage
    for (size_t l = wcslen(msg); l > 0 && (msg[l - 1] == L'\n' || msg[l - 1] == L'\r'); l--)
        msg[l - 1] = 0;

    fprintf(stderr, "winluks: %s: %ls (error %lu)\n", what, msg, err);
}

void cli_hibernation_message(void) {
    fprintf(stderr,
            "winluks: hibernation is on (Windows' fast startup, which makes \"Shut down\" hibernate, needs it too):\n"
            "the container would stay mounted, its key would be written to the hibernation file, and changes made\n"
            "to it elsewhere (Linux) in the meantime would be corrupted. Turn it off first (as administrator),\n"
            "then open again:\n"
            "  powercfg /hibernate off      (turns off fast startup as well)\n");
}

void cli_removable_message(void) {
    fprintf(stderr,
            "winluks: this is a USB or removable disk, and WinLUKS was installed not to open containers on those:\n"
            "pulling one out while it's open can lose data and crash Windows. To allow them all the same, install\n"
            "again with the option (as administrator); always close the container before unplugging the disk:\n"
            "  install.bat --allow-removable\n");
}

int cli_exit_code_for(DWORD err) {
    switch (err) {
        case ERROR_BUSY:
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_DEVICE_IN_USE:
        case ERROR_ALREADY_EXISTS:
            return EXIT_BUSY;
        case ERROR_UNRECOGNIZED_VOLUME:
        case ERROR_NOT_SUPPORTED:
            return EXIT_UNSUPPORTED;
        default:
            return EXIT_ERROR;
    }
}

void cli_format_uuid(const uint8_t* u, char* out) {
    luks_format_uuid(u, out);
}

const char* cli_mode_name(uint32_t mode) {
    switch (mode) {
        case WINLUKS_MODE_XTS_PLAIN64:
            return "xts";
        case WINLUKS_MODE_CBC_ESSIV_SHA256:
            return "cbc-essiv:sha256";
        case WINLUKS_MODE_CBC_PLAIN64:
            return "cbc-plain64";
        default:
            return "?";
    }
}

void cli_format_size(uint64_t v, char* out, size_t len) {
    const char* units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double d = (double)v;
    int u = 0;

    while (d >= 1024 && u < 4) {
        d /= 1024;
        u++;
    }

    snprintf(out, len, u ? "%.1f %s" : "%.0f %s", d, units[u]);
}

bool cli_parse_u64(const WCHAR* s, uint64_t* v) {
    WCHAR* end;

    if (!*s)
        return false;

    *v = wcstoull(s, &end, 0);

    return *end == 0;
}


void cli_json_str(const char* s) {
    putchar('"');
    if (s) {
        for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
            switch (*p) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout);  break;
                case '\f': fputs("\\f", stdout);  break;
                case '\n': fputs("\\n", stdout);  break;
                case '\r': fputs("\\r", stdout);  break;
                case '\t': fputs("\\t", stdout);  break;
                default:
                    if (*p < 0x20)
                        printf("\\u%04x", *p);
                    else
                        putchar(*p);
                    break;
            }
        }
    }
    putchar('"');
}

void cli_print_text(FILE* f, const char* s) {
    for (; *s; s++) {
        const unsigned char c = (unsigned char)*s, next = (unsigned char)s[1];

        if (c == 0xC2 && next >= 0x80 && next < 0xA0) { // U+0080 to U+009F
            fputc('?', f);
            s++;
        } else
            fputc(c < 0x20 || c == 0x7F ? '?' : c, f);
    }
}

void cli_json_wstr(const WCHAR* ws) {
    if (!ws || !ws[0]) {
        fputs("\"\"", stdout);
        return;
    }
    int need = WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (need <= 0) {
        fputs("\"\"", stdout);
        return;
    }
    char* tmp = malloc((size_t)need);
    if (!tmp) {
        fputs("\"\"", stdout);
        return;
    }
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, tmp, need, NULL, NULL);
    cli_json_str(tmp);
    free(tmp);
}

bool cli_parse_json_only_flag(int argc, WCHAR** argv, bool* json) {
    *json = false;
    for (int i = 0; i < argc; i++) {
        if (!wcscmp(argv[i], L"--json"))
            *json = true;
        else
            return false;
    }
    return true;
}


int cli_need_control(HANDLE* ctl) {
    DWORD err = wl_open_control(ctl);

    if (err != ERROR_SUCCESS) {
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            fprintf(stderr, "winluks: the driver isn't installed (run install.bat)\n");
        else if (err == ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
            fprintf(stderr, "winluks: the driver is still unloading (stop pending); try again later\n");
        else
            cli_print_error("can't open the driver", err);
        return EXIT_ERROR;
    }

    return EXIT_OK;
}


winluks_list_reply* cli_get_volumes(HANDLE ctl) {
    winluks_list_reply* l = NULL;

    if (wl_driver_list(ctl, &l) != ERROR_SUCCESS)
        return NULL;

    return l;
}


// Reads and checks the header, either from the device or from a detached header file.
int cli_load_header(const WCHAR* devarg, const WCHAR* header_file, WCHAR* nt_path, wl_reader* dev, wl_reader* hdr_rd,
                       luks_header* hdr) {
    char err[256];
    DWORD e;
    int r;

    e = wl_resolve_device(devarg, nt_path, MAX_PATH, NULL);
    if (e) {
        if (e == ERROR_INVALID_PARAMETER)
            fprintf(stderr, "winluks: \"%ls\" isn't a device (see \"winluks list\")\n", devarg);
        else
            cli_print_error("can't find the device", e);
        return e == ERROR_INVALID_PARAMETER ? EXIT_USAGE : EXIT_ERROR;
    }

    e = wl_reader_open_device(nt_path, dev);
    if (e) {
        if (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION)
            fprintf(stderr, "winluks: can't read %ls: it is in use (already open?) or you aren't an administrator\n", nt_path);
        else
            cli_print_error("can't open the device", e);
        return e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION ? EXIT_BUSY : EXIT_ERROR;
    }

    if (header_file) {
        e = wl_reader_open_file(header_file, hdr_rd);
        if (e) {
            cli_print_error("can't open the header file", e);
            wl_reader_close(dev);
            return EXIT_ERROR;
        }
    } else
        *hdr_rd = *dev;

    // for a detached header, the sizes get checked against the data device
    r = luks_read_header(wl_reader_read, hdr_rd, header_file ? 0 : dev->size, hdr, err, sizeof(err));
    if (r != LUKS_OK) {
        if (r == LUKS_ERR_FORMAT)
            fprintf(stderr, "winluks: %ls is not a LUKS container%s", header_file ? header_file : nt_path, err[0] ? ": " : "");
        else if (r == LUKS_ERR_UNSUPPORTED)
            fprintf(stderr, "winluks: unsupported LUKS container: ");
        else
            fprintf(stderr, "winluks: reading the header failed: %s ", luks_strerror(r));
        cli_print_text(stderr, err);
        fputc('\n', stderr);

        if (header_file)
            wl_reader_close(hdr_rd);
        wl_reader_close(dev);
        return r == LUKS_ERR_FORMAT || r == LUKS_ERR_UNSUPPORTED ? EXIT_UNSUPPORTED : EXIT_ERROR;
    }

    return EXIT_OK;
}

