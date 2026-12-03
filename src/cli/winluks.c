/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* winluks.exe: the command-line front end. */

#include "winapi.h"
#include "luks_foreign.h"
#include "luks_user.h"
#include "luks_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <io.h>
#include <fcntl.h>

#define EXIT_OK             0
#define EXIT_USAGE          1
#define EXIT_BADPASS        2
#define EXIT_UNSUPPORTED    3
#define EXIT_BUSY           4
#define EXIT_ERROR          5

#define MAX_PASSPHRASE      512
#define MAX_KEYFILE         (8 * 1024 * 1024)

static void print_error(const char* what, DWORD err) {
    WCHAR msg[512];

    if (!FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, err, 0, msg, 512, NULL))
        msg[0] = 0;

    // strip the trailing newline FormatMessage adds
    for (size_t l = wcslen(msg); l > 0 && (msg[l - 1] == L'\n' || msg[l - 1] == L'\r'); l--)
        msg[l - 1] = 0;

    fprintf(stderr, "winluks: %s: %ls (error %lu)\n", what, msg, err);
}

static void fast_startup_message(void) {
    fprintf(stderr,
            "winluks: Windows' fast startup is on, so \"Shut down\" hibernates Windows: the container would stay\n"
            "mounted, its key would be written to the hibernation file, and changes made to it elsewhere (Linux)\n"
            "in the meantime would be corrupted. Turn fast startup off first, then open again:\n"
            "  powercfg /hibernate off      (turns off hibernation, and with it fast startup), or\n"
            "  Control Panel > Power Options > Choose what the power buttons do > clear \"Turn on fast startup\"\n"
            "  (reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\" /v HiberbootEnabled /t REG_DWORD /d 0 /f)\n");
}

static int exit_code_for(DWORD err) {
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

static void format_uuid(const uint8_t* u, char* out) {
    luks_format_uuid(u, out);
}

static const char* mode_name(uint32_t mode) {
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

static void format_size(uint64_t v, char* out, size_t len) {
    const char* units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    double d = (double)v;
    int u = 0;

    while (d >= 1024 && u < 4) {
        d /= 1024;
        u++;
    }

    snprintf(out, len, u ? "%.1f %s" : "%.0f %s", d, units[u]);
}

static bool parse_u64(const WCHAR* s, uint64_t* v) {
    WCHAR* end;

    if (!*s)
        return false;

    *v = wcstoull(s, &end, 0);

    return *end == 0;
}

/* ------------------------------------------------------------------------
 * Passphrases and key files
 * ------------------------------------------------------------------------ */

static bool stdin_is_console(void) {
    DWORD mode;

    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
}

// Reads a passphrase with echo off (console) or one line from a pipe. UTF-8, no newline.
static int read_passphrase(const char* prompt, uint8_t* out, size_t* outlen) {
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
        // non-interactive: everything up to the first newline (as cryptsetup does)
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

// Key file: raw bytes, newlines included (cryptsetup semantics); "-" is stdin.
static int read_keyfile(const WCHAR* path, uint64_t offset, uint64_t size, uint8_t* out, size_t* outlen) {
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
            print_error("can't open the key file", GetLastError());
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

static void usage(void) {
    fprintf(stderr,
            "WinLUKS - open Linux LUKS1/LUKS2 containers as Windows volumes\n"
            "\n"
            "usage:\n"
            "  winluks list                          list disks and partitions, marking LUKS containers\n"
            "  winluks status                        show open containers\n"
            "  winluks dump <device>                 show a container's header\n"
            "  winluks open <device> [options]       unlock a container\n"
            "      --letter X | --no-letter          drive letter (default: the first free one)\n"
            "      --readonly                        read-only\n"
            "      --allow-discards                  pass TRIM through (reveals which blocks are unused)\n"
            "      --key-file F                      read the key from file F (\"-\": standard input)\n"
            "      --keyfile-offset N, --keyfile-size N\n"
            "      --key-slot N                      only try this key slot\n"
            "      --header F                        detached LUKS header file\n"
            "      --test-passphrase                 check the passphrase, don't open\n"
            "      --no-lock                         don't lock the underlying device (not recommended)\n"
            "  winluks close <X:|UUID|N|device> [--force]   lock a container (--force: even with open files)\n"
            "  winluks close --all [--force]\n"
            "  winluks install [winluks.sys]         install the driver (demand start)\n"
            "  winluks uninstall                     remove the driver\n"
            "  winluks version | log\n"
            "\n"
            "<device>: diskNpM (partition M of disk N), diskN (whole disk), \\\\.\\PhysicalDriveN,\n"
            "          UUID=<luks uuid>, PARTUUID=<GPT partition GUID> or an NT device path.\n"
            "          Disk numbers change when disks are added or removed: UUID= and PARTUUID= don't.\n"
            "exit codes: 0 ok, 1 usage, 2 wrong passphrase, 3 unsupported, 4 busy, 5 other error\n");
}

static int need_control(HANDLE* ctl) {
    DWORD err = wl_open_control(ctl);

    if (err != ERROR_SUCCESS) {
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            fprintf(stderr, "winluks: the driver isn't installed (run \"winluks install\" as administrator)\n");
        else if (err == ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
            fprintf(stderr, "winluks: the driver is still unloading (stop pending); try again later\n");
        else
            print_error("can't open the driver", err);
        return EXIT_ERROR;
    }

    return EXIT_OK;
}

static int cmd_version(void) {
    HANDLE ctl;
    winluks_version_reply v;
    DWORD err;
    int r = need_control(&ctl);

    if (r)
        return r;

    err = wl_driver_version(ctl, &v);
    CloseHandle(ctl);

    if (err) {
        print_error("IOCTL_WINLUKS_VERSION", err);
        return EXIT_ERROR;
    }

    printf("driver %u.%u.%u, ABI %u, crypto self-test %s, AES-NI %s, %u volume(s) open\n", v.driver_version >> 16,
           (v.driver_version >> 8) & 0xff, v.driver_version & 0xff, v.abi_version,
           v.selftest_ok ? "passed" : v.selftest_failed ? "FAILED" : "not run yet (no memory when the driver loaded; the next open runs it)",
           v.hw_aes ? "in use" : "not available", v.num_volumes);

    return v.abi_version == WINLUKS_ABI_VERSION ? EXIT_OK : EXIT_ERROR;
}

static int cmd_log(void) {
    HANDLE ctl;
    char* text;
    DWORD len, err;
    int r = need_control(&ctl);

    if (r)
        return r;

    err = wl_driver_log(ctl, &text, &len);
    CloseHandle(ctl);

    if (err) {
        print_error("IOCTL_WINLUKS_LOG", err);
        return EXIT_ERROR;
    }

    fwrite(text, 1, len, stdout);
    free(text);

    return EXIT_OK;
}

static winluks_list_reply* get_volumes(HANDLE ctl) {
    winluks_list_reply* l = NULL;

    if (wl_driver_list(ctl, &l) != ERROR_SUCCESS)
        return NULL;

    return l;
}

static int cmd_list(void) {
    wl_device* devs;
    size_t n, i;
    HANDLE ctl = INVALID_HANDLE_VALUE;
    winluks_list_reply* vols = NULL;

    if (wl_open_control(&ctl) == ERROR_SUCCESS)
        vols = get_volumes(ctl);

    wl_enum_devices(&devs, &n);

    printf("%-10s %10s  %-6s %-36s %s\n", "DEVICE", "SIZE", "TYPE", "UUID", "STATUS");

    for (i = 0; i < n; i++) {
        char size[32], uuid[40] = "", status[160] = "";
        const char* type = "-";

        format_size(devs[i].length, size, sizeof(size));

        if (devs[i].is_luks) {
            type = devs[i].luks_version == 1 ? "LUKS1" : "LUKS2";
            format_uuid(devs[i].uuid, uuid);
        } else if (!devs[i].accessible)
            type = "?";

        if (vols) {
            for (uint32_t j = 0; j < vols->returned; j++) {
                winluks_volume_info* v = &vols->volumes[j];

                if (!_wcsicmp((const WCHAR*)v->underlying, devs[i].nt_path) || (devs[i].is_luks && !memcmp(v->uuid, devs[i].uuid, 16))) {
                    WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, NULL, 0);

                    if (letter)
                        snprintf(status, sizeof(status), "open as %lc: (volume %u)", letter, v->volume_number);
                    else
                        snprintf(status, sizeof(status), "open (volume %u)", v->volume_number);
                    if (devs[i].is_luks == false)
                        type = "LUKS";
                    break;
                }
            }
        }

        if (!status[0] && devs[i].label[0])
            snprintf(status, sizeof(status), "label \"%s\"", devs[i].label);

        printf("%-10ls %10s  %-6s %-36s %s\n", devs[i].name, size, type, uuid, status);
    }

    free(devs);
    free(vols);
    if (ctl != INVALID_HANDLE_VALUE)
        CloseHandle(ctl);

    return EXIT_OK;
}

static int cmd_status(void) {
    HANDLE ctl;
    winluks_list_reply* vols;
    int r = need_control(&ctl);

    if (r)
        return r;

    vols = get_volumes(ctl);
    {
        winluks_version_reply v;

        if (!wl_driver_version(ctl, &v) && v.power_closes)
            printf("%u volume(s) were closed before Windows went to sleep or hibernated (hibernation is on, so the\n"
                   "hibernation file could have been written), since the driver was loaded\n", v.power_closes);
    }
    CloseHandle(ctl);

    if (!vols) {
        fprintf(stderr, "winluks: can't list volumes\n");
        return EXIT_ERROR;
    }

    if (vols->returned == 0)
        printf("no containers are open\n");

    for (uint32_t i = 0; i < vols->returned; i++) {
        winluks_volume_info* v = &vols->volumes[i];
        char uuid[40], size[32];
        WCHAR volname[80];
        WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, volname, 80);
        static const char* states[] = { "?", "active", "closing", "dead" };

        format_uuid(v->uuid, uuid);
        format_size(v->length, size, sizeof(size));

        printf("volume %u: %s\n", v->volume_number, v->state <= 3 ? states[v->state] : "?");
        printf("  drive:        %lc%s\n", letter ? letter : L'-', letter ? ":" : "");
        printf("  volume name:  %ls\n", volname[0] ? volname : L"-");
        printf("  device:       %ls\n", (const WCHAR*)v->device_name);
        printf("  underlying:   %ls\n", (const WCHAR*)v->underlying);
        printf("  LUKS:         LUKS%u, UUID %s\n", v->luks_version, uuid);
        printf("  cipher:       aes-%s (AES-%u), %u-byte encryption sectors%s\n", mode_name(v->mode), v->key_bits,
               v->enc_sector_size, (v->vflags & WINLUKS_VFLAG_HW_AES) ? ", AES-NI" : "");
        printf("  size:         %s (%llu bytes, %u-byte sectors), data at offset %llu\n", size, (unsigned long long)v->length,
               v->sector_size, (unsigned long long)v->payload_offset);
        printf("  flags:        %s%s%s%s%s\n", (v->vflags & WINLUKS_VFLAG_READONLY) ? "read-only " : "read-write ",
               (v->vflags & WINLUKS_VFLAG_DISCARDS) ? ((v->vflags & WINLUKS_VFLAG_LOWER_TRIM) ? "discards " : "discards(no-TRIM-on-disk) ") : "", (v->vflags & WINLUKS_VFLAG_LOCKED_LOWER) ? "locked " : "",
               (v->vflags & WINLUKS_VFLAG_REMOVABLE) ? "removable " : "", (v->vflags & WINLUKS_VFLAG_DETACHED_HEADER) ? "detached-header" : "");
        printf("  I/O:          %llu reads (%llu bytes), %llu writes (%llu bytes), %llu flushes, %lu trims, %llu errors\n",
               (unsigned long long)v->reads, (unsigned long long)v->bytes_read, (unsigned long long)v->writes,
               (unsigned long long)v->bytes_written, (unsigned long long)v->flushes, (unsigned long)v->trims,
               (unsigned long long)v->errors);
    }

    free(vols);

    return EXIT_OK;
}

// Reads and checks the header from the device (or a detached header file).
static int load_header(const WCHAR* devarg, const WCHAR* header_file, WCHAR* nt_path, wl_reader* dev, wl_reader* hdr_rd,
                       luks_header* hdr) {
    char err[256];
    DWORD e;
    int r;

    e = wl_resolve_device(devarg, nt_path, MAX_PATH, NULL);
    if (e) {
        if (e == ERROR_INVALID_PARAMETER)
            fprintf(stderr, "winluks: \"%ls\" isn't a device (see \"winluks list\")\n", devarg);
        else
            print_error("can't find the device", e);
        return e == ERROR_INVALID_PARAMETER ? EXIT_USAGE : EXIT_ERROR;
    }

    e = wl_reader_open_device(nt_path, dev);
    if (e) {
        if (e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION)
            fprintf(stderr, "winluks: can't read %ls: it is in use (already open?) or you aren't an administrator\n", nt_path);
        else
            print_error("can't open the device", e);
        return e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION ? EXIT_BUSY : EXIT_ERROR;
    }

    if (header_file) {
        e = wl_reader_open_file(header_file, hdr_rd);
        if (e) {
            print_error("can't open the header file", e);
            wl_reader_close(dev);
            return EXIT_ERROR;
        }
    } else
        *hdr_rd = *dev;

    // with a detached header, the size checks are against the data device
    r = luks_read_header(wl_reader_read, hdr_rd, header_file ? 0 : dev->size, hdr, err, sizeof(err));
    if (r != LUKS_OK) {
        if (r == LUKS_ERR_FORMAT)
            fprintf(stderr, "winluks: %ls is not a LUKS container%s%s\n", header_file ? header_file : nt_path, err[0] ? ": " : "", err);
        else if (r == LUKS_ERR_UNSUPPORTED)
            fprintf(stderr, "winluks: unsupported LUKS container: %s\n", err);
        else
            fprintf(stderr, "winluks: reading the header failed: %s %s\n", luks_strerror(r), err);

        if (header_file)
            wl_reader_close(hdr_rd);
        wl_reader_close(dev);
        return r == LUKS_ERR_FORMAT || r == LUKS_ERR_UNSUPPORTED ? EXIT_UNSUPPORTED : EXIT_ERROR;
    }

    return EXIT_OK;
}

static const char* kdf_name(int t) {
    switch (t) {
        case LUKS_KDF_PBKDF2:
            return "pbkdf2";
        case LUKS_KDF_ARGON2I:
            return "argon2i";
        case LUKS_KDF_ARGON2ID:
            return "argon2id";
        default:
            return "?";
    }
}

static int cmd_dump(int argc, WCHAR** argv) {
    WCHAR nt_path[MAX_PATH];
    const WCHAR* header_file = NULL;
    const WCHAR* devarg = NULL;
    wl_reader dev, hrd;
    luks_header* hdr;
    int r, i;

    for (i = 0; i < argc; i++) {
        if (!wcscmp(argv[i], L"--header") && i + 1 < argc)
            header_file = argv[++i];
        else if (!devarg)
            devarg = argv[i];
        else {
            usage();
            return EXIT_USAGE;
        }
    }

    if (!devarg) {
        usage();
        return EXIT_USAGE;
    }

    hdr = calloc(1, sizeof(luks_header));
    if (!hdr)
        return EXIT_ERROR;

    r = load_header(devarg, header_file, nt_path, &dev, &hrd, hdr);
    if (r) {
        free(hdr);
        return r;
    }

    printf("device:         %ls (%llu bytes)\n", nt_path, (unsigned long long)dev.size);
    printf("version:        %d\n", hdr->version);
    printf("UUID:           %s\n", hdr->uuid_str);
    if (hdr->version == 2) {
        printf("label:          %s\n", hdr->label[0] ? hdr->label : "(none)");
        printf("subsystem:      %s\n", hdr->subsystem[0] ? hdr->subsystem : "(none)");
        printf("header size:    %llu (primary %s, secondary %s), seqid %llu\n", (unsigned long long)hdr->hdr_size,
               hdr->primary_valid ? "ok" : "BAD", hdr->secondary_valid ? "ok" : "BAD", (unsigned long long)hdr->seqid);
    }
    printf("cipher:         %s\n", hdr->cipher_spec);
    printf("sector size:    %u\n", hdr->sector_size);
    printf("data offset:    %llu\n", (unsigned long long)hdr->payload_offset);
    if (hdr->payload_length)
        printf("data length:    %llu\n", (unsigned long long)hdr->payload_length);
    else
        printf("data length:    (rest of the device)\n");
    if (hdr->iv_tweak)
        printf("IV tweak:       %llu\n", (unsigned long long)hdr->iv_tweak);
    if (hdr->persistent_allow_discards)
        printf("flags:          allow-discards\n");

    printf("key slots:\n");
    for (i = 0; i < hdr->num_slots; i++) {
        const luks_keyslot* s = &hdr->slots[i];

        printf("  %2d: %s, %u-bit key, %s", s->id, s->usable ? "usable" : "unusable", s->key_size * 8, kdf_name(s->kdf.type));
        if (s->kdf.type == LUKS_KDF_PBKDF2)
            printf(" %s, %u iterations", luks_hash_name(s->kdf.hash), s->kdf.iterations);
        else
            printf(" time %u, memory %u KiB, threads %u", s->kdf.time, s->kdf.memory, s->kdf.cpus);
        if (hdr->version == 2)
            printf(", priority %d", s->priority);
        if (s->note[0])
            printf(" (%s)", s->note);
        printf("\n");
    }

    if (hdr->unsupported[0])
        printf("NOT SUPPORTED:  %s\n", hdr->unsupported);

    r = hdr->unsupported[0] ? EXIT_UNSUPPORTED : EXIT_OK;

    if (header_file)
        wl_reader_close(&hrd);
    wl_reader_close(&dev);
    free(hdr);

    return r;
}

typedef struct {
    const WCHAR* device;
    const WCHAR* key_file;
    const WCHAR* header;
    uint64_t keyfile_offset, keyfile_size;
    int key_slot;
    WCHAR letter;
    bool no_letter, readonly, discards, test_only, no_lock;
} open_opts;

static int assign_letter(const WCHAR* devname, const open_opts* o, WCHAR* assigned) {
    WCHAR cur = 0, link[32];
    DWORD err;
    int i;

    *assigned = 0;

    // the mount manager may have restored a remembered letter, or picked one itself
    for (i = 0; i < 20 && !cur; i++) {
        WCHAR volname[80];

        cur = wl_device_letter(devname, volname, 80);
        if (cur || volname[0])
            break;
        Sleep(100);
    }

    if (o->no_letter || (o->letter && cur && cur != o->letter)) {
        if (cur) {
            _snwprintf(link, 32, L"\\DosDevices\\%lc:", cur);
            wl_mm_delete_point(link);
        }
        cur = 0;
    }

    if (o->no_letter)
        return EXIT_OK;

    if (!cur) {
        WCHAR want = o->letter ? o->letter : wl_first_free_letter();

        if (!want) {
            fprintf(stderr, "winluks: no free drive letter; the volume is reachable through its volume name\n");
            return EXIT_OK;
        }

        _snwprintf(link, 32, L"\\DosDevices\\%lc:", want);
        err = wl_mm_create_point(link, devname);
        if (err) {
            if (o->letter) {
                // asked for that letter (a script may rely on it): the caller closes the volume again
                fprintf(stderr, "winluks: can't assign %lc: (error %lu)\n", want, err);
                return exit_code_for(err);
            }
            fprintf(stderr, "winluks: can't assign %lc: (error %lu); the volume is open without a drive letter\n", want, err);
            return EXIT_OK;
        }

        cur = want;
    }

    *assigned = cur;
    return EXIT_OK;
}

static int cmd_open(int argc, WCHAR** argv) {
    open_opts o;
    WCHAR nt_path[MAX_PATH];
    wl_reader dev, hrd;
    luks_header* hdr = NULL;
    uint8_t* pass = NULL;
    uint8_t* key = NULL;
    size_t passlen = 0, passcap = MAX_KEYFILE;
    uint32_t key_len = 0;
    int slot_used = -1, r, i;
    winluks_open_request* req = NULL;
    winluks_open_reply reply;
    HANDLE ctl = INVALID_HANDLE_VALUE;
    DWORD err;
    uint64_t payload_length;
    bool have_dev = false;

    memset(&o, 0, sizeof(o));
    o.key_slot = -1;

    for (i = 0; i < argc; i++) {
        const WCHAR* a = argv[i];

        if (!wcscmp(a, L"--letter") && i + 1 < argc) {
            const WCHAR* l = argv[++i];

            if (!iswalpha(l[0]) || (l[1] && (l[1] != L':' || l[2]))) {
                usage();
                return EXIT_USAGE;
            }
            o.letter = towupper(l[0]);
        } else if (!wcscmp(a, L"--no-letter"))
            o.no_letter = true;
        else if (!wcscmp(a, L"--readonly") || !wcscmp(a, L"-r"))
            o.readonly = true;
        else if (!wcscmp(a, L"--allow-discards"))
            o.discards = true;
        else if (!wcscmp(a, L"--key-file") && i + 1 < argc)
            o.key_file = argv[++i];
        else if (!wcscmp(a, L"--keyfile-offset") && i + 1 < argc) {
            if (!parse_u64(argv[++i], &o.keyfile_offset)) {
                usage();
                return EXIT_USAGE;
            }
        } else if (!wcscmp(a, L"--keyfile-size") && i + 1 < argc) {
            if (!parse_u64(argv[++i], &o.keyfile_size) || o.keyfile_size > MAX_KEYFILE) {
                usage();
                return EXIT_USAGE;
            }
        } else if (!wcscmp(a, L"--key-slot") && i + 1 < argc) {
            uint64_t v;

            if (!parse_u64(argv[++i], &v) || v >= LUKS_MAX_KEYSLOTS) {
                usage();
                return EXIT_USAGE;
            }
            o.key_slot = (int)v;
        } else if (!wcscmp(a, L"--header") && i + 1 < argc)
            o.header = argv[++i];
        else if (!wcscmp(a, L"--test-passphrase"))
            o.test_only = true;
        else if (!wcscmp(a, L"--no-lock"))
            o.no_lock = true;
        else if (a[0] == L'-' && a[1] == L'-') {
            usage();
            return EXIT_USAGE;
        } else if (!o.device)
            o.device = a;
        else {
            usage();
            return EXIT_USAGE;
        }
    }

    if (!o.device || (o.no_letter && o.letter)) {
        usage();
        return EXIT_USAGE;
    }

    err = wl_enable_privilege(L"SeManageVolumePrivilege");
    if (err && !o.test_only) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    /* Before asking for the passphrase: the driver would refuse anyway. (WINLUKS_TEST_SKIP_POWER_CHECK
     * leaves the refusal to the driver, so the tests can check that it does refuse.) */
    if (!o.test_only && !_wgetenv(L"WINLUKS_TEST_SKIP_POWER_CHECK") && wl_fast_startup_on()) {
        fast_startup_message();
        return EXIT_ERROR;
    }

    hdr = calloc(1, sizeof(luks_header));
    if (!hdr)
        return EXIT_ERROR;

    r = load_header(o.device, o.header, nt_path, &dev, &hrd, hdr);
    if (r)
        goto end;
    have_dev = true;

    /* A detached header can't tell whether the device is the right one; one that holds a
     * partition table or a file system certainly isn't (disk numbers change when disks come
     * and go). The driver checks this too. */
    if (o.header && !_wgetenv(L"WINLUKS_TEST_SKIP_DEVICE_CHECK")) {
        uint8_t probe[LUKS_FOREIGN_PROBE_BYTES];
        size_t plen = dev.size < sizeof(probe) ? (size_t)(dev.size - dev.size % 512) : sizeof(probe);
        const char* what;

        if (plen >= 512 && wl_reader_read(&dev, 0, probe, plen) == 0 &&
            (what = luks_foreign_signature(probe, plen, dev.sector, dev.size, hdr->uuid))) {
            fprintf(stderr, "winluks: %ls holds %s, not the data of this container: wrong device? (Disk numbers "
                    "change when disks are added or removed; PARTUUID=<partition GUID> names a GPT partition for good.)\n",
                    o.device, what);
            r = EXIT_UNSUPPORTED;
            goto end;
        }
    }

    if (hdr->unsupported[0]) {
        fprintf(stderr, "winluks: unsupported LUKS container: %s\n", hdr->unsupported);
        r = EXIT_UNSUPPORTED;
        goto end;
    }

    // the data area, checked against the data device
    if (hdr->payload_offset >= dev.size) {
        fprintf(stderr, "winluks: the data area starts beyond the end of the device\n");
        r = EXIT_UNSUPPORTED;
        goto end;
    }

    if (hdr->payload_length) {
        if (hdr->payload_length > dev.size - hdr->payload_offset) {
            fprintf(stderr, "winluks: the data area extends beyond the end of the device\n");
            r = EXIT_UNSUPPORTED;
            goto end;
        }
        payload_length = hdr->payload_length;
    } else
        payload_length = 0;

    {
        uint64_t len = payload_length ? payload_length : (dev.size - hdr->payload_offset) & ~((uint64_t)hdr->sector_size - 1);

        if (len == 0) {
            fprintf(stderr, "winluks: the data area is empty\n");
            r = EXIT_UNSUPPORTED;
            goto end;
        }

        // "plain" IVs are the sector number truncated to 32 bits, as in dm-crypt: past 2 TiB they
        // repeat. That is the format (Linux reads and writes such containers the same way), so
        // open it, but say what it means.
        if (hdr->iv_32bit && hdr->iv_tweak + (len >> 9) > 0x100000000ULL)
            fprintf(stderr, "winluks: warning: %s repeats its IVs every 2 TiB, so this container's data past 2 TiB is "
                    "less well protected (as on Linux); re-encrypting it with %.*s-plain64 avoids that\n", hdr->cipher_spec,
                    (int)(strrchr(hdr->cipher_spec, '-') ? strrchr(hdr->cipher_spec, '-') - hdr->cipher_spec : 0), hdr->cipher_spec);
    }

    pass = luks_secure_alloc(passcap);
    key = luks_secure_alloc(LUKS_MAX_KEY);
    if (!pass || !key) {
        r = EXIT_ERROR;
        goto end;
    }

    if (o.key_file) {
        if (read_keyfile(o.key_file, o.keyfile_offset, o.keyfile_size, pass, &passlen)) {
            r = EXIT_ERROR;
            goto end;
        }
    } else {
        char prompt[128];

        snprintf(prompt, sizeof(prompt), "Enter passphrase for %ls: ", o.device);
        if (read_passphrase(prompt, pass, &passlen)) {
            r = EXIT_ERROR;
            goto end;
        }
    }

    r = luks_unlock(hdr, wl_reader_read, &hrd, pass, passlen, o.key_slot, key, &key_len, &slot_used);
    luks_burn_stack();          // the KDF's and the AF merge's leftovers below this frame
    luks_wipe(pass, passcap);

    if (r == LUKS_ERR_NOKEY) {
        fprintf(stderr, "winluks: no key available with this passphrase\n");
        r = EXIT_BADPASS;
        goto end;
    } else if (r != LUKS_OK) {
        fprintf(stderr, "winluks: unlocking failed: %s\n", luks_strerror(r));
        r = r == LUKS_ERR_UNSUPPORTED ? EXIT_UNSUPPORTED : EXIT_ERROR;
        goto end;
    }

    if (o.test_only) {
        printf("key slot %d unlocked\n", slot_used);
        r = EXIT_OK;
        goto end;
    }

    // the driver opens the device itself (and locks it); let go of ours
    if (o.header)
        wl_reader_close(&hrd);
    wl_reader_close(&dev);
    have_dev = false;

    req = luks_secure_alloc(sizeof(winluks_open_request));
    if (!req) {
        r = EXIT_ERROR;
        goto end;
    }

    req->abi_version = WINLUKS_ABI_VERSION;
    req->flags = (o.readonly ? WINLUKS_OPEN_READONLY : 0) | ((o.discards || hdr->persistent_allow_discards) ? WINLUKS_OPEN_ALLOW_DISCARDS : 0) |
                 (o.header ? WINLUKS_OPEN_DETACHED_HEADER : 0) | (o.no_lock ? WINLUKS_OPEN_NO_LOCK : 0) |
                 (hdr->iv_32bit ? WINLUKS_OPEN_IV_32BIT : 0);
    req->luks_version = (uint32_t)hdr->version;
    req->cipher = hdr->cipher;
    req->mode = hdr->mode;
    req->sector_size = hdr->sector_size;
    req->key_len = key_len;
    req->payload_offset = hdr->payload_offset;
    req->payload_length = payload_length;
    req->iv_tweak = hdr->iv_tweak;
    req->header_offset = (hdr->version == 2 && !hdr->primary_valid) ? hdr->hdr_size : 0;
    memcpy(req->uuid, hdr->uuid, 16);
    memcpy(req->key, key, key_len);
    luks_wipe(key, LUKS_MAX_KEY);

    if (wcslen(nt_path) >= WINLUKS_MAX_PATH) {
        r = EXIT_USAGE;
        goto end;
    }
    wcscpy((WCHAR*)req->device_path, nt_path);

    r = need_control(&ctl);
    if (r)
        goto end;

    err = wl_driver_open(ctl, req, &reply);
    luks_wipe(req, sizeof(winluks_open_request));
    luks_burn_stack();

    if (err) {
        switch (err) {
            case ERROR_BUSY:
                fprintf(stderr, "winluks: %ls is in use (or already open): close programs using it and try again\n", nt_path);
                break;
            case ERROR_ALREADY_EXISTS:
            case ERROR_DUP_NAME:
                fprintf(stderr, "winluks: a container with this UUID is already open\n");
                break;
            case ERROR_UNRECOGNIZED_VOLUME:
                if (o.header)
                    fprintf(stderr, "winluks: the driver found a partition table, a file system or another container on %ls: "
                            "it isn't the data of this container\n", nt_path);
                else
                    fprintf(stderr, "winluks: the driver didn't find the LUKS header it was told about\n");
                break;
            case ERROR_MEDIA_CHANGED:   // STATUS_MEDIA_CHANGED: the name now leads to another device
                fprintf(stderr, "winluks: %ls changed while it was being opened (a disk added or removed?): try again\n", nt_path);
                break;
            case ERROR_NOT_READY:       // STATUS_POWER_STATE_INVALID among others
                if (wl_fast_startup_on())
                    fast_startup_message();
                else
                    print_error("the driver refused to open the container (if Windows is going to sleep or hibernate, "
                                "open it when it's back)", err);
                break;
            default:
                print_error("the driver refused to open the container", err);
                break;
        }

        r = exit_code_for(err);
        goto end;
    }

    {
        WCHAR letter = 0, root[4], fsname[MAX_PATH + 1] = L"";

        r = assign_letter((const WCHAR*)reply.device_name, &o, &letter);
        if (r) {
            DWORD cerr = wl_driver_close(ctl, reply.volume_number, NULL, WINLUKS_CLOSE_FORCE);

            if (cerr)
                print_error("closing the volume again failed", cerr);
            else
                fprintf(stderr, "winluks: closed the volume again\n");
            goto end;
        }

        if (letter) {
            root[0] = letter;
            root[1] = L':';
            root[2] = L'\\';
            root[3] = 0;

            wl_notify_shell(letter, true);

            // mounting happens on first access: find out what's there
            if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fsname, MAX_PATH + 1))
                fsname[0] = 0;

            printf("opened %ls as %lc: (volume %u, %ls)\n", o.device, letter, reply.volume_number, fsname[0] ? fsname : L"no file system recognized");
        } else
            printf("opened %ls as %ls (volume %u)\n", o.device, (const WCHAR*)reply.device_name, reply.volume_number);
    }

    r = EXIT_OK;

end:
    if (have_dev) {
        if (o.header)
            wl_reader_close(&hrd);
        wl_reader_close(&dev);
    }
    if (pass)
        luks_secure_free(pass, passcap);
    if (key)
        luks_secure_free(key, LUKS_MAX_KEY);
    if (req)
        luks_secure_free(req, sizeof(winluks_open_request));
    if (ctl != INVALID_HANDLE_VALUE)
        CloseHandle(ctl);
    free(hdr);

    return r;
}

// Finds the volume a close argument refers to: "X:", a volume number, UUID or device.
static winluks_volume_info* find_volume(winluks_list_reply* vols, const WCHAR* arg) {
    WCHAR nt_path[MAX_PATH];
    uint8_t uuid[16];
    uint32_t i;

    if (iswalpha(arg[0]) && (arg[1] == 0 || (arg[1] == L':' && (arg[2] == 0 || (arg[2] == L'\\' && arg[3] == 0))))) {
        WCHAR letter = towupper(arg[0]);

        for (i = 0; i < vols->returned; i++)
            if (wl_device_letter((const WCHAR*)vols->volumes[i].device_name, NULL, 0) == letter)
                return &vols->volumes[i];

        return NULL;
    }

    if (iswdigit(arg[0])) {
        uint64_t n;

        if (parse_u64(arg, &n)) {
            for (i = 0; i < vols->returned; i++)
                if (vols->volumes[i].volume_number == n)
                    return &vols->volumes[i];
            return NULL;
        }
    }

    {
        const WCHAR* u = !_wcsnicmp(arg, L"UUID=", 5) ? arg + 5 : arg;
        char a[37];
        size_t k;

        if (wcslen(u) == 36) {
            for (k = 0; k < 36 && u[k] < 0x80; k++)
                a[k] = (char)u[k];
            a[36] = 0;

            if (k == 36 && luks_parse_uuid(a, uuid)) {
                for (i = 0; i < vols->returned; i++)
                    if (!memcmp(vols->volumes[i].uuid, uuid, 16))
                        return &vols->volumes[i];
                return NULL;
            }
        }
    }

    if (wl_resolve_device(arg, nt_path, MAX_PATH, NULL) == ERROR_SUCCESS) {
        for (i = 0; i < vols->returned; i++)
            if (!_wcsicmp((const WCHAR*)vols->volumes[i].underlying, nt_path))
                return &vols->volumes[i];
    }

    return NULL;
}

static int close_one(HANDLE ctl, winluks_volume_info* v, bool force) {
    WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, NULL, 0);
    DWORD err;

    if (letter)
        wl_notify_remove_pending(letter);

    /* Locking the volume tells Explorer and others that registered for notifications on their
     * handles to let go, but they may do so only after the first attempt failed: try a few times. */
    for (int attempt = 0; ; attempt++) {
        err = wl_driver_close(ctl, v->volume_number, NULL, force ? WINLUKS_CLOSE_FORCE : 0);
        if (err != ERROR_BUSY || attempt == 5)
            break;
        Sleep(500);
    }

    if (err == ERROR_BUSY) {
        fprintf(stderr, "winluks: volume %u%s%lc%s is in use: close the files and programs using it, or use --force\n", v->volume_number,
                letter ? " (" : "", letter ? letter : L' ', letter ? ":)" : "");
        return EXIT_BUSY;
    } else if (err) {
        print_error("closing failed", err);
        return exit_code_for(err);
    }

    if (letter)
        wl_notify_shell(letter, false);

    printf("closed volume %u\n", v->volume_number);

    return EXIT_OK;
}

static int cmd_close(int argc, WCHAR** argv) {
    HANDLE ctl;
    winluks_list_reply* vols;
    const WCHAR* target = NULL;
    bool force = false, all = false;
    int r, i;

    for (i = 0; i < argc; i++) {
        if (!wcscmp(argv[i], L"--force") || !wcscmp(argv[i], L"-f"))
            force = true;
        else if (!wcscmp(argv[i], L"--all"))
            all = true;
        else if (!target)
            target = argv[i];
        else {
            usage();
            return EXIT_USAGE;
        }
    }

    if (!target == !all) {
        usage();
        return EXIT_USAGE;
    }

    if (wl_enable_privilege(L"SeManageVolumePrivilege")) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    r = need_control(&ctl);
    if (r)
        return r;

    vols = get_volumes(ctl);
    if (!vols) {
        CloseHandle(ctl);
        fprintf(stderr, "winluks: can't list volumes\n");
        return EXIT_ERROR;
    }

    if (all) {
        r = EXIT_OK;

        for (uint32_t k = 0; k < vols->returned; k++) {
            int rr = close_one(ctl, &vols->volumes[k], force);

            if (rr && !r)
                r = rr;
        }
    } else {
        winluks_volume_info* v = find_volume(vols, target);

        if (!v) {
            fprintf(stderr, "winluks: no open container matches \"%ls\"\n", target);
            r = EXIT_ERROR;
        } else
            r = close_one(ctl, v, force);
    }

    free(vols);
    CloseHandle(ctl);

    return r;
}

static int cmd_install(int argc, WCHAR** argv) {
    WCHAR path[MAX_PATH], full[MAX_PATH];
    DWORD err;

    if (argc > 0)
        wcsncpy(path, argv[0], MAX_PATH - 1);
    else {
        WCHAR* slash;

        GetModuleFileNameW(NULL, path, MAX_PATH);
        slash = wcsrchr(path, L'\\');
        if (slash)
            wcscpy(slash + 1, L"winluks.sys");
    }
    path[MAX_PATH - 1] = 0;

    if (!GetFullPathNameW(path, MAX_PATH, full, NULL))
        wcscpy(full, path);

    if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "winluks: %ls not found\n", full);
        return EXIT_ERROR;
    }

    err = wl_service_install(full);
    if (err) {
        print_error("installing the driver failed", err);
        return EXIT_ERROR;
    }

    err = wl_service_start();
    if (err && err != ERROR_SERVICE_ALREADY_RUNNING) {
        print_error("the driver was installed but didn't start", err);
        return EXIT_ERROR;
    }

    printf("driver installed and started\n");

    return cmd_version();
}

static int cmd_uninstall(void) {
    DWORD err = wl_service_uninstall();

    if (err == ERROR_INVALID_SERVICE_CONTROL || err == ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
        fprintf(stderr, "winluks: containers are still open: close them first\n");
        return EXIT_BUSY;
    } else if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
        printf("the driver isn't installed\n");
        return EXIT_OK;
    } else if (err == ERROR_SUCCESS_REBOOT_REQUIRED) {
        printf("driver removed; it is still loaded (something still references a closed volume) and goes away at the next restart\n");
        return EXIT_OK;
    } else if (err) {
        print_error("uninstalling failed", err);
        return EXIT_ERROR;
    }

    printf("driver removed\n");

    return EXIT_OK;
}

int wmain(int argc, WCHAR** argv) {
    const WCHAR* cmd;

    // console output is UTF-8; names may be anything
    SetConsoleOutputCP(CP_UTF8);
    setvbuf(stdout, NULL, _IOFBF, 65536);

    if (argc < 2) {
        usage();
        return EXIT_USAGE;
    }

    cmd = argv[1];
    argc -= 2;
    argv += 2;

    if (!wcscmp(cmd, L"list"))
        return cmd_list();
    if (!wcscmp(cmd, L"status"))
        return cmd_status();
    if (!wcscmp(cmd, L"dump"))
        return cmd_dump(argc, argv);
    if (!wcscmp(cmd, L"open"))
        return cmd_open(argc, argv);
    if (!wcscmp(cmd, L"close"))
        return cmd_close(argc, argv);
    if (!wcscmp(cmd, L"install"))
        return cmd_install(argc, argv);
    if (!wcscmp(cmd, L"uninstall"))
        return cmd_uninstall();
    if (!wcscmp(cmd, L"version"))
        return cmd_version();
    if (!wcscmp(cmd, L"log"))
        return cmd_log();
    if (!wcscmp(cmd, L"help") || !wcscmp(cmd, L"--help") || !wcscmp(cmd, L"-h")) {
        usage();
        return EXIT_OK;
    }

    usage();
    return EXIT_USAGE;
}
