/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The command for creating a container: winluks format. With --fs it also opens the container and
 * creates a filesystem in it, for which it runs the format program of that filesystem. */

#include "cli.h"
#include "target.h"
#include "luks_crypto.h"
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define UNLOCK_MS           2000            // how long trying a passphrase should take, the same as cryptsetup
#define DIGEST_MS           125
#define MAX_MEMORY          (1024 * 1024)   // for Argon2, in KiB
#define MIN_MEMORY          (64 * 1024)
#define MIN_TIME            4

typedef struct {
    const WCHAR* name;
    size_t max_label;       // in bytes for the Linux ones and characters for the others
    const WCHAR* program;   // or NULL for Windows' own format
    bool in_system32;       // or else it's next to winluks.exe
} filesystem;

static const filesystem filesystems[] = {
    { L"ext4", 16, L"mkext4.exe", false },
    { L"btrfs", 47, L"mkbtrfs.exe", true },
    { L"ntfs", 32, NULL, true },
    { L"exfat", 11, NULL, true },
    { L"fat32", 11, NULL, true },
};

typedef struct {
    const WCHAR* device;
    const WCHAR* key_file;
    const WCHAR* label;
    const filesystem* fs;
    uint64_t keyfile_offset, keyfile_size, sector_size;
    WCHAR letter;
    bool yes;
} format_opts;

// Returns false if the arguments are invalid.
static bool parse_options(int argc, WCHAR** argv, format_opts* o) {
    for (int i = 0; i < argc; i++) {
        const WCHAR* a = argv[i];
        const WCHAR* value = i + 1 < argc ? argv[i + 1] : NULL;

        if (!wcscmp(a, L"--yes")) {
            o->yes = true;
            continue;
        }

        if (a[0] != L'-') {
            if (o->device)
                return false;
            o->device = a;
            continue;
        }

        if (!value)
            return false;
        i++;

        if (!wcscmp(a, L"--fs")) {
            for (size_t k = 0; k < ARRAYSIZE(filesystems); k++) {
                if (!_wcsicmp(value, filesystems[k].name))
                    o->fs = &filesystems[k];
            }
            if (!o->fs)
                return false;
        } else if (!wcscmp(a, L"--label"))
            o->label = value;
        else if (!wcscmp(a, L"--letter")) {
            o->letter = wl_drive_letter(value[0]);
            if (!o->letter || (value[1] && (value[1] != L':' || value[2])))
                return false;
        } else if (!wcscmp(a, L"--key-file"))
            o->key_file = value;
        else if (!wcscmp(a, L"--keyfile-offset")) {
            if (!cli_parse_u64(value, &o->keyfile_offset))
                return false;
        } else if (!wcscmp(a, L"--keyfile-size")) {
            if (!cli_parse_u64(value, &o->keyfile_size) || o->keyfile_size > MAX_KEYFILE)
                return false;
        } else if (!wcscmp(a, L"--sector-size")) {
            if (!cli_parse_u64(value, &o->sector_size) || o->sector_size < 512 || o->sector_size > 4096 ||
                o->sector_size & (o->sector_size - 1))
                return false;
        } else
            return false;
    }

    return o->device && (o->fs || !o->letter);
}

/* ------------------------------------------------------------------------
 * The filesystem
 * ------------------------------------------------------------------------ */

// Finds the format program. This only looks where the installers put it, as we run as administrator.
static bool find_program(const filesystem* fs, WCHAR* path) {
    const WCHAR* name = fs->program ? fs->program : L"format.com";
    WCHAR* end;

    if (fs->in_system32) {
        const UINT n = GetSystemDirectoryW(path, MAX_PATH);

        if (n == 0 || n + 1 + wcslen(name) >= MAX_PATH)
            return false;
        wcscat(path, L"\\");
    } else {
        const DWORD n = GetModuleFileNameW(NULL, path, MAX_PATH);

        end = n > 0 && n < MAX_PATH ? wcsrchr(path, L'\\') : NULL;
        if (!end || (size_t)(end + 1 - path) + wcslen(name) >= MAX_PATH)
            return false;
        end[1] = 0;
    }

    wcscat(path, name);

    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

// Checks everything about the filesystem that could go wrong, before the device gets overwritten.
static bool check_filesystem(const format_opts* o) {
    WCHAR path[MAX_PATH], drive[3] = { o->letter, L':', 0 }, unused[MAX_PATH];

    if (!find_program(o->fs, path)) {
        fprintf(stderr, "winluks: %ls is missing%s\n", path,
                o->fs->program ? ": install the driver for this file system first" : "");
        return false;
    }

    const bool same = o->device[1] == L':' && towupper(o->device[0]) == o->letter; // gets free by then

    if (o->letter && !same && QueryDosDeviceW(drive, unused, MAX_PATH)) {
        fprintf(stderr, "winluks: %lc: is already in use\n", o->letter);
        return false;
    }

    if (!wl_service_installed()) {
        fprintf(stderr, "winluks: the driver isn't installed (run \"winluks install\" as administrator)\n");
        return false;
    }

    if (wl_hibernation_on()) {
        cli_hibernation_message();
        return false;
    }

    return true;
}

static int run_program(WCHAR* command) {
    STARTUPINFOW si = { .cb = sizeof(si) };
    PROCESS_INFORMATION pi;
    DWORD code = 1;

    fflush(stdout);
    if (!CreateProcessW(NULL, command, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        cli_print_error("can't run the format program", GetLastError());
        return EXIT_ERROR;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (code) {
        fprintf(stderr, "winluks: creating the file system failed (exit code %lu). The container is fine, so you can try "
                "this again without creating it anew.\n", code);
        return EXIT_ERROR;
    }

    return EXIT_OK;
}

// Creates the filesystem on the open container.
static int create_filesystem(WCHAR letter, void* ctx) {
    const format_opts* o = ctx;
    const WCHAR* label = o->label ? o->label : L"";
    WCHAR path[MAX_PATH], command[MAX_PATH + 160];
    int n;

    if (!find_program(o->fs, path))
        return EXIT_ERROR;

    // check_label makes sure that the label has no quotation marks
    if (!o->fs->program)
        n = _snwprintf(command, ARRAYSIZE(command), L"\"%ls\" %lc: /FS:%ls /V:\"%ls\" /Q /Y", path, letter, o->fs->name, label);
    else if (!o->fs->in_system32)
        n = _snwprintf(command, ARRAYSIZE(command), L"\"%ls\" %lc: --yes --label \"%ls\"", path, letter, label);
    else
        n = _snwprintf(command, ARRAYSIZE(command), label[0] ? L"\"%ls\" %lc: \"%ls\" /yes" : L"\"%ls\" %lc: /yes", path, letter, label);

    if (n < 0 || (size_t)n >= ARRAYSIZE(command))
        return EXIT_ERROR;

    return run_program(command);
}

/* ------------------------------------------------------------------------
 * The container
 * ------------------------------------------------------------------------ */

static bool check_label(const format_opts* o, luks_new_options* n) {
    const WCHAR* label = o->label ? o->label : L"";
    const int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, label, -1, n->label, sizeof(n->label), NULL, NULL);
    const size_t used = o->fs && o->fs->program ? strlen(n->label) : wcslen(label);
    const size_t max = o->fs ? o->fs->max_label : sizeof(n->label) - 1;

    if (len <= 0 || used > max) {
        fprintf(stderr, "winluks: the label can't be longer than %u %s\n", (unsigned int)max,
                o->fs && !o->fs->program ? "characters" : "bytes");
        return false;
    }

    for (const WCHAR* c = label; *c; c++) {
        if (*c < L' ' || wcschr(L"\"*/:<>?\\|+,;=[]", *c)) {
            fprintf(stderr, "winluks: the label can't contain any of \" * / : < > ? \\ | + , ; = [ ]\n");
            return false;
        }
    }

    return true;
}

static int get_random(void* out, size_t len) {
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) ? -1 : 0;
}

static double get_ms(void) {
    LARGE_INTEGER now, frequency;

    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&frequency);

    return (double)now.QuadPart * 1000 / (double)frequency.QuadPart;
}

// Returns how long deriving a key takes, or 0 if it's not possible.
static double time_kdf(const luks_kdf* kdf) {
    uint8_t out[LUKS_NEW_KEY_SIZE];
    const double start = get_ms();

    if (luks_run_kdf(kdf, (const uint8_t*)"benchmark", 9, out, sizeof(out)) != LUKS_OK)
        return 0;

    return max(get_ms() - start, 1);
}

// Makes guessing a passphrase as expensive as this computer allows: Argon2id with as much memory as
// possible, and then as many passes as fit into the time.
static bool choose_costs(luks_new_options* n) {
    luks_kdf* kdf = &n->kdf;
    MEMORYSTATUSEX memory = { .dwLength = sizeof(memory) };
    const uint32_t trial = 100000;
    uint32_t limit = MAX_MEMORY;
    uint8_t out[32];
    double ms;

    if (GlobalMemoryStatusEx(&memory) && memory.ullAvailPhys / 2048 < limit)
        limit = max((uint32_t)(memory.ullAvailPhys / 2048), MIN_MEMORY); // half of what's available

    kdf->type = LUKS_KDF_ARGON2ID;
    kdf->time = MIN_TIME;
    kdf->memory = MIN_MEMORY;
    kdf->cpus = min(GetActiveProcessorCount(ALL_PROCESSOR_GROUPS), 4);
    kdf->salt_len = 32;

    ms = time_kdf(kdf);
    if (ms == 0)
        return false;

    kdf->memory = (uint32_t)min(max(MIN_MEMORY * (UNLOCK_MS / ms), MIN_MEMORY), limit);

    if (kdf->memory == limit) {
        ms = time_kdf(kdf);
        if (ms == 0)
            return false;
        kdf->time = (uint32_t)max(MIN_TIME * (UNLOCK_MS / ms), MIN_TIME);
    }

    ms = get_ms();
    luks_pbkdf2(LUKS_HASH_SHA256, out, sizeof(out), out, sizeof(out), trial, out, sizeof(out));
    ms = max(get_ms() - ms, 1);
    n->digest_iterations = (uint32_t)max(trial * (DIGEST_MS / ms), 1000);

    return true;
}

static int get_new_passphrase(const format_opts* o, uint8_t* pass, size_t* len) {
    uint8_t* again;
    size_t again_len = 0;
    DWORD mode;
    int r = EXIT_ERROR;

    if (o->key_file)
        r = cli_read_keyfile(o->key_file, o->keyfile_offset, o->keyfile_size, pass, len) ? EXIT_ERROR : EXIT_OK;
    else if (!cli_read_passphrase("New passphrase: ", pass, len))
        r = EXIT_OK;

    if (r == EXIT_OK && *len == 0) {
        fprintf(stderr, "winluks: the passphrase can't be empty\n");
        return EXIT_ERROR;
    }

    if (r != EXIT_OK || o->key_file || !GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode))
        return r;

    again = luks_secure_alloc(MAX_PASSPHRASE * 4);
    if (!again || cli_read_passphrase("The same again: ", again, &again_len))
        r = EXIT_ERROR;
    else if (again_len != *len || luks_ct_memcmp(again, pass, *len)) {
        fprintf(stderr, "winluks: these aren't the same, nothing was changed\n");
        r = EXIT_ERROR;
    }

    luks_secure_free(again, MAX_PASSPHRASE * 4);

    return r;
}

// Reads what we've written, and unlocks it with the passphrase.
static bool verify(target* t, const uint8_t* pass, size_t len, const uint8_t* key) {
    wl_reader rd = { .h = t->h, .size = t->size, .sector = t->sector };
    luks_header* hdr = calloc(1, sizeof(luks_header));
    uint8_t* found = luks_secure_alloc(LUKS_MAX_KEY);
    uint32_t found_len = 0;
    char err[256];
    bool ok = false;

    if (hdr && found && luks_read_header(wl_reader_read, &rd, t->size, hdr, err, sizeof(err)) == LUKS_OK &&
        hdr->primary_valid && hdr->secondary_valid &&
        luks_unlock(hdr, wl_reader_read, &rd, pass, len, -1, found, &found_len, NULL) == LUKS_OK)
        ok = found_len == LUKS_NEW_KEY_SIZE && !luks_ct_memcmp(found, key, found_len);

    luks_secure_free(found, LUKS_MAX_KEY);
    free(hdr);

    return ok;
}

static int create_container(target* t, const luks_new_options* n, const uint8_t* pass, size_t len, uint8_t* key) {
    const luks_new_device dev = { t, target_write, target_flush, get_random };
    int r;

    if (!target_lock(t, "winluks"))
        return EXIT_BUSY;

    target_discard(t);
    r = luks_create(n, t->size, pass, len, &dev, key);
    if (r != LUKS_OK) {
        fprintf(stderr, "winluks: creating the container failed: %s. What was on the device is lost.\n", luks_strerror(r));
        return EXIT_ERROR;
    }

    if (!verify(t, pass, len, key)) {
        fprintf(stderr, "winluks: the disk doesn't return what was written to it. Don't use this container!\n");
        return EXIT_ERROR;
    }

    return EXIT_OK;
}

// Windows would offer to format the encrypted partition again if it kept its drive letter.
static void remove_letter(WCHAR letter) {
    const WCHAR root[4] = { letter, L':', L'\\', 0 };

    if (letter && DeleteVolumeMountPointW(root))
        wl_notify_shell(letter, false);
}

// Finds the device and checks whether it can be used.
static int open_target(const format_opts* o, target* t) {
    WCHAR nt_path[MAX_PATH];

    if (!target_find(o->device, nt_path, MAX_PATH) && wl_resolve_device(o->device, nt_path, MAX_PATH, NULL)) {
        fprintf(stderr, "winluks: \"%ls\" isn't a device (see \"winluks list\")\n", o->device);
        return EXIT_USAGE;
    }

    // Only partitions and disks. Volumes of other drivers are on top of a partition, which they keep open.
    if (_wcsnicmp(nt_path, L"\\Device\\Harddisk", 16)) {
        fprintf(stderr, "winluks: %ls isn't a partition of its own, but belongs to another driver. If it's a Linux file system,\n"
                "delete the partition in Disk Management and create a new one there, without formatting it.\n", o->device);
        return EXIT_BUSY;
    }

    if (!target_open(t, "winluks", nt_path, NULL))
        return EXIT_BUSY;

    if (t->size < LUKS_NEW_MIN_SIZE) {
        fprintf(stderr, "winluks: the device is too small, a container needs at least 32 MiB\n");
        return EXIT_UNSUPPORTED;
    }

    if (o->fs && wl_removable_refused(t->h)) {
        cli_removable_message();
        return EXIT_ERROR;
    }

    return EXIT_OK;
}

static int run_format(const format_opts* o, target* t, uint8_t* pass, uint8_t* key) {
    luks_new_options n = { 0 };
    size_t len = 0;
    WCHAR letter;
    int r;

    if (!check_label(o, &n) || (o->fs && !check_filesystem(o)))
        return EXIT_ERROR;

    r = open_target(o, t);
    if (r)
        return r;

    if (!o->yes && !target_confirm(t, "winluks", o->device))
        return EXIT_ERROR;

    r = get_new_passphrase(o, pass, &len);
    if (r)
        return r;

    n.sector_size = o->sector_size ? (uint32_t)o->sector_size : t->physical_sector >= 4096 ? 4096 : 512;
    if (n.sector_size < t->sector)
        n.sector_size = t->sector;

    if (!choose_costs(&n)) {
        fprintf(stderr, "winluks: there isn't enough memory\n");
        return EXIT_ERROR;
    }

    r = create_container(t, &n, pass, len, key);
    luks_burn_stack();
    luks_wipe(pass, len);
    if (r)
        return r;

    letter = t->letter;
    target_close(t);
    remove_letter(letter);
    printf("created a LUKS2 container on %ls\n", o->device);
    fflush(stdout);

    if (!o->fs)
        return EXIT_OK;

    return cli_open_new(&(cli_new_container){
        .name = o->device,
        .nt_path = t->nt_path,
        .letter = o->letter ? o->letter : letter,
        .key = key,
        .key_len = LUKS_NEW_KEY_SIZE,
        .fill = create_filesystem,
        .ctx = (void*)o,
    });
}

int cmd_format(int argc, WCHAR** argv) {
    format_opts o = { 0 };
    uint8_t *pass, *key;
    target t = { 0 };
    int r = EXIT_ERROR;

    if (!parse_options(argc, argv, &o)) {
        cli_usage();
        return EXIT_USAGE;
    }

    if (wl_enable_privilege(L"SeManageVolumePrivilege")) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    pass = luks_secure_alloc(MAX_KEYFILE);
    key = luks_secure_alloc(LUKS_MAX_KEY);

    if (pass && key)
        r = run_format(&o, &t, pass, key);

    target_close(&t);
    luks_secure_free(pass, MAX_KEYFILE);
    luks_secure_free(key, LUKS_MAX_KEY);

    return r;
}
