/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The command for unlocking a volume: winluks open. */

#include "cli.h"
#include "luks_foreign.h"
#include "luks_crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct {
    const WCHAR* device;
    const WCHAR* key_file;
    const WCHAR* header;
    uint64_t keyfile_offset, keyfile_size;
    int key_slot;
    WCHAR letter;
    bool no_letter, readonly, discards, test_only, no_lock, json;
} open_opts;

static int assign_letter(const WCHAR* devname, const open_opts* o, WCHAR* assigned) {
    WCHAR cur = 0, link[32];
    DWORD err;
    int i;

    *assigned = 0;

    // the mount manager might have restored a letter that it remembered, or chosen one itself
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
                // The user has asked for this letter, and a script might depend on it. So the
                // caller closes the volume again.
                fprintf(stderr, "winluks: can't assign %lc: (error %lu)\n", want, err);
                return cli_exit_code_for(err);
            }
            fprintf(stderr, "winluks: can't assign %lc: (error %lu); the volume is open without a drive letter\n", want, err);
            return EXIT_OK;
        }

        cur = want;
    }

    *assigned = cur;
    return EXIT_OK;
}

// If the device starts with something other than a LUKS container, returns what it is, or NULL if
// it's nothing that we recognize.
static const char* foreign_start(wl_reader* dev, const luks_header* hdr) {
    static const uint8_t magic[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };
    static uint8_t probe[LUKS_FOREIGN_PROBE_BYTES];
    size_t len = dev->size < sizeof(probe) ? (size_t)(dev->size - dev->size % 512) : sizeof(probe);

    if (len < 512 || wl_reader_read(dev, 0, probe, len))
        return NULL;

    // This is the container's own first header, but damaged, which can include its UUID. This is
    // what the second header is for.
    if (hdr->version == 2 && hdr->secondary_valid && !hdr->primary_valid && !memcmp(probe, magic, 6))
        return NULL;

    return luks_foreign_signature(probe, len, dev->sector, dev->size, hdr->uuid);
}

// Returns false if the arguments are invalid.
static bool parse_options(int argc, WCHAR** argv, open_opts* o) {
    const struct { const WCHAR* name; bool* set; } switches[] = {
        { L"--no-letter", &o->no_letter },
        { L"--readonly", &o->readonly },
        { L"-r", &o->readonly },
        { L"--allow-discards", &o->discards },
        { L"--test-passphrase", &o->test_only },
        { L"--no-lock", &o->no_lock },
        { L"--json", &o->json },
    };

    memset(o, 0, sizeof(*o));
    o->key_slot = -1;

    for (int i = 0; i < argc; i++) {
        const WCHAR* a = argv[i];
        const WCHAR* value = i + 1 < argc ? argv[i + 1] : NULL;
        size_t k = 0;

        while (k < ARRAYSIZE(switches) && wcscmp(a, switches[k].name))
            k++;

        if (k < ARRAYSIZE(switches)) {
            *switches[k].set = true;
            continue;
        }

        if (a[0] != L'-' || a[1] != L'-') {
            if (o->device)
                return false;

            o->device = a;
            continue;
        }

        if (!value)
            return false;
        i++;

        if (!wcscmp(a, L"--letter")) {
            o->letter = wl_drive_letter(value[0]);

            if (!o->letter || (value[1] && (value[1] != L':' || value[2])))
                return false;
        } else if (!wcscmp(a, L"--key-file"))
            o->key_file = value;
        else if (!wcscmp(a, L"--header"))
            o->header = value;
        else if (!wcscmp(a, L"--keyfile-offset")) {
            if (!cli_parse_u64(value, &o->keyfile_offset))
                return false;
        } else if (!wcscmp(a, L"--keyfile-size")) {
            if (!cli_parse_u64(value, &o->keyfile_size) || o->keyfile_size > MAX_KEYFILE)
                return false;
        } else if (!wcscmp(a, L"--key-slot")) {
            uint64_t v;

            if (!cli_parse_u64(value, &v) || v >= LUKS_MAX_KEYSLOTS)
                return false;

            o->key_slot = (int)v;
        } else
            return false;
    }

    return o->device && !(o->no_letter && o->letter);
}

// State of the open command.
typedef struct {
    open_opts o;
    WCHAR nt_path[MAX_PATH];
    wl_reader dev, hrd; // the device, and what its header gets read from, which is the same without --header
    bool have_dev;
    luks_header* hdr;
    uint64_t payload_length; // 0 means everything
    uint8_t* key;
    uint32_t key_len;
    HANDLE ctl;
    const cli_new_container* created; // for cli_open_new
} opening;

static void close_device(opening* c) {
    if (!c->have_dev)
        return;

    if (c->o.header)
        wl_reader_close(&c->hrd);
    wl_reader_close(&c->dev);
    c->have_dev = false;
}

// Checks for anything that the driver would refuse anyway, before asking for the passphrase. If
// WINLUKS_TEST_SKIP_... is set we leave this to the driver, so that the tests can check that it
// does refuse.
static int check_device(opening* c) {
    const open_opts* o = &c->o;
    const luks_header* hdr = c->hdr;
    const char* what;

    if (!o->test_only && !_wgetenv(L"WINLUKS_TEST_SKIP_REMOVABLE_CHECK") && wl_removable_refused(c->dev.h)) {
        cli_removable_message();
        return EXIT_ERROR;
    }

    /* A detached header can't tell us whether this is the right device. But if it contains a
     * partition table or a filesystem it's the wrong one, as disk numbers change when disks are
     * added or removed. The driver checks this as well. */
    if (o->header && !_wgetenv(L"WINLUKS_TEST_SKIP_DEVICE_CHECK")) {
        what = foreign_start(&c->dev, hdr);

        if (what) {
            fprintf(stderr, "winluks: %ls holds %s, not the data of this container: wrong device? (Disk numbers "
                    "change when disks are added or removed; PARTUUID=<partition GUID> names a GPT partition for good.)\n",
                    o->device, what);
            return EXIT_UNSUPPORTED;
        }
    }

    /* Only the second copy of the LUKS2 header is valid. Either the first one is damaged, or the
     * disk has been formatted with something that didn't overwrite the second one, such as
     * exFAT. In that case, opening the old container and writing to it would destroy what's
     * there now. */
    if (!o->header && hdr->version == 2 && !hdr->primary_valid) {
        what = foreign_start(&c->dev, hdr);

        if (what) {
            fprintf(stderr, "winluks: %ls holds %s now; of the LUKS container that was there before only the second copy of "
                    "the header is left\n", o->device, what);
            return EXIT_UNSUPPORTED;
        }
    }

    if (hdr->unsupported[0]) {
        fprintf(stderr, "winluks: unsupported LUKS container: ");
        cli_print_text(stderr, hdr->unsupported);
        fputc('\n', stderr);
        return EXIT_UNSUPPORTED;
    }

    return EXIT_OK;
}

// "plain" IVs are the sector number truncated to 32 bits, as in dm-crypt, so they repeat after 2
// TiB. This is part of the format, and Linux treats these containers in the same way. So we open
// it, but print a warning.
static void warn_of_short_ivs(const luks_header* hdr, uint64_t len) {
    const char* dash = strrchr(hdr->cipher_spec, '-');

    if (!hdr->iv_32bit || hdr->iv_tweak + (len >> 9) <= 0x100000000ULL)
        return;

    fprintf(stderr, "winluks: warning: %s repeats its IVs every 2 TiB, so this container's data past 2 TiB is "
            "less well protected (as on Linux); re-encrypting it with %.*s-plain64 avoids that\n", hdr->cipher_spec,
            (int)(dash ? dash - hdr->cipher_spec : 0), hdr->cipher_spec);
}

// Works out where the data is, and checks this against the size of the data device.
static int find_data(opening* c) {
    const luks_header* hdr = c->hdr;
    uint64_t room, len;

    if (hdr->payload_offset >= c->dev.size) {
        fprintf(stderr, "winluks: the data area starts beyond the end of the device\n");
        return EXIT_UNSUPPORTED;
    }

    room = c->dev.size - hdr->payload_offset;

    if (hdr->payload_length > room) {
        fprintf(stderr, "winluks: the data area extends beyond the end of the device\n");
        return EXIT_UNSUPPORTED;
    }

    c->payload_length = hdr->payload_length;
    len = c->payload_length ? c->payload_length : room & ~((uint64_t)hdr->sector_size - 1);

    if (len == 0) {
        fprintf(stderr, "winluks: the data area is empty\n");
        return EXIT_UNSUPPORTED;
    }

    warn_of_short_ivs(hdr, len);

    return EXIT_OK;
}

// Gets the passphrase from the key file or the user.
static int get_passphrase(const open_opts* o, uint8_t* pass, size_t* len) {
    char prompt[128];

    if (o->key_file)
        return cli_read_keyfile(o->key_file, o->keyfile_offset, o->keyfile_size, pass, len) ? EXIT_ERROR : EXIT_OK;

    snprintf(prompt, sizeof(prompt), "Enter passphrase for %ls: ", o->device);

    return cli_read_passphrase(prompt, pass, len) ? EXIT_ERROR : EXIT_OK;
}

static int unlock(opening* c) {
    uint8_t* pass = luks_secure_alloc(MAX_KEYFILE);
    size_t len = 0;
    int slot = -1, r;

    c->key = luks_secure_alloc(LUKS_MAX_KEY);
    r = pass && c->key ? get_passphrase(&c->o, pass, &len) : EXIT_ERROR;

    if (r == EXIT_OK) {
        r = luks_unlock(c->hdr, wl_reader_read, &c->hrd, pass, len, c->o.key_slot, c->key, &c->key_len, &slot);
        luks_burn_stack(); // the KDF and AF merge have left data on the stack below this function

        if (r == LUKS_ERR_NOKEY) {
            fprintf(stderr, "winluks: no key available with this passphrase\n");
            r = EXIT_BADPASS;
        } else if (r != LUKS_OK) {
            fprintf(stderr, "winluks: unlocking failed: %s\n", luks_strerror(r));
            r = r == LUKS_ERR_UNSUPPORTED ? EXIT_UNSUPPORTED : EXIT_ERROR;
        } else {
            if (c->o.test_only)
                printf("key slot %d unlocked\n", slot);
            r = EXIT_OK;
        }
    }

    luks_secure_free(pass, MAX_KEYFILE); // this also wipes it

    return r;
}

static uint32_t choose_flags(const opening* c) {
    uint32_t flags = 0;

    if (c->o.readonly)
        flags |= WINLUKS_OPEN_READONLY;
    if (c->o.discards || c->hdr->persistent_allow_discards)
        flags |= WINLUKS_OPEN_ALLOW_DISCARDS;
    if (c->o.header)
        flags |= WINLUKS_OPEN_DETACHED_HEADER;
    if (c->o.no_lock)
        flags |= WINLUKS_OPEN_NO_LOCK;
    if (c->hdr->iv_32bit)
        flags |= WINLUKS_OPEN_IV_32BIT;

    return flags;
}

static void explain_refusal(const opening* c, DWORD err) {
    switch (err) {
        case ERROR_BUSY:
            fprintf(stderr, "winluks: %ls is in use (or already open): close programs using it and try again\n", c->nt_path);
            break;
        case ERROR_ALREADY_EXISTS:
        case ERROR_DUP_NAME:
            fprintf(stderr, "winluks: a container with this UUID is already open\n");
            break;
        case ERROR_UNRECOGNIZED_VOLUME:
            if (c->o.header)
                fprintf(stderr, "winluks: the driver found a partition table, a file system or another container on %ls: "
                        "it isn't the data of this container\n", c->nt_path);
            else
                fprintf(stderr, "winluks: the driver didn't find the LUKS header it was told about\n");
            break;
        case ERROR_MEDIA_CHANGED:   // STATUS_MEDIA_CHANGED: the name now refers to a different device
            fprintf(stderr, "winluks: %ls changed while it was being opened (a disk added or removed?): try again\n", c->nt_path);
            break;
        case ERROR_NOT_READY:       // includes STATUS_POWER_STATE_INVALID
            if (wl_hibernation_on())
                cli_hibernation_message();
            else
                cli_print_error("the driver refused to open the container (if Windows is going to sleep or hibernate, "
                                "open it when it's back)", err);
            break;
        case ERROR_ACCESS_DISABLED_BY_POLICY:   // STATUS_ACCESS_DISABLED_BY_POLICY_DEFAULT
            cli_removable_message();
            break;
        default:
            cli_print_error("the driver refused to open the container", err);
            break;
    }
}

// Tells the driver to open the container. The key is wiped whether this succeeds or not.
static int ask_driver(opening* c, winluks_open_reply* reply) {
    const luks_header* hdr = c->hdr;
    winluks_open_request* req;
    DWORD err;
    int r;

    if (wcslen(c->nt_path) >= WINLUKS_MAX_PATH)
        return EXIT_USAGE;

    r = cli_need_control(&c->ctl);
    if (r)
        return r;

    req = luks_secure_alloc(sizeof(winluks_open_request));
    if (!req)
        return EXIT_ERROR;

    req->abi_version = WINLUKS_ABI_VERSION;
    req->flags = choose_flags(c);
    req->luks_version = (uint32_t)hdr->version;
    req->cipher = hdr->cipher;
    req->mode = hdr->mode;
    req->sector_size = hdr->sector_size;
    req->key_len = c->key_len;
    req->payload_offset = hdr->payload_offset;
    req->payload_length = c->payload_length;
    req->iv_tweak = hdr->iv_tweak;
    req->header_offset = (hdr->version == 2 && !hdr->primary_valid) ? hdr->hdr_size : 0;
    memcpy(req->uuid, hdr->uuid, 16);
    memcpy(req->key, c->key, c->key_len);
    luks_wipe(c->key, LUKS_MAX_KEY);
    wcscpy((WCHAR*)req->device_path, c->nt_path);

    err = wl_driver_open(c->ctl, req, reply);
    luks_secure_free(req, sizeof(winluks_open_request));
    luks_burn_stack();

    if (!err)
        return EXIT_OK;

    explain_refusal(c, err);

    return cli_exit_code_for(err);
}

static void print_opened(const open_opts* o, const winluks_open_reply* reply, WCHAR letter, const WCHAR* fsname) {
    const WCHAR* nt_device = (const WCHAR*)reply->device_name;

    if (o->json) {
        fputs("{\"device\":", stdout);
        cli_json_wstr(o->device);
        if (letter)
            printf(",\"letter\":\"%c\"", (char)letter);
        else
            fputs(",\"letter\":null", stdout);
        printf(",\"volume\":%u,\"nt_device\":", reply->volume_number);
        cli_json_wstr(nt_device);
        fputs(",\"fs\":", stdout);
        cli_json_wstr(fsname);
        fputs("}\n", stdout);
    } else if (letter)
        printf("opened %ls as %lc: (volume %u, %ls)\n", o->device, letter, reply->volume_number,
               fsname[0] ? fsname : L"no file system recognized");
    else
        printf("opened %ls as %ls (volume %u)\n", o->device, nt_device, reply->volume_number);
}

// Assigns a drive letter to the open volume. If the user asked for a specific one and it's not
// available, closes the volume again.
static int show_volume(const opening* c, const winluks_open_reply* reply) {
    WCHAR letter = 0, fsname[MAX_PATH + 1] = L"";
    int r = assign_letter((const WCHAR*)reply->device_name, &c->o, &letter);

    if (r) {
        DWORD err = wl_driver_close(c->ctl, reply->volume_number, NULL, WINLUKS_CLOSE_FORCE);

        if (err)
            cli_print_error("closing the volume again failed", err);
        else
            fprintf(stderr, "winluks: closed the volume again\n");

        return r;
    }

    if (c->created) {
        if (letter)
            r = c->created->fill(letter, c->created->ctx);
        else {
            fprintf(stderr, "winluks: without a drive letter no file system can be created in the container\n");
            r = EXIT_ERROR;
        }
    }

    if (letter) {
        WCHAR root[4] = { letter, L':', L'\\', 0 };

        wl_notify_shell(letter, true);

        // Volumes get mounted when first accessed, so find out what's on it.
        if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fsname, MAX_PATH + 1))
            fsname[0] = 0;
    }

    print_opened(&c->o, reply, letter, fsname);

    return r;
}

static int run_open(opening* c) {
    winluks_open_reply reply;
    int r;

    c->hdr = calloc(1, sizeof(luks_header));
    if (!c->hdr)
        return EXIT_ERROR;

    r = cli_load_header(c->o.device, c->o.header, c->nt_path, &c->dev, &c->hrd, c->hdr);
    if (r)
        return r;
    c->have_dev = true;

    r = check_device(c);
    if (!r)
        r = find_data(c);
    if (!r)
        r = unlock(c);
    if (r || c->o.test_only)
        return r;

    // close our handle, as the driver opens and locks the device itself
    close_device(c);

    r = ask_driver(c, &reply);

    return r ? r : show_volume(c, &reply);
}

int cli_open_new(const cli_new_container* n) {
    opening c = { .ctl = INVALID_HANDLE_VALUE, .created = n };
    int r = EXIT_ERROR;

    c.o.device = n->name;
    c.o.letter = n->letter;
    c.hdr = calloc(1, sizeof(luks_header));
    c.key = luks_secure_alloc(LUKS_MAX_KEY);

    if (c.hdr && c.key) {
        memcpy(c.key, n->key, n->key_len);
        c.key_len = n->key_len;
        r = cli_load_header(n->nt_path, NULL, c.nt_path, &c.dev, &c.hrd, c.hdr);
        c.have_dev = r == EXIT_OK;
    }
    // with the wrong key the volume would look empty, and get formatted
    if (!r && luks_verify_key(c.hdr, c.key, c.key_len) != LUKS_OK) {
        fprintf(stderr, "winluks: %ls is another container now, it wasn't opened\n", n->name);
        r = EXIT_ERROR;
    }
    if (!r)
        r = check_device(&c);
    if (!r)
        r = find_data(&c);

    close_device(&c);

    if (!r) {
        winluks_open_reply reply;

        r = ask_driver(&c, &reply);
        if (!r)
            r = show_volume(&c, &reply);
    }

    luks_secure_free(c.key, LUKS_MAX_KEY);
    if (c.ctl != INVALID_HANDLE_VALUE)
        CloseHandle(c.ctl);
    free(c.hdr);

    return r;
}

int cmd_open(int argc, WCHAR** argv) {
    opening c = { .ctl = INVALID_HANDLE_VALUE };
    int r;

    if (!parse_options(argc, argv, &c.o)) {
        cli_usage();
        return EXIT_USAGE;
    }

    if (wl_enable_privilege(L"SeManageVolumePrivilege") && !c.o.test_only) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    // the driver checks this as well, see check_device
    if (!c.o.test_only && !_wgetenv(L"WINLUKS_TEST_SKIP_POWER_CHECK") && wl_hibernation_on()) {
        cli_hibernation_message();
        return EXIT_ERROR;
    }

    r = run_open(&c);

    close_device(&c);
    luks_secure_free(c.key, LUKS_MAX_KEY);
    if (c.ctl != INVALID_HANDLE_VALUE)
        CloseHandle(c.ctl);
    free(c.hdr);

    return r;
}

