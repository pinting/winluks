/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Unlock command: winluks open. */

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

// What the device starts with, if that is something else than a LUKS container (NULL: nothing we know)
static const char* foreign_start(wl_reader* dev, const luks_header* hdr) {
    static const uint8_t magic[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };
    static uint8_t probe[LUKS_FOREIGN_PROBE_BYTES];
    size_t len = dev->size < sizeof(probe) ? (size_t)(dev->size - dev->size % 512) : sizeof(probe);

    if (len < 512 || wl_reader_read(dev, 0, probe, len))
        return NULL;

    // this container's own first header, damaged (even its UUID may be): the second one is there for that
    if (hdr->version == 2 && hdr->secondary_valid && !hdr->primary_valid && !memcmp(probe, magic, 6))
        return NULL;

    return luks_foreign_signature(probe, len, dev->sector, dev->size, hdr->uuid);
}

int cmd_open(int argc, WCHAR** argv) {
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
                cli_usage();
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
            if (!cli_parse_u64(argv[++i], &o.keyfile_offset)) {
                cli_usage();
                return EXIT_USAGE;
            }
        } else if (!wcscmp(a, L"--keyfile-size") && i + 1 < argc) {
            if (!cli_parse_u64(argv[++i], &o.keyfile_size) || o.keyfile_size > MAX_KEYFILE) {
                cli_usage();
                return EXIT_USAGE;
            }
        } else if (!wcscmp(a, L"--key-slot") && i + 1 < argc) {
            uint64_t v;

            if (!cli_parse_u64(argv[++i], &v) || v >= LUKS_MAX_KEYSLOTS) {
                cli_usage();
                return EXIT_USAGE;
            }
            o.key_slot = (int)v;
        } else if (!wcscmp(a, L"--header") && i + 1 < argc)
            o.header = argv[++i];
        else if (!wcscmp(a, L"--test-passphrase"))
            o.test_only = true;
        else if (!wcscmp(a, L"--no-lock"))
            o.no_lock = true;
        else if (!wcscmp(a, L"--json"))
            o.json = true;
        else if (a[0] == L'-' && a[1] == L'-') {
            cli_usage();
            return EXIT_USAGE;
        } else if (!o.device)
            o.device = a;
        else {
            cli_usage();
            return EXIT_USAGE;
        }
    }

    if (!o.device || (o.no_letter && o.letter)) {
        cli_usage();
        return EXIT_USAGE;
    }

    err = wl_enable_privilege(L"SeManageVolumePrivilege");
    if (err && !o.test_only) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    /* Before asking for the passphrase: the driver would refuse anyway. (WINLUKS_TEST_SKIP_POWER_CHECK
     * leaves the refusal to the driver, so the tests can check that it does refuse.) */
    if (!o.test_only && !_wgetenv(L"WINLUKS_TEST_SKIP_POWER_CHECK") && wl_hibernation_on()) {
        cli_hibernation_message();
        return EXIT_ERROR;
    }

    hdr = calloc(1, sizeof(luks_header));
    if (!hdr)
        return EXIT_ERROR;

    r = cli_load_header(o.device, o.header, nt_path, &dev, &hrd, hdr);
    if (r)
        goto end;
    have_dev = true;

    // the driver's rule too, like the one above
    if (!o.test_only && !_wgetenv(L"WINLUKS_TEST_SKIP_REMOVABLE_CHECK") && wl_removable_refused(dev.h)) {
        cli_removable_message();
        r = EXIT_ERROR;
        goto end;
    }

    /* A detached header can't tell whether the device is the right one; one that holds a
     * partition table or a file system certainly isn't (disk numbers change when disks come
     * and go). The driver checks this too. */
    if (o.header && !_wgetenv(L"WINLUKS_TEST_SKIP_DEVICE_CHECK")) {
        const char* what = foreign_start(&dev, hdr);

        if (what) {
            fprintf(stderr, "winluks: %ls holds %s, not the data of this container: wrong device? (Disk numbers "
                    "change when disks are added or removed; PARTUUID=<partition GUID> names a GPT partition for good.)\n",
                    o.device, what);
            r = EXIT_UNSUPPORTED;
            goto end;
        }
    }

    /* Only the second copy of a LUKS2 header is good. Either the first one is damaged, or the disk was
     * formatted with something that left the second one alone (exFAT does): opening the old container
     * then, and writing to it, would destroy what is there now. */
    if (!o.header && hdr->version == 2 && !hdr->primary_valid) {
        const char* what = foreign_start(&dev, hdr);

        if (what) {
            fprintf(stderr, "winluks: %ls holds %s now; of the LUKS container that was there before only the second copy of "
                    "the header is left\n", o.device, what);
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
        if (cli_read_keyfile(o.key_file, o.keyfile_offset, o.keyfile_size, pass, &passlen)) {
            r = EXIT_ERROR;
            goto end;
        }
    } else {
        char prompt[128];

        snprintf(prompt, sizeof(prompt), "Enter passphrase for %ls: ", o.device);
        if (cli_read_passphrase(prompt, pass, &passlen)) {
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

    r = cli_need_control(&ctl);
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

        r = cli_exit_code_for(err);
        goto end;
    }

    {
        WCHAR letter = 0, root[4], fsname[MAX_PATH + 1] = L"";

        r = assign_letter((const WCHAR*)reply.device_name, &o, &letter);
        if (r) {
            DWORD cerr = wl_driver_close(ctl, reply.volume_number, NULL, WINLUKS_CLOSE_FORCE);

            if (cerr)
                cli_print_error("closing the volume again failed", cerr);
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

            if (o.json) {
                char lbuf[2] = { (char)letter, 0 };
                fputs("{\"device\":", stdout);
                cli_json_wstr(o.device);
                fputs(",\"letter\":", stdout);
                cli_json_str(lbuf);
                printf(",\"volume\":%u,\"nt_device\":", reply.volume_number);
                cli_json_wstr((const WCHAR*)reply.device_name);
                fputs(",\"fs\":", stdout);
                cli_json_wstr(fsname);
                fputs("}\n", stdout);
            } else {
                printf("opened %ls as %lc: (volume %u, %ls)\n", o.device, letter, reply.volume_number, fsname[0] ? fsname : L"no file system recognized");
            }
        } else if (o.json) {
            fputs("{\"device\":", stdout);
            cli_json_wstr(o.device);
            printf(",\"letter\":null,\"volume\":%u,\"nt_device\":", reply.volume_number);
            cli_json_wstr((const WCHAR*)reply.device_name);
            fputs(",\"fs\":\"\"}\n", stdout);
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

