/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The commands for showing information: version, log, list, status and dump. */

#include "cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

int cmd_version(int argc, WCHAR** argv) {
    HANDLE ctl;
    winluks_version_reply v;
    DWORD err;
    bool json = false;

    if (!cli_parse_json_only_flag(argc, argv, &json)) {
        cli_usage();
        return EXIT_USAGE;
    }

    int r = cli_need_control(&ctl);

    if (r)
        return r;

    err = wl_driver_version(ctl, &v);
    CloseHandle(ctl);

    if (err) {
        cli_print_error("IOCTL_WINLUKS_VERSION", err);
        return EXIT_ERROR;
    }

    if (json) {
        printf("{\"version\":\"%u.%u.%u\",\"abi\":%u,\"selftest\":\"%s\",\"hw_aes\":%s,\"power_closes\":%u,\"num_volumes\":%u}\n",
               v.driver_version >> 16, (v.driver_version >> 8) & 0xff, v.driver_version & 0xff, v.abi_version,
               v.selftest_ok ? "passed" : v.selftest_failed ? "failed" : "not_run",
               v.hw_aes ? "true" : "false", v.power_closes, v.num_volumes);
    } else {
        printf("driver %u.%u.%u, ABI %u, crypto self-test %s, AES-NI %s, %u volume(s) open\n", v.driver_version >> 16,
               (v.driver_version >> 8) & 0xff, v.driver_version & 0xff, v.abi_version,
               v.selftest_ok ? "passed" : v.selftest_failed ? "FAILED" : "not run yet (no memory when the driver loaded; the next open runs it)",
               v.hw_aes ? "in use" : "not available", v.num_volumes);
    }

    return v.abi_version == WINLUKS_ABI_VERSION ? EXIT_OK : EXIT_ERROR;
}

int cmd_log(void) {
    HANDLE ctl;
    char* text;
    DWORD len, err;
    int r = cli_need_control(&ctl);

    if (r)
        return r;

    err = wl_driver_log(ctl, &text, &len);
    CloseHandle(ctl);

    if (err) {
        cli_print_error("IOCTL_WINLUKS_LOG", err);
        return EXIT_ERROR;
    }

    fwrite(text, 1, len, stdout);
    free(text);

    return EXIT_OK;
}


int cmd_list(int argc, WCHAR** argv) {
    wl_device* devs;
    size_t n, i;
    HANDLE ctl = INVALID_HANDLE_VALUE;
    winluks_list_reply* vols = NULL;
    bool json = false;

    if (!cli_parse_json_only_flag(argc, argv, &json)) {
        cli_usage();
        return EXIT_USAGE;
    }

    if (wl_open_control(&ctl) == ERROR_SUCCESS)
        vols = cli_get_volumes(ctl);

    wl_enum_devices(&devs, &n);

    if (json)
        putchar('[');
    else
        printf("%-10s %10s  %-6s %-36s %s\n", "DEVICE", "SIZE", "TYPE", "UUID", "STATUS");

    for (i = 0; i < n; i++) {
        char size[32], uuid[40] = "", status[160] = "";
        const char* type = "-";
        bool is_open = false;
        WCHAR open_letter = 0;
        uint32_t open_vol = 0;

        cli_format_size(devs[i].length, size, sizeof(size));

        if (devs[i].is_luks) {
            type = devs[i].luks_version == 1 ? "LUKS1" : "LUKS2";
            cli_format_uuid(devs[i].uuid, uuid);
        } else if (!devs[i].accessible)
            type = "?";

        if (vols) {
            for (uint32_t j = 0; j < vols->returned; j++) {
                winluks_volume_info* v = &vols->volumes[j];

                if (!_wcsicmp((const WCHAR*)v->underlying, devs[i].nt_path) || (devs[i].is_luks && !memcmp(v->uuid, devs[i].uuid, 16))) {
                    WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, NULL, 0);

                    is_open = true;
                    open_letter = letter;
                    open_vol = v->volume_number;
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

        if (json) {
            char lbuf[2] = { (char)open_letter, 0 };
            if (i > 0)
                putchar(',');
            fputs("{\"device\":", stdout);
            cli_json_wstr(devs[i].name);
            printf(",\"size_bytes\":%llu,\"size\":", (unsigned long long)devs[i].length);
            cli_json_str(size);
            fputs(",\"type\":", stdout);
            cli_json_str(type);
            fputs(",\"uuid\":", stdout);
            cli_json_str(uuid);
            fputs(",\"label\":", stdout);
            cli_json_str(devs[i].label);
            printf(",\"accessible\":%s,\"open\":%s,\"letter\":", devs[i].accessible ? "true" : "false", is_open ? "true" : "false");
            if (open_letter)
                cli_json_str(lbuf);
            else
                fputs("null", stdout);
            printf(",\"volume\":%u}", open_vol);
        } else {
            printf("%-10ls %10s  %-6s %-36s ", devs[i].name, size, type, uuid);
            cli_print_text(stdout, status);
            putchar('\n');
        }
    }

    if (json)
        fputs("]\n", stdout);

    free(devs);
    free(vols);
    if (ctl != INVALID_HANDLE_VALUE)
        CloseHandle(ctl);

    return EXIT_OK;
}

int cmd_status(int argc, WCHAR** argv) {
    HANDLE ctl;
    winluks_list_reply* vols;
    bool json = false;
    uint32_t power_closes = 0;

    if (!cli_parse_json_only_flag(argc, argv, &json)) {
        cli_usage();
        return EXIT_USAGE;
    }

    int r = cli_need_control(&ctl);

    if (r)
        return r;

    vols = cli_get_volumes(ctl);
    {
        winluks_version_reply v;

        if (!wl_driver_version(ctl, &v))
            power_closes = v.power_closes;
    }
    CloseHandle(ctl);

    if (!vols) {
        fprintf(stderr, "winluks: can't list volumes\n");
        return EXIT_ERROR;
    }

    if (json) {
        printf("{\"power_closes\":%u,\"volumes\":[", power_closes);
        for (uint32_t i = 0; i < vols->returned; i++) {
            winluks_volume_info* v = &vols->volumes[i];
            char uuid[40], size[32], lbuf[2];
            WCHAR volname[80];
            WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, volname, 80);
            static const char* states[] = { "unknown", "active", "closing", "dead" };

            cli_format_uuid(v->uuid, uuid);
            cli_format_size(v->length, size, sizeof(size));
            lbuf[0] = (char)letter;
            lbuf[1] = 0;

            if (i > 0)
                putchar(',');
            printf("{\"volume\":%u,\"state\":\"%s\",\"letter\":", v->volume_number, v->state <= 3 ? states[v->state] : "unknown");
            if (letter)
                cli_json_str(lbuf);
            else
                fputs("null", stdout);
            fputs(",\"volume_name\":", stdout);
            cli_json_wstr(volname);
            fputs(",\"device\":", stdout);
            cli_json_wstr((const WCHAR*)v->device_name);
            fputs(",\"underlying\":", stdout);
            cli_json_wstr((const WCHAR*)v->underlying);
            printf(",\"luks_version\":%u,\"uuid\":", v->luks_version);
            cli_json_str(uuid);
            printf(",\"cipher\":\"aes-%s\",\"key_bits\":%u,\"enc_sector_size\":%u,\"hw_aes\":%s,\"size_bytes\":%llu,\"size\":",
                   cli_mode_name(v->mode), v->key_bits, v->enc_sector_size,
                   (v->vflags & WINLUKS_VFLAG_HW_AES) ? "true" : "false", (unsigned long long)v->length);
            cli_json_str(size);
            printf(",\"readonly\":%s,\"reads\":%llu,\"writes\":%llu,\"flushes\":%llu,\"errors\":%llu}",
                   (v->vflags & WINLUKS_VFLAG_READONLY) ? "true" : "false",
                   (unsigned long long)v->reads, (unsigned long long)v->writes,
                   (unsigned long long)v->flushes, (unsigned long long)v->errors);
        }
        fputs("]}\n", stdout);
        free(vols);
        return EXIT_OK;
    }

    if (power_closes)
        printf("%u volume(s) were closed before Windows went to sleep or hibernated (hibernation is on, so the\n"
               "hibernation file could have been written), since the driver was loaded\n", power_closes);

    if (vols->returned == 0)
        printf("no containers are open\n");

    for (uint32_t i = 0; i < vols->returned; i++) {
        winluks_volume_info* v = &vols->volumes[i];
        char uuid[40], size[32];
        WCHAR volname[80];
        WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, volname, 80);
        static const char* states[] = { "?", "active", "closing", "dead" };

        cli_format_uuid(v->uuid, uuid);
        cli_format_size(v->length, size, sizeof(size));

        printf("volume %u: %s\n", v->volume_number, v->state <= 3 ? states[v->state] : "?");
        printf("  drive:        %lc%s\n", letter ? letter : L'-', letter ? ":" : "");
        printf("  volume name:  %ls\n", volname[0] ? volname : L"-");
        printf("  device:       %ls\n", (const WCHAR*)v->device_name);
        printf("  underlying:   %ls\n", (const WCHAR*)v->underlying);
        printf("  LUKS:         LUKS%u, UUID %s\n", v->luks_version, uuid);
        printf("  cipher:       aes-%s (AES-%u), %u-byte encryption sectors%s\n", cli_mode_name(v->mode), v->key_bits,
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

static void print_field(const char* name, const char* text) {
    fputs(name, stdout);
    cli_print_text(stdout, text);
    putchar('\n');
}

int cmd_dump(int argc, WCHAR** argv) {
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
            cli_usage();
            return EXIT_USAGE;
        }
    }

    if (!devarg) {
        cli_usage();
        return EXIT_USAGE;
    }

    hdr = calloc(1, sizeof(luks_header));
    if (!hdr)
        return EXIT_ERROR;

    r = cli_load_header(devarg, header_file, nt_path, &dev, &hrd, hdr);
    if (r) {
        free(hdr);
        return r;
    }

    printf("device:         %ls (%llu bytes)\n", nt_path, (unsigned long long)dev.size);
    printf("version:        %d\n", hdr->version);
    printf("UUID:           %s\n", hdr->uuid_str);
    if (hdr->version == 2) {
        print_field("label:          ", hdr->label[0] ? hdr->label : "(none)");
        print_field("subsystem:      ", hdr->subsystem[0] ? hdr->subsystem : "(none)");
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
        print_field("NOT SUPPORTED:  ", hdr->unsupported);

    r = hdr->unsupported[0] ? EXIT_UNSUPPORTED : EXIT_OK;

    if (header_file)
        wl_reader_close(&hrd);
    wl_reader_close(&dev);
    free(hdr);

    return r;
}

