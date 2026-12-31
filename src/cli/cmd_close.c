/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The command for locking a volume: winluks close. */

#include "cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// Finds the volume that an argument to close refers to. This can be "X:", a volume number, a UUID
// or a device.
static winluks_volume_info* find_volume(winluks_list_reply* vols, const WCHAR* arg) {
    WCHAR nt_path[MAX_PATH];
    uint8_t uuid[16];
    uint32_t i;

    if (wl_drive_letter(arg[0]) && (arg[1] == 0 || (arg[1] == L':' && (arg[2] == 0 || (arg[2] == L'\\' && arg[3] == 0))))) {
        WCHAR letter = wl_drive_letter(arg[0]);

        for (i = 0; i < vols->returned; i++)
            if (wl_device_letter((const WCHAR*)vols->volumes[i].device_name, NULL, 0) == letter)
                return &vols->volumes[i];

        return NULL;
    }

    if (iswdigit(arg[0])) {
        uint64_t n;

        if (cli_parse_u64(arg, &n)) {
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

/* The errors for which the driver refuses to close a volume whose filesystem couldn't write all of
 * its data, see is_lost_write in driver/volume.c. */
static bool is_lost_write(DWORD err) {
    return err == ERROR_IO_DEVICE || err == ERROR_CRC || err == ERROR_DISK_FULL || err == ERROR_SEM_TIMEOUT ||
           err == ERROR_WRITE_PROTECT;
}

static int close_one(HANDLE ctl, winluks_volume_info* v, bool force) {
    WCHAR letter = wl_device_letter((const WCHAR*)v->device_name, NULL, 0);
    DWORD err;

    if (letter)
        wl_notify_remove_pending(letter);

    /* Locking the volume tells Explorer and other programs with handles to let go, if they've
     * registered for this. They might only do so after the first attempt has failed, so try this
     * a few times. */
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
    } else if (is_lost_write(err)) {
        fprintf(stderr, "winluks: volume %u%s%lc%s is still open: some data couldn't be written to it and is lost. Check the\n"
                "disk and the files you changed last. Then close it again\n", v->volume_number, letter ? " (" : "",
                letter ? letter : L' ', letter ? ":)" : "");
        return EXIT_ERROR;
    } else if (err) {
        cli_print_error("closing failed", err);
        return cli_exit_code_for(err);
    }

    if (letter)
        wl_notify_shell(letter, false);

    printf("closed volume %u\n", v->volume_number);

    return EXIT_OK;
}

int cmd_close(int argc, WCHAR** argv) {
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
            cli_usage();
            return EXIT_USAGE;
        }
    }

    if (!target == !all) {
        cli_usage();
        return EXIT_USAGE;
    }

    if (wl_enable_privilege(L"SeManageVolumePrivilege")) {
        fprintf(stderr, "winluks: this needs an elevated administrator (SeManageVolumePrivilege)\n");
        return EXIT_ERROR;
    }

    r = cli_need_control(&ctl);
    if (r)
        return r;

    vols = cli_get_volumes(ctl);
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

