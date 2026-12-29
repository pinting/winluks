/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The commands for the driver's service: winluks install and winluks uninstall. */

#include "cli.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

int cmd_install(int argc, WCHAR** argv) {
    WCHAR path[MAX_PATH], full[MAX_PATH];
    const WCHAR* sys = NULL;
    bool allow_removable = false;
    DWORD err;

    for (int i = 0; i < argc; i++) {
        if (!wcscmp(argv[i], L"--allow-removable"))
            allow_removable = true;
        else if (argv[i][0] == L'-' || sys) {
            cli_usage();
            return EXIT_USAGE;
        } else
            sys = argv[i];
    }

    if (sys)
        wcsncpy(path, sys, MAX_PATH - 1);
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

    err = wl_service_install(full, allow_removable);
    if (err == ERROR_SUCCESS || err == ERROR_SUCCESS_REBOOT_REQUIRED)
        printf("containers on USB and removable disks: %s\n", allow_removable ? "allowed" : "refused (--allow-removable allows them)");
    if (err == ERROR_SUCCESS_REBOOT_REQUIRED) {
        printf("driver installed; the old one is still loaded (open containers, or a closed volume something still "
               "references): restart Windows to load the new one\n");
        return EXIT_OK;
    }
    if (err) {
        cli_print_error("installing the driver failed", err);
        return EXIT_ERROR;
    }

    err = wl_service_start();
    if (err == ERROR_INVALID_IMAGE_HASH) {
        fprintf(stderr, "winluks: the driver was installed, but Windows starts it only with test signing on "
                "(bcdedit /set testsigning on, then restart)\n");
        return EXIT_ERROR;
    }
    if (err && err != ERROR_SERVICE_ALREADY_RUNNING) {
        cli_print_error("the driver was installed but didn't start", err);
        return EXIT_ERROR;
    }

    printf("driver installed and started\n");

    return cmd_version(0, NULL);
}

int cmd_uninstall(void) {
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
        cli_print_error("uninstalling failed", err);
        return EXIT_ERROR;
    }

    printf("driver removed\n");

    return EXIT_OK;
}

