/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The entry point of winluks.exe, which calls the right command. */

#include "cli.h"
#include <stdio.h>
#include <wchar.h>

void cli_usage(void) {
    fprintf(stderr,
            "WinLUKS - open Linux LUKS1/LUKS2 containers as Windows volumes\n"
            "\n"
            "usage:\n"
            "  winluks list [--json]                 list disks and partitions, marking LUKS containers\n"
            "  winluks status [--json]               show open containers\n"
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
            "      --json                            machine-readable JSON output\n"
            "  winluks close <X:|UUID|N|device> [--force]   lock a container (--force: even with open files)\n"
            "  winluks close --all [--force]\n"
            "  winluks format <device> [options]     create a LUKS2 container, DESTROYS what's on the device\n"
            "      --fs ext4|btrfs|ntfs|exfat|fat32  open it and create this file system in it\n"
            "      --label NAME                      name of the container and the file system\n"
            "      --letter X                        drive letter for --fs\n"
            "      --key-file F                      use the contents of file F instead of a passphrase\n"
            "      --keyfile-offset N, --keyfile-size N\n"
            "      --sector-size N                   encryption sector size, 512 to 4096 (default: fits the disk)\n"
            "      --yes                             don't ask before overwriting the device\n"
            "  winluks install [winluks.sys] [--allow-removable]\n"
            "                                        install the driver (demand start); USB and removable disks are\n"
            "                                        refused unless it's installed with --allow-removable\n"
            "  winluks uninstall                     remove the driver\n"
            "  winluks version [--json] | log\n"
            "\n"
            "<device>: diskNpM (partition M of disk N), diskN (whole disk), \\\\.\\PhysicalDriveN,\n"
            "          UUID=<luks uuid>, PARTUUID=<GPT partition GUID> or an NT device path.\n"
            "          Disk numbers change when disks are added or removed: UUID= and PARTUUID= don't.\n"
            "exit codes: 0 ok, 1 usage, 2 wrong passphrase, 3 unsupported, 4 busy, 5 other error\n");
}


int wmain(int argc, WCHAR** argv) {
    const WCHAR* cmd;

    // use UTF-8 for output, as names can contain any characters
    SetConsoleOutputCP(CP_UTF8);
    setvbuf(stdout, NULL, _IOFBF, 65536);

    if (argc < 2) {
        cli_usage();
        return EXIT_USAGE;
    }

    cmd = argv[1];
    argc -= 2;
    argv += 2;

    if (!wcscmp(cmd, L"list"))
        return cmd_list(argc, argv);
    if (!wcscmp(cmd, L"status"))
        return cmd_status(argc, argv);
    if (!wcscmp(cmd, L"dump"))
        return cmd_dump(argc, argv);
    if (!wcscmp(cmd, L"open"))
        return cmd_open(argc, argv);
    if (!wcscmp(cmd, L"format"))
        return cmd_format(argc, argv);
    if (!wcscmp(cmd, L"close"))
        return cmd_close(argc, argv);
    if (!wcscmp(cmd, L"install"))
        return cmd_install(argc, argv);
    if (!wcscmp(cmd, L"uninstall"))
        return cmd_uninstall();
    if (!wcscmp(cmd, L"version"))
        return cmd_version(argc, argv);
    if (!wcscmp(cmd, L"log"))
        return cmd_log();
    if (!wcscmp(cmd, L"help") || !wcscmp(cmd, L"--help") || !wcscmp(cmd, L"-h")) {
        cli_usage();
        return EXIT_OK;
    }

    cli_usage();
    return EXIT_USAGE;
}
