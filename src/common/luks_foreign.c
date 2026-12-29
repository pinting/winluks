/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

#include "luks_foreign.h"

static int same(const uint8_t* p, const char* s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] != (uint8_t)s[i])
            return 0;
    return 1;
}

static uint32_t le32(const uint8_t* p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int hexval(uint8_t c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// Whether the UUID of a LUKS header, which is stored as text at offset 168, is equal to uuid.
static int luks_uuid_is(const uint8_t* hdr, const uint8_t uuid[16]) {
    const uint8_t* s = hdr + 168;
    int j = 0;

    for (int i = 0; i < 36; i++) {
        int hi, lo;

        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return 0;
            continue;
        }
        hi = hexval(s[i]);
        lo = hexval(s[i + 1]);
        if (hi < 0 || lo < 0 || (uint8_t)(hi << 4 | lo) != uuid[j])
            return 0;
        j++;
        i++;
    }
    return s[36] == 0;
}

/* Whether this is an MBR with a sensible partition table, which can also be a protective one.
 * One in 65536 sectors of random ciphertext has the 0x55AA signature. But we also check for a
 * plausible entry, with a status of 0x00 or 0x80, a type, and a range within the device, which
 * makes a false match much less likely. */
static int plausible_mbr(const uint8_t* b, uint64_t dev_bytes) {
    // Use units of 512 bytes, as the table might have been written for 512-byte sectors even if the
    // disk's are 4096 bytes.
    uint64_t dev_sectors = dev_bytes / 512;
    int entries = 0;

    if (b[510] != 0x55 || b[511] != 0xaa)
        return 0;

    for (int i = 0; i < 4; i++) {
        const uint8_t* e = b + 446 + 16 * i;
        uint32_t start = le32(e + 8), count = le32(e + 12);

        if (e[4] == 0 && start == 0 && count == 0) {   // unused entry
            if (e[0] != 0)
                return 0;
            continue;
        }
        if ((e[0] != 0 && e[0] != 0x80) || e[4] == 0 || start == 0 || count == 0)
            return 0;
        // In a protective MBR, a length of 0xFFFFFFFF means the rest of the disk.
        if (count != 0xffffffff && dev_sectors && (uint64_t)start + count > dev_sectors)
            return 0;
        entries++;
    }

    return entries > 0;
}

const char* luks_foreign_signature(const uint8_t* buf, size_t len, uint32_t sector, uint64_t dev_bytes,
                                   const uint8_t uuid[16]) {
    if (len < 512)
        return NULL;

    if (same(buf, "LUKS\xba\xbe", 6) || same(buf, "SKUL\xba\xbe", 6)) {
        if (len >= 512 && luks_uuid_is(buf, uuid))
            return NULL;   // this is a copy of the same header
        return "the LUKS header of another container";
    }

    if (same(buf + 3, "NTFS    ", 8))
        return "an NTFS file system";
    if (same(buf + 3, "EXFAT   ", 8))
        return "an exFAT file system";
    if (same(buf + 3, "ReFS", 4))
        return "a ReFS file system";
    if (same(buf + 3, "-FVE-FS-", 8))
        return "a BitLocker volume";
    if (same(buf + 82, "FAT32   ", 8) || same(buf + 54, "FAT12   ", 8) || same(buf + 54, "FAT16   ", 8))
        return "a FAT file system";

    if (sector >= 512 && len >= (size_t)sector + 8 && same(buf + sector, "EFI PART", 8))
        return "a GPT partition table";
    // If the disk was partitioned elsewhere, there could be a GPT header at 512 even with 4096-byte
    // sectors.
    if (len >= 520 && same(buf + 512, "EFI PART", 8))
        return "a GPT partition table";

    if (plausible_mbr(buf, dev_bytes))
        return "an MBR partition table";

    // ext2, ext3 and ext4, whose superblock has its magic number at 1024 + 56
    if (len >= 1024 + 58 && buf[1024 + 56] == 0x53 && buf[1024 + 57] == 0xef && le32(buf + 1024 + 24) <= 6 &&
        le32(buf + 1024 + 4) != 0)
        return "an ext2/3/4 file system";

    // Other filesystems used on Linux, for which the magic number has at least four bytes. These
    // are very unlikely to be in ciphertext by chance.
    if (len >= 65536 + 72 && same(buf + 65536 + 64, "_BHRfS_M", 8))
        return "a Btrfs file system";
    if (same(buf, "XFSB", 4))
        return "an XFS file system";
    if (len >= 1024 + 4 && le32(buf + 1024) == 0xf2f52010)
        return "an F2FS file system";
    if (len >= 1024 && same(buf + 512, "LABELONE", 8) && same(buf + 512 + 24, "LVM2 001", 8))
        return "an LVM physical volume";
    if (len >= 4096 && (same(buf + 4086, "SWAPSPACE2", 10) || same(buf + 4086, "SWAP-SPACE", 10)))
        return "a Linux swap area";

    return NULL;
}
