/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Finds out whether a device contains something other than the data of a container with a
 * detached header.
 *
 * With a detached header, there's nothing on the device itself that we could check. If the disks
 * have been renumbered, "disk1" might now be a different one, and opening it would write
 * ciphertext over its data. When cryptsetup formats a data device, it wipes the signatures of
 * partition tables and filesystems. So if a device starts with one of these, or with the LUKS
 * header of another container, it's the wrong device. This is used in both kernel and user mode. */

#ifndef LUKS_FOREIGN_H
#define LUKS_FOREIGN_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* How much of the start of the device to pass in. This is a multiple of 4096 and includes the
 * Btrfs superblock at 64 KiB, as there's nothing before that on a Btrfs volume. */
#define LUKS_FOREIGN_PROBE_BYTES 69632

/* buf contains the first len bytes of the device. len has to be at least
 * LUKS_FOREIGN_PROBE_BYTES, unless the device is smaller. sector is its logical sector size and
 * dev_bytes its size. uuid is that of the detached header, as the device might contain a copy of
 * this. Returns a description of what was found, or NULL. */
const char* luks_foreign_signature(const uint8_t* buf, size_t len, uint32_t sector, uint64_t dev_bytes,
                                   const uint8_t uuid[16]);

#ifdef __cplusplus
}
#endif

#endif
