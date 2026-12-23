/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Is this device something other than the data of a container with a detached header?
 *
 * With a detached header the device itself carries nothing to check it against, so a stale
 * name ("disk1" after the disks were renumbered) could point at another disk, and opening it
 * would write ciphertext over that disk's data. cryptsetup wipes partition-table and file
 * system signatures from a data device when it formats it, so a device that starts with one
 * (or with another container's LUKS header) isn't the right one. Kernel and user mode. */

#ifndef LUKS_FOREIGN_H
#define LUKS_FOREIGN_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bytes of the device's start to pass in: a multiple of 4096 that covers Btrfs' superblock at
 * 64 KiB: a Btrfs volume has nothing before it. */
#define LUKS_FOREIGN_PROBE_BYTES 69632

/* buf: the first len bytes of the device (len >= LUKS_FOREIGN_PROBE_BYTES unless the device is
 * smaller); sector: its logical sector size; dev_bytes: its size; uuid: the detached header's
 * UUID (the device may carry a copy of the same header). Returns what was found, or NULL. */
const char* luks_foreign_signature(const uint8_t* buf, size_t len, uint32_t sector, uint64_t dev_bytes,
                                   const uint8_t uuid[16]);

#ifdef __cplusplus
}
#endif

#endif
