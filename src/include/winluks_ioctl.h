/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The interface between winluks.sys and user mode (\\.\WinLuks). All requests use
 * METHOD_BUFFERED. Only SYSTEM and Administrators can open the control device. Opening and
 * closing volumes also needs SeManageVolumePrivilege to be enabled. */

#pragma once

#include <stdint.h>

#define WINLUKS_ABI_VERSION         1

#define WINLUKS_CONTROL_DEVICE      L"\\Device\\WinLuks"
#define WINLUKS_CONTROL_LINK        L"\\DosDevices\\Global\\WinLuks"
// REG_DWORD in the service's Parameters key. If this isn't 0, containers on USB and removable disks
// can be opened. Set by "winluks install".
#define WINLUKS_ALLOW_REMOVABLE "AllowRemovable"

#define WINLUKS_CONTROL_WIN32       L"\\\\.\\WinLuks"
#define WINLUKS_VOLUME_PREFIX       L"\\Device\\WinLuksVolume"
#define WINLUKS_SERVICE_NAME        L"winluks"

#define WINLUKS_DEVICE_TYPE         0x8f4c      // somewhat like an "L", in the range for custom types (>= 0x8000)

#define WINLUKS_CTL(n)              CTL_CODE(WINLUKS_DEVICE_TYPE, 0x800 + (n), METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINLUKS_VERSION       WINLUKS_CTL(0)
#define IOCTL_WINLUKS_OPEN          WINLUKS_CTL(1)
#define IOCTL_WINLUKS_CLOSE         WINLUKS_CTL(2)
#define IOCTL_WINLUKS_LIST          WINLUKS_CTL(3)
#define IOCTL_WINLUKS_LOG           WINLUKS_CTL(4)    // out: the driver's diagnostic log as text

// ciphers / modes (same values as luks_crypto.h)
#define WINLUKS_CIPHER_AES              1
#define WINLUKS_MODE_XTS_PLAIN64        1
#define WINLUKS_MODE_CBC_ESSIV_SHA256   2
#define WINLUKS_MODE_CBC_PLAIN64        3

// open flags
#define WINLUKS_OPEN_READONLY           0x00000001
#define WINLUKS_OPEN_ALLOW_DISCARDS     0x00000002
#define WINLUKS_OPEN_DETACHED_HEADER    0x00000004  // there's no LUKS header on the device, so skip the check for it
#define WINLUKS_OPEN_NO_LOCK            0x00000008  // don't lock the lower volume (not recommended)
#define WINLUKS_OPEN_IV_32BIT           0x00000010  // "plain" IVs, i.e. the sector number truncated to 32 bits
#define WINLUKS_OPEN_VALID_FLAGS        0x0000001f

// close flags
#define WINLUKS_CLOSE_FORCE             0x00000001  // dismount even if there are open files
#define WINLUKS_CLOSE_VALID_FLAGS       0x00000001

// volume state / flags in list entries
#define WINLUKS_STATE_ACTIVE            1
#define WINLUKS_STATE_CLOSING           2
#define WINLUKS_STATE_DEAD              3           // the lower device is gone, and the volume is waiting for teardown

#define WINLUKS_VFLAG_READONLY          0x00000001
#define WINLUKS_VFLAG_DISCARDS          0x00000002
#define WINLUKS_VFLAG_LOCKED_LOWER      0x00000004
#define WINLUKS_VFLAG_REMOVABLE         0x00000008
#define WINLUKS_VFLAG_HW_AES            0x00000010
#define WINLUKS_VFLAG_DETACHED_HEADER   0x00000020
#define WINLUKS_VFLAG_LOWER_TRIM        0x00000040  // the lower device supports TRIM

#define WINLUKS_MAX_KEY                 64
#define WINLUKS_MAX_PATH                260         // in WCHARs, including the terminating null
#define WINLUKS_MAX_DEVNAME             64

#pragma pack(push, 8)

typedef struct {
    uint32_t abi_version;
    uint32_t driver_version;        // major << 16 | minor << 8 | patch
    uint32_t hw_aes;                // AES-NI is available and in use
    uint32_t selftest_ok;           // the encryption self-test has passed
    uint32_t num_volumes;
    // The self-test has failed, so nothing can be opened. If neither flag is set, there wasn't
    // enough memory to run it, and the next open tries again.
    uint32_t selftest_failed;
    // number of volumes closed because of a power transition (hibernation) since the driver was
    // loaded
    uint32_t power_closes;
    uint32_t reserved[1];
} winluks_version_reply;

typedef struct {
    uint32_t abi_version;
    uint32_t flags;                 // WINLUKS_OPEN_*
    uint32_t luks_version;          // 1 or 2
    uint32_t cipher;                // WINLUKS_CIPHER_*
    uint32_t mode;                  // WINLUKS_MODE_*
    uint32_t sector_size;           // encryption sector size, from 512 to 4096
    uint32_t key_len;               // in bytes, for XTS both halves together
    uint32_t reserved0;
    uint64_t payload_offset;        // in bytes from the start of the device
    uint64_t payload_length;        // in bytes, or 0 for everything up to the end of the device
    uint64_t iv_tweak;              // added to the IV, in units of 512 bytes
    uint64_t header_offset;         // offset of the LUKS header to check, i.e. 0 or that of the secondary LUKS2 header
    uint8_t  uuid[16];              // LUKS UUID, also used for the volume's unique ID in the mount manager
    uint8_t  key[WINLUKS_MAX_KEY];
    uint16_t device_path[WINLUKS_MAX_PATH];   // NT path, e.g. \Device\HarddiskVolume5, null-terminated
    uint8_t  reserved1[8];
} winluks_open_request;

typedef struct {
    uint32_t volume_number;
    uint32_t sector_size;           // logical sector size of the decrypted volume
    uint64_t length;                // in bytes
    uint16_t device_name[WINLUKS_MAX_DEVNAME];  // \Device\WinLuksVolumeN
} winluks_open_reply;

typedef struct {
    uint32_t abi_version;
    uint32_t flags;                 // WINLUKS_CLOSE_*
    uint32_t volume_number;         // used if by_uuid is 0
    uint32_t by_uuid;
    uint8_t  uuid[16];
} winluks_close_request;

typedef struct {
    uint32_t volume_number;
    uint32_t state;                 // WINLUKS_STATE_*
    uint32_t vflags;                // WINLUKS_VFLAG_*
    uint32_t luks_version;
    uint32_t cipher, mode;
    uint32_t enc_sector_size;
    uint32_t sector_size;           // logical sector size of the decrypted volume
    uint32_t key_bits;
    uint32_t trims;                 // number of TRIM requests sent to the lower device
    uint64_t length;
    uint64_t payload_offset;
    uint64_t reads, writes, flushes, errors;    // number of completed IRPs
    uint64_t bytes_read, bytes_written;
    uint8_t  uuid[16];
    uint16_t device_name[WINLUKS_MAX_DEVNAME];
    uint16_t underlying[WINLUKS_MAX_PATH];
} winluks_volume_info;

typedef struct {
    uint32_t count;                 // number of volumes that exist
    uint32_t returned;              // number of entries that fit in the buffer
    winluks_volume_info volumes[1];
} winluks_list_reply;

#pragma pack(pop)

#ifdef __cplusplus
#define WINLUKS_STATIC_ASSERT(e, m) static_assert(e, m)
#else
#define WINLUKS_STATIC_ASSERT(e, m) _Static_assert(e, m)
#endif

WINLUKS_STATIC_ASSERT(sizeof(winluks_version_reply) == 32, "ABI");
WINLUKS_STATIC_ASSERT(sizeof(winluks_open_request) == 64 + 16 + 64 + 520 + 8, "ABI");
WINLUKS_STATIC_ASSERT(sizeof(winluks_open_reply) == 16 + 128, "ABI");
WINLUKS_STATIC_ASSERT(sizeof(winluks_close_request) == 32, "ABI");
WINLUKS_STATIC_ASSERT(sizeof(winluks_volume_info) == 40 + 64 + 16 + 128 + 520, "ABI");
