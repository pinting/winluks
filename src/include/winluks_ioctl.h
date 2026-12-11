/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Control ABI between winluks.sys and user mode (\\.\WinLuks). Every request is
 * METHOD_BUFFERED. The control device only admits SYSTEM and Administrators;
 * OPEN/CLOSE also require SeManageVolumePrivilege to be enabled. */

#pragma once

#include <stdint.h>

#define WINLUKS_ABI_VERSION         1

#define WINLUKS_CONTROL_DEVICE      L"\\Device\\WinLuks"
#define WINLUKS_CONTROL_LINK        L"\\DosDevices\\Global\\WinLuks"
// REG_DWORD in the service's Parameters key: not 0: containers on USB and removable disks may
// be opened. Set by "winluks install".
#define WINLUKS_ALLOW_REMOVABLE "AllowRemovable"

#define WINLUKS_CONTROL_WIN32       L"\\\\.\\WinLuks"
#define WINLUKS_VOLUME_PREFIX       L"\\Device\\WinLuksVolume"
#define WINLUKS_SERVICE_NAME        L"winluks"

#define WINLUKS_DEVICE_TYPE         0x8f4c      // 'L'-ish, custom range (>= 0x8000)

#define WINLUKS_CTL(n)              CTL_CODE(WINLUKS_DEVICE_TYPE, 0x800 + (n), METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINLUKS_VERSION       WINLUKS_CTL(0)
#define IOCTL_WINLUKS_OPEN          WINLUKS_CTL(1)
#define IOCTL_WINLUKS_CLOSE         WINLUKS_CTL(2)
#define IOCTL_WINLUKS_LIST          WINLUKS_CTL(3)
#define IOCTL_WINLUKS_LOG           WINLUKS_CTL(4)    // out: the driver's diagnostic log ring as text

// ciphers / modes (same values as luks_crypto.h)
#define WINLUKS_CIPHER_AES              1
#define WINLUKS_MODE_XTS_PLAIN64        1
#define WINLUKS_MODE_CBC_ESSIV_SHA256   2
#define WINLUKS_MODE_CBC_PLAIN64        3

// open flags
#define WINLUKS_OPEN_READONLY           0x00000001
#define WINLUKS_OPEN_ALLOW_DISCARDS     0x00000002
#define WINLUKS_OPEN_DETACHED_HEADER    0x00000004  // no LUKS header on the device: skip the on-disk check
#define WINLUKS_OPEN_NO_LOCK            0x00000008  // don't lock the underlying volume (not recommended)
#define WINLUKS_OPEN_IV_32BIT           0x00000010  // "plain" IVs: sector number truncated to 32 bits
#define WINLUKS_OPEN_VALID_FLAGS        0x0000001f

// close flags
#define WINLUKS_CLOSE_FORCE             0x00000001  // dismount even with open files
#define WINLUKS_CLOSE_VALID_FLAGS       0x00000001

// volume state / flags in list entries
#define WINLUKS_STATE_ACTIVE            1
#define WINLUKS_STATE_CLOSING           2
#define WINLUKS_STATE_DEAD              3           // underlying device gone; waiting for teardown

#define WINLUKS_VFLAG_READONLY          0x00000001
#define WINLUKS_VFLAG_DISCARDS          0x00000002
#define WINLUKS_VFLAG_LOCKED_LOWER      0x00000004
#define WINLUKS_VFLAG_REMOVABLE         0x00000008
#define WINLUKS_VFLAG_HW_AES            0x00000010
#define WINLUKS_VFLAG_DETACHED_HEADER   0x00000020
#define WINLUKS_VFLAG_LOWER_TRIM        0x00000040  // the underlying device supports TRIM

#define WINLUKS_MAX_KEY                 64
#define WINLUKS_MAX_PATH                260         // WCHARs, including the terminating NUL
#define WINLUKS_MAX_DEVNAME             64

#pragma pack(push, 8)

typedef struct {
    uint32_t abi_version;
    uint32_t driver_version;        // major << 16 | minor << 8 | patch
    uint32_t hw_aes;                // AES-NI detected and in use
    uint32_t selftest_ok;           // crypto known-answer tests passed
    uint32_t num_volumes;
    uint32_t selftest_failed;       // they gave wrong results: nothing can be opened (neither flag: not run
                                    // yet for want of memory; the next open runs them)
    uint32_t power_closes;          // volumes closed before a power transition (hibernation) since the driver loaded
    uint32_t reserved[1];
} winluks_version_reply;

typedef struct {
    uint32_t abi_version;
    uint32_t flags;                 // WINLUKS_OPEN_*
    uint32_t luks_version;          // 1 or 2
    uint32_t cipher;                // WINLUKS_CIPHER_*
    uint32_t mode;                  // WINLUKS_MODE_*
    uint32_t sector_size;           // encryption sector: 512..4096
    uint32_t key_len;               // bytes (XTS: both halves)
    uint32_t reserved0;
    uint64_t payload_offset;        // bytes from the start of the device
    uint64_t payload_length;        // bytes; 0 = up to the end of the device
    uint64_t iv_tweak;              // added to the IV, 512-byte units
    uint64_t header_offset;         // where the LUKS magic/UUID to check is (0, or the LUKS2 secondary header)
    uint8_t  uuid[16];              // LUKS UUID (also the volume's mount manager unique ID)
    uint8_t  key[WINLUKS_MAX_KEY];
    uint16_t device_path[WINLUKS_MAX_PATH];   // NT path, e.g. \Device\HarddiskVolume5, NUL-terminated
    uint8_t  reserved1[8];
} winluks_open_request;

typedef struct {
    uint32_t volume_number;
    uint32_t sector_size;           // logical sector size of the decrypted volume
    uint64_t length;                // bytes
    uint16_t device_name[WINLUKS_MAX_DEVNAME];  // \Device\WinLuksVolumeN
} winluks_open_reply;

typedef struct {
    uint32_t abi_version;
    uint32_t flags;                 // WINLUKS_CLOSE_*
    uint32_t volume_number;         // used if by_uuid == 0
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
    uint32_t trims;                 // TRIM requests passed to the underlying device
    uint64_t length;
    uint64_t payload_offset;
    uint64_t reads, writes, flushes, errors;    // completed IRPs
    uint64_t bytes_read, bytes_written;
    uint8_t  uuid[16];
    uint16_t device_name[WINLUKS_MAX_DEVNAME];
    uint16_t underlying[WINLUKS_MAX_PATH];
} winluks_volume_info;

typedef struct {
    uint32_t count;                 // volumes that exist
    uint32_t returned;              // entries that fit in the buffer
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
