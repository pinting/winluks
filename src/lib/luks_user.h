/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* libluks: parses LUKS1 and LUKS2 headers and unlocks keys in user mode. This is portable C.
 * It's used on Windows by winluks.exe, and also built on Linux, where the unit tests run it on
 * headers created by cryptsetup. */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// error codes
#define LUKS_OK                 0
#define LUKS_ERR_IO             (-1)    // read failed
#define LUKS_ERR_FORMAT         (-2)    // not LUKS, or the header is damaged
#define LUKS_ERR_UNSUPPORTED    (-3)    // valid, but uses something that we don't support
#define LUKS_ERR_NOKEY          (-4)    // the passphrase doesn't match any keyslot
#define LUKS_ERR_NOMEM          (-5)
#define LUKS_ERR_ARG            (-6)

const char* luks_strerror(int err);

/* ---- hashes ---- */

#define LUKS_HASH_SHA1          1
#define LUKS_HASH_SHA256        2
#define LUKS_HASH_SHA512        3
#define LUKS_HASH_MAX_LEN       64

typedef struct {
    int id;
    uint64_t count;             // number of bytes processed
    union {
        uint32_t s32[8];
        uint64_t s64[8];
    } state;
    uint8_t buf[128];
    size_t buflen;
} luks_hash_ctx;

int luks_hash_from_name(const char* name);          // 0 if unknown
const char* luks_hash_name(int id);
size_t luks_hash_len(int id);
size_t luks_hash_block_len(int id);
void luks_hash_init(luks_hash_ctx* ctx, int id);
void luks_hash_update(luks_hash_ctx* ctx, const void* data, size_t len);
void luks_hash_final(luks_hash_ctx* ctx, uint8_t* out);
void luks_hash(int id, const void* data, size_t len, uint8_t* out);

int luks_pbkdf2(int hash, const uint8_t* pwd, size_t pwdlen, const uint8_t* salt, size_t saltlen,
                uint32_t iterations, uint8_t* out, size_t outlen);

/* ---- utilities ---- */

void luks_wipe(void* p, size_t len);
int luks_ct_memcmp(const void* a, const void* b, size_t len);      // returns 0 if they're equal, in constant time
int luks_base64_decode(const char* in, uint8_t* out, size_t outmax, size_t* outlen);
// out has to have room for (len + 2) / 3 * 4 characters and the null
void luks_base64_encode(const uint8_t* in, size_t len, char* out);
// 36 characters, which don't have to be null-terminated
bool luks_parse_uuid(const char* s, uint8_t* uuid);
void luks_format_uuid(const uint8_t* uuid, char* out);              // 37 bytes including the null

// Allocates zeroed memory for keys and AF material. If possible it's locked, so that it can't be
// paged out.
void* luks_secure_alloc(size_t len);
void luks_secure_free(void* p, size_t len);

/* ---- anti-forensic splitter ---- */

int luks_af_merge(const uint8_t* src, uint8_t* dst, size_t key_size, uint32_t stripes, int hash);
// src is the key, dst has room for
// key_size * stripes bytes, and random contains the random data to use.
int luks_af_split(const uint8_t* src, uint8_t* dst, size_t key_size, uint32_t stripes, int hash,
                  const uint8_t* random);

/* ---- headers ---- */

// Reads len bytes at offset. Returns 0 on success.
typedef int (*luks_read_fn)(void* ctx, uint64_t offset, void* buf, size_t len);

#define LUKS_KDF_PBKDF2         1
#define LUKS_KDF_ARGON2I        2
#define LUKS_KDF_ARGON2ID       3

#define LUKS_MAX_KEYSLOTS       32
#define LUKS_MAX_DIGESTS        8
#define LUKS_MAX_KEY            64
#define LUKS_MAX_SALT           64

typedef struct {
    int type;                   // LUKS_KDF_*
    int hash;                   // pbkdf2
    uint32_t iterations;        // pbkdf2
    uint32_t time;              // argon2
    uint32_t memory;            // argon2, in KiB
    uint32_t cpus;              // argon2
    uint8_t salt[LUKS_MAX_SALT];
    size_t salt_len;
} luks_kdf;

typedef struct {
    int id;
    bool usable;                // false if we don't support it, with the reason in note
    int priority;               // 0 for ignore, 1 for normal, 2 for high
    uint32_t key_size;          // size of the volume key in bytes
    luks_kdf kdf;
    char area_encryption[80];   // e.g. aes-xts-plain64
    uint32_t area_cipher, area_mode, area_key_size;
    uint64_t area_offset, area_size;
    uint32_t stripes;
    int af_hash;
    char note[64];
} luks_keyslot;

typedef struct {
    int id;
    int hash;
    uint32_t iterations;
    uint8_t salt[LUKS_MAX_SALT];
    size_t salt_len;
    uint8_t digest[LUKS_HASH_MAX_LEN];
    size_t digest_len;
    uint64_t keyslots;          // bitmask of keyslot IDs
    bool for_segment;           // refers to the active segment
} luks_digest;

typedef struct {
    int version;                // 1 or 2
    uint8_t uuid[16];
    char uuid_str[40];
    char label[49];
    char subsystem[49];

    // LUKS2 metadata
    uint64_t hdr_size;
    uint64_t seqid;
    bool primary_valid, secondary_valid;
    bool persistent_allow_discards;

    // data segment
    char cipher_spec[80];       // e.g. aes-xts-plain64
    uint32_t cipher, mode;      // LUKS_CIPHER_* and LUKS_MODE_*, or 0 if we don't support it
    bool iv_32bit;              // "plain" IVs, i.e. truncated to 32 bits
    uint32_t sector_size;
    uint64_t payload_offset;    // in bytes
    uint64_t payload_length;    // in bytes, or 0 for everything up to the end of the device
    uint64_t iv_tweak;          // in units of 512 bytes
    int segment_id;

    luks_keyslot slots[LUKS_MAX_KEYSLOTS];
    int num_slots;
    luks_digest digests[LUKS_MAX_DIGESTS];
    int num_digests;

    char unsupported[160];      // if the volume can't be opened, this is set to the reason
} luks_header;

// Parses and checks a header. device_size can be 0 if it isn't known. For LUKS_ERR_FORMAT and
// LUKS_ERR_UNSUPPORTED, err is set to a description of the problem.
int luks_read_header(luks_read_fn rd, void* ctx, uint64_t device_size, luks_header* hdr, char* err, size_t errlen);

// Tries to unlock a keyslot. If slot is -1 this tries all usable ones by priority, and otherwise
// only that slot. On success the volume key is written to key, which has to be LUKS_MAX_KEY bytes,
// and *key_len and *slot_used are set.
int luks_unlock(const luks_header* hdr, luks_read_fn rd, void* ctx, const uint8_t* pass, size_t passlen,
                int slot, uint8_t* key, uint32_t* key_len, int* slot_used);

// Checks a volume key against the digest in the header. Only used by the tests.
int luks_verify_key(const luks_header* hdr, const uint8_t* key, uint32_t key_len);

// Derives a key from a passphrase.
int luks_run_kdf(const luks_kdf* kdf, const uint8_t* pass, size_t passlen, uint8_t* out, size_t outlen);

// Parses a cipher specification such as "aes-xts-plain64". Returns false if we don't support it.
bool luks_parse_cipher_spec(const char* spec, uint32_t* cipher, uint32_t* mode, bool* iv_32bit);

/* ---- creating containers ---- */

#define LUKS_NEW_KEY_SIZE       64                      // AES-256 in XTS mode
#define LUKS_NEW_DATA_OFFSET    (16u * 1024 * 1024)     // the same as cryptsetup
#define LUKS_NEW_MIN_SIZE       (32u * 1024 * 1024)

// Everything that's needed for writing a new container. All of these return 0 on success. Offsets and lengths are
// multiples of 4096.
typedef struct {
    void* ctx;
    int (*write)(void* ctx, uint64_t offset, const void* data, size_t len);
    int (*flush)(void* ctx);
    int (*random)(void* out, size_t len);
} luks_new_device;

typedef struct {
    char label[48];             // or empty
    uint32_t sector_size;       // 512 to 4096
    luks_kdf kdf;               // the salt gets chosen by luks_create
    uint32_t digest_iterations; // for PBKDF2 with SHA-256, at least 1000
} luks_new_options;

// Creates a LUKS2 container with aes-xts-plain64, a random volume key and one passphrase. The volume key is
// written to key, which has to be LUKS_MAX_KEY bytes.
//
// First this destroys any old headers and keyslots at the beginning of the device. The new header is written
// last, so if this gets interrupted, the device isn't taken for a container.
int luks_create(const luks_new_options* o, uint64_t device_size, const uint8_t* pass, size_t passlen,
                const luks_new_device* dev, uint8_t* key);

/* ---- JSON (exposed for tests) ---- */

#define LUKS_JSON_NULL          0
#define LUKS_JSON_FALSE         1
#define LUKS_JSON_TRUE          2
#define LUKS_JSON_NUMBER        3
#define LUKS_JSON_STRING        4
#define LUKS_JSON_ARRAY         5
#define LUKS_JSON_OBJECT        6

typedef struct _luks_json {
    int type;
    char* key;                  // name, if this is a member of an object
    char* str;                  // string value
    bool is_int;                // the number is an integer and fits in an int64
    int64_t num;
    struct _luks_json* child;   // first element or member
    struct _luks_json* next;
} luks_json;

typedef struct {
    void* blocks;               // memory blocks, freed by luks_json_free
    size_t num_nodes;
} luks_json_doc;

// Parses up to len bytes, stopping at the first null. Returns the root, or NULL with err set.
luks_json* luks_json_parse(luks_json_doc* doc, const char* text, size_t len, char* err, size_t errlen);
void luks_json_free(luks_json_doc* doc);
const luks_json* luks_json_get(const luks_json* obj, const char* key);
const char* luks_json_get_string(const luks_json* obj, const char* key);
bool luks_json_get_int(const luks_json* obj, const char* key, int64_t* val);
// for 64-bit values in LUKS2, which are strings such as "123"
bool luks_json_get_u64_string(const luks_json* obj, const char* key, uint64_t* val);

#ifdef __cplusplus
}
#endif
