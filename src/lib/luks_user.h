/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* libluks: user-mode LUKS1/LUKS2 header parsing and key unwrapping.
 *
 * Portable C: builds for Windows (winluks.exe) and for the
 * Linux host, where it is unit-tested against headers made by cryptsetup. */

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
#define LUKS_ERR_FORMAT         (-2)    // not LUKS, or corrupt header
#define LUKS_ERR_UNSUPPORTED    (-3)    // valid LUKS, but uses something we can't do
#define LUKS_ERR_NOKEY          (-4)    // no keyslot could be opened with this passphrase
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
    uint64_t count;             // bytes processed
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
int luks_ct_memcmp(const void* a, const void* b, size_t len);      // 0 if equal, constant time
int luks_base64_decode(const char* in, uint8_t* out, size_t outmax, size_t* outlen);
bool luks_parse_uuid(const char* s, uint8_t* uuid);                 // 36 chars, NUL or end not required
void luks_format_uuid(const uint8_t* uuid, char* out);              // 37 bytes incl. NUL

// Allocates memory that is locked into RAM where possible (keys, AF material). Zeroed.
void* luks_secure_alloc(size_t len);
void luks_secure_free(void* p, size_t len);

/* ---- anti-forensic splitter ---- */

int luks_af_merge(const uint8_t* src, uint8_t* dst, size_t key_size, uint32_t stripes, int hash);
// Only used by tests (and a future luksFormat): src = key, dst = key_size * stripes, random = random fill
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
    uint32_t memory;            // argon2, KiB
    uint32_t cpus;              // argon2
    uint8_t salt[LUKS_MAX_SALT];
    size_t salt_len;
} luks_kdf;

typedef struct {
    int id;
    bool usable;                // false: present but unsupported (reason in note)
    int priority;               // 0 ignore, 1 normal, 2 high
    uint32_t key_size;          // volume key bytes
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
    uint64_t keyslots;          // bitmask of keyslot ids
    bool for_segment;           // references the active segment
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
    uint32_t cipher, mode;      // LUKS_CIPHER_*/LUKS_MODE_*; 0 if unsupported
    bool iv_32bit;              // "plain" IVs (truncated to 32 bits)
    uint32_t sector_size;
    uint64_t payload_offset;    // bytes
    uint64_t payload_length;    // bytes, 0 = up to end of device
    uint64_t iv_tweak;          // 512-byte units
    int segment_id;

    luks_keyslot slots[LUKS_MAX_KEYSLOTS];
    int num_slots;
    luks_digest digests[LUKS_MAX_DIGESTS];
    int num_digests;

    char unsupported[160];      // set if the volume can't be opened, with the reason
} luks_header;

// Parses and validates a header. device_size may be 0 if unknown.
// On LUKS_ERR_FORMAT/UNSUPPORTED, err describes the problem.
int luks_read_header(luks_read_fn rd, void* ctx, uint64_t device_size, luks_header* hdr, char* err, size_t errlen);

// Tries keyslots (all usable ones by priority, or only `slot` if >= 0). On success the
// volume key is written to key (LUKS_MAX_KEY bytes), and *key_len / *slot_used are set.
int luks_unlock(const luks_header* hdr, luks_read_fn rd, void* ctx, const uint8_t* pass, size_t passlen,
                int slot, uint8_t* key, uint32_t* key_len, int* slot_used);

// Checks a volume key against the header's digest (used by tests).
int luks_verify_key(const luks_header* hdr, const uint8_t* key, uint32_t key_len);

// Maps an "aes-xts-plain64"-style spec. Returns false if unsupported.
bool luks_parse_cipher_spec(const char* spec, uint32_t* cipher, uint32_t* mode, bool* iv_32bit);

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
    char* key;                  // member name, if in an object
    char* str;                  // string value
    bool is_int;                // number is an integer that fits in int64
    int64_t num;
    struct _luks_json* child;   // first element / member
    struct _luks_json* next;
} luks_json;

typedef struct {
    void* blocks;               // arena, freed by luks_json_free
    size_t num_nodes;
} luks_json_doc;

// Parses len bytes (stops at the first NUL). Returns root or NULL; err set on failure.
luks_json* luks_json_parse(luks_json_doc* doc, const char* text, size_t len, char* err, size_t errlen);
void luks_json_free(luks_json_doc* doc);
const luks_json* luks_json_get(const luks_json* obj, const char* key);
const char* luks_json_get_string(const luks_json* obj, const char* key);
bool luks_json_get_int(const luks_json* obj, const char* key, int64_t* val);
bool luks_json_get_u64_string(const luks_json* obj, const char* key, uint64_t* val);   // "123" (LUKS2 64-bit values)

#ifdef __cplusplus
}
#endif
