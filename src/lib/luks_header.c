/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Parses and checks LUKS1 and LUKS2 headers, and unlocks keyslots.
 *
 * Based on the LUKS1 On-Disk Format Specification 1.2.3, the LUKS2 On-Disk Format Specification
 * 1.1.x, and how cryptsetup behaves, i.e. the headers that it creates and the limits that it
 * enforces. This doesn't use any code from cryptsetup. Nothing read from the disk can be
 * trusted, so everything is checked against its bounds. */

#include "luks_user.h"
#include "luks_crypto.h"
#include "argon2.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>

#define LUKS1_HDR_SIZE          592
#define LUKS1_KEY_ENABLED       0x00ac71f3
#define LUKS1_KEY_DISABLED      0x0000dead
#define LUKS1_NUM_SLOTS         8
#define LUKS1_DIGEST_SIZE       20

#define LUKS2_BIN_HDR           4096
#define LUKS_MAX_AF_SIZE        (128u * 1024 * 1024)    // size of the largest keyslot area that we read
#define LUKS_MAX_ARGON2_MEMORY  (4u * 1024 * 1024)      // in KiB, i.e. 4 GiB, the same as cryptsetup
#define LUKS_MAX_ARGON2_CPUS    64

static const uint8_t magic1[6] = { 'L', 'U', 'K', 'S', 0xba, 0xbe };
static const uint8_t magic2[6] = { 'S', 'K', 'U', 'L', 0xba, 0xbe };

static void seterr(char* err, size_t errlen, const char* fmt, ...) {
    va_list ap;

    if (!err || errlen == 0)
        return;

    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t be16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t be64(const uint8_t* p) {
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

// Copies a string of fixed size from disk, which might not be null-terminated.
static void copy_field(char* dst, size_t dstlen, const uint8_t* src, size_t srclen) {
    size_t n = 0;

    while (n < srclen && n + 1 < dstlen && src[n] != 0) {
        dst[n] = (char)src[n];
        n++;
    }

    dst[n] = 0;
}

static bool field_terminated(const uint8_t* src, size_t len) {
    return memchr(src, 0, len) != NULL;
}

bool luks_parse_cipher_spec(const char* spec, uint32_t* cipher, uint32_t* mode, bool* iv_32bit) {
    *iv_32bit = false;

    if (strncmp(spec, "aes-", 4))
        return false;

    spec += 4;
    *cipher = LUKS_CIPHER_AES;

    if (!strcmp(spec, "xts-plain64"))
        *mode = LUKS_MODE_XTS_PLAIN64;
    else if (!strcmp(spec, "xts-plain")) {
        *mode = LUKS_MODE_XTS_PLAIN64;
        *iv_32bit = true;
    } else if (!strcmp(spec, "cbc-essiv:sha256"))
        *mode = LUKS_MODE_CBC_ESSIV_SHA256;
    else if (!strcmp(spec, "cbc-plain64"))
        *mode = LUKS_MODE_CBC_PLAIN64;
    else if (!strcmp(spec, "cbc-plain")) {
        *mode = LUKS_MODE_CBC_PLAIN64;
        *iv_32bit = true;
    } else
        return false;

    return true;
}

static bool key_size_ok(uint32_t mode, uint32_t key_size) {
    if (mode == LUKS_MODE_XTS_PLAIN64)
        return key_size == 32 || key_size == 48 || key_size == 64;
    else
        return key_size == 16 || key_size == 24 || key_size == 32;
}

/* ------------------------------------------------------------------------
 * LUKS1
 * ------------------------------------------------------------------------ */

static int read_luks1(const uint8_t* h, uint64_t device_size, luks_header* hdr, char* err, size_t errlen) {
    char cipher_name[33], cipher_mode[33], hash_spec[33], spec[80];
    uint32_t key_bytes, digest_iter, payload_sectors;
    int hash;
    unsigned int i;
    uint64_t areas_end = LUKS1_HDR_SIZE;

    if (!field_terminated(h + 8, 32) || !field_terminated(h + 40, 32) || !field_terminated(h + 72, 32)) {
        seterr(err, errlen, "LUKS1: unterminated cipher or hash name");
        return LUKS_ERR_FORMAT;
    }

    copy_field(cipher_name, sizeof(cipher_name), h + 8, 32);
    copy_field(cipher_mode, sizeof(cipher_mode), h + 40, 32);
    copy_field(hash_spec, sizeof(hash_spec), h + 72, 32);

    payload_sectors = be32(h + 104);
    key_bytes = be32(h + 108);
    digest_iter = be32(h + 164);

    if (!luks_parse_uuid((const char*)h + 168, hdr->uuid)) {
        seterr(err, errlen, "LUKS1: invalid UUID");
        return LUKS_ERR_FORMAT;
    }

    luks_format_uuid(hdr->uuid, hdr->uuid_str);

    if (key_bytes == 0 || key_bytes > LUKS_MAX_KEY || digest_iter == 0) {
        seterr(err, errlen, "LUKS1: invalid key size or digest iterations");
        return LUKS_ERR_FORMAT;
    }

    snprintf(spec, sizeof(spec), "%s-%s", cipher_name, cipher_mode);
    snprintf(hdr->cipher_spec, sizeof(hdr->cipher_spec), "%s", spec);

    hdr->version = 1;
    hdr->sector_size = 512;
    hdr->payload_offset = (uint64_t)payload_sectors * 512;
    hdr->payload_length = 0;
    hdr->iv_tweak = 0;
    hdr->segment_id = 0;

    hash = luks_hash_from_name(hash_spec);

    hdr->num_digests = 1;
    hdr->digests[0].id = 0;
    hdr->digests[0].hash = hash;
    hdr->digests[0].iterations = digest_iter;
    memcpy(hdr->digests[0].salt, h + 132, 32);
    hdr->digests[0].salt_len = 32;
    memcpy(hdr->digests[0].digest, h + 112, LUKS1_DIGEST_SIZE);
    hdr->digests[0].digest_len = LUKS1_DIGEST_SIZE;
    hdr->digests[0].keyslots = (1 << LUKS1_NUM_SLOTS) - 1;
    hdr->digests[0].for_segment = true;

    if (!luks_parse_cipher_spec(spec, &hdr->cipher, &hdr->mode, &hdr->iv_32bit)) {
        hdr->cipher = hdr->mode = 0;
        seterr(hdr->unsupported, sizeof(hdr->unsupported), "cipher %s is not supported", spec);
    } else if (!key_size_ok(hdr->mode, key_bytes)) {
        seterr(hdr->unsupported, sizeof(hdr->unsupported), "key size %u is not supported for %s", key_bytes * 8, spec);
    } else if (hash == 0)
        seterr(hdr->unsupported, sizeof(hdr->unsupported), "hash %s is not supported", hash_spec);

    hdr->num_slots = 0;

    for (i = 0; i < LUKS1_NUM_SLOTS; i++) {
        const uint8_t* ks = h + 208 + (i * 48);
        uint32_t active = be32(ks), iterations = be32(ks + 4), offset = be32(ks + 40), stripes = be32(ks + 44);
        luks_keyslot* slot;
        uint64_t area_size;

        if (active == LUKS1_KEY_DISABLED)
            continue;

        if (active != LUKS1_KEY_ENABLED) {
            seterr(err, errlen, "LUKS1: keyslot %u has invalid state %08x", i, active);
            return LUKS_ERR_FORMAT;
        }

        slot = &hdr->slots[hdr->num_slots++];
        memset(slot, 0, sizeof(*slot));

        slot->id = (int)i;
        slot->priority = 1;
        slot->key_size = key_bytes;
        slot->kdf.type = LUKS_KDF_PBKDF2;
        slot->kdf.hash = hash;
        slot->kdf.iterations = iterations;
        memcpy(slot->kdf.salt, ks + 8, 32);
        slot->kdf.salt_len = 32;
        snprintf(slot->area_encryption, sizeof(slot->area_encryption), "%s", spec);
        slot->area_cipher = hdr->cipher;
        slot->area_mode = hdr->mode;
        slot->area_key_size = key_bytes;
        slot->stripes = stripes;
        slot->af_hash = hash;
        slot->area_offset = (uint64_t)offset * 512;

        if (stripes == 0 || iterations == 0 || (uint64_t)stripes * key_bytes > LUKS_MAX_AF_SIZE || offset == 0) {
            seterr(err, errlen, "LUKS1: keyslot %u has invalid parameters", i);
            return LUKS_ERR_FORMAT;
        }

        area_size = (((uint64_t)stripes * key_bytes) + 511) & ~(uint64_t)511;
        slot->area_size = area_size;

        if (slot->area_offset < LUKS1_HDR_SIZE) {
            seterr(err, errlen, "LUKS1: keyslot %u overlaps the header", i);
            return LUKS_ERR_FORMAT;
        }

        if (slot->area_offset + area_size > areas_end)
            areas_end = slot->area_offset + area_size;

        slot->usable = hdr->unsupported[0] == 0;

        if (!slot->usable)
            snprintf(slot->note, sizeof(slot->note), "unsupported");
    }

    // we don't support detached headers, which have a payload offset of 0
    if (hdr->payload_offset == 0) {
        if (!hdr->unsupported[0])
            seterr(hdr->unsupported, sizeof(hdr->unsupported), "detached LUKS headers are not supported");
    } else if (areas_end > hdr->payload_offset) {
        seterr(err, errlen, "LUKS1: keyslot area overlaps the data area");
        return LUKS_ERR_FORMAT;
    }

    if (device_size != 0 && hdr->payload_offset >= device_size) {
        seterr(err, errlen, "LUKS1: data offset is beyond the end of the device");
        return LUKS_ERR_FORMAT;
    }

    return LUKS_OK;
}

/* ------------------------------------------------------------------------
 * LUKS2
 * ------------------------------------------------------------------------ */

static bool hdr_size_ok(uint64_t s) {
    uint64_t v;

    for (v = 0x4000; v <= 0x400000; v <<= 1) {
        if (s == v)
            return true;
    }

    return false;
}

typedef struct {
    uint8_t* area;          // hdr_size bytes, containing the binary header and the JSON
    uint64_t hdr_size;
    uint64_t seqid;
} luks2_candidate;

// Reads the header at offset and checks its checksum. Returns true if it's valid. The caller has to
// free cand->area.
static bool read_luks2_candidate(luks_read_fn rd, void* ctx, uint64_t offset, bool secondary, uint64_t device_size,
                                 luks2_candidate* cand) {
    uint8_t bin[LUKS2_BIN_HDR], csum[LUKS_HASH_MAX_LEN], stored[64];
    char alg[33];
    uint64_t hdr_size;
    int hash;
    size_t hl;
    uint8_t* area;

    cand->area = NULL;

    if (device_size != 0 && offset + LUKS2_BIN_HDR > device_size)
        return false;

    if (rd(ctx, offset, bin, LUKS2_BIN_HDR))
        return false;

    if (memcmp(bin, secondary ? magic2 : magic1, 6) || be16(bin + 6) != 2)
        return false;

    hdr_size = be64(bin + 8);

    if (!hdr_size_ok(hdr_size) || be64(bin + 256) != offset)
        return false;

    if (secondary && offset != hdr_size)
        return false;

    if (device_size != 0 && offset + hdr_size > device_size)
        return false;

    if (!field_terminated(bin + 72, 32))
        return false;

    copy_field(alg, sizeof(alg), bin + 72, 32);
    hash = luks_hash_from_name(alg);
    hl = luks_hash_len(hash);

    if (hash == 0)
        return false;

    area = malloc((size_t)hdr_size);
    if (!area)
        return false;

    if (rd(ctx, offset, area, (size_t)hdr_size) || memcmp(area, bin, LUKS2_BIN_HDR)) {
        free(area);
        return false;
    }

    memcpy(stored, area + 448, 64);
    memset(area + 448, 0, 64);
    luks_hash(hash, area, (size_t)hdr_size, csum);
    memcpy(area + 448, stored, 64);

    if (luks_ct_memcmp(csum, stored, hl)) {
        free(area);
        return false;
    }

    cand->area = area;
    cand->hdr_size = hdr_size;
    cand->seqid = be64(bin + 16);

    return true;
}

// Parses the key of a JSON object ("0" to "31") as an ID.
static int parse_id(const char* s, int max) {
    int v = 0;

    if (!s || !*s || (s[0] == '0' && s[1] != 0))
        return -1;

    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;

        v = (v * 10) + (*s - '0');

        if (v >= max)
            return -1;
    }

    return v;
}

static bool array_has_id(const luks_json* arr, int id) {
    const luks_json* c;

    if (!arr || arr->type != LUKS_JSON_ARRAY)
        return false;

    for (c = arr->child; c; c = c->next) {
        if (c->type == LUKS_JSON_STRING && parse_id(c->str, 1 << 16) == id)
            return true;
    }

    return false;
}

static bool decode_b64_field(const luks_json* obj, const char* key, uint8_t* out, size_t max, size_t* len) {
    const char* s = luks_json_get_string(obj, key);

    if (!s)
        return false;

    return luks_base64_decode(s, out, max, len) == LUKS_OK && *len > 0;
}

typedef struct {
    luks_header* hdr;
    uint64_t hdr_size;
    uint64_t meta_end;      // end of the keyslot areas
    uint64_t device_size;   // 0 if unknown
    char* err;
    size_t errlen;
} luks2_parser;

#if defined(__GNUC__)
#define PRINTF_LIKE(fmt, args) __attribute__((format(printf, fmt, args)))
#else
#define PRINTF_LIKE(fmt, args)
#endif

// Returns an error for damaged metadata.
static PRINTF_LIKE(2, 3) int invalid(luks2_parser* p, const char* fmt, ...) {
    va_list ap;

    if (p->err && p->errlen > 0) {
        va_start(ap, fmt);
        vsnprintf(p->err, p->errlen, fmt, ap);
        va_end(ap);
    }

    return LUKS_ERR_FORMAT;
}

// Records that the metadata is valid but that we can't open the volume. Only the first reason is
// kept.
static PRINTF_LIKE(2, 3) void set_unsupported(luks2_parser* p, const char* fmt, ...) {
    va_list ap;

    if (p->hdr->unsupported[0])
        return;

    va_start(ap, fmt);
    vsnprintf(p->hdr->unsupported, sizeof(p->hdr->unsupported), fmt, ap);
    va_end(ap);
}

static bool is_object(const luks_json* j) {
    return j && j->type == LUKS_JSON_OBJECT;
}

static bool is_array(const luks_json* j) {
    return j && j->type == LUKS_JSON_ARRAY;
}

static int parse_config(luks2_parser* p, const luks_json* config) {
    uint64_t json_size, keyslots_size;
    const luks_json *req, *mand, *flags, *c;

    if (!luks_json_get_u64_string(config, "json_size", &json_size) || json_size != p->hdr_size - LUKS2_BIN_HDR ||
        !luks_json_get_u64_string(config, "keyslots_size", &keyslots_size))
        return invalid(p, "LUKS2: invalid json_size or keyslots_size");

    if (keyslots_size % 4096 != 0 || keyslots_size > (1ull << 40))
        return invalid(p, "LUKS2: invalid keyslots_size");

    p->meta_end = (2 * p->hdr_size) + keyslots_size;

    // If there are any requirements that we don't know, such as after an interrupted online
    // re-encryption, using the volume isn't safe.
    req = luks_json_get(config, "requirements");
    mand = req ? luks_json_get(req, "mandatory") : NULL;

    if (is_array(mand) && mand->child) {
        const char* name = mand->child->type == LUKS_JSON_STRING ? mand->child->str : "?";

        set_unsupported(p, "mandatory requirement \"%s\" is not supported%s", name,
                        strncmp(name, "online-reencrypt", 16) ? "" :
                        " (finish the re-encryption with cryptsetup on Linux first)");
    }

    flags = luks_json_get(config, "flags");

    for (c = is_array(flags) ? flags->child : NULL; c; c = c->next) {
        if (c->type == LUKS_JSON_STRING && !strcmp(c->str, "allow-discards"))
            p->hdr->persistent_allow_discards = true;
    }

    return LUKS_OK;
}

// Reads the location of a crypt segment's data.
static int parse_segment_range(luks2_parser* p, const luks_json* seg, const char* size) {
    luks_header* hdr = p->hdr;

    if (!strcmp(size, "dynamic"))
        hdr->payload_length = 0;
    else if (!luks_json_get_u64_string(seg, "size", &hdr->payload_length) || hdr->payload_length == 0 ||
             hdr->payload_length % hdr->sector_size != 0)
        return invalid(p, "LUKS2: invalid segment size");

    if (hdr->payload_offset % hdr->sector_size != 0 || hdr->payload_offset < p->meta_end)
        return invalid(p, "LUKS2: invalid segment offset");

    if (p->device_size != 0 && (hdr->payload_offset >= p->device_size ||
        (hdr->payload_length != 0 && hdr->payload_length > p->device_size - hdr->payload_offset)))
        return invalid(p, "LUKS2: data segment extends beyond the end of the device");

    // dm-crypt refuses an iv_offset that isn't a multiple of the sector size
    if (hdr->iv_tweak % (hdr->sector_size / 512) != 0)
        return invalid(p, "LUKS2: invalid iv_tweak");

    return LUKS_OK;
}

static int parse_crypt_segment(luks2_parser* p, const luks_json* seg) {
    luks_header* hdr = p->hdr;
    const char* enc = luks_json_get_string(seg, "encryption");
    const char* size = luks_json_get_string(seg, "size");
    const luks_json* integrity;
    int64_t sector_size;
    int ret;

    if (!enc || !size || !luks_json_get_u64_string(seg, "offset", &hdr->payload_offset) ||
        !luks_json_get_u64_string(seg, "iv_tweak", &hdr->iv_tweak) || !luks_json_get_int(seg, "sector_size", &sector_size))
        return invalid(p, "LUKS2: crypt segment is missing offset, size, iv_tweak, encryption or sector_size");

    if (sector_size != 512 && sector_size != 1024 && sector_size != 2048 && sector_size != 4096)
        return invalid(p, "LUKS2: invalid sector size %lld", (long long)sector_size);

    hdr->sector_size = (uint32_t)sector_size;
    snprintf(hdr->cipher_spec, sizeof(hdr->cipher_spec), "%s", enc);

    ret = parse_segment_range(p, seg, size);
    if (ret != LUKS_OK)
        return ret;

    integrity = luks_json_get(seg, "integrity");
    if (integrity) {
        const char* type = luks_json_get_string(integrity, "type");

        if (!type || strcmp(type, "none"))
            set_unsupported(p, "authenticated encryption (dm-integrity) is not supported");
    }

    if (!luks_parse_cipher_spec(enc, &hdr->cipher, &hdr->mode, &hdr->iv_32bit)) {
        hdr->cipher = hdr->mode = 0;
        set_unsupported(p, "cipher %s is not supported", enc);
    }

    return LUKS_OK;
}

static int parse_segments(luks2_parser* p, const luks_json* segments) {
    const luks_json *seg = segments->child, *c;
    unsigned int count = 0;
    const char* type;

    for (c = seg; c; c = c->next) {
        count++;
    }

    if (count == 0)
        return invalid(p, "LUKS2: no data segment");

    if (count > 1)
        set_unsupported(p, "%u data segments (re-encryption in progress?)", count);

    p->hdr->segment_id = parse_id(seg->key, 1 << 16);
    type = luks_json_get_string(seg, "type");

    if (p->hdr->segment_id < 0 || !type || seg->type != LUKS_JSON_OBJECT)
        return invalid(p, "LUKS2: invalid segment");

    if (!strcmp(type, "crypt"))
        return parse_crypt_segment(p, seg);

    set_unsupported(p, "segment type \"%s\" is not supported", type);

    return LUKS_OK;
}

// Reads a digest into the next free entry of the header. The entry only counts as used if we
// support the digest.
static int parse_digest(luks2_parser* p, const luks_json* c) {
    luks_header* hdr = p->hdr;
    const char *type, *hash;
    const luks_json *slots, *segs, *k;
    int64_t iterations;
    luks_digest* d;
    int id = parse_id(c->key, 1 << 16);

    if (id < 0 || c->type != LUKS_JSON_OBJECT)
        return invalid(p, "LUKS2: invalid digest");

    type = luks_json_get_string(c, "type");
    if (!type || strcmp(type, "pbkdf2")) {
        set_unsupported(p, "digest type \"%s\" is not supported", type ? type : "?");
        return LUKS_OK;
    }

    if (hdr->num_digests >= LUKS_MAX_DIGESTS)
        return invalid(p, "LUKS2: too many digests");

    d = &hdr->digests[hdr->num_digests];
    memset(d, 0, sizeof(*d));
    d->id = id;

    hash = luks_json_get_string(c, "hash");
    d->hash = hash ? luks_hash_from_name(hash) : 0;

    slots = luks_json_get(c, "keyslots");
    segs = luks_json_get(c, "segments");

    if (!luks_json_get_int(c, "iterations", &iterations) || iterations <= 0 || iterations > UINT32_MAX ||
        !decode_b64_field(c, "salt", d->salt, sizeof(d->salt), &d->salt_len) ||
        !decode_b64_field(c, "digest", d->digest, sizeof(d->digest), &d->digest_len) ||
        !is_array(slots) || !is_array(segs))
        return invalid(p, "LUKS2: digest %d is invalid", id);

    d->iterations = (uint32_t)iterations;

    for (k = slots->child; k; k = k->next) {
        int slot = k->type == LUKS_JSON_STRING ? parse_id(k->str, LUKS_MAX_KEYSLOTS) : -1;

        if (slot < 0)
            return invalid(p, "LUKS2: digest %d references an invalid keyslot", id);

        d->keyslots |= 1ull << slot;
    }

    d->for_segment = array_has_id(segs, hdr->segment_id);

    if (d->hash != 0)
        hdr->num_digests++;
    else if (d->for_segment)
        set_unsupported(p, "digest hash %s is not supported", hash ? hash : "?");

    return LUKS_OK;
}

/* These functions parse the parts of a keyslot. They return an error if the metadata is damaged.
 * If a keyslot is valid but we can't use it, it gets a note with the reason, and we skip its
 * other parts. */

static PRINTF_LIKE(2, 3) int set_note(luks_keyslot* slot, const char* fmt, ...) {
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(slot->note, sizeof(slot->note), fmt, ap);
    va_end(ap);

    return LUKS_OK;
}

// Parses the parameters of the anti-forensic splitter.
static int parse_slot_af(luks_keyslot* slot, const luks_json* af) {
    const char* type = luks_json_get_string(af, "type");
    const char* hash = luks_json_get_string(af, "hash");
    int64_t stripes;

    if (!type || strcmp(type, "luks1") || !hash || !luks_json_get_int(af, "stripes", &stripes) || stripes <= 0 ||
        stripes > 65536)
        return set_note(slot, "unsupported AF");

    slot->stripes = (uint32_t)stripes;
    slot->af_hash = luks_hash_from_name(hash);

    if (slot->af_hash == 0)
        return set_note(slot, "unsupported AF hash %s", hash);

    return LUKS_OK;
}

static int parse_slot_area(luks2_parser* p, luks_keyslot* slot, const luks_json* area) {
    const char* type = luks_json_get_string(area, "type");
    const char* enc = luks_json_get_string(area, "encryption");
    int64_t key_size;
    bool iv_32bit;

    if (!type || !enc || !luks_json_get_u64_string(area, "offset", &slot->area_offset) ||
        !luks_json_get_u64_string(area, "size", &slot->area_size) || !luks_json_get_int(area, "key_size", &key_size) ||
        key_size <= 0 || key_size > LUKS_MAX_KEY)
        return invalid(p, "LUKS2: keyslot %d area is invalid", slot->id);

    slot->area_key_size = (uint32_t)key_size;
    snprintf(slot->area_encryption, sizeof(slot->area_encryption), "%s", enc);

    if (strcmp(type, "raw"))
        return set_note(slot, "area type %s", type);

    if (slot->area_offset % 512 != 0 || slot->area_size % 512 != 0 || slot->area_size > LUKS_MAX_AF_SIZE ||
        slot->area_offset < 2 * p->hdr_size || slot->area_offset > p->meta_end ||
        slot->area_size > p->meta_end - slot->area_offset || (uint64_t)slot->key_size * slot->stripes > slot->area_size)
        return invalid(p, "LUKS2: keyslot %d area is out of bounds", slot->id);

    if (!luks_parse_cipher_spec(enc, &slot->area_cipher, &slot->area_mode, &iv_32bit) ||
        !key_size_ok(slot->area_mode, slot->area_key_size))
        return set_note(slot, "unsupported area cipher %s", enc);

    return LUKS_OK;
}

static int parse_pbkdf2(luks2_parser* p, luks_keyslot* slot, const luks_json* kdf) {
    const char* hash = luks_json_get_string(kdf, "hash");
    int64_t iterations;

    slot->kdf.type = LUKS_KDF_PBKDF2;
    slot->kdf.hash = hash ? luks_hash_from_name(hash) : 0;

    if (!luks_json_get_int(kdf, "iterations", &iterations) || iterations <= 0 || iterations > UINT32_MAX)
        return invalid(p, "LUKS2: keyslot %d KDF is invalid", slot->id);

    slot->kdf.iterations = (uint32_t)iterations;

    if (slot->kdf.hash == 0)
        return set_note(slot, "unsupported PBKDF2 hash %s", hash ? hash : "?");

    return LUKS_OK;
}

static int parse_argon2(luks2_parser* p, luks_keyslot* slot, const luks_json* kdf, int type) {
    int64_t time, memory, cpus;

    slot->kdf.type = type;

    if (!luks_json_get_int(kdf, "time", &time) || !luks_json_get_int(kdf, "memory", &memory) ||
        !luks_json_get_int(kdf, "cpus", &cpus) || time <= 0 || time > UINT32_MAX || memory <= 0 || cpus <= 0)
        return invalid(p, "LUKS2: keyslot %d KDF is invalid", slot->id);

    slot->kdf.time = (uint32_t)time;
    slot->kdf.memory = memory > UINT32_MAX ? UINT32_MAX : (uint32_t)memory;
    slot->kdf.cpus = cpus > UINT32_MAX ? UINT32_MAX : (uint32_t)cpus;

    if (slot->kdf.memory > LUKS_MAX_ARGON2_MEMORY || slot->kdf.cpus > LUKS_MAX_ARGON2_CPUS ||
        slot->kdf.memory < 8 * slot->kdf.cpus)
        return set_note(slot, "Argon2 parameters out of range");

    return LUKS_OK;
}

static int parse_slot_kdf(luks2_parser* p, luks_keyslot* slot, const luks_json* kdf) {
    const char* type = luks_json_get_string(kdf, "type");

    if (!type)
        return invalid(p, "LUKS2: keyslot %d KDF is invalid", slot->id);

    if (!decode_b64_field(kdf, "salt", slot->kdf.salt, sizeof(slot->kdf.salt), &slot->kdf.salt_len))
        return invalid(p, "LUKS2: keyslot %d KDF salt is invalid", slot->id);

    if (!strcmp(type, "pbkdf2"))
        return parse_pbkdf2(p, slot, kdf);

    if (!strcmp(type, "argon2id"))
        return parse_argon2(p, slot, kdf, LUKS_KDF_ARGON2ID);

    if (!strcmp(type, "argon2i"))
        return parse_argon2(p, slot, kdf, LUKS_KDF_ARGON2I);

    return set_note(slot, "unsupported KDF %s", type);
}

static bool opens_segment(const luks_header* hdr, int slot) {
    int i;

    for (i = 0; i < hdr->num_digests; i++) {
        if (hdr->digests[i].for_segment && hdr->digests[i].keyslots & (1ull << slot))
            return true;
    }

    return false;
}

static int parse_keyslot(luks2_parser* p, const luks_json* c) {
    luks_header* hdr = p->hdr;
    const luks_json *af, *area, *kdf;
    const char* type;
    luks_keyslot* slot;
    int64_t value;
    int ret, id = parse_id(c->key, LUKS_MAX_KEYSLOTS);

    if (id < 0 || c->type != LUKS_JSON_OBJECT)
        return invalid(p, "LUKS2: invalid keyslot id");

    // There can't be too many of these, as the JSON parser refuses duplicate names, so each ID only
    // exists once.
    slot = &hdr->slots[hdr->num_slots++];
    memset(slot, 0, sizeof(*slot));
    slot->id = id;
    slot->priority = 1;

    type = luks_json_get_string(c, "type");
    if (!type || strcmp(type, "luks2"))
        return set_note(slot, "type %s", type ? type : "?");

    if (luks_json_get_int(c, "priority", &value)) {
        if (value < 0 || value > 2)
            return invalid(p, "LUKS2: keyslot %d has invalid priority", id);

        slot->priority = (int)value;
    }

    af = luks_json_get(c, "af");
    area = luks_json_get(c, "area");
    kdf = luks_json_get(c, "kdf");

    if (!luks_json_get_int(c, "key_size", &value) || value <= 0 || value > LUKS_MAX_KEY || !af || !area || !kdf)
        return invalid(p, "LUKS2: keyslot %d is invalid", id);

    slot->key_size = (uint32_t)value;

    ret = parse_slot_af(slot, af);

    if (ret == LUKS_OK && !slot->note[0])
        ret = parse_slot_area(p, slot, area);

    if (ret == LUKS_OK && !slot->note[0])
        ret = parse_slot_kdf(p, slot, kdf);

    if (ret != LUKS_OK || slot->note[0])
        return ret;

    if (!opens_segment(hdr, id))
        return set_note(slot, "not bound to the data segment");

    if (hdr->mode && !key_size_ok(hdr->mode, slot->key_size))
        return set_note(slot, "key size doesn't match the segment cipher");

    slot->usable = true;

    return LUKS_OK;
}

static bool has_segment_digest(const luks_header* hdr) {
    int i;

    for (i = 0; i < hdr->num_digests; i++) {
        if (hdr->digests[i].for_segment)
            return true;
    }

    return false;
}

static int parse_luks2_json(luks2_parser* p, const luks_json* root) {
    const luks_json *config, *segments, *keyslots, *digests, *c;
    int ret;

    if (root->type != LUKS_JSON_OBJECT)
        return invalid(p, "LUKS2: JSON metadata is not an object");

    config = luks_json_get(root, "config");
    segments = luks_json_get(root, "segments");
    keyslots = luks_json_get(root, "keyslots");
    digests = luks_json_get(root, "digests");

    if (!is_object(config) || !is_object(segments) || !is_object(keyslots) || !is_object(digests))
        return invalid(p, "LUKS2: JSON metadata is missing config, segments, keyslots or digests");

    ret = parse_config(p, config);

    if (ret == LUKS_OK)
        ret = parse_segments(p, segments);

    // Digests refer to segments, and keyslots to both.
    for (c = digests->child; c && ret == LUKS_OK; c = c->next) {
        ret = parse_digest(p, c);
    }

    for (c = keyslots->child; c && ret == LUKS_OK; c = c->next) {
        ret = parse_keyslot(p, c);
    }

    if (ret == LUKS_OK && !has_segment_digest(p->hdr))
        set_unsupported(p, "no usable digest for the data segment");

    return ret;
}

static int read_luks2(luks_read_fn rd, void* ctx, uint64_t device_size, luks_header* hdr, char* err, size_t errlen) {
    luks2_candidate prim, sec, *use;
    luks2_parser parser;
    luks_json_doc doc;
    luks_json* root;
    char jerr[96];
    int ret;
    uint64_t off;

    memset(&sec, 0, sizeof(sec));

    read_luks2_candidate(rd, ctx, 0, false, device_size, &prim);

    if (prim.area)
        read_luks2_candidate(rd, ctx, prim.hdr_size, true, device_size, &sec);
    else {
        // The primary header is damaged, so look for the secondary one at all of its possible
        // offsets.
        for (off = 0x4000; off <= 0x400000 && !sec.area; off <<= 1) {
            read_luks2_candidate(rd, ctx, off, true, device_size, &sec);
        }
    }

    hdr->primary_valid = prim.area != NULL;
    hdr->secondary_valid = sec.area != NULL;

    if (!prim.area && !sec.area) {
        seterr(err, errlen, "LUKS2: no header with a valid checksum");
        return LUKS_ERR_FORMAT;
    }

    // If an update of the metadata was interrupted, the copy with the higher seqid is the current
    // one.
    if (prim.area && sec.area)
        use = sec.seqid > prim.seqid ? &sec : &prim;
    else
        use = prim.area ? &prim : &sec;

    hdr->version = 2;
    hdr->hdr_size = use->hdr_size;
    hdr->seqid = use->seqid;
    copy_field(hdr->label, sizeof(hdr->label), use->area + 24, 48);
    copy_field(hdr->subsystem, sizeof(hdr->subsystem), use->area + 208, 48);

    if (!luks_parse_uuid((const char*)use->area + 168, hdr->uuid)) {
        seterr(err, errlen, "LUKS2: invalid UUID");
        ret = LUKS_ERR_FORMAT;
        goto end;
    }

    luks_format_uuid(hdr->uuid, hdr->uuid_str);

    root = luks_json_parse(&doc, (const char*)use->area + LUKS2_BIN_HDR, (size_t)(use->hdr_size - LUKS2_BIN_HDR),
                           jerr, sizeof(jerr));
    if (!root) {
        seterr(err, errlen, "LUKS2: %s", jerr);
        ret = LUKS_ERR_FORMAT;
        goto end;
    }

    parser.hdr = hdr;
    parser.hdr_size = use->hdr_size;
    parser.meta_end = 0;
    parser.device_size = device_size;
    parser.err = err;
    parser.errlen = errlen;

    ret = parse_luks2_json(&parser, root);

    luks_json_free(&doc);

end:
    free(prim.area);
    free(sec.area);

    return ret;
}

int luks_read_header(luks_read_fn rd, void* ctx, uint64_t device_size, luks_header* hdr, char* err, size_t errlen) {
    uint8_t h[4096];
    int ret;
    uint16_t version;

    memset(hdr, 0, sizeof(*hdr));

    if (err && errlen > 0)
        err[0] = 0;

    if (device_size != 0 && device_size < 4096) {
        seterr(err, errlen, "device is too small");
        return LUKS_ERR_FORMAT;
    }

    if (rd(ctx, 0, h, sizeof(h))) {
        seterr(err, errlen, "could not read the header");
        return LUKS_ERR_IO;
    }

    version = be16(h + 6);

    if (memcmp(h, magic1, 6)) {
        // For LUKS2, we might still be able to use the secondary header.
        ret = read_luks2(rd, ctx, device_size, hdr, err, errlen);

        if (ret == LUKS_ERR_FORMAT && err && errlen > 0)
            seterr(err, errlen, "no LUKS header found");

        return ret;
    }

    if (version == 1)
        return read_luks1(h, device_size, hdr, err, errlen);
    else if (version == 2)
        return read_luks2(rd, ctx, device_size, hdr, err, errlen);

    seterr(err, errlen, "unknown LUKS version %u", version);

    return LUKS_ERR_UNSUPPORTED;
}

/* ------------------------------------------------------------------------
 * Unlocking
 * ------------------------------------------------------------------------ */

int luks_run_kdf(const luks_kdf* kdf, const uint8_t* pass, size_t passlen, uint8_t* out, size_t outlen) {
    if (kdf->type == LUKS_KDF_PBKDF2)
        return luks_pbkdf2(kdf->hash, pass, passlen, kdf->salt, kdf->salt_len, kdf->iterations, out, outlen);
    else if (kdf->type == LUKS_KDF_ARGON2I || kdf->type == LUKS_KDF_ARGON2ID) {
        argon2_context actx;
        int r;

        memset(&actx, 0, sizeof(actx));
        actx.out = out;
        actx.outlen = (uint32_t)outlen;
        actx.pwd = (uint8_t*)pass;
        actx.pwdlen = (uint32_t)passlen;
        actx.salt = (uint8_t*)kdf->salt;
        actx.saltlen = (uint32_t)kdf->salt_len;
        actx.t_cost = kdf->time;
        actx.m_cost = kdf->memory;
        actx.lanes = kdf->cpus;
        actx.threads = kdf->cpus;
        actx.version = ARGON2_VERSION_13;
        actx.flags = ARGON2_DEFAULT_FLAGS;

        r = argon2_ctx(&actx, kdf->type == LUKS_KDF_ARGON2ID ? Argon2_id : Argon2_i);

        if (r == ARGON2_MEMORY_ALLOCATION_ERROR)
            return LUKS_ERR_NOMEM;

        return r == ARGON2_OK ? LUKS_OK : LUKS_ERR_UNSUPPORTED;
    }

    return LUKS_ERR_UNSUPPORTED;
}

static const luks_digest* digest_for_slot(const luks_header* hdr, int slot_id) {
    int i;

    for (i = 0; i < hdr->num_digests; i++) {
        if (hdr->digests[i].for_segment && hdr->digests[i].keyslots & (1ull << slot_id))
            return &hdr->digests[i];
    }

    return NULL;
}

static bool check_digest(const luks_digest* d, const uint8_t* key, uint32_t key_len) {
    uint8_t calc[LUKS_HASH_MAX_LEN];
    bool ok;

    if (luks_pbkdf2(d->hash, key, key_len, d->salt, d->salt_len, d->iterations, calc, d->digest_len) != LUKS_OK)
        return false;

    ok = luks_ct_memcmp(calc, d->digest, d->digest_len) == 0;
    luks_wipe(calc, sizeof(calc));

    return ok;
}

int luks_verify_key(const luks_header* hdr, const uint8_t* key, uint32_t key_len) {
    int i;

    for (i = 0; i < hdr->num_digests; i++) {
        if (hdr->digests[i].for_segment && check_digest(&hdr->digests[i], key, key_len))
            return LUKS_OK;
    }

    return LUKS_ERR_NOKEY;
}

static int try_slot(const luks_header* hdr, const luks_keyslot* slot, luks_read_fn rd, void* ctx,
                    const uint8_t* pass, size_t passlen, uint8_t* key) {
    const luks_digest* d = hdr->version == 1 ? &hdr->digests[0] : digest_for_slot(hdr, slot->id);
    uint8_t* slot_key = NULL;
    uint8_t* af = NULL;
    luks_crypto_ctx* cctx = NULL;
    size_t af_len = (size_t)slot->area_size;
    int ret;

    if (!d)
        return LUKS_ERR_NOKEY;

    slot_key = luks_secure_alloc(LUKS_MAX_KEY);
    cctx = luks_secure_alloc(sizeof(luks_crypto_ctx));
    af = luks_secure_alloc(af_len);

    if (!slot_key || !cctx || !af) {
        ret = LUKS_ERR_NOMEM;
        goto end;
    }

    ret = luks_run_kdf(&slot->kdf, pass, passlen, slot_key, slot->area_key_size);
    if (ret != LUKS_OK)
        goto end;

    if (rd(ctx, slot->area_offset, af, af_len)) {
        ret = LUKS_ERR_IO;
        goto end;
    }

    // keyslot areas always use 512-byte sectors, with IVs starting at 0 at the beginning of the
    // area
    if (luks_crypto_init(cctx, slot->area_cipher, slot->area_mode, 512, slot_key, slot->area_key_size) != LUKS_CRYPTO_OK) {
        ret = LUKS_ERR_UNSUPPORTED;
        goto end;
    }

    luks_crypto_decrypt_sectors(cctx, 0, af, af, af_len, luks_crypto_have_hw());

    ret = luks_af_merge(af, key, slot->key_size, slot->stripes, slot->af_hash);
    if (ret != LUKS_OK)
        goto end;

    ret = check_digest(d, key, slot->key_size) ? LUKS_OK : LUKS_ERR_NOKEY;

    if (ret != LUKS_OK)
        luks_wipe(key, LUKS_MAX_KEY);

end:
    if (cctx) {
        luks_crypto_wipe(cctx);
        luks_secure_free(cctx, sizeof(luks_crypto_ctx));
    }

    luks_secure_free(slot_key, LUKS_MAX_KEY);
    luks_secure_free(af, af_len);

    return ret;
}

int luks_unlock(const luks_header* hdr, luks_read_fn rd, void* ctx, const uint8_t* pass, size_t passlen,
                int slot, uint8_t* key, uint32_t* key_len, int* slot_used) {
    int prio, i, ret = LUKS_ERR_NOKEY;
    bool tried = false;

    luks_crypto_detect_cpu();

    if (hdr->unsupported[0])
        return LUKS_ERR_UNSUPPORTED;

    for (prio = 2; prio >= 0; prio--) {
        for (i = 0; i < hdr->num_slots; i++) {
            const luks_keyslot* ks = &hdr->slots[i];
            int r;

            if (slot >= 0) {
                if (ks->id != slot || prio != 0) // if the user has chosen a slot, try it once whatever its priority is
                    continue;
            } else if (ks->priority != prio || prio == 0)
                continue;

            if (!ks->usable)
                continue;

            tried = true;

            r = try_slot(hdr, ks, rd, ctx, pass, passlen, key);

            if (r == LUKS_OK) {
                *key_len = ks->key_size;

                if (slot_used)
                    *slot_used = ks->id;

                return LUKS_OK;
            }

            // Remember actual errors, but carry on with the other slots.
            if (r != LUKS_ERR_NOKEY)
                ret = r;
        }
    }

    if (!tried && slot >= 0)
        return LUKS_ERR_ARG;

    return ret;
}
