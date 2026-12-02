/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* LUKS1 and LUKS2 header parsing, validation and keyslot unwrapping.
 *
 * References: LUKS1 On-Disk Format Specification 1.2.3, LUKS2 On-Disk Format
 * Specification 1.1.x, and cryptsetup's observable behaviour (headers it makes,
 * limits it enforces); no cryptsetup code is used. Everything read from
 * the disk is untrusted and bounds-checked. */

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
#define LUKS_MAX_AF_SIZE        (128u * 1024 * 1024)    // largest keyslot area we'll read
#define LUKS_MAX_ARGON2_MEMORY  (4u * 1024 * 1024)      // KiB (4 GiB), as cryptsetup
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

// Copies a fixed-size, possibly unterminated on-disk string.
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

    // detached headers (payload offset 0) aren't supported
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
    uint8_t* area;          // hdr_size bytes: binary header + JSON
    uint64_t hdr_size;
    uint64_t seqid;
} luks2_candidate;

// Reads and checksums the header at offset. Returns true if valid; the caller frees cand->area.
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

// Parses a JSON object key ("0".."31") into an id.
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

static int parse_luks2_json(const luks_json* root, uint64_t hdr_size, uint64_t device_size, luks_header* hdr,
                            char* err, size_t errlen) {
    const luks_json *config, *segments, *keyslots, *digests, *req, *mand, *flags, *seg = NULL, *c;
    uint64_t json_size, keyslots_size, meta_end;
    int64_t ival;
    const char *type, *enc, *size;
    unsigned int num_segments = 0;

    if (root->type != LUKS_JSON_OBJECT) {
        seterr(err, errlen, "LUKS2: JSON metadata is not an object");
        return LUKS_ERR_FORMAT;
    }

    config = luks_json_get(root, "config");
    segments = luks_json_get(root, "segments");
    keyslots = luks_json_get(root, "keyslots");
    digests = luks_json_get(root, "digests");

    if (!config || config->type != LUKS_JSON_OBJECT || !segments || segments->type != LUKS_JSON_OBJECT ||
        !keyslots || keyslots->type != LUKS_JSON_OBJECT || !digests || digests->type != LUKS_JSON_OBJECT) {
        seterr(err, errlen, "LUKS2: JSON metadata is missing config, segments, keyslots or digests");
        return LUKS_ERR_FORMAT;
    }

    if (!luks_json_get_u64_string(config, "json_size", &json_size) || json_size != hdr_size - LUKS2_BIN_HDR ||
        !luks_json_get_u64_string(config, "keyslots_size", &keyslots_size)) {
        seterr(err, errlen, "LUKS2: invalid json_size or keyslots_size");
        return LUKS_ERR_FORMAT;
    }

    if (keyslots_size % 4096 != 0 || keyslots_size > (1ull << 40)) {
        seterr(err, errlen, "LUKS2: invalid keyslots_size");
        return LUKS_ERR_FORMAT;
    }

    meta_end = (2 * hdr_size) + keyslots_size;

    // Requirements we don't know (e.g. an interrupted online re-encryption) make the volume unsafe to touch.
    req = luks_json_get(config, "requirements");
    if (req) {
        mand = luks_json_get(req, "mandatory");

        if (mand && mand->type == LUKS_JSON_ARRAY && mand->child) {
            const luks_json* r = mand->child;

            seterr(hdr->unsupported, sizeof(hdr->unsupported), "mandatory requirement \"%s\" is not supported%s",
                   r->type == LUKS_JSON_STRING ? r->str : "?",
                   r->type == LUKS_JSON_STRING && !strncmp(r->str, "online-reencrypt", 16) ?
                   " (finish the re-encryption with cryptsetup on Linux first)" : "");
        }
    }

    flags = luks_json_get(config, "flags");
    if (flags && flags->type == LUKS_JSON_ARRAY) {
        for (c = flags->child; c; c = c->next) {
            if (c->type == LUKS_JSON_STRING && !strcmp(c->str, "allow-discards"))
                hdr->persistent_allow_discards = true;
        }
    }

    /* ---- segments ---- */

    for (c = segments->child; c; c = c->next) {
        num_segments++;
        seg = c;
    }

    if (num_segments == 0) {
        seterr(err, errlen, "LUKS2: no data segment");
        return LUKS_ERR_FORMAT;
    }

    if (num_segments > 1) {
        if (!hdr->unsupported[0])
            seterr(hdr->unsupported, sizeof(hdr->unsupported), "%u data segments (re-encryption in progress?)", num_segments);

        seg = segments->child;
    }

    hdr->segment_id = parse_id(seg->key, 1 << 16);
    type = luks_json_get_string(seg, "type");
    enc = luks_json_get_string(seg, "encryption");
    size = luks_json_get_string(seg, "size");

    if (hdr->segment_id < 0 || !type || seg->type != LUKS_JSON_OBJECT) {
        seterr(err, errlen, "LUKS2: invalid segment");
        return LUKS_ERR_FORMAT;
    }

    if (strcmp(type, "crypt")) {
        if (!hdr->unsupported[0])
            seterr(hdr->unsupported, sizeof(hdr->unsupported), "segment type \"%s\" is not supported", type);
    } else {
        const luks_json* integrity;

        if (!enc || !size || !luks_json_get_u64_string(seg, "offset", &hdr->payload_offset) ||
            !luks_json_get_u64_string(seg, "iv_tweak", &hdr->iv_tweak) || !luks_json_get_int(seg, "sector_size", &ival)) {
            seterr(err, errlen, "LUKS2: crypt segment is missing offset, size, iv_tweak, encryption or sector_size");
            return LUKS_ERR_FORMAT;
        }

        if (ival != 512 && ival != 1024 && ival != 2048 && ival != 4096) {
            seterr(err, errlen, "LUKS2: invalid sector size %lld", (long long)ival);
            return LUKS_ERR_FORMAT;
        }

        hdr->sector_size = (uint32_t)ival;
        snprintf(hdr->cipher_spec, sizeof(hdr->cipher_spec), "%s", enc);

        if (!strcmp(size, "dynamic"))
            hdr->payload_length = 0;
        else if (!luks_json_get_u64_string(seg, "size", &hdr->payload_length) || hdr->payload_length == 0 ||
                 hdr->payload_length % hdr->sector_size != 0) {
            seterr(err, errlen, "LUKS2: invalid segment size");
            return LUKS_ERR_FORMAT;
        }

        if (hdr->payload_offset % hdr->sector_size != 0 || hdr->payload_offset < meta_end) {
            seterr(err, errlen, "LUKS2: invalid segment offset");
            return LUKS_ERR_FORMAT;
        }

        if (device_size != 0 && (hdr->payload_offset >= device_size ||
            (hdr->payload_length != 0 && hdr->payload_length > device_size - hdr->payload_offset))) {
            seterr(err, errlen, "LUKS2: data segment extends beyond the end of the device");
            return LUKS_ERR_FORMAT;
        }

        // dm-crypt rejects an iv_offset that isn't a multiple of the sector size
        if (hdr->iv_tweak % (hdr->sector_size / 512) != 0) {
            seterr(err, errlen, "LUKS2: invalid iv_tweak");
            return LUKS_ERR_FORMAT;
        }

        integrity = luks_json_get(seg, "integrity");
        if (integrity) {
            const char* itype = luks_json_get_string(integrity, "type");

            if (!itype || strcmp(itype, "none")) {
                if (!hdr->unsupported[0])
                    seterr(hdr->unsupported, sizeof(hdr->unsupported), "authenticated encryption (dm-integrity) is not supported");
            }
        }

        if (!luks_parse_cipher_spec(enc, &hdr->cipher, &hdr->mode, &hdr->iv_32bit)) {
            hdr->cipher = hdr->mode = 0;

            if (!hdr->unsupported[0])
                seterr(hdr->unsupported, sizeof(hdr->unsupported), "cipher %s is not supported", enc);
        }
    }

    /* ---- digests ---- */

    hdr->num_digests = 0;

    for (c = digests->child; c; c = c->next) {
        luks_digest* d;
        const char* hname;
        const luks_json *ks, *segs, *k;
        int id = parse_id(c->key, 1 << 16);

        if (id < 0 || c->type != LUKS_JSON_OBJECT) {
            seterr(err, errlen, "LUKS2: invalid digest");
            return LUKS_ERR_FORMAT;
        }

        type = luks_json_get_string(c, "type");
        if (!type || strcmp(type, "pbkdf2")) {
            if (!hdr->unsupported[0])
                seterr(hdr->unsupported, sizeof(hdr->unsupported), "digest type \"%s\" is not supported", type ? type : "?");
            continue;
        }

        if (hdr->num_digests >= LUKS_MAX_DIGESTS) {
            seterr(err, errlen, "LUKS2: too many digests");
            return LUKS_ERR_FORMAT;
        }

        d = &hdr->digests[hdr->num_digests];
        memset(d, 0, sizeof(*d));
        d->id = id;

        hname = luks_json_get_string(c, "hash");
        d->hash = hname ? luks_hash_from_name(hname) : 0;

        if (!luks_json_get_int(c, "iterations", &ival) || ival <= 0 || ival > UINT32_MAX ||
            !decode_b64_field(c, "salt", d->salt, sizeof(d->salt), &d->salt_len) ||
            !decode_b64_field(c, "digest", d->digest, sizeof(d->digest), &d->digest_len)) {
            seterr(err, errlen, "LUKS2: digest %d is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        d->iterations = (uint32_t)ival;

        ks = luks_json_get(c, "keyslots");
        segs = luks_json_get(c, "segments");

        if (!ks || ks->type != LUKS_JSON_ARRAY || !segs || segs->type != LUKS_JSON_ARRAY) {
            seterr(err, errlen, "LUKS2: digest %d is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        for (k = ks->child; k; k = k->next) {
            int kid = k->type == LUKS_JSON_STRING ? parse_id(k->str, LUKS_MAX_KEYSLOTS) : -1;

            if (kid < 0) {
                seterr(err, errlen, "LUKS2: digest %d references an invalid keyslot", id);
                return LUKS_ERR_FORMAT;
            }

            d->keyslots |= 1ull << kid;
        }

        d->for_segment = array_has_id(segs, hdr->segment_id);

        if (d->hash == 0) {
            if (d->for_segment && !hdr->unsupported[0])
                seterr(hdr->unsupported, sizeof(hdr->unsupported), "digest hash %s is not supported", hname ? hname : "?");
            continue;
        }

        hdr->num_digests++;
    }

    /* ---- keyslots ---- */

    hdr->num_slots = 0;

    for (c = keyslots->child; c; c = c->next) {
        luks_keyslot* slot;
        const luks_json *af, *area, *kdf;
        const char *kdftype, *afhash, *areatype;
        int id = parse_id(c->key, LUKS_MAX_KEYSLOTS), i;
        bool linked = false;

        if (id < 0 || c->type != LUKS_JSON_OBJECT) {
            seterr(err, errlen, "LUKS2: invalid keyslot id");
            return LUKS_ERR_FORMAT;
        }

        slot = &hdr->slots[hdr->num_slots++];
        memset(slot, 0, sizeof(*slot));
        slot->id = id;
        slot->priority = 1;

        type = luks_json_get_string(c, "type");

        if (!type || strcmp(type, "luks2")) {
            snprintf(slot->note, sizeof(slot->note), "type %s", type ? type : "?");
            continue;
        }

        if (luks_json_get_int(c, "priority", &ival)) {
            if (ival < 0 || ival > 2) {
                seterr(err, errlen, "LUKS2: keyslot %d has invalid priority", id);
                return LUKS_ERR_FORMAT;
            }

            slot->priority = (int)ival;
        }

        af = luks_json_get(c, "af");
        area = luks_json_get(c, "area");
        kdf = luks_json_get(c, "kdf");

        if (!luks_json_get_int(c, "key_size", &ival) || ival <= 0 || ival > LUKS_MAX_KEY || !af || !area || !kdf) {
            seterr(err, errlen, "LUKS2: keyslot %d is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        slot->key_size = (uint32_t)ival;

        /* anti-forensic splitter */
        type = luks_json_get_string(af, "type");
        afhash = luks_json_get_string(af, "hash");

        if (!type || strcmp(type, "luks1") || !afhash || !luks_json_get_int(af, "stripes", &ival) ||
            ival <= 0 || ival > 65536) {
            snprintf(slot->note, sizeof(slot->note), "unsupported AF");
            continue;
        }

        slot->stripes = (uint32_t)ival;
        slot->af_hash = luks_hash_from_name(afhash);

        if (slot->af_hash == 0) {
            snprintf(slot->note, sizeof(slot->note), "unsupported AF hash %s", afhash);
            continue;
        }

        /* keyslot area */
        areatype = luks_json_get_string(area, "type");
        enc = luks_json_get_string(area, "encryption");

        if (!areatype || !enc || !luks_json_get_u64_string(area, "offset", &slot->area_offset) ||
            !luks_json_get_u64_string(area, "size", &slot->area_size) || !luks_json_get_int(area, "key_size", &ival) ||
            ival <= 0 || ival > LUKS_MAX_KEY) {
            seterr(err, errlen, "LUKS2: keyslot %d area is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        slot->area_key_size = (uint32_t)ival;
        snprintf(slot->area_encryption, sizeof(slot->area_encryption), "%s", enc);

        if (strcmp(areatype, "raw")) {
            snprintf(slot->note, sizeof(slot->note), "area type %s", areatype);
            continue;
        }

        if (slot->area_offset % 512 != 0 || slot->area_size % 512 != 0 || slot->area_size > LUKS_MAX_AF_SIZE ||
            slot->area_offset < 2 * hdr_size || slot->area_offset > meta_end || slot->area_size > meta_end - slot->area_offset ||
            (uint64_t)slot->key_size * slot->stripes > slot->area_size) {
            seterr(err, errlen, "LUKS2: keyslot %d area is out of bounds", id);
            return LUKS_ERR_FORMAT;
        }

        {
            bool iv32;

            if (!luks_parse_cipher_spec(enc, &slot->area_cipher, &slot->area_mode, &iv32) ||
                !key_size_ok(slot->area_mode, slot->area_key_size)) {
                snprintf(slot->note, sizeof(slot->note), "unsupported area cipher %s", enc);
                continue;
            }
        }

        /* KDF */
        kdftype = luks_json_get_string(kdf, "type");

        if (!kdftype) {
            seterr(err, errlen, "LUKS2: keyslot %d KDF is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        if (!decode_b64_field(kdf, "salt", slot->kdf.salt, sizeof(slot->kdf.salt), &slot->kdf.salt_len)) {
            seterr(err, errlen, "LUKS2: keyslot %d KDF salt is invalid", id);
            return LUKS_ERR_FORMAT;
        }

        if (!strcmp(kdftype, "pbkdf2")) {
            const char* h = luks_json_get_string(kdf, "hash");

            slot->kdf.type = LUKS_KDF_PBKDF2;
            slot->kdf.hash = h ? luks_hash_from_name(h) : 0;

            if (!luks_json_get_int(kdf, "iterations", &ival) || ival <= 0 || ival > UINT32_MAX) {
                seterr(err, errlen, "LUKS2: keyslot %d KDF is invalid", id);
                return LUKS_ERR_FORMAT;
            }

            slot->kdf.iterations = (uint32_t)ival;

            if (slot->kdf.hash == 0) {
                snprintf(slot->note, sizeof(slot->note), "unsupported PBKDF2 hash %s", h ? h : "?");
                continue;
            }
        } else if (!strcmp(kdftype, "argon2id") || !strcmp(kdftype, "argon2i")) {
            int64_t t, m, p;

            slot->kdf.type = !strcmp(kdftype, "argon2id") ? LUKS_KDF_ARGON2ID : LUKS_KDF_ARGON2I;

            if (!luks_json_get_int(kdf, "time", &t) || !luks_json_get_int(kdf, "memory", &m) ||
                !luks_json_get_int(kdf, "cpus", &p) || t <= 0 || t > UINT32_MAX || m <= 0 || p <= 0) {
                seterr(err, errlen, "LUKS2: keyslot %d KDF is invalid", id);
                return LUKS_ERR_FORMAT;
            }

            slot->kdf.time = (uint32_t)t;
            slot->kdf.memory = m > UINT32_MAX ? UINT32_MAX : (uint32_t)m;
            slot->kdf.cpus = p > UINT32_MAX ? UINT32_MAX : (uint32_t)p;

            if (slot->kdf.memory > LUKS_MAX_ARGON2_MEMORY || slot->kdf.cpus > LUKS_MAX_ARGON2_CPUS ||
                slot->kdf.memory < 8 * slot->kdf.cpus) {
                snprintf(slot->note, sizeof(slot->note), "Argon2 parameters out of range");
                continue;
            }
        } else {
            snprintf(slot->note, sizeof(slot->note), "unsupported KDF %s", kdftype);
            continue;
        }

        for (i = 0; i < hdr->num_digests; i++) {
            if (hdr->digests[i].for_segment && hdr->digests[i].keyslots & (1ull << id))
                linked = true;
        }

        if (!linked) {
            snprintf(slot->note, sizeof(slot->note), "not bound to the data segment");
            continue;
        }

        if (hdr->mode && !key_size_ok(hdr->mode, slot->key_size)) {
            snprintf(slot->note, sizeof(slot->note), "key size doesn't match the segment cipher");
            continue;
        }

        slot->usable = true;
    }

    if (!hdr->unsupported[0]) {
        bool any = false;
        int i;

        for (i = 0; i < hdr->num_digests; i++) {
            if (hdr->digests[i].for_segment)
                any = true;
        }

        if (!any)
            seterr(hdr->unsupported, sizeof(hdr->unsupported), "no usable digest for the data segment");
    }

    return LUKS_OK;
}

static int read_luks2(luks_read_fn rd, void* ctx, uint64_t device_size, luks_header* hdr, char* err, size_t errlen) {
    luks2_candidate prim, sec, *use;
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
        // primary is damaged: look for the secondary at all possible offsets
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

    // after an interrupted metadata update, the copy with the higher seqid is current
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

    ret = parse_luks2_json(root, use->hdr_size, device_size, hdr, err, errlen);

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
        // LUKS2 may still be recoverable from the secondary header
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

static int run_kdf(const luks_kdf* kdf, const uint8_t* pass, size_t passlen, uint8_t* out, size_t outlen) {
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

    ret = run_kdf(&slot->kdf, pass, passlen, slot_key, slot->area_key_size);
    if (ret != LUKS_OK)
        goto end;

    if (rd(ctx, slot->area_offset, af, af_len)) {
        ret = LUKS_ERR_IO;
        goto end;
    }

    // keyslot areas always use 512-byte sectors with IVs counted from the start of the area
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
                if (ks->id != slot || prio != 0) // explicit slot: try it once, whatever its priority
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

            // remember real errors, but keep trying other slots
            if (r != LUKS_ERR_NOKEY)
                ret = r;
        }
    }

    if (!tried && slot >= 0)
        return LUKS_ERR_ARG;

    return ret;
}
