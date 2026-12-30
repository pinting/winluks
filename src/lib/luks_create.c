/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Creates LUKS2 containers.
 *
 * Written from the LUKS2 On-Disk Format Specification. The sizes and parameters are the defaults of
 * cryptsetup, so that everything that opens its containers also opens these. This doesn't use any
 * of its code. */

#include "luks_user.h"
#include "luks_crypto.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER_SIZE     16384u          // of each of the two copies, including the JSON
#define JSON_OFFSET     4096u
#define JSON_SIZE       (HEADER_SIZE - JSON_OFFSET)
#define SLOT_OFFSET     (2 * HEADER_SIZE)
#define STRIPES         4000u
#define SPLIT_SIZE      (LUKS_NEW_KEY_SIZE * STRIPES)
#define SLOT_SIZE       ((SPLIT_SIZE + 4095u) & ~4095u)
#define SALT_SIZE       32u
#define DIGEST_SIZE     32u
#define PIECE           (1024u * 1024)

// What the header consists of, apart from the options.
typedef struct {
    char uuid[40];
    luks_kdf kdf;
    uint8_t digest_salt[SALT_SIZE];
    uint8_t digest[DIGEST_SIZE];
} new_header;

static void put_be(uint8_t* p, uint64_t v, unsigned int bytes) {
    while (bytes > 0) {
        p[--bytes] = (uint8_t)v;
        v >>= 8;
    }
}

// Zeroes everything in front of the data. This includes the keyslots of an old container, without
// which nobody can decrypt it any more.
static int erase_old(const luks_new_device* dev) {
    uint8_t* zeros = calloc(1, PIECE);
    uint32_t offset;
    int ret = LUKS_OK;

    if (!zeros)
        return LUKS_ERR_NOMEM;

    for (offset = 0; offset < LUKS_NEW_DATA_OFFSET && ret == LUKS_OK; offset += PIECE) {
        if (dev->write(dev->ctx, offset, zeros, PIECE))
            ret = LUKS_ERR_IO;
    }

    free(zeros);

    if (ret == LUKS_OK && dev->flush(dev->ctx))
        ret = LUKS_ERR_IO;

    return ret;
}

// Splits the volume key, and writes it encrypted with a key that is derived from the passphrase.
static int write_keyslot(const luks_new_device* dev, const luks_kdf* kdf, const uint8_t* pass, size_t passlen,
                         const uint8_t* key) {
    uint8_t* slot_key = luks_secure_alloc(LUKS_MAX_KEY);
    uint8_t* split = luks_secure_alloc(SLOT_SIZE);
    uint8_t* random = luks_secure_alloc(SPLIT_SIZE);
    luks_crypto_ctx* crypto = luks_secure_alloc(sizeof(luks_crypto_ctx));
    int ret = LUKS_ERR_NOMEM;

    if (!slot_key || !split || !random || !crypto)
        goto end;

    ret = LUKS_ERR_IO;
    if (dev->random(random, SPLIT_SIZE))
        goto end;

    ret = luks_af_split(key, split, LUKS_NEW_KEY_SIZE, STRIPES, LUKS_HASH_SHA256, random);
    if (ret != LUKS_OK)
        goto end;

    ret = luks_run_kdf(kdf, pass, passlen, slot_key, LUKS_NEW_KEY_SIZE);
    if (ret != LUKS_OK)
        goto end;

    if (luks_crypto_init(crypto, LUKS_CIPHER_AES, LUKS_MODE_XTS_PLAIN64, 512, slot_key, LUKS_NEW_KEY_SIZE) != LUKS_CRYPTO_OK) {
        ret = LUKS_ERR_UNSUPPORTED;
        goto end;
    }

    luks_crypto_encrypt_sectors(crypto, 0, split, split, SLOT_SIZE, luks_crypto_have_hw());

    if (dev->write(dev->ctx, SLOT_OFFSET, split, SLOT_SIZE))
        ret = LUKS_ERR_IO;

end:
    luks_secure_free(slot_key, LUKS_MAX_KEY);
    luks_secure_free(split, SLOT_SIZE);
    luks_secure_free(random, SPLIT_SIZE);
    luks_secure_free(crypto, sizeof(luks_crypto_ctx));

    return ret;
}

static int print_kdf(const luks_kdf* kdf, char* out, size_t len) {
    char salt[(LUKS_MAX_SALT + 2) / 3 * 4 + 1];

    luks_base64_encode(kdf->salt, kdf->salt_len, salt);

    if (kdf->type == LUKS_KDF_PBKDF2)
        return snprintf(out, len, "{\"type\":\"pbkdf2\",\"hash\":\"%s\",\"iterations\":%" PRIu32 ",\"salt\":\"%s\"}",
                        luks_hash_name(kdf->hash), kdf->iterations, salt);

    return snprintf(out, len, "{\"type\":\"%s\",\"time\":%" PRIu32 ",\"memory\":%" PRIu32 ",\"cpus\":%" PRIu32 ",\"salt\":\"%s\"}",
                    kdf->type == LUKS_KDF_ARGON2I ? "argon2i" : "argon2id", kdf->time, kdf->memory, kdf->cpus, salt);
}

static bool print_json(const luks_new_options* o, const new_header* h, char* out, size_t len) {
    char kdf[256], salt[64], digest[64];
    int n = print_kdf(&h->kdf, kdf, sizeof(kdf));

    if (n < 0 || (size_t)n >= sizeof(kdf))
        return false;

    luks_base64_encode(h->digest_salt, SALT_SIZE, salt);
    luks_base64_encode(h->digest, DIGEST_SIZE, digest);

    n = snprintf(out, len,
        "{\"keyslots\":{\"0\":{\"type\":\"luks2\",\"key_size\":%u,"
            "\"af\":{\"type\":\"luks1\",\"stripes\":%u,\"hash\":\"sha256\"},"
            "\"area\":{\"type\":\"raw\",\"offset\":\"%u\",\"size\":\"%u\",\"encryption\":\"aes-xts-plain64\",\"key_size\":%u},"
            "\"kdf\":%s}},"
        "\"tokens\":{},"
        "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"%u\",\"size\":\"dynamic\",\"iv_tweak\":\"0\","
            "\"encryption\":\"aes-xts-plain64\",\"sector_size\":%" PRIu32 "}},"
        "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],\"segments\":[\"0\"],\"hash\":\"sha256\","
            "\"iterations\":%" PRIu32 ",\"salt\":\"%s\",\"digest\":\"%s\"}},"
        "\"config\":{\"json_size\":\"%u\",\"keyslots_size\":\"%u\"}}",
        LUKS_NEW_KEY_SIZE, STRIPES, SLOT_OFFSET, SLOT_SIZE, LUKS_NEW_KEY_SIZE, kdf, LUKS_NEW_DATA_OFFSET, o->sector_size,
        o->digest_iterations, salt, digest, JSON_SIZE, LUKS_NEW_DATA_OFFSET - SLOT_OFFSET);

    return n > 0 && (size_t)n < len;
}

// Writes one of the two copies of the header. They have a different magic, salt and offset.
static int write_header(const luks_new_device* dev, const luks_new_options* o, const new_header* h, bool second) {
    static const uint8_t magic[2][6] = { { 'L', 'U', 'K', 'S', 0xba, 0xbe }, { 'S', 'K', 'U', 'L', 0xba, 0xbe } };
    const uint32_t offset = second ? HEADER_SIZE : 0;
    uint8_t* area = calloc(1, HEADER_SIZE);
    uint8_t csum[LUKS_HASH_MAX_LEN];
    int ret = LUKS_ERR_IO;

    if (!area)
        return LUKS_ERR_NOMEM;

    memcpy(area, magic[second], 6);
    put_be(area + 6, 2, 2);                 // version
    put_be(area + 8, HEADER_SIZE, 8);
    put_be(area + 16, 1, 8);                // seqid
    memcpy(area + 24, o->label, strlen(o->label));
    strcpy((char*)area + 72, "sha256");     // checksum algorithm
    strcpy((char*)area + 168, h->uuid);
    put_be(area + 256, offset, 8);

    if (!print_json(o, h, (char*)area + JSON_OFFSET, JSON_SIZE)) {
        ret = LUKS_ERR_ARG;
        goto end;
    }

    if (dev->random(area + 104, 64))        // salt
        goto end;

    // the checksum is calculated with the field for it being zero
    luks_hash(LUKS_HASH_SHA256, area, HEADER_SIZE, csum);
    memcpy(area + 448, csum, 32);

    if (!dev->write(dev->ctx, offset, area, HEADER_SIZE) && !dev->flush(dev->ctx))
        ret = LUKS_OK;

end:
    free(area);

    return ret;
}

static bool options_ok(const luks_new_options* o, uint64_t device_size) {
    const uint32_t s = o->sector_size;

    return device_size >= LUKS_NEW_MIN_SIZE && (s == 512 || s == 1024 || s == 2048 || s == 4096) &&
           memchr(o->label, 0, sizeof(o->label)) && o->digest_iterations >= 1000 &&
           (o->kdf.type == LUKS_KDF_ARGON2ID || o->kdf.type == LUKS_KDF_ARGON2I ||
            (o->kdf.type == LUKS_KDF_PBKDF2 && o->kdf.iterations >= 1000));
}

int luks_create(const luks_new_options* o, uint64_t device_size, const uint8_t* pass, size_t passlen,
                const luks_new_device* dev, uint8_t* key) {
    new_header h = { .kdf = o->kdf };
    uint8_t uuid[16];
    int ret;

    if (!options_ok(o, device_size))
        return LUKS_ERR_ARG;

    luks_crypto_detect_cpu();

    h.kdf.salt_len = SALT_SIZE;
    if (dev->random(key, LUKS_NEW_KEY_SIZE) || dev->random(h.kdf.salt, SALT_SIZE) ||
        dev->random(h.digest_salt, SALT_SIZE) || dev->random(uuid, sizeof(uuid)))
        return LUKS_ERR_IO;

    uuid[6] = (uint8_t)((uuid[6] & 0x0F) | 0x40);   // a random UUID (version 4)
    uuid[8] = (uint8_t)((uuid[8] & 0x3F) | 0x80);
    luks_format_uuid(uuid, h.uuid);

    ret = luks_pbkdf2(LUKS_HASH_SHA256, key, LUKS_NEW_KEY_SIZE, h.digest_salt, SALT_SIZE, o->digest_iterations, h.digest, DIGEST_SIZE);

    if (ret == LUKS_OK)
        ret = erase_old(dev);
    if (ret == LUKS_OK)
        ret = write_keyslot(dev, &h.kdf, pass, passlen, key);
    // without its keyslot, the container could never be opened, so that has to be on disk before the header
    if (ret == LUKS_OK && dev->flush(dev->ctx))
        ret = LUKS_ERR_IO;
    if (ret == LUKS_OK)
        ret = write_header(dev, o, &h, true);
    if (ret == LUKS_OK)
        ret = write_header(dev, o, &h, false);
    if (ret != LUKS_OK)
        luks_wipe(key, LUKS_MAX_KEY);

    return ret;
}
