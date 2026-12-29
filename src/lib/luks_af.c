/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* The anti-forensic splitter used by LUKS, written from section 2.4 of the LUKS1 On-Disk Format
 * Specification. This is compatible with cryptsetup but doesn't use any of its code. */

#include "luks_user.h"
#include <string.h>

// Replaces each block i of buf by H(be32(i) || block). Blocks are the size of a digest, and the
// last one is truncated.
static void diffuse(uint8_t* buf, size_t len, int hash) {
    size_t hl = luks_hash_len(hash), pos = 0;
    uint32_t i = 0;
    uint8_t out[LUKS_HASH_MAX_LEN];

    while (pos < len) {
        size_t n = len - pos < hl ? len - pos : hl;
        uint8_t be[4];
        luks_hash_ctx ctx;

        be[0] = (uint8_t)(i >> 24);
        be[1] = (uint8_t)(i >> 16);
        be[2] = (uint8_t)(i >> 8);
        be[3] = (uint8_t)i;

        luks_hash_init(&ctx, hash);
        luks_hash_update(&ctx, be, 4);
        luks_hash_update(&ctx, buf + pos, n);
        luks_hash_final(&ctx, out);

        memcpy(buf + pos, out, n);

        pos += n;
        i++;
    }

    luks_wipe(out, sizeof(out));
}

int luks_af_merge(const uint8_t* src, uint8_t* dst, size_t key_size, uint32_t stripes, int hash) {
    uint8_t d[LUKS_MAX_KEY];
    uint32_t s;
    size_t j;

    if (key_size == 0 || key_size > LUKS_MAX_KEY || stripes == 0 || luks_hash_len(hash) == 0)
        return LUKS_ERR_ARG;

    memset(d, 0, key_size);

    for (s = 0; s < stripes - 1; s++) {
        for (j = 0; j < key_size; j++) {
            d[j] ^= src[(s * key_size) + j];
        }

        diffuse(d, key_size, hash);
    }

    for (j = 0; j < key_size; j++) {
        dst[j] = d[j] ^ src[((size_t)(stripes - 1) * key_size) + j];
    }

    luks_wipe(d, sizeof(d));

    return LUKS_OK;
}

int luks_af_split(const uint8_t* src, uint8_t* dst, size_t key_size, uint32_t stripes, int hash, const uint8_t* random) {
    uint8_t d[LUKS_MAX_KEY];
    uint32_t s;
    size_t j;

    if (key_size == 0 || key_size > LUKS_MAX_KEY || stripes == 0 || luks_hash_len(hash) == 0)
        return LUKS_ERR_ARG;

    memset(d, 0, key_size);

    for (s = 0; s < stripes - 1; s++) {
        memcpy(dst + (s * key_size), random + (s * key_size), key_size);

        for (j = 0; j < key_size; j++) {
            d[j] ^= dst[(s * key_size) + j];
        }

        diffuse(d, key_size, hash);
    }

    for (j = 0; j < key_size; j++) {
        dst[((size_t)(stripes - 1) * key_size) + j] = d[j] ^ src[j];
    }

    luks_wipe(d, sizeof(d));

    return LUKS_OK;
}
