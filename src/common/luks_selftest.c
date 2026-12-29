/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Self-tests for the encryption of sectors, using known answers. The driver runs these for both
 * the software cipher and AES-NI when it's loaded, and they're also part of the unit tests on
 * the host. */

#include "luks_crypto.h"
#include "luks_selftest_vectors.h"
#include <string.h>

void calc_sha256(uint8_t* hash, const void* input, size_t len);

void luks_crypto_crypt(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv, bool iv32,
                       const uint8_t* in, uint8_t* out, size_t len, bool use_hw) {
    while (len > 0) {
        size_t run = len;
        uint64_t iv = start_iv;

        if (iv32) {
            uint64_t left;

            iv &= 0xffffffff;
            // number of sectors before the 32-bit IV wraps around
            left = ((0x100000000ULL - iv) + ctx->iv_step - 1) / ctx->iv_step;
            if ((uint64_t)run / ctx->sector_size > left)
                run = (size_t)left * ctx->sector_size;
        }

        if (encrypt)
            luks_crypto_encrypt_sectors(ctx, iv, in, out, run, use_hw);
        else
            luks_crypto_decrypt_sectors(ctx, iv, in, out, run, use_hw);

        in += run;
        out += run;
        len -= run;
        start_iv += (uint64_t)(run / ctx->sector_size) * ctx->iv_step;
    }
}

int luks_crypto_selftest(bool use_hw, uint8_t* scratch, luks_crypto_ctx* ctx) {
    unsigned int c;
    uint8_t* pt = scratch;
    uint8_t* ct = scratch + 16384;
    uint8_t* tmp = scratch + 32768;
    uint8_t key[64], hash[32];
    int ret = 0;

    for (c = 0; c < sizeof(luks_selftest_cases) / sizeof(luks_selftest_cases[0]); c++) {
        const luks_selftest_case* tc = &luks_selftest_cases[c];
        size_t len = (size_t)tc->sector_size * tc->nsectors, i;

        for (i = 0; i < tc->key_len; i++)
            key[i] = (uint8_t)(i * 13 + 7 + c * 31);
        for (i = 0; i < len; i++)
            pt[i] = (uint8_t)(i * 7 + 3 + (i >> 9) + c);

        if (luks_crypto_init(ctx, LUKS_CIPHER_AES, tc->mode, tc->sector_size, key, tc->key_len) != LUKS_CRYPTO_OK) {
            ret = 1 + c;
            break;
        }

        // Encrypt to a different buffer and in place, and then decrypt in both ways.
        luks_crypto_crypt(ctx, true, tc->start_iv, tc->iv32 != 0, pt, ct, len, use_hw);
        calc_sha256(hash, ct, len);
        if (memcmp(hash, tc->sha256, 32)) {
            ret = 1 + c;
            break;
        }

        memcpy(tmp, pt, len);
        luks_crypto_crypt(ctx, true, tc->start_iv, tc->iv32 != 0, tmp, tmp, len, use_hw);
        if (memcmp(tmp, ct, len)) {
            ret = 1 + c;
            break;
        }

        luks_crypto_crypt(ctx, false, tc->start_iv, tc->iv32 != 0, ct, tmp, len, use_hw);
        if (memcmp(tmp, pt, len)) {
            ret = 1 + c;
            break;
        }

        luks_crypto_crypt(ctx, false, tc->start_iv, tc->iv32 != 0, ct, ct, len, use_hw);
        if (memcmp(ct, pt, len)) {
            ret = 1 + c;
            break;
        }
    }

    luks_crypto_wipe(ctx);
    luks_secure_zero(key, sizeof(key));
    luks_secure_zero(scratch, LUKS_SELFTEST_SCRATCH);

    return ret;
}
