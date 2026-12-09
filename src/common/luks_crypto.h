/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Shared (kernel + user mode) sector cipher engine for LUKS volumes.
 *
 * Supported: AES-128/192/256 in xts-plain64, cbc-essiv:sha256 and cbc-plain64,
 * with encryption sector sizes 512..4096 bytes.
 *
 * IV convention (dm-crypt without iv_large_sectors, which is what cryptsetup
 * uses for LUKS1 and LUKS2): the IV of an encryption sector is always counted
 * in 512-byte units. The k-th encryption sector in a buffer uses
 * IV = start_iv + k * (sector_size / 512). */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LUKS_CIPHER_AES                 1

#define LUKS_MODE_XTS_PLAIN64           1
#define LUKS_MODE_CBC_ESSIV_SHA256      2
#define LUKS_MODE_CBC_PLAIN64           3

#define LUKS_AES_MAX_ROUNDS             14
#define LUKS_AES_RK_BYTES               ((LUKS_AES_MAX_ROUNDS + 1) * 16)

typedef struct _luks_crypto_ctx {
    uint32_t cipher;            // LUKS_CIPHER_AES
    uint32_t mode;              // LUKS_MODE_*
    uint32_t key_bits;          // per-cipher AES key size: 128, 192 or 256
    uint32_t num_rounds;        // 10, 12 or 14
    uint32_t sector_size;       // 512, 1024, 2048 or 4096
    uint32_t iv_step;           // sector_size >> 9
    uint32_t aux_rounds;        // rounds of aux key (XTS K2, or 14 for ESSIV)
    uint32_t reserved;
    uint8_t enc_rk[LUKS_AES_RK_BYTES];  // data key, encryption schedule
    uint8_t dec_rk[LUKS_AES_RK_BYTES];  // data key, equivalent-inverse-cipher schedule (AES-NI order)
    uint8_t aux_rk[LUKS_AES_RK_BYTES];  // XTS tweak key K2, or ESSIV salt key
} luks_crypto_ctx;

// Error codes returned by luks_crypto_init
#define LUKS_CRYPTO_OK                  0
#define LUKS_CRYPTO_EINVAL              (-1)

// Detects AES-NI. Must be called once before using hw acceleration.
void luks_crypto_detect_cpu(void);

// True if AES-NI (or equivalent) is available and detected.
bool luks_crypto_have_hw(void);

// True if the AES-NI path uses 256-bit AES rounds (VAES, AVX2) for XTS: in kernel mode the
// caller of the hw path must then save the AVX state as well as the legacy SSE state.
bool luks_crypto_have_wide(void);

int luks_crypto_init(luks_crypto_ctx* ctx, uint32_t cipher, uint32_t mode,
                     uint32_t sector_size, const uint8_t* key, uint32_t key_len);

void luks_crypto_wipe(luks_crypto_ctx* ctx);

// in and out may alias. len must be a multiple of ctx->sector_size.
// use_hw: allow the AES-NI path (caller must have saved FP/SSE state in kernel mode if required).
void luks_crypto_encrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw);
void luks_crypto_decrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw);

// Like the above, with the "plain" IV variant (iv32: sector number truncated to 32 bits,
// wrapping inside the buffer if it crosses a 2^32 boundary).
void luks_crypto_crypt(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv, bool iv32,
                       const uint8_t* in, uint8_t* out, size_t len, bool use_hw);

// Known-answer self-test against vectors computed with OpenSSL. scratch must hold
// LUKS_SELFTEST_SCRATCH bytes; ctx is a work area (wiped on return).
// Returns 0 on success, or 1 + the index of the first failing case.
#define LUKS_SELFTEST_SCRATCH   (3 * 16384)
int luks_crypto_selftest(bool use_hw, uint8_t* scratch, luks_crypto_ctx* ctx);

// Low-level AES primitives (exposed for known-answer tests).
// Returns number of rounds (10/12/14) or 0 on invalid key length.
unsigned int luks_aes_expand_key(uint8_t* enc_rk, const uint8_t* key, unsigned int key_len);
void luks_aes_make_dec_key(uint8_t* dec_rk, const uint8_t* enc_rk, unsigned int rounds);
void luks_aes_encrypt_blocks(const uint8_t* enc_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw);
void luks_aes_decrypt_blocks(const uint8_t* enc_rk, const uint8_t* dec_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw);

// Wipes memory in a way the compiler can't elide.
void luks_secure_zero(void* p, size_t len);

// Zeroes this much of the stack below the caller's frame (copies the compiler made of key
// material: spills, temporaries). Call it from the frame that called into the crypto code.
#define LUKS_BURN_STACK_BYTES   6144
void luks_burn_stack(void);

// Zeroes XMM0-15 (after AES-NI: the registers would hold round keys).
void luks_clear_xmm(void);

#ifdef __cplusplus
}
#endif
