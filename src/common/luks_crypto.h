/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Encryption of the sectors of LUKS volumes, used in both kernel and user mode.
 *
 * This supports AES with 128, 192 and 256 bits in the modes xts-plain64, cbc-essiv:sha256 and
 * cbc-plain64, and encryption sectors of 512 to 4096 bytes.
 *
 * The IV of an encryption sector is always in units of 512 bytes. This is what dm-crypt does
 * without iv_large_sectors, and what cryptsetup uses for both LUKS1 and LUKS2. So sector k in a
 * buffer has IV = start_iv + k * (sector_size / 512). */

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
    uint32_t key_bits;          // AES key size: 128, 192 or 256
    uint32_t num_rounds;        // 10, 12 or 14
    uint32_t sector_size;       // 512, 1024, 2048 or 4096
    uint32_t iv_step;           // sector_size >> 9
    uint32_t aux_rounds;        // number of rounds for the second key (K2 for XTS, or 14 for ESSIV)
    uint32_t reserved;
    uint8_t enc_rk[LUKS_AES_RK_BYTES];  // key schedule for encrypting data
    // key schedule for decrypting data with the equivalent inverse cipher, in the order used by
    // AES-NI
    uint8_t dec_rk[LUKS_AES_RK_BYTES];
    uint8_t aux_rk[LUKS_AES_RK_BYTES];  // XTS tweak key K2, or the salt key for ESSIV
} luks_crypto_ctx;

// errors returned by luks_crypto_init
#define LUKS_CRYPTO_OK                  0
#define LUKS_CRYPTO_EINVAL              (-1)

// Checks for AES-NI. This has to be called once before using it.
void luks_crypto_detect_cpu(void);

// Whether AES-NI or an equivalent is available and has been detected.
bool luks_crypto_have_hw(void);

// Whether XTS uses VAES, which does AES rounds on 256 bits (AVX2). In kernel mode, the caller then
// has to save the AVX state in addition to the SSE state.
bool luks_crypto_have_wide(void);

int luks_crypto_init(luks_crypto_ctx* ctx, uint32_t cipher, uint32_t mode,
                     uint32_t sector_size, const uint8_t* key, uint32_t key_len);

void luks_crypto_wipe(luks_crypto_ctx* ctx);

// in and out can be the same. len has to be a multiple of ctx->sector_size. If use_hw is set we can
// use AES-NI, for which a caller in kernel mode has to save the FP and SSE state if necessary.
void luks_crypto_encrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw);
void luks_crypto_decrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw);

// The same as the above, but also supports "plain" IVs. For iv32 the sector number is truncated to
// 32 bits, and wraps around if the buffer crosses a multiple of 2^32.
void luks_crypto_crypt(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv, bool iv32,
                       const uint8_t* in, uint8_t* out, size_t len, bool use_hw);

// Self-test using known answers calculated with OpenSSL. scratch has to be LUKS_SELFTEST_SCRATCH
// bytes. ctx is used as a work area, and wiped before returning. Returns 0 on success, or 1 plus
// the index of the first case that failed.
#define LUKS_SELFTEST_SCRATCH   (3 * 16384)
int luks_crypto_selftest(bool use_hw, uint8_t* scratch, luks_crypto_ctx* ctx);

// The basic AES functions, which are only public because of the tests. Returns the number of rounds
// (10, 12 or 14), or 0 if the key length is invalid.
unsigned int luks_aes_expand_key(uint8_t* enc_rk, const uint8_t* key, unsigned int key_len);
void luks_aes_make_dec_key(uint8_t* dec_rk, const uint8_t* enc_rk, unsigned int rounds);
void luks_aes_encrypt_blocks(const uint8_t* enc_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw);
void luks_aes_decrypt_blocks(const uint8_t* enc_rk, const uint8_t* dec_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw);

// Wipes memory in a way that the compiler can't optimize away.
void luks_secure_zero(void* p, size_t len);

// Zeroes this much of the stack below the caller's frame, to remove any copies of keys left by the
// compiler. Call this from the function that called the encryption code.
#define LUKS_BURN_STACK_BYTES   6144
void luks_burn_stack(void);

// Clears XMM0-15, which would otherwise contain round keys after using AES-NI.
void luks_clear_xmm(void);

#ifdef __cplusplus
}
#endif
