/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* AES encryption of sectors, used by winluks.sys and the user mode LUKS library. This doesn't
 * depend on anything else.
 *
 * The portable version takes constant time, with no table lookups or branches that depend on
 * secrets. For the S-box it uses the Boyar-Peralta boolean circuit on a bit-sliced state.
 * sbox_circuit was taken from BearSSL under the MIT licence, see the notice there. MixColumns
 * uses arithmetic without branches. On x86 and x64 CPUs with AES-NI there's a faster version
 * using compiler intrinsics, if the caller allows it. */

#include "luks_crypto.h"
#include <string.h>

#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)
#define LUKS_X86 1
#endif

#ifdef LUKS_X86
#ifdef _MSC_VER
#include <intrin.h>
#include <wmmintrin.h>
#include <emmintrin.h>
#define LUKS_AESNI_FN
#define LUKS_VAES_FN
#else
#include <cpuid.h>
#include <wmmintrin.h>
#include <emmintrin.h>
#include <immintrin.h>
#define LUKS_AESNI_FN __attribute__((target("aes,sse2")))
#define LUKS_VAES_FN __attribute__((target("aes,sse2,avx,avx2,vaes")))
#endif
#endif

void calc_sha256(uint8_t* hash, const void* input, size_t len);

static bool have_aesni = false;
static bool have_vaes = false;

#if defined(LUKS_X86) && !defined(_MSC_VER)
__attribute__((target("xsave")))
#endif
void luks_crypto_detect_cpu(void) {
#ifdef LUKS_X86
    bool osxsave = false, avx2 = false, vaes = false;
#ifdef _MSC_VER
    int info[4];

    __cpuid(info, 1);
    have_aesni = (info[2] & (1 << 25)) && (info[3] & (1 << 26));
    osxsave = (info[2] & (1 << 27)) && (info[2] & (1 << 28));      // OSXSAVE, AVX
    __cpuid(info, 0);
    if (info[0] >= 7) {
        __cpuidex(info, 7, 0);
        avx2 = (info[1] & (1 << 5)) != 0;
        vaes = (info[2] & (1 << 9)) != 0;
    }
#else
    unsigned int a, b, c, d;

    if (__get_cpuid(1, &a, &b, &c, &d)) {
        have_aesni = (c & (1u << 25)) && (d & (1u << 26));
        osxsave = (c & (1u << 27)) && (c & (1u << 28));
    }
    if (__get_cpuid_count(7, 0, &a, &b, &c, &d)) {
        avx2 = (b & (1u << 5)) != 0;
        vaes = (c & (1u << 9)) != 0;
    }
#endif
    // VAES does AES rounds on 256 bits. This also needs the OS to save the YMM registers (SSE and
    // AVX state in XCR0).
    have_vaes = have_aesni && osxsave && avx2 && vaes && (_xgetbv(0) & 6) == 6;
#endif
}

bool luks_crypto_have_hw(void) {
    return have_aesni;
}

bool luks_crypto_have_wide(void) {
    return have_vaes;
}

void luks_secure_zero(void* p, size_t len) {
    volatile uint8_t* v = (volatile uint8_t*)p;

    while (len >= 8 && ((uintptr_t)v & 7)) {
        *v++ = 0;
        len--;
    }
    {
        volatile uint64_t* v64 = (volatile uint64_t*)v;

        while (len >= 8) {
            *v64++ = 0;
            len -= 8;
        }
        v = (volatile uint8_t*)v64;
    }
    while (len--) {
        *v++ = 0;
    }
}

/* The compiler leaves copies of round keys and the key schedule in places that the code can't
 * refer to, i.e. values spilled to the stack, and the XMM registers, which get saved by a
 * context switch. Once callers are done with a key, they overwrite the stack below their own
 * frame using luks_burn_stack(). luks_clear_xmm() clears the registers after using AES-NI. */
#if defined(__GNUC__)
__attribute__((noinline))
#elif defined(_MSC_VER)
__declspec(noinline)
#endif
void luks_burn_stack(void) {
    volatile uint8_t buf[LUKS_BURN_STACK_BYTES];

    luks_secure_zero((void*)buf, sizeof(buf));
}

void luks_clear_xmm(void) {
#if defined(__GNUC__) && defined(_WIN32) && defined(__x86_64__)
    /* XMM6-15 are callee-saved in the Windows ABI. The AES functions restore their callers'
     * values before returning, so there's no key left in them. If we listed them here, this
     * function's prologue would store them on the stack, and at that point they could contain
     * round keys. */
    __asm__ __volatile__("pxor %%xmm0, %%xmm0\n\tpxor %%xmm1, %%xmm1\n\tpxor %%xmm2, %%xmm2\n\t"
                         "pxor %%xmm3, %%xmm3\n\tpxor %%xmm4, %%xmm4\n\tpxor %%xmm5, %%xmm5"
                         ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5");
#elif defined(__GNUC__) && defined(__x86_64__)
    __asm__ __volatile__("pxor %%xmm0, %%xmm0\n\tpxor %%xmm1, %%xmm1\n\tpxor %%xmm2, %%xmm2\n\tpxor %%xmm3, %%xmm3\n\t"
                         "pxor %%xmm4, %%xmm4\n\tpxor %%xmm5, %%xmm5\n\tpxor %%xmm6, %%xmm6\n\tpxor %%xmm7, %%xmm7\n\t"
                         "pxor %%xmm8, %%xmm8\n\tpxor %%xmm9, %%xmm9\n\tpxor %%xmm10, %%xmm10\n\tpxor %%xmm11, %%xmm11\n\t"
                         "pxor %%xmm12, %%xmm12\n\tpxor %%xmm13, %%xmm13\n\tpxor %%xmm14, %%xmm14\n\tpxor %%xmm15, %%xmm15"
                         ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
                         "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
#endif
}

/* ------------------------------------------------------------------------
 * Portable AES in constant time
 * ------------------------------------------------------------------------ */

/* Boyar-Peralta S-box circuit ("A new combinational logic minimization
 * technique with applications to cryptology", eprint 2009/191), applied to
 * 64 bytes in parallel. q[i] holds bit i of each byte.
 *
 * The body of this function is br_aes_ct64_bitslice_Sbox() from BearSSL
 * (https://www.bearssl.org/, src/symcipher/aes_ct64.c), unchanged apart from
 * formatting and comments, under BearSSL's licence:
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */
static void sbox_circuit(uint64_t* q) {
    uint64_t x0, x1, x2, x3, x4, x5, x6, x7;
    uint64_t y1, y2, y3, y4, y5, y6, y7, y8, y9;
    uint64_t y10, y11, y12, y13, y14, y15, y16, y17, y18, y19;
    uint64_t y20, y21;
    uint64_t z0, z1, z2, z3, z4, z5, z6, z7, z8, z9;
    uint64_t z10, z11, z12, z13, z14, z15, z16, z17;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, t9;
    uint64_t t10, t11, t12, t13, t14, t15, t16, t17, t18, t19;
    uint64_t t20, t21, t22, t23, t24, t25, t26, t27, t28, t29;
    uint64_t t30, t31, t32, t33, t34, t35, t36, t37, t38, t39;
    uint64_t t40, t41, t42, t43, t44, t45, t46, t47, t48, t49;
    uint64_t t50, t51, t52, t53, t54, t55, t56, t57, t58, t59;
    uint64_t t60, t61, t62, t63, t64, t65, t66, t67;
    uint64_t s0, s1, s2, s3, s4, s5, s6, s7;

    x0 = q[7];
    x1 = q[6];
    x2 = q[5];
    x3 = q[4];
    x4 = q[3];
    x5 = q[2];
    x6 = q[1];
    x7 = q[0];

    // top linear transformation
    y14 = x3 ^ x5;
    y13 = x0 ^ x6;
    y9 = x0 ^ x3;
    y8 = x0 ^ x5;
    t0 = x1 ^ x2;
    y1 = t0 ^ x7;
    y4 = y1 ^ x3;
    y12 = y13 ^ y14;
    y2 = y1 ^ x0;
    y5 = y1 ^ x6;
    y3 = y5 ^ y8;
    t1 = x4 ^ y12;
    y15 = t1 ^ x5;
    y20 = t1 ^ x1;
    y6 = y15 ^ x7;
    y10 = y15 ^ t0;
    y11 = y20 ^ y9;
    y7 = x7 ^ y11;
    y17 = y10 ^ y11;
    y19 = y10 ^ y8;
    y16 = t0 ^ y11;
    y21 = y13 ^ y16;
    y18 = x0 ^ y16;

    // non-linear section
    t2 = y12 & y15;
    t3 = y3 & y6;
    t4 = t3 ^ t2;
    t5 = y4 & x7;
    t6 = t5 ^ t2;
    t7 = y13 & y16;
    t8 = y5 & y1;
    t9 = t8 ^ t7;
    t10 = y2 & y7;
    t11 = t10 ^ t7;
    t12 = y9 & y11;
    t13 = y14 & y17;
    t14 = t13 ^ t12;
    t15 = y8 & y10;
    t16 = t15 ^ t12;
    t17 = t4 ^ t14;
    t18 = t6 ^ t16;
    t19 = t9 ^ t14;
    t20 = t11 ^ t16;
    t21 = t17 ^ y20;
    t22 = t18 ^ y19;
    t23 = t19 ^ y21;
    t24 = t20 ^ y18;

    t25 = t21 ^ t22;
    t26 = t21 & t23;
    t27 = t24 ^ t26;
    t28 = t25 & t27;
    t29 = t28 ^ t22;
    t30 = t23 ^ t24;
    t31 = t22 ^ t26;
    t32 = t31 & t30;
    t33 = t32 ^ t24;
    t34 = t23 ^ t33;
    t35 = t27 ^ t33;
    t36 = t24 & t35;
    t37 = t36 ^ t34;
    t38 = t27 ^ t36;
    t39 = t29 & t38;
    t40 = t25 ^ t39;

    t41 = t40 ^ t37;
    t42 = t29 ^ t33;
    t43 = t29 ^ t40;
    t44 = t33 ^ t37;
    t45 = t42 ^ t41;
    z0 = t44 & y15;
    z1 = t37 & y6;
    z2 = t33 & x7;
    z3 = t43 & y16;
    z4 = t40 & y1;
    z5 = t29 & y7;
    z6 = t42 & y11;
    z7 = t45 & y17;
    z8 = t41 & y10;
    z9 = t44 & y12;
    z10 = t37 & y3;
    z11 = t33 & y4;
    z12 = t43 & y13;
    z13 = t40 & y5;
    z14 = t29 & y2;
    z15 = t42 & y9;
    z16 = t45 & y14;
    z17 = t41 & y8;

    // bottom linear transformation
    t46 = z15 ^ z16;
    t47 = z10 ^ z11;
    t48 = z5 ^ z13;
    t49 = z9 ^ z10;
    t50 = z2 ^ z12;
    t51 = z2 ^ z5;
    t52 = z7 ^ z8;
    t53 = z0 ^ z3;
    t54 = z6 ^ z7;
    t55 = z16 ^ z17;
    t56 = z12 ^ t48;
    t57 = t50 ^ t53;
    t58 = z4 ^ t46;
    t59 = z3 ^ t54;
    t60 = t46 ^ t57;
    t61 = z14 ^ t57;
    t62 = t52 ^ t58;
    t63 = t49 ^ t58;
    t64 = z4 ^ t59;
    t65 = t61 ^ t62;
    t66 = z1 ^ t63;
    s0 = t59 ^ t63;
    s6 = t56 ^ ~t62;
    s7 = t48 ^ ~t60;
    t67 = t64 ^ t65;
    s3 = t53 ^ t66;
    s4 = t51 ^ t66;
    s5 = t47 ^ t65;
    s1 = t64 ^ ~s3;
    s2 = t55 ^ ~t67;

    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

// Transposes the 8x8 bits in each word. Afterwards byte i of w[k] contains bit i of each byte of
// the original w[k].
static void bit_transpose_words(uint64_t* w) {
    unsigned int k;
    uint64_t t;

    for (k = 0; k < 8; k++) {
        uint64_t x = w[k];

        t = (x ^ (x >> 7)) & 0x00AA00AA00AA00AAULL;
        x ^= t ^ (t << 7);
        t = (x ^ (x >> 14)) & 0x0000CCCC0000CCCCULL;
        x ^= t ^ (t << 14);
        t = (x ^ (x >> 28)) & 0x00000000F0F0F0F0ULL;
        x ^= t ^ (t << 28);

        w[k] = x;
    }
}

// Transposes the 8x8 bytes of the 8 words.
static void byte_transpose_words(uint64_t* w) {
    unsigned int k;

    for (k = 0; k < 8; k += 2) {
        uint64_t a = w[k], b = w[k + 1];
        const uint64_t m = 0x00FF00FF00FF00FFULL;

        w[k] = (a & m) | ((b & m) << 8);
        w[k + 1] = ((a >> 8) & m) | (b & ~m);
    }

    for (k = 0; k < 8; k++) {
        if (k & 2)
            continue;
        else {
            uint64_t a = w[k], b = w[k + 2];
            const uint64_t m = 0x0000FFFF0000FFFFULL;

            w[k] = (a & m) | ((b & m) << 16);
            w[k + 2] = ((a >> 16) & m) | (b & ~m);
        }
    }

    for (k = 0; k < 4; k++) {
        uint64_t a = w[k], b = w[k + 4];
        const uint64_t m = 0x00000000FFFFFFFFULL;

        w[k] = (a & m) | ((b & m) << 32);
        w[k + 4] = ((a >> 32) & m) | (b & ~m);
    }
}

// Inverse affine transform of the AES S-box in bit planes: b = rotl(s,1) ^ rotl(s,3) ^ rotl(s,6) ^
// 0x05
static void inv_affine_planes(uint64_t* q) {
    uint64_t r[8];
    unsigned int i;

    for (i = 0; i < 8; i++) {
        r[i] = q[(i + 7) & 7] ^ q[(i + 5) & 7] ^ q[(i + 2) & 7];
    }

    r[0] = ~r[0];
    r[2] = ~r[2];

    for (i = 0; i < 8; i++) {
        q[i] = r[i];
    }
}

// Applies the AES S-box or its inverse to up to 64 bytes in place.
static void sub_bytes_ct(uint8_t* buf, size_t len, bool inverse) {
    uint64_t w[8];
    unsigned int i;

    memset(w, 0, sizeof(w));
    memcpy(w, buf, len);

    // convert to bit planes, after which w[i] contains bit i of each of the 64 bytes
    bit_transpose_words(w);
    byte_transpose_words(w);

    if (inverse)
        inv_affine_planes(w);

    sbox_circuit(w);

    if (inverse)
        inv_affine_planes(w);

    // convert back to bytes, in the opposite order as the two transposes don't commute
    byte_transpose_words(w);
    bit_transpose_words(w);

    memcpy(buf, w, len);

    for (i = 0; i < 8; i++) {
        w[i] = 0;
    }
    luks_secure_zero(w, sizeof(w));
}

static __inline uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (0x1b & (uint8_t)(-(int)(x >> 7))));
}

static void shift_rows(uint8_t* s) {
    uint8_t t;

    // row 1: rotate left by 1
    t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
    // row 2: rotate left by 2
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    // row 3: rotate left by 3, i.e. right by 1
    t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

static void inv_shift_rows(uint8_t* s) {
    uint8_t t;

    t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
    t = s[2]; s[2] = s[10]; s[10] = t;
    t = s[6]; s[6] = s[14]; s[14] = t;
    t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

static void mix_columns(uint8_t* s) {
    unsigned int c;

    for (c = 0; c < 4; c++) {
        uint8_t* a = s + (c * 4);
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        uint8_t all = a0 ^ a1 ^ a2 ^ a3;

        a[0] = a0 ^ all ^ xtime(a0 ^ a1);
        a[1] = a1 ^ all ^ xtime(a1 ^ a2);
        a[2] = a2 ^ all ^ xtime(a2 ^ a3);
        a[3] = a3 ^ all ^ xtime(a3 ^ a0);
    }
}

static void inv_mix_columns(uint8_t* s) {
    unsigned int c;

    for (c = 0; c < 4; c++) {
        uint8_t* a = s + (c * 4);
        uint8_t u = xtime(xtime(a[0] ^ a[2]));
        uint8_t v = xtime(xtime(a[1] ^ a[3]));

        a[0] ^= u;
        a[1] ^= v;
        a[2] ^= u;
        a[3] ^= v;
    }

    mix_columns(s);
}

static __inline void xor16(uint8_t* dst, const uint8_t* a, const uint8_t* b) {
    unsigned int i;

    for (i = 0; i < 16; i++) {
        dst[i] = a[i] ^ b[i];
    }
}

// Encrypts 1 to 4 consecutive blocks in place.
static void aes_ct_encrypt4(const uint8_t* rk, unsigned int nr, uint8_t* st, unsigned int n) {
    unsigned int r, b;

    for (b = 0; b < n; b++) {
        xor16(st + (b * 16), st + (b * 16), rk);
    }

    for (r = 1; r < nr; r++) {
        sub_bytes_ct(st, n * 16, false);

        for (b = 0; b < n; b++) {
            shift_rows(st + (b * 16));
            mix_columns(st + (b * 16));
            xor16(st + (b * 16), st + (b * 16), rk + (r * 16));
        }
    }

    sub_bytes_ct(st, n * 16, false);

    for (b = 0; b < n; b++) {
        shift_rows(st + (b * 16));
        xor16(st + (b * 16), st + (b * 16), rk + (nr * 16));
    }
}

// Decrypts 1 to 4 blocks in place, using the key schedule for encryption.
static void aes_ct_decrypt4(const uint8_t* rk, unsigned int nr, uint8_t* st, unsigned int n) {
    unsigned int r, b;

    for (b = 0; b < n; b++) {
        xor16(st + (b * 16), st + (b * 16), rk + (nr * 16));
    }

    for (r = nr - 1; r >= 1; r--) {
        for (b = 0; b < n; b++) {
            inv_shift_rows(st + (b * 16));
        }

        sub_bytes_ct(st, n * 16, true);

        for (b = 0; b < n; b++) {
            xor16(st + (b * 16), st + (b * 16), rk + (r * 16));
            inv_mix_columns(st + (b * 16));
        }
    }

    for (b = 0; b < n; b++) {
        inv_shift_rows(st + (b * 16));
    }

    sub_bytes_ct(st, n * 16, true);

    for (b = 0; b < n; b++) {
        xor16(st + (b * 16), st + (b * 16), rk);
    }
}

unsigned int luks_aes_expand_key(uint8_t* enc_rk, const uint8_t* key, unsigned int key_len) {
    static const uint8_t rcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };
    unsigned int nk, nr, i, total;
    uint8_t t[4];

    if (key_len == 16)
        nr = 10;
    else if (key_len == 24)
        nr = 12;
    else if (key_len == 32)
        nr = 14;
    else
        return 0;

    nk = key_len / 4;
    total = 4 * (nr + 1);

    memcpy(enc_rk, key, key_len);

    for (i = nk; i < total; i++) {
        memcpy(t, enc_rk + ((i - 1) * 4), 4);

        if (i % nk == 0) {
            uint8_t u = t[0];

            t[0] = t[1];
            t[1] = t[2];
            t[2] = t[3];
            t[3] = u;

            sub_bytes_ct(t, 4, false);
            t[0] ^= rcon[(i / nk) - 1];
        } else if (nk > 6 && i % nk == 4)
            sub_bytes_ct(t, 4, false);

        enc_rk[(i * 4) + 0] = enc_rk[((i - nk) * 4) + 0] ^ t[0];
        enc_rk[(i * 4) + 1] = enc_rk[((i - nk) * 4) + 1] ^ t[1];
        enc_rk[(i * 4) + 2] = enc_rk[((i - nk) * 4) + 2] ^ t[2];
        enc_rk[(i * 4) + 3] = enc_rk[((i - nk) * 4) + 3] ^ t[3];
    }

    luks_secure_zero(t, sizeof(t));

    return nr;
}

// Creates the round keys for the equivalent inverse cipher, as used by AES-NI.
void luks_aes_make_dec_key(uint8_t* dec_rk, const uint8_t* enc_rk, unsigned int rounds) {
    unsigned int i;

    memcpy(dec_rk, enc_rk + (rounds * 16), 16);

    for (i = 1; i < rounds; i++) {
        memcpy(dec_rk + (i * 16), enc_rk + ((rounds - i) * 16), 16);
        inv_mix_columns(dec_rk + (i * 16));
    }

    memcpy(dec_rk + (rounds * 16), enc_rk, 16);
}

/* ------------------------------------------------------------------------
 * AES-NI
 * ------------------------------------------------------------------------ */

#ifdef LUKS_X86
LUKS_AESNI_FN
static void aesni_encrypt_blocks(const uint8_t* rk, unsigned int nr, const uint8_t* in, uint8_t* out, size_t n) {
    __m128i k[LUKS_AES_MAX_ROUNDS + 1];
    unsigned int r;

    for (r = 0; r <= nr; r++) {
        k[r] = _mm_loadu_si128((const __m128i*)(rk + (r * 16)));
    }

    while (n >= 4) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), k[0]);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 16)), k[0]);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 32)), k[0]);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 48)), k[0]);

        for (r = 1; r < nr; r++) {
            b0 = _mm_aesenc_si128(b0, k[r]);
            b1 = _mm_aesenc_si128(b1, k[r]);
            b2 = _mm_aesenc_si128(b2, k[r]);
            b3 = _mm_aesenc_si128(b3, k[r]);
        }

        _mm_storeu_si128((__m128i*)out, _mm_aesenclast_si128(b0, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 16), _mm_aesenclast_si128(b1, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 32), _mm_aesenclast_si128(b2, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 48), _mm_aesenclast_si128(b3, k[nr]));

        in += 64;
        out += 64;
        n -= 4;
    }

    while (n > 0) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), k[0]);

        for (r = 1; r < nr; r++) {
            b0 = _mm_aesenc_si128(b0, k[r]);
        }

        _mm_storeu_si128((__m128i*)out, _mm_aesenclast_si128(b0, k[nr]));

        in += 16;
        out += 16;
        n--;
    }

    for (r = 0; r <= nr; r++) {
        k[r] = _mm_setzero_si128();
    }
    luks_secure_zero(k, sizeof(k));
    luks_clear_xmm();
}

LUKS_AESNI_FN
static void aesni_decrypt_blocks(const uint8_t* drk, unsigned int nr, const uint8_t* in, uint8_t* out, size_t n) {
    __m128i k[LUKS_AES_MAX_ROUNDS + 1];
    unsigned int r;

    for (r = 0; r <= nr; r++) {
        k[r] = _mm_loadu_si128((const __m128i*)(drk + (r * 16)));
    }

    while (n >= 4) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), k[0]);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 16)), k[0]);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 32)), k[0]);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 48)), k[0]);

        for (r = 1; r < nr; r++) {
            b0 = _mm_aesdec_si128(b0, k[r]);
            b1 = _mm_aesdec_si128(b1, k[r]);
            b2 = _mm_aesdec_si128(b2, k[r]);
            b3 = _mm_aesdec_si128(b3, k[r]);
        }

        _mm_storeu_si128((__m128i*)out, _mm_aesdeclast_si128(b0, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 16), _mm_aesdeclast_si128(b1, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 32), _mm_aesdeclast_si128(b2, k[nr]));
        _mm_storeu_si128((__m128i*)(out + 48), _mm_aesdeclast_si128(b3, k[nr]));

        in += 64;
        out += 64;
        n -= 4;
    }

    while (n > 0) {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), k[0]);

        for (r = 1; r < nr; r++) {
            b0 = _mm_aesdec_si128(b0, k[r]);
        }

        _mm_storeu_si128((__m128i*)out, _mm_aesdeclast_si128(b0, k[nr]));

        in += 16;
        out += 16;
        n--;
    }

    for (r = 0; r <= nr; r++) {
        k[r] = _mm_setzero_si128();
    }
    luks_secure_zero(k, sizeof(k));
    luks_clear_xmm();
}

// Multiplies the XTS tweak by x in GF(2^128), in little-endian.
LUKS_AESNI_FN
static __inline __m128i aesni_xts_mul2(__m128i t, __m128i mask) {
    __m128i carry = _mm_srai_epi32(t, 31);

    carry = _mm_shuffle_epi32(carry, 0x93);
    carry = _mm_and_si128(carry, mask);

    return _mm_xor_si128(_mm_slli_epi32(t, 1), carry);
}

LUKS_AESNI_FN
static __inline __m128i aesni_encrypt_one(const uint8_t* rk, unsigned int nr, __m128i b) {
    unsigned int r;

    b = _mm_xor_si128(b, _mm_loadu_si128((const __m128i*)rk));
    for (r = 1; r < nr; r++) {
        b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i*)(rk + (r * 16))));
    }
    return _mm_aesenclast_si128(b, _mm_loadu_si128((const __m128i*)(rk + (nr * 16))));
}

// Encrypts or decrypts len bytes using AES-NI for XTS, 8 blocks at a time. len has to be a multiple
// of ctx->sector_size. The round keys are read directly from ctx and never copied to the stack.
// XMM0-15 and the tweaks are wiped once at the end, rather than for every sector.
LUKS_AESNI_FN
static void aesni_xts_sectors(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv,
                              const uint8_t* in, uint8_t* out, size_t len) {
    const uint8_t* rkb = encrypt ? ctx->enc_rk : ctx->dec_rk;
    const unsigned int nr = ctx->num_rounds;
    const unsigned int anr = ctx->aux_rounds;
    const size_t sec_size = ctx->sector_size;
    const size_t sec_blocks = sec_size / 16;
    const __m128i mul_mask = _mm_set_epi32(1, 1, 1, 0x87);
    const __m128i rk0 = _mm_loadu_si128((const __m128i*)rkb);
    const __m128i rklast = _mm_loadu_si128((const __m128i*)(rkb + (nr * 16)));
    __m128i tw[8];
    uint64_t iv = start_iv;

    while (len >= sec_size) {
        __m128i t = aesni_encrypt_one(ctx->aux_rk, anr, _mm_set_epi64x(0, (long long)iv));
        size_t nblocks = sec_blocks;

        if (encrypt) {
            while (nblocks >= 8) {
                __m128i b0, b1, b2, b3, b4, b5, b6, b7;
                unsigned int r;

                tw[0] = t;
                tw[1] = aesni_xts_mul2(tw[0], mul_mask);
                tw[2] = aesni_xts_mul2(tw[1], mul_mask);
                tw[3] = aesni_xts_mul2(tw[2], mul_mask);
                tw[4] = aesni_xts_mul2(tw[3], mul_mask);
                tw[5] = aesni_xts_mul2(tw[4], mul_mask);
                tw[6] = aesni_xts_mul2(tw[5], mul_mask);
                tw[7] = aesni_xts_mul2(tw[6], mul_mask);
                t = aesni_xts_mul2(tw[7], mul_mask);

                b0 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 0)), tw[0]), rk0);
                b1 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 16)), tw[1]), rk0);
                b2 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 32)), tw[2]), rk0);
                b3 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 48)), tw[3]), rk0);
                b4 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 64)), tw[4]), rk0);
                b5 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 80)), tw[5]), rk0);
                b6 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 96)), tw[6]), rk0);
                b7 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 112)), tw[7]), rk0);

                for (r = 1; r < nr; r++) {
                    __m128i rk = _mm_loadu_si128((const __m128i*)(rkb + (r * 16)));
                    b0 = _mm_aesenc_si128(b0, rk);
                    b1 = _mm_aesenc_si128(b1, rk);
                    b2 = _mm_aesenc_si128(b2, rk);
                    b3 = _mm_aesenc_si128(b3, rk);
                    b4 = _mm_aesenc_si128(b4, rk);
                    b5 = _mm_aesenc_si128(b5, rk);
                    b6 = _mm_aesenc_si128(b6, rk);
                    b7 = _mm_aesenc_si128(b7, rk);
                }

                _mm_storeu_si128((__m128i*)(out + 0), _mm_xor_si128(_mm_aesenclast_si128(b0, rklast), tw[0]));
                _mm_storeu_si128((__m128i*)(out + 16), _mm_xor_si128(_mm_aesenclast_si128(b1, rklast), tw[1]));
                _mm_storeu_si128((__m128i*)(out + 32), _mm_xor_si128(_mm_aesenclast_si128(b2, rklast), tw[2]));
                _mm_storeu_si128((__m128i*)(out + 48), _mm_xor_si128(_mm_aesenclast_si128(b3, rklast), tw[3]));
                _mm_storeu_si128((__m128i*)(out + 64), _mm_xor_si128(_mm_aesenclast_si128(b4, rklast), tw[4]));
                _mm_storeu_si128((__m128i*)(out + 80), _mm_xor_si128(_mm_aesenclast_si128(b5, rklast), tw[5]));
                _mm_storeu_si128((__m128i*)(out + 96), _mm_xor_si128(_mm_aesenclast_si128(b6, rklast), tw[6]));
                _mm_storeu_si128((__m128i*)(out + 112), _mm_xor_si128(_mm_aesenclast_si128(b7, rklast), tw[7]));

                in += 128;
                out += 128;
                nblocks -= 8;
            }
        } else {
            while (nblocks >= 8) {
                __m128i b0, b1, b2, b3, b4, b5, b6, b7;
                unsigned int r;

                tw[0] = t;
                tw[1] = aesni_xts_mul2(tw[0], mul_mask);
                tw[2] = aesni_xts_mul2(tw[1], mul_mask);
                tw[3] = aesni_xts_mul2(tw[2], mul_mask);
                tw[4] = aesni_xts_mul2(tw[3], mul_mask);
                tw[5] = aesni_xts_mul2(tw[4], mul_mask);
                tw[6] = aesni_xts_mul2(tw[5], mul_mask);
                tw[7] = aesni_xts_mul2(tw[6], mul_mask);
                t = aesni_xts_mul2(tw[7], mul_mask);

                b0 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 0)), tw[0]), rk0);
                b1 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 16)), tw[1]), rk0);
                b2 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 32)), tw[2]), rk0);
                b3 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 48)), tw[3]), rk0);
                b4 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 64)), tw[4]), rk0);
                b5 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 80)), tw[5]), rk0);
                b6 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 96)), tw[6]), rk0);
                b7 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + 112)), tw[7]), rk0);

                for (r = 1; r < nr; r++) {
                    __m128i rk = _mm_loadu_si128((const __m128i*)(rkb + (r * 16)));
                    b0 = _mm_aesdec_si128(b0, rk);
                    b1 = _mm_aesdec_si128(b1, rk);
                    b2 = _mm_aesdec_si128(b2, rk);
                    b3 = _mm_aesdec_si128(b3, rk);
                    b4 = _mm_aesdec_si128(b4, rk);
                    b5 = _mm_aesdec_si128(b5, rk);
                    b6 = _mm_aesdec_si128(b6, rk);
                    b7 = _mm_aesdec_si128(b7, rk);
                }

                _mm_storeu_si128((__m128i*)(out + 0), _mm_xor_si128(_mm_aesdeclast_si128(b0, rklast), tw[0]));
                _mm_storeu_si128((__m128i*)(out + 16), _mm_xor_si128(_mm_aesdeclast_si128(b1, rklast), tw[1]));
                _mm_storeu_si128((__m128i*)(out + 32), _mm_xor_si128(_mm_aesdeclast_si128(b2, rklast), tw[2]));
                _mm_storeu_si128((__m128i*)(out + 48), _mm_xor_si128(_mm_aesdeclast_si128(b3, rklast), tw[3]));
                _mm_storeu_si128((__m128i*)(out + 64), _mm_xor_si128(_mm_aesdeclast_si128(b4, rklast), tw[4]));
                _mm_storeu_si128((__m128i*)(out + 80), _mm_xor_si128(_mm_aesdeclast_si128(b5, rklast), tw[5]));
                _mm_storeu_si128((__m128i*)(out + 96), _mm_xor_si128(_mm_aesdeclast_si128(b6, rklast), tw[6]));
                _mm_storeu_si128((__m128i*)(out + 112), _mm_xor_si128(_mm_aesdeclast_si128(b7, rklast), tw[7]));

                in += 128;
                out += 128;
                nblocks -= 8;
            }
        }

        len -= sec_size;
        iv += ctx->iv_step;
    }

    luks_secure_zero(tw, sizeof(tw));
    luks_clear_xmm();
}

#ifdef LUKS_X86
LUKS_VAES_FN
static __inline __m256i vaes_xts_mul2(__m256i t, __m256i mask) {
    __m256i carry = _mm256_srai_epi32(t, 31);

    carry = _mm256_shuffle_epi32(carry, 0x93);
    carry = _mm256_and_si256(carry, mask);

    return _mm256_xor_si256(_mm256_slli_epi32(t, 1), carry);
}

/* Multiplies the tweaks by x^16, i.e. moves them on by 16 blocks. Each 128-bit lane is separate.
 * We shift it left by 16 bits and carry the bits from the lower half to the upper half. The 16
 * bits shifted out at the top are multiplied by 0x87 (x^7+x^2+x+1) and added at the bottom. This
 * only takes three shifts, without a carry-less multiplication. */
LUKS_VAES_FN
static __inline __m256i vaes_xts_mul16(__m256i t) {
    // lower half: the top bits of the upper half, and the other way round
    __m256i c = _mm256_shuffle_epi32(_mm256_srli_epi64(t, 48), 0x4E);
    __m256i red = _mm256_xor_si256(_mm256_xor_si256(c, _mm256_slli_epi64(c, 1)),
                                   _mm256_xor_si256(_mm256_slli_epi64(c, 2), _mm256_slli_epi64(c, 7)));

    return _mm256_xor_si256(_mm256_slli_epi64(t, 16), _mm256_blend_epi32(red, c, 0xCC));
}

/* Does 16 blocks of a sector, with two in each YMM register, as one VAES instruction does a
 * round for both. tw contains the 8 pairs of tweaks, and gets updated to those of the next 16
 * blocks. */
#define VAES_XTS_16(ROUND, LAST)                                                                \
    do {                                                                                       \
        __m256i b0, b1, b2, b3, b4, b5, b6, b7;                                                \
        unsigned int r;                                                                        \
        b0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 0)), tw[0]), rk0);    \
        b1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 32)), tw[1]), rk0);   \
        b2 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 64)), tw[2]), rk0);   \
        b3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 96)), tw[3]), rk0);   \
        b4 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 128)), tw[4]), rk0);  \
        b5 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 160)), tw[5]), rk0);  \
        b6 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 192)), tw[6]), rk0);  \
        b7 = _mm256_xor_si256(_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(in + 224)), tw[7]), rk0);  \
        for (r = 1; r < nr; r++) {                                                             \
            __m256i rk = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(rkb + (r * 16)))); \
            b0 = ROUND(b0, rk);                                                                \
            b1 = ROUND(b1, rk);                                                                \
            b2 = ROUND(b2, rk);                                                                \
            b3 = ROUND(b3, rk);                                                                \
            b4 = ROUND(b4, rk);                                                                \
            b5 = ROUND(b5, rk);                                                                \
            b6 = ROUND(b6, rk);                                                                \
            b7 = ROUND(b7, rk);                                                                \
        }                                                                                      \
        _mm256_storeu_si256((__m256i*)(out + 0), _mm256_xor_si256(LAST(b0, rklast), tw[0]));    \
        _mm256_storeu_si256((__m256i*)(out + 32), _mm256_xor_si256(LAST(b1, rklast), tw[1]));   \
        _mm256_storeu_si256((__m256i*)(out + 64), _mm256_xor_si256(LAST(b2, rklast), tw[2]));   \
        _mm256_storeu_si256((__m256i*)(out + 96), _mm256_xor_si256(LAST(b3, rklast), tw[3]));   \
        _mm256_storeu_si256((__m256i*)(out + 128), _mm256_xor_si256(LAST(b4, rklast), tw[4]));  \
        _mm256_storeu_si256((__m256i*)(out + 160), _mm256_xor_si256(LAST(b5, rklast), tw[5]));  \
        _mm256_storeu_si256((__m256i*)(out + 192), _mm256_xor_si256(LAST(b6, rklast), tw[6]));  \
        _mm256_storeu_si256((__m256i*)(out + 224), _mm256_xor_si256(LAST(b7, rklast), tw[7]));  \
        for (r = 0; r < 8; r++)                                                                \
            tw[r] = vaes_xts_mul16(tw[r]);                                                     \
    } while (0)

/* The same as aesni_xts_sectors, but uses VAES and does 16 blocks at a time, which is twice as
 * fast per core. Sectors have to be a multiple of 32 blocks. In kernel mode, the caller must
 * have saved the AVX state as well. Clears all YMM registers before returning. */
LUKS_VAES_FN
static void vaes_xts_sectors(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv,
                             const uint8_t* in, uint8_t* out, size_t len) {
    const uint8_t* rkb = encrypt ? ctx->enc_rk : ctx->dec_rk;
    const unsigned int nr = ctx->num_rounds;
    const unsigned int anr = ctx->aux_rounds;
    const size_t sec_size = ctx->sector_size;
    const __m128i mul_mask128 = _mm_set_epi32(1, 1, 1, 0x87);
    const __m256i mul_mask = _mm256_set_epi32(1, 1, 1, 0x87, 1, 1, 1, 0x87);
    const __m256i rk0 = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)rkb));
    const __m256i rklast = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(rkb + (nr * 16))));
    __m256i tw[8];
    uint64_t iv = start_iv;

    while (len >= sec_size) {
        __m128i t = aesni_encrypt_one(ctx->aux_rk, anr, _mm_set_epi64x(0, (long long)iv));
        size_t nblocks = sec_size / 16;

        // The first pair is the sector's tweak and the same multiplied by x. Each further pair is
        // the previous one multiplied by x^2.
        tw[0] = _mm256_inserti128_si256(_mm256_castsi128_si256(t), aesni_xts_mul2(t, mul_mask128), 1);
        for (unsigned int r = 1; r < 8; r++)
            tw[r] = vaes_xts_mul2(vaes_xts_mul2(tw[r - 1], mul_mask), mul_mask);
        if (encrypt) {
            for (; nblocks >= 16; nblocks -= 16, in += 256, out += 256)
                VAES_XTS_16(_mm256_aesenc_epi128, _mm256_aesenclast_epi128);
        } else {
            for (; nblocks >= 16; nblocks -= 16, in += 256, out += 256)
                VAES_XTS_16(_mm256_aesdec_epi128, _mm256_aesdeclast_epi128);
        }

        len -= sec_size;
        iv += ctx->iv_step;
    }

    luks_secure_zero(tw, sizeof(tw));
    _mm256_zeroall();
}
#undef VAES_XTS_16
#endif

LUKS_AESNI_FN
static void aesni_cbc_sectors(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv,
                              const uint8_t* in, uint8_t* out, size_t len) {
    const uint8_t* rkb = encrypt ? ctx->enc_rk : ctx->dec_rk;
    const unsigned int nr = ctx->num_rounds;
    const size_t sec_size = ctx->sector_size;
    const size_t sec_blocks = sec_size / 16;
    const bool essiv = ctx->mode == LUKS_MODE_CBC_ESSIV_SHA256;
    const __m128i rk0 = _mm_loadu_si128((const __m128i*)rkb);
    const __m128i rklast = _mm_loadu_si128((const __m128i*)(rkb + (nr * 16)));
    uint64_t iv = start_iv;

    while (len >= sec_size) {
        __m128i prev = _mm_set_epi64x(0, (long long)iv);
        size_t nblocks = sec_blocks;

        if (essiv)
            prev = aesni_encrypt_one(ctx->aux_rk, ctx->aux_rounds, prev);

        if (encrypt) {
            while (nblocks > 0) {
                unsigned int r;
                __m128i b = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)in), prev), rk0);

                for (r = 1; r < nr; r++) {
                    b = _mm_aesenc_si128(b, _mm_loadu_si128((const __m128i*)(rkb + (r * 16))));
                }
                prev = _mm_aesenclast_si128(b, rklast);
                _mm_storeu_si128((__m128i*)out, prev);

                in += 16;
                out += 16;
                nblocks--;
            }
        } else {
            while (nblocks >= 8) {
                unsigned int r;
                __m128i c0 = _mm_loadu_si128((const __m128i*)(in + 0));
                __m128i c1 = _mm_loadu_si128((const __m128i*)(in + 16));
                __m128i c2 = _mm_loadu_si128((const __m128i*)(in + 32));
                __m128i c3 = _mm_loadu_si128((const __m128i*)(in + 48));
                __m128i c4 = _mm_loadu_si128((const __m128i*)(in + 64));
                __m128i c5 = _mm_loadu_si128((const __m128i*)(in + 80));
                __m128i c6 = _mm_loadu_si128((const __m128i*)(in + 96));
                __m128i c7 = _mm_loadu_si128((const __m128i*)(in + 112));

                __m128i b0 = _mm_xor_si128(c0, rk0);
                __m128i b1 = _mm_xor_si128(c1, rk0);
                __m128i b2 = _mm_xor_si128(c2, rk0);
                __m128i b3 = _mm_xor_si128(c3, rk0);
                __m128i b4 = _mm_xor_si128(c4, rk0);
                __m128i b5 = _mm_xor_si128(c5, rk0);
                __m128i b6 = _mm_xor_si128(c6, rk0);
                __m128i b7 = _mm_xor_si128(c7, rk0);

                for (r = 1; r < nr; r++) {
                    __m128i rk = _mm_loadu_si128((const __m128i*)(rkb + (r * 16)));
                    b0 = _mm_aesdec_si128(b0, rk);
                    b1 = _mm_aesdec_si128(b1, rk);
                    b2 = _mm_aesdec_si128(b2, rk);
                    b3 = _mm_aesdec_si128(b3, rk);
                    b4 = _mm_aesdec_si128(b4, rk);
                    b5 = _mm_aesdec_si128(b5, rk);
                    b6 = _mm_aesdec_si128(b6, rk);
                    b7 = _mm_aesdec_si128(b7, rk);
                }

                _mm_storeu_si128((__m128i*)(out + 0), _mm_xor_si128(_mm_aesdeclast_si128(b0, rklast), prev));
                _mm_storeu_si128((__m128i*)(out + 16), _mm_xor_si128(_mm_aesdeclast_si128(b1, rklast), c0));
                _mm_storeu_si128((__m128i*)(out + 32), _mm_xor_si128(_mm_aesdeclast_si128(b2, rklast), c1));
                _mm_storeu_si128((__m128i*)(out + 48), _mm_xor_si128(_mm_aesdeclast_si128(b3, rklast), c2));
                _mm_storeu_si128((__m128i*)(out + 64), _mm_xor_si128(_mm_aesdeclast_si128(b4, rklast), c3));
                _mm_storeu_si128((__m128i*)(out + 80), _mm_xor_si128(_mm_aesdeclast_si128(b5, rklast), c4));
                _mm_storeu_si128((__m128i*)(out + 96), _mm_xor_si128(_mm_aesdeclast_si128(b6, rklast), c5));
                _mm_storeu_si128((__m128i*)(out + 112), _mm_xor_si128(_mm_aesdeclast_si128(b7, rklast), c6));
                prev = c7;

                in += 128;
                out += 128;
                nblocks -= 8;
            }
        }

        len -= sec_size;
        iv += ctx->iv_step;
    }

    luks_clear_xmm();
}
#endif

void luks_aes_encrypt_blocks(const uint8_t* enc_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw) {
    uint8_t st[64];

#ifdef LUKS_X86
    if (use_hw && have_aesni) {
        aesni_encrypt_blocks(enc_rk, rounds, in, out, nblocks);
        return;
    }
#else
    (void)use_hw;
#endif

    while (nblocks > 0) {
        unsigned int n = nblocks >= 4 ? 4 : (unsigned int)nblocks;

        memcpy(st, in, n * 16);
        aes_ct_encrypt4(enc_rk, rounds, st, n);
        memcpy(out, st, n * 16);

        in += n * 16;
        out += n * 16;
        nblocks -= n;
    }

    luks_secure_zero(st, sizeof(st));
}

void luks_aes_decrypt_blocks(const uint8_t* enc_rk, const uint8_t* dec_rk, unsigned int rounds, const uint8_t* in, uint8_t* out, size_t nblocks, bool use_hw) {
    uint8_t st[64];

#ifdef LUKS_X86
    if (use_hw && have_aesni) {
        aesni_decrypt_blocks(dec_rk, rounds, in, out, nblocks);
        return;
    }
#else
    (void)use_hw;
    (void)dec_rk;
#endif

    while (nblocks > 0) {
        unsigned int n = nblocks >= 4 ? 4 : (unsigned int)nblocks;

        memcpy(st, in, n * 16);
        aes_ct_decrypt4(enc_rk, rounds, st, n);
        memcpy(out, st, n * 16);

        in += n * 16;
        out += n * 16;
        nblocks -= n;
    }

    luks_secure_zero(st, sizeof(st));
}

/* ------------------------------------------------------------------------
 * Sector modes
 * ------------------------------------------------------------------------ */

static void make_iv_block(uint8_t* b, uint64_t iv) {
    unsigned int i;

    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t)(iv >> (8 * i));
    }

    for (i = 8; i < 16; i++) {
        b[i] = 0;
    }
}

// Multiplies the XTS tweak by x in GF(2^128), in little-endian (IEEE P1619).
static void xts_mul2(uint8_t* t) {
    unsigned int i;
    uint8_t carry = t[15] >> 7;
    uint8_t c = 0;

    for (i = 0; i < 16; i++) {
        uint8_t nc = t[i] >> 7;

        t[i] = (uint8_t)((t[i] << 1) | c);
        c = nc;
    }

    t[0] ^= (uint8_t)(0x87 & (uint8_t)(-(int)carry));
}

static void xts_sector_ct(const luks_crypto_ctx* ctx, bool encrypt, uint64_t iv, const uint8_t* in, uint8_t* out) {
    uint8_t t[16], tw[64], st[64];
    size_t nblocks = ctx->sector_size / 16;

    make_iv_block(t, iv);
    aes_ct_encrypt4(ctx->aux_rk, ctx->aux_rounds, t, 1);

    while (nblocks > 0) {
        unsigned int n = nblocks >= 4 ? 4 : (unsigned int)nblocks, b;

        for (b = 0; b < n; b++) {
            memcpy(tw + (b * 16), t, 16);
            xor16(st + (b * 16), in + (b * 16), t);
            xts_mul2(t);
        }

        if (encrypt)
            aes_ct_encrypt4(ctx->enc_rk, ctx->num_rounds, st, n);
        else
            aes_ct_decrypt4(ctx->enc_rk, ctx->num_rounds, st, n);

        for (b = 0; b < n; b++) {
            xor16(out + (b * 16), st + (b * 16), tw + (b * 16));
        }

        in += n * 16;
        out += n * 16;
        nblocks -= n;
    }

    luks_secure_zero(t, sizeof(t));
    luks_secure_zero(tw, sizeof(tw));
    luks_secure_zero(st, sizeof(st));
}

static void cbc_make_iv(const luks_crypto_ctx* ctx, uint64_t iv, uint8_t* ivb, bool use_hw) {
    make_iv_block(ivb, iv);

    if (ctx->mode == LUKS_MODE_CBC_ESSIV_SHA256)
        luks_aes_encrypt_blocks(ctx->aux_rk, ctx->aux_rounds, ivb, ivb, 1, use_hw);
}

static void cbc_encrypt_sector(const luks_crypto_ctx* ctx, uint64_t iv, const uint8_t* in, uint8_t* out, bool use_hw) {
    uint8_t prev[16], blk[16];
    size_t nblocks = ctx->sector_size / 16;

    cbc_make_iv(ctx, iv, prev, use_hw);

    while (nblocks > 0) {
        xor16(blk, in, prev);
        luks_aes_encrypt_blocks(ctx->enc_rk, ctx->num_rounds, blk, blk, 1, use_hw);
        memcpy(out, blk, 16);
        memcpy(prev, blk, 16);

        in += 16;
        out += 16;
        nblocks--;
    }

    luks_secure_zero(prev, sizeof(prev));
    luks_secure_zero(blk, sizeof(blk));
}

static void cbc_decrypt_sector(const luks_crypto_ctx* ctx, uint64_t iv, const uint8_t* in, uint8_t* out, bool use_hw) {
    uint8_t prev[16], ct[64], pt[64];
    size_t nblocks = ctx->sector_size / 16;

    cbc_make_iv(ctx, iv, prev, use_hw);

    while (nblocks > 0) {
        unsigned int n = nblocks >= 4 ? 4 : (unsigned int)nblocks, b;

        memcpy(ct, in, n * 16); // save the ciphertext, as in and out can be the same
        luks_aes_decrypt_blocks(ctx->enc_rk, ctx->dec_rk, ctx->num_rounds, ct, pt, n, use_hw);

        xor16(out, pt, prev);
        for (b = 1; b < n; b++) {
            xor16(out + (b * 16), pt + (b * 16), ct + ((b - 1) * 16));
        }

        memcpy(prev, ct + ((n - 1) * 16), 16);

        in += n * 16;
        out += n * 16;
        nblocks -= n;
    }

    luks_secure_zero(prev, sizeof(prev));
    luks_secure_zero(pt, sizeof(pt));
}

static void crypt_sectors(const luks_crypto_ctx* ctx, bool encrypt, uint64_t start_iv,
                          const uint8_t* in, uint8_t* out, size_t len, bool use_hw) {
    uint64_t iv = start_iv;

#ifdef LUKS_X86
    use_hw = use_hw && have_aesni;
    if (use_hw) {
        if (ctx->mode == LUKS_MODE_XTS_PLAIN64 && have_vaes && ctx->sector_size % 256 == 0)
            vaes_xts_sectors(ctx, encrypt, start_iv, in, out, len);
        else if (ctx->mode == LUKS_MODE_XTS_PLAIN64)
            aesni_xts_sectors(ctx, encrypt, start_iv, in, out, len);
        else
            aesni_cbc_sectors(ctx, encrypt, start_iv, in, out, len);
        return;
    }
#else
    use_hw = false;
#endif

    while (len >= ctx->sector_size) {
        if (ctx->mode == LUKS_MODE_XTS_PLAIN64) {
            xts_sector_ct(ctx, encrypt, iv, in, out);
        } else {
            if (encrypt)
                cbc_encrypt_sector(ctx, iv, in, out, false);
            else
                cbc_decrypt_sector(ctx, iv, in, out, false);
        }

        in += ctx->sector_size;
        out += ctx->sector_size;
        len -= ctx->sector_size;
        iv += ctx->iv_step;
    }
}

void luks_crypto_encrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw) {
    crypt_sectors(ctx, true, start_iv, in, out, len, use_hw);
}

void luks_crypto_decrypt_sectors(const luks_crypto_ctx* ctx, uint64_t start_iv,
                                 const uint8_t* in, uint8_t* out, size_t len, bool use_hw) {
    crypt_sectors(ctx, false, start_iv, in, out, len, use_hw);
}

int luks_crypto_init(luks_crypto_ctx* ctx, uint32_t cipher, uint32_t mode,
                     uint32_t sector_size, const uint8_t* key, uint32_t key_len) {
    unsigned int half;

    memset(ctx, 0, sizeof(luks_crypto_ctx));

    if (cipher != LUKS_CIPHER_AES)
        return LUKS_CRYPTO_EINVAL;

    if (sector_size != 512 && sector_size != 1024 && sector_size != 2048 && sector_size != 4096)
        return LUKS_CRYPTO_EINVAL;

    ctx->cipher = cipher;
    ctx->mode = mode;
    ctx->sector_size = sector_size;
    ctx->iv_step = sector_size >> 9;

    switch (mode) {
        case LUKS_MODE_XTS_PLAIN64:
            if (key_len != 32 && key_len != 48 && key_len != 64)
                return LUKS_CRYPTO_EINVAL;

            half = key_len / 2;
            ctx->num_rounds = luks_aes_expand_key(ctx->enc_rk, key, half);
            ctx->aux_rounds = luks_aes_expand_key(ctx->aux_rk, key + half, half);
            ctx->key_bits = half * 8;
        break;

        case LUKS_MODE_CBC_ESSIV_SHA256: {
            uint8_t essiv_key[32];

            if (key_len != 16 && key_len != 24 && key_len != 32)
                return LUKS_CRYPTO_EINVAL;

            ctx->num_rounds = luks_aes_expand_key(ctx->enc_rk, key, key_len);
            ctx->key_bits = key_len * 8;

            calc_sha256(essiv_key, key, key_len);
            ctx->aux_rounds = luks_aes_expand_key(ctx->aux_rk, essiv_key, sizeof(essiv_key));
            luks_secure_zero(essiv_key, sizeof(essiv_key));
            break;
        }

        case LUKS_MODE_CBC_PLAIN64:
            if (key_len != 16 && key_len != 24 && key_len != 32)
                return LUKS_CRYPTO_EINVAL;

            ctx->num_rounds = luks_aes_expand_key(ctx->enc_rk, key, key_len);
            ctx->key_bits = key_len * 8;
        break;

        default:
            luks_crypto_wipe(ctx);
            return LUKS_CRYPTO_EINVAL;
    }

    luks_aes_make_dec_key(ctx->dec_rk, ctx->enc_rk, ctx->num_rounds);

    return LUKS_CRYPTO_OK;
}

void luks_crypto_wipe(luks_crypto_ctx* ctx) {
    luks_secure_zero(ctx, sizeof(luks_crypto_ctx));
}
