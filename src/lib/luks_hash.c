/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* SHA-1, SHA-256, SHA-512 (FIPS 180-4), HMAC (RFC 2104) and PBKDF2 (RFC 8018). */

#include "luks_user.h"
#include <string.h>

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static uint32_t load_be32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t load_be64(const uint8_t* p) {
    return ((uint64_t)load_be32(p) << 32) | load_be32(p + 4);
}

static void store_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void store_be64(uint8_t* p, uint64_t v) {
    store_be32(p, (uint32_t)(v >> 32));
    store_be32(p + 4, (uint32_t)v);
}

/* ---- SHA-1 ---- */

static void sha1_block(uint32_t* s, const uint8_t* p) {
    uint32_t w[80], a, b, c, d, e, t;
    unsigned int i;

    for (i = 0; i < 16; i++) {
        w[i] = load_be32(p + (i * 4));
    }

    for (i = 16; i < 80; i++) {
        w[i] = ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4];

    for (i = 0; i < 80; i++) {
        uint32_t f, k;

        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }

        t = ROL32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ROL32(b, 30);
        b = a;
        a = t;
    }

    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e;

    luks_wipe(w, sizeof(w));
}

/* ---- SHA-256 ---- */

static const uint32_t k256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void sha256_block(uint32_t* s, const uint8_t* p) {
    uint32_t w[64], a, b, c, d, e, f, g, h;
    unsigned int i;

    for (i = 0; i < 16; i++) {
        w[i] = load_be32(p + (i * 4));
    }

    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + k256[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }

    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;

    luks_wipe(w, sizeof(w));
}

/* ---- SHA-512 ---- */

static const uint64_t k512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void sha512_block(uint64_t* s, const uint8_t* p) {
    uint64_t w[80], a, b, c, d, e, f, g, h;
    unsigned int i;

    for (i = 0; i < 16; i++) {
        w[i] = load_be64(p + (i * 8));
    }

    for (i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];

    for (i = 0; i < 80; i++) {
        uint64_t S1 = ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + k512[i] + w[i];
        uint64_t S0 = ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }

    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;

    luks_wipe(w, sizeof(w));
}

/* ---- generic interface ---- */

int luks_hash_from_name(const char* name) {
    if (!strcmp(name, "sha1"))
        return LUKS_HASH_SHA1;
    else if (!strcmp(name, "sha256"))
        return LUKS_HASH_SHA256;
    else if (!strcmp(name, "sha512"))
        return LUKS_HASH_SHA512;

    return 0;
}

const char* luks_hash_name(int id) {
    switch (id) {
        case LUKS_HASH_SHA1: return "sha1";
        case LUKS_HASH_SHA256: return "sha256";
        case LUKS_HASH_SHA512: return "sha512";
        default: return "?";
    }
}

size_t luks_hash_len(int id) {
    switch (id) {
        case LUKS_HASH_SHA1: return 20;
        case LUKS_HASH_SHA256: return 32;
        case LUKS_HASH_SHA512: return 64;
        default: return 0;
    }
}

size_t luks_hash_block_len(int id) {
    return id == LUKS_HASH_SHA512 ? 128 : 64;
}

void luks_hash_init(luks_hash_ctx* ctx, int id) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->id = id;

    switch (id) {
        case LUKS_HASH_SHA1:
            ctx->state.s32[0] = 0x67452301;
            ctx->state.s32[1] = 0xefcdab89;
            ctx->state.s32[2] = 0x98badcfe;
            ctx->state.s32[3] = 0x10325476;
            ctx->state.s32[4] = 0xc3d2e1f0;
            break;

        case LUKS_HASH_SHA256:
            ctx->state.s32[0] = 0x6a09e667;
            ctx->state.s32[1] = 0xbb67ae85;
            ctx->state.s32[2] = 0x3c6ef372;
            ctx->state.s32[3] = 0xa54ff53a;
            ctx->state.s32[4] = 0x510e527f;
            ctx->state.s32[5] = 0x9b05688c;
            ctx->state.s32[6] = 0x1f83d9ab;
            ctx->state.s32[7] = 0x5be0cd19;
            break;

        case LUKS_HASH_SHA512:
            ctx->state.s64[0] = 0x6a09e667f3bcc908ULL;
            ctx->state.s64[1] = 0xbb67ae8584caa73bULL;
            ctx->state.s64[2] = 0x3c6ef372fe94f82bULL;
            ctx->state.s64[3] = 0xa54ff53a5f1d36f1ULL;
            ctx->state.s64[4] = 0x510e527fade682d1ULL;
            ctx->state.s64[5] = 0x9b05688c2b3e6c1fULL;
            ctx->state.s64[6] = 0x1f83d9abfb41bd6bULL;
            ctx->state.s64[7] = 0x5be0cd19137e2179ULL;
            break;
    }
}

static void hash_block(luks_hash_ctx* ctx, const uint8_t* p) {
    switch (ctx->id) {
        case LUKS_HASH_SHA1:
            sha1_block(ctx->state.s32, p);
            break;

        case LUKS_HASH_SHA256:
            sha256_block(ctx->state.s32, p);
            break;

        case LUKS_HASH_SHA512:
            sha512_block(ctx->state.s64, p);
            break;
    }
}

void luks_hash_update(luks_hash_ctx* ctx, const void* data, size_t len) {
    const uint8_t* p = data;
    size_t bl = luks_hash_block_len(ctx->id);

    ctx->count += len;

    if (ctx->buflen > 0) {
        size_t n = bl - ctx->buflen;

        if (n > len)
            n = len;

        memcpy(ctx->buf + ctx->buflen, p, n);
        ctx->buflen += n;
        p += n;
        len -= n;

        if (ctx->buflen < bl)
            return;

        hash_block(ctx, ctx->buf);
        ctx->buflen = 0;
    }

    while (len >= bl) {
        hash_block(ctx, p);
        p += bl;
        len -= bl;
    }

    if (len > 0) {
        memcpy(ctx->buf, p, len);
        ctx->buflen = len;
    }
}

void luks_hash_final(luks_hash_ctx* ctx, uint8_t* out) {
    size_t bl = luks_hash_block_len(ctx->id);
    size_t lenfield = bl == 128 ? 16 : 8;
    uint64_t bits = ctx->count * 8;
    unsigned int i;

    ctx->buf[ctx->buflen++] = 0x80;

    if (ctx->buflen > bl - lenfield) {
        memset(ctx->buf + ctx->buflen, 0, bl - ctx->buflen);
        hash_block(ctx, ctx->buf);
        ctx->buflen = 0;
    }

    memset(ctx->buf + ctx->buflen, 0, bl - ctx->buflen);
    store_be64(ctx->buf + bl - 8, bits); // the upper 64 bits of the length are always 0 (it has 128 bits for SHA-512)
    hash_block(ctx, ctx->buf);

    switch (ctx->id) {
        case LUKS_HASH_SHA1:
            for (i = 0; i < 5; i++) {
                store_be32(out + (i * 4), ctx->state.s32[i]);
            }
            break;

        case LUKS_HASH_SHA256:
            for (i = 0; i < 8; i++) {
                store_be32(out + (i * 4), ctx->state.s32[i]);
            }
            break;

        case LUKS_HASH_SHA512:
            for (i = 0; i < 8; i++) {
                store_be64(out + (i * 8), ctx->state.s64[i]);
            }
            break;
    }

    luks_wipe(ctx, sizeof(*ctx));
}

void luks_hash(int id, const void* data, size_t len, uint8_t* out) {
    luks_hash_ctx ctx;

    luks_hash_init(&ctx, id);
    luks_hash_update(&ctx, data, len);
    luks_hash_final(&ctx, out);
}

/* ---- HMAC / PBKDF2 ---- */

typedef struct {
    luks_hash_ctx inner, outer;     // states after hashing K^ipad and K^opad
} hmac_key;

static void hmac_setup(hmac_key* hk, int id, const uint8_t* key, size_t keylen) {
    uint8_t k[128], pad[128];
    size_t bl = luks_hash_block_len(id);
    unsigned int i;

    memset(k, 0, sizeof(k));

    if (keylen > bl)
        luks_hash(id, key, keylen, k);
    else if (keylen > 0)
        memcpy(k, key, keylen);

    for (i = 0; i < bl; i++) {
        pad[i] = k[i] ^ 0x36;
    }

    luks_hash_init(&hk->inner, id);
    luks_hash_update(&hk->inner, pad, bl);

    for (i = 0; i < bl; i++) {
        pad[i] = k[i] ^ 0x5c;
    }

    luks_hash_init(&hk->outer, id);
    luks_hash_update(&hk->outer, pad, bl);

    luks_wipe(k, sizeof(k));
    luks_wipe(pad, sizeof(pad));
}

static void hmac_run(const hmac_key* hk, const uint8_t* msg1, size_t len1, const uint8_t* msg2, size_t len2, uint8_t* out) {
    luks_hash_ctx ctx;
    uint8_t ih[LUKS_HASH_MAX_LEN];

    ctx = hk->inner;
    luks_hash_update(&ctx, msg1, len1);
    if (len2 > 0)
        luks_hash_update(&ctx, msg2, len2);
    luks_hash_final(&ctx, ih);

    ctx = hk->outer;
    luks_hash_update(&ctx, ih, luks_hash_len(hk->inner.id));
    luks_hash_final(&ctx, out);

    luks_wipe(ih, sizeof(ih));
}

int luks_pbkdf2(int hash, const uint8_t* pwd, size_t pwdlen, const uint8_t* salt, size_t saltlen,
                uint32_t iterations, uint8_t* out, size_t outlen) {
    hmac_key hk;
    size_t hl = luks_hash_len(hash), done = 0;
    uint32_t block = 1;
    uint8_t u[LUKS_HASH_MAX_LEN], t[LUKS_HASH_MAX_LEN], be[4];

    if (hl == 0 || iterations == 0 || outlen == 0)
        return LUKS_ERR_ARG;

    hmac_setup(&hk, hash, pwd, pwdlen);

    while (done < outlen) {
        size_t n = outlen - done < hl ? outlen - done : hl;
        uint32_t i;
        size_t j;

        store_be32(be, block);
        hmac_run(&hk, salt, saltlen, be, 4, u);
        memcpy(t, u, hl);

        for (i = 1; i < iterations; i++) {
            hmac_run(&hk, u, hl, NULL, 0, u);

            for (j = 0; j < hl; j++) {
                t[j] ^= u[j];
            }
        }

        memcpy(out + done, t, n);
        done += n;
        block++;
    }

    luks_wipe(&hk, sizeof(hk));
    luks_wipe(u, sizeof(u));
    luks_wipe(t, sizeof(t));

    return LUKS_OK;
}
