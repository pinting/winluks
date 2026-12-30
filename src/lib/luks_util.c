/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

#include "luks_user.h"
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#endif

const char* luks_strerror(int err) {
    switch (err) {
        case LUKS_OK: return "success";
        case LUKS_ERR_IO: return "I/O error";
        case LUKS_ERR_FORMAT: return "not a valid LUKS header";
        case LUKS_ERR_UNSUPPORTED: return "unsupported LUKS feature";
        case LUKS_ERR_NOKEY: return "no key available with this passphrase";
        case LUKS_ERR_NOMEM: return "out of memory";
        case LUKS_ERR_ARG: return "invalid argument";
        default: return "unknown error";
    }
}

void luks_wipe(void* p, size_t len) {
#ifdef _WIN32
    SecureZeroMemory(p, len);
#else
    volatile uint8_t* v = p;

    while (len--) {
        *v++ = 0;
    }
#endif
}

int luks_ct_memcmp(const void* a, const void* b, size_t len) {
    const volatile uint8_t* x = a;
    const volatile uint8_t* y = b;
    uint8_t d = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        d |= x[i] ^ y[i];
    }

    return d != 0;
}

static int b64val(char c) {
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    else if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    else if (c >= '0' && c <= '9')
        return c - '0' + 52;
    else if (c == '+')
        return 62;
    else if (c == '/')
        return 63;

    return -1;
}

// Decodes base64 (RFC 4648) as written by cryptsetup. This is strict and requires padding.
int luks_base64_decode(const char* in, uint8_t* out, size_t outmax, size_t* outlen) {
    size_t len = strlen(in), i, n = 0;

    if (len % 4 != 0)
        return LUKS_ERR_FORMAT;

    for (i = 0; i < len; i += 4) {
        int v[4], j, pad = 0;
        uint32_t w;

        for (j = 0; j < 4; j++) {
            if (in[i + j] == '=') {
                // only allow padding in the last two characters
                if (i + 4 != len || j < 2)
                    return LUKS_ERR_FORMAT;

                v[j] = 0;
                pad++;
            } else {
                if (pad > 0)
                    return LUKS_ERR_FORMAT;

                v[j] = b64val(in[i + j]);
                if (v[j] < 0)
                    return LUKS_ERR_FORMAT;
            }
        }

        w = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) | ((uint32_t)v[2] << 6) | (uint32_t)v[3];

        if (n + 3 - pad > outmax)
            return LUKS_ERR_FORMAT;

        out[n++] = (uint8_t)(w >> 16);
        if (pad < 2)
            out[n++] = (uint8_t)(w >> 8);
        if (pad < 1)
            out[n++] = (uint8_t)w;
    }

    *outlen = n;

    return LUKS_OK;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    else if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;

    return -1;
}

void luks_base64_encode(const uint8_t* in, size_t len, char* out) {
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;

    for (i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;

        if (i + 1 < len)
            v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len)
            v |= in[i + 2];

        *out++ = chars[v >> 18];
        *out++ = chars[(v >> 12) & 63];
        *out++ = i + 1 < len ? chars[(v >> 6) & 63] : '=';
        *out++ = i + 2 < len ? chars[v & 63] : '=';
    }

    *out = 0;
}

bool luks_parse_uuid(const char* s, uint8_t* uuid) {
    unsigned int i, j = 0;

    for (i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return false;
        } else {
            int hi = hexval(s[i]), lo;

            if (hi < 0)
                return false;

            lo = hexval(s[i + 1]);
            if (lo < 0 || i + 1 == 8 || i + 1 == 13 || i + 1 == 18 || i + 1 == 23)
                return false;

            uuid[j++] = (uint8_t)((hi << 4) | lo);
            i++;
        }
    }

    return j == 16;
}

void luks_format_uuid(const uint8_t* uuid, char* out) {
    static const char hex[] = "0123456789abcdef";
    unsigned int i, j = 0;

    for (i = 0; i < 16; i++) {
        out[j++] = hex[uuid[i] >> 4];
        out[j++] = hex[uuid[i] & 0xf];

        if (i == 3 || i == 5 || i == 7 || i == 9)
            out[j++] = '-';
    }

    out[j] = 0;
}

void* luks_secure_alloc(size_t len) {
    void* p;

    if (len == 0)
        len = 1;

#ifdef _WIN32
    p = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p)
        return NULL;

    VirtualLock(p, len); // this can fail for large buffers if the working set is small, which we ignore
#else
    p = calloc(1, len);
    if (!p)
        return NULL;

    mlock(p, len);
#endif

    return p;
}

void luks_secure_free(void* p, size_t len) {
    if (!p)
        return;

    if (len == 0)
        len = 1;

    luks_wipe(p, len);

#ifdef _WIN32
    VirtualUnlock(p, len);
    VirtualFree(p, 0, MEM_RELEASE);
#else
    munlock(p, len);
    free(p);
#endif
}
