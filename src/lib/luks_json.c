/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* A strict JSON parser (RFC 8259) for the metadata of LUKS2. We can't trust the input, so there
 * are limits on the depth, number of nodes and size of objects. Strings have to be valid UTF-8
 * without any nulls, and duplicate names in an object are refused. */

#include "luks_user.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define JSON_MAX_DEPTH      16
#define JSON_MAX_NODES      262144
#define JSON_MAX_MEMBERS    1024
#define ARENA_BLOCK         65536

typedef struct arena_block {
    struct arena_block* next;
    size_t used, size;
    // followed by the data, aligned to 16 bytes
} arena_block;

#define ARENA_HDR   ((sizeof(arena_block) + 15) & ~(size_t)15)

typedef struct {
    luks_json_doc* doc;
    const char* p;
    const char* end;
    char* err;
    size_t errlen;
} parser;

static void* arena_alloc(luks_json_doc* doc, size_t size) {
    arena_block* b = doc->blocks;

    size = (size + 15) & ~(size_t)15;

    if (!b || b->size - b->used < size) {
        size_t bs = size > ARENA_BLOCK ? size : ARENA_BLOCK;

        b = malloc(ARENA_HDR + bs);
        if (!b)
            return NULL;

        b->next = doc->blocks;
        b->used = 0;
        b->size = bs;
        doc->blocks = b;
    }

    b->used += size;

    return (uint8_t*)b + ARENA_HDR + b->used - size;
}

void luks_json_free(luks_json_doc* doc) {
    arena_block* b = doc->blocks;

    while (b) {
        arena_block* next = b->next;

        free(b);
        b = next;
    }

    doc->blocks = NULL;
    doc->num_nodes = 0;
}

static bool fail(parser* ps, const char* msg) {
    if (ps->err && ps->errlen > 0 && ps->err[0] == 0)
        snprintf(ps->err, ps->errlen, "JSON: %s", msg);

    return false;
}

static void skip_ws(parser* ps) {
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

static luks_json* new_node(parser* ps, int type) {
    luks_json* n;

    if (ps->doc->num_nodes >= JSON_MAX_NODES) {
        fail(ps, "too many values");
        return NULL;
    }

    n = arena_alloc(ps->doc, sizeof(luks_json));
    if (!n) {
        fail(ps, "out of memory");
        return NULL;
    }

    memset(n, 0, sizeof(*n));
    n->type = type;
    ps->doc->num_nodes++;

    return n;
}

static int hex4(const char* p) {
    int v = 0, i;

    for (i = 0; i < 4; i++) {
        char c = p[i];

        v <<= 4;

        if (c >= '0' && c <= '9')
            v |= c - '0';
        else if (c >= 'a' && c <= 'f')
            v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            v |= c - 'A' + 10;
        else
            return -1;
    }

    return v;
}

static size_t put_utf8(char* out, uint32_t cp) {
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    } else if (cp < 0x800) {
        out[0] = (char)(0xc0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    } else if (cp < 0x10000) {
        out[0] = (char)(0xe0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    } else {
        out[0] = (char)(0xf0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[3] = (char)(0x80 | (cp & 0x3f));
        return 4;
    }
}

// Returns the length of the UTF-8 sequence at p, or 0 if it's invalid.
static size_t utf8_seq(const uint8_t* p, const uint8_t* end) {
    uint32_t cp;
    size_t n, i;

    if (p[0] < 0x80)
        return 1;
    else if ((p[0] & 0xe0) == 0xc0) {
        n = 2;
        cp = p[0] & 0x1f;
    } else if ((p[0] & 0xf0) == 0xe0) {
        n = 3;
        cp = p[0] & 0x0f;
    } else if ((p[0] & 0xf8) == 0xf0) {
        n = 4;
        cp = p[0] & 0x07;
    } else
        return 0;

    if ((size_t)(end - p) < n)
        return 0;

    for (i = 1; i < n; i++) {
        if ((p[i] & 0xc0) != 0x80)
            return 0;

        cp = (cp << 6) | (p[i] & 0x3f);
    }

    // overlong encodings, surrogates, and values that are out of range
    if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) ||
        cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
        return 0;

    return n;
}

static bool parse_string(parser* ps, char** out) {
    const char* start;
    char* s;
    size_t maxlen, n = 0;

    ps->p++; // opening quote
    start = ps->p;

    // Find the closing quote, to know how large the buffer has to be. The decoded string is never
    // longer than this.
    while (ps->p < ps->end && *ps->p != '"') {
        if (*ps->p == '\\') {
            ps->p++;

            if (ps->p >= ps->end)
                return fail(ps, "unterminated string");
        }

        ps->p++;
    }

    if (ps->p >= ps->end)
        return fail(ps, "unterminated string");

    maxlen = (size_t)(ps->p - start);

    s = arena_alloc(ps->doc, maxlen + 1);
    if (!s)
        return fail(ps, "out of memory");

    ps->p = start;

    while (*ps->p != '"') {
        uint8_t c = (uint8_t)*ps->p;

        if (c < 0x20)
            return fail(ps, "control character in string");

        if (c == '\\') {
            ps->p++;

            switch (*ps->p) {
                case '"': s[n++] = '"'; ps->p++; break;
                case '\\': s[n++] = '\\'; ps->p++; break;
                case '/': s[n++] = '/'; ps->p++; break;
                case 'b': s[n++] = '\b'; ps->p++; break;
                case 'f': s[n++] = '\f'; ps->p++; break;
                case 'n': s[n++] = '\n'; ps->p++; break;
                case 'r': s[n++] = '\r'; ps->p++; break;
                case 't': s[n++] = '\t'; ps->p++; break;

                case 'u': {
                    int v;
                    uint32_t cp;

                    if (ps->end - ps->p < 5 || (v = hex4(ps->p + 1)) < 0)
                        return fail(ps, "bad \\u escape");

                    ps->p += 5;
                    cp = (uint32_t)v;

                    if (cp >= 0xd800 && cp <= 0xdbff) {
                        int lo;

                        if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u' || (lo = hex4(ps->p + 2)) < 0 ||
                            lo < 0xdc00 || lo > 0xdfff)
                            return fail(ps, "bad surrogate pair");

                        cp = 0x10000 + ((cp - 0xd800) << 10) + ((uint32_t)lo - 0xdc00);
                        ps->p += 6;
                    } else if (cp >= 0xdc00 && cp <= 0xdfff)
                        return fail(ps, "unpaired surrogate");

                    if (cp == 0)
                        return fail(ps, "NUL in string");

                    // a \u escape of 6 or 12 characters never decodes to more bytes than that
                    n += put_utf8(s + n, cp);
                    break;
                }

                default:
                    return fail(ps, "bad escape");
            }
        } else {
            size_t len = utf8_seq((const uint8_t*)ps->p, (const uint8_t*)ps->end);

            if (len == 0)
                return fail(ps, "invalid UTF-8");

            memcpy(s + n, ps->p, len);
            n += len;
            ps->p += len;
        }
    }

    ps->p++; // closing quote
    s[n] = 0;
    *out = s;

    return true;
}

static bool parse_number(parser* ps, luks_json* node) {
    const char* start = ps->p;
    bool neg = false, is_int = true, overflow = false;
    uint64_t v = 0;

    if (*ps->p == '-') {
        neg = true;
        ps->p++;
    }

    if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
        return fail(ps, "bad number");

    if (*ps->p == '0') {
        ps->p++;

        if (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
            return fail(ps, "leading zero");
    } else {
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            unsigned int d = (unsigned int)(*ps->p - '0');

            if (v > (UINT64_MAX - d) / 10)
                overflow = true;
            else
                v = (v * 10) + d;

            ps->p++;
        }
    }

    if (ps->p < ps->end && *ps->p == '.') {
        is_int = false;
        ps->p++;

        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
            return fail(ps, "bad number");

        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
            ps->p++;
    }

    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        is_int = false;
        ps->p++;

        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-'))
            ps->p++;

        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
            return fail(ps, "bad number");

        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
            ps->p++;
    }

    (void)start;

    if (is_int && !overflow && (neg ? v <= (uint64_t)INT64_MAX + 1 : v <= (uint64_t)INT64_MAX)) {
        node->is_int = true;
        node->num = neg ? (int64_t)(0 - v) : (int64_t)v;
    }

    return true;
}

static bool parse_value(parser* ps, luks_json** out, unsigned int depth);

static bool parse_container(parser* ps, luks_json* node, unsigned int depth) {
    bool obj = node->type == LUKS_JSON_OBJECT;
    char close = obj ? '}' : ']';
    luks_json* last = NULL;
    unsigned int count = 0;

    if (depth >= JSON_MAX_DEPTH)
        return fail(ps, "nesting too deep");

    ps->p++;
    skip_ws(ps);

    if (ps->p < ps->end && *ps->p == close) {
        ps->p++;
        return true;
    }

    while (true) {
        luks_json* child;
        char* key = NULL;

        skip_ws(ps);

        if (obj) {
            luks_json* other;

            if (ps->p >= ps->end || *ps->p != '"')
                return fail(ps, "expected member name");

            if (!parse_string(ps, &key))
                return false;

            for (other = node->child; other; other = other->next) {
                if (!strcmp(other->key, key))
                    return fail(ps, "duplicate member name");
            }

            skip_ws(ps);

            if (ps->p >= ps->end || *ps->p != ':')
                return fail(ps, "expected ':'");

            ps->p++;
        }

        if (!parse_value(ps, &child, depth + 1))
            return false;

        child->key = key;

        if (last)
            last->next = child;
        else
            node->child = child;

        last = child;

        if (++count > JSON_MAX_MEMBERS)
            return fail(ps, "too many members");

        skip_ws(ps);

        if (ps->p >= ps->end)
            return fail(ps, "unexpected end");

        if (*ps->p == ',') {
            ps->p++;
            continue;
        } else if (*ps->p == close) {
            ps->p++;
            return true;
        } else
            return fail(ps, obj ? "expected ',' or '}'" : "expected ',' or ']'");
    }
}

static bool parse_literal(parser* ps, const char* lit) {
    size_t len = strlen(lit);

    if ((size_t)(ps->end - ps->p) < len || memcmp(ps->p, lit, len))
        return fail(ps, "unexpected token");

    ps->p += len;

    return true;
}

static bool parse_value(parser* ps, luks_json** out, unsigned int depth) {
    luks_json* node;

    skip_ws(ps);

    if (ps->p >= ps->end)
        return fail(ps, "unexpected end");

    switch (*ps->p) {
        case '{':
        case '[':
            node = new_node(ps, *ps->p == '{' ? LUKS_JSON_OBJECT : LUKS_JSON_ARRAY);
            if (!node || !parse_container(ps, node, depth))
                return false;
            break;

        case '"':
            node = new_node(ps, LUKS_JSON_STRING);
            if (!node || !parse_string(ps, &node->str))
                return false;
            break;

        case 't':
            node = new_node(ps, LUKS_JSON_TRUE);
            if (!node || !parse_literal(ps, "true"))
                return false;
            break;

        case 'f':
            node = new_node(ps, LUKS_JSON_FALSE);
            if (!node || !parse_literal(ps, "false"))
                return false;
            break;

        case 'n':
            node = new_node(ps, LUKS_JSON_NULL);
            if (!node || !parse_literal(ps, "null"))
                return false;
            break;

        default:
            if (*ps->p != '-' && (*ps->p < '0' || *ps->p > '9'))
                return fail(ps, "unexpected character");

            node = new_node(ps, LUKS_JSON_NUMBER);
            if (!node || !parse_number(ps, node))
                return false;
            break;
    }

    *out = node;

    return true;
}

luks_json* luks_json_parse(luks_json_doc* doc, const char* text, size_t len, char* err, size_t errlen) {
    parser ps;
    luks_json* root;
    const char* nul = memchr(text, 0, len);

    doc->blocks = NULL;
    doc->num_nodes = 0;

    if (err && errlen > 0)
        err[0] = 0;

    ps.doc = doc;
    ps.p = text;
    ps.end = nul ? nul : text + len;
    ps.err = err;
    ps.errlen = errlen;

    if (!parse_value(&ps, &root, 0)) {
        luks_json_free(doc);
        return NULL;
    }

    skip_ws(&ps);

    if (ps.p != ps.end) {
        fail(&ps, "trailing data");
        luks_json_free(doc);
        return NULL;
    }

    return root;
}

const luks_json* luks_json_get(const luks_json* obj, const char* key) {
    const luks_json* c;

    if (!obj || obj->type != LUKS_JSON_OBJECT)
        return NULL;

    for (c = obj->child; c; c = c->next) {
        if (!strcmp(c->key, key))
            return c;
    }

    return NULL;
}

const char* luks_json_get_string(const luks_json* obj, const char* key) {
    const luks_json* v = luks_json_get(obj, key);

    return v && v->type == LUKS_JSON_STRING ? v->str : NULL;
}

bool luks_json_get_int(const luks_json* obj, const char* key, int64_t* val) {
    const luks_json* v = luks_json_get(obj, key);

    if (!v || v->type != LUKS_JSON_NUMBER || !v->is_int)
        return false;

    *val = v->num;

    return true;
}

bool luks_json_get_u64_string(const luks_json* obj, const char* key, uint64_t* val) {
    const char* s = luks_json_get_string(obj, key);
    uint64_t v = 0;

    if (!s || !*s || (s[0] == '0' && s[1] != 0))
        return false;

    for (; *s; s++) {
        unsigned int d;

        if (*s < '0' || *s > '9')
            return false;

        d = (unsigned int)(*s - '0');

        if (v > (UINT64_MAX - d) / 10)
            return false;

        v = (v * 10) + d;
    }

    *val = v;

    return true;
}
