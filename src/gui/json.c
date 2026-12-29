/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* A simple strict JSON parser for the output of winluks.exe --json. */

#include "tray.h"
#include <stdlib.h>
#include <string.h>

static void skip_ws(const char** p) {
    while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')
        (*p)++;
}

static bool parse_string(const char** p, char* out, size_t cap) {
    skip_ws(p);
    if (**p != '"')
        return false;
    (*p)++;
    size_t n = 0;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)*(*p)++;
        if (c == '\\') {
            char esc = **p;
            if (!esc) return false;
            (*p)++;
            switch (esc) {
                case '"':  c = '"';  break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                case 'u': {
                    unsigned v = 0;
                    for (int i = 0; i < 4; i++) {
                        char h = **p;
                        if (h >= '0' && h <= '9') v = (v << 4) | (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') v = (v << 4) | (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') v = (v << 4) | (unsigned)(h - 'A' + 10);
                        else return false;
                        (*p)++;
                    }
                    c = (v < 0x80) ? (unsigned char)v : '?';
                    break;
                }
                default: return false;
            }
        }
        if (out && n + 1 < cap)
            out[n++] = (char)c;
    }
    if (**p != '"')
        return false;
    (*p)++;
    if (out && cap)
        out[n] = 0;
    return true;
}

static void skip_value(const char** p) {
    skip_ws(p);
    if (**p == '"') {
        parse_string(p, NULL, 0);
    } else if (**p == '{' || **p == '[') {
        char open = **p, close = (open == '{') ? '}' : ']';
        int depth = 0;
        while (**p) {
            if (**p == '"') {
                if (!parse_string(p, NULL, 0))
                    return;
                continue;
            }
            if (**p == open) depth++;
            else if (**p == close && --depth == 0) { (*p)++; return; }
            (*p)++;
        }
    } else {
        while (**p && **p != ',' && **p != '}' && **p != ']' &&
               **p != ' ' && **p != '\t' && **p != '\r' && **p != '\n')
            (*p)++;
    }
}

static bool parse_bool(const char** p, bool* out) {
    skip_ws(p);
    if (strncmp(*p, "true", 4) == 0) { *p += 4; *out = true; return true; }
    if (strncmp(*p, "false", 5) == 0) { *p += 5; *out = false; return true; }
    return false;
}

static bool parse_uint(const char** p, unsigned* out) {
    skip_ws(p);
    char* end = NULL;
    unsigned long v = strtoul(*p, &end, 10);
    if (end == *p)
        return false;
    *p = end;
    *out = (unsigned)v;
    return true;
}

int tray_parse_list_json(const char* json, tray_drive* out, int max_drives) {
    const char* p = json;
    int count = 0;

    skip_ws(&p);
    if (*p != '[')
        return 0;
    p++;

    while (*p && count < max_drives) {
        skip_ws(&p);
        if (*p == ']') break;
        if (*p == ',') { p++; continue; }
        if (*p != '{') break;
        p++;

        tray_drive d;
        ZeroMemory(&d, sizeof(d));
        bool is_luks = false;

        while (*p) {
            skip_ws(&p);
            if (*p == '}') { p++; break; }
            if (*p == ',') { p++; continue; }

            char key[32], val[256];
            if (!parse_string(&p, key, sizeof(key))) break;
            skip_ws(&p);
            if (*p != ':') break;
            p++;
            skip_ws(&p);

            if (strcmp(key, "device") == 0 && parse_string(&p, val, sizeof(val))) {
                tray_utf8_to_wide(val, d.device, ARRAYSIZE(d.device));
            } else if (strcmp(key, "size") == 0 && parse_string(&p, val, sizeof(val))) {
                tray_utf8_to_wide(val, d.size, ARRAYSIZE(d.size));
            } else if (strcmp(key, "type") == 0 && parse_string(&p, val, sizeof(val))) {
                tray_utf8_to_wide(val, d.type, ARRAYSIZE(d.type));
                if (strncmp(val, "LUKS", 4) == 0)
                    is_luks = true;
            } else if (strcmp(key, "uuid") == 0 && parse_string(&p, val, sizeof(val))) {
                tray_utf8_to_wide(val, d.uuid, ARRAYSIZE(d.uuid));
            } else if (strcmp(key, "label") == 0 && parse_string(&p, val, sizeof(val))) {
                tray_utf8_to_wide(val, d.label, ARRAYSIZE(d.label));
            } else if (strcmp(key, "letter") == 0) {
                if (strncmp(p, "null", 4) == 0) {
                    p += 4;
                } else if (parse_string(&p, val, sizeof(val)) && val[0] >= 'A' && val[0] <= 'Z') {
                    d.letter = (WCHAR)val[0];
                }
            } else if (strcmp(key, "open") == 0) {
                parse_bool(&p, &d.is_open);
            } else if (strcmp(key, "volume") == 0) {
                parse_uint(&p, &d.vol_num);
            } else {
                skip_value(&p);
            }
        }

        if (is_luks && d.device[0])
            out[count++] = d;
    }

    return count;
}

void tray_parse_open_json(const char* json, WCHAR* letter_out, WCHAR* fs_out, int fs_cap) {
    *letter_out = 0;
    if (fs_out && fs_cap) fs_out[0] = 0;

    const char* p = json;
    skip_ws(&p);
    if (*p != '{') return;
    p++;

    while (*p) {
        skip_ws(&p);
        if (*p == '}') break;
        if (*p == ',') { p++; continue; }

        char key[32], val[128];
        if (!parse_string(&p, key, sizeof(key))) break;
        skip_ws(&p);
        if (*p != ':') break;
        p++;
        skip_ws(&p);

        if (strcmp(key, "letter") == 0 && *p == '"' && parse_string(&p, val, sizeof(val))) {
            if (val[0] >= 'A' && val[0] <= 'Z')
                *letter_out = (WCHAR)val[0];
        } else if (strcmp(key, "fs") == 0 && *p == '"' && parse_string(&p, val, sizeof(val))) {
            tray_utf8_to_wide(val, fs_out, fs_cap);
        } else {
            skip_value(&p);
        }
    }
}
