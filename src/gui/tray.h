/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdbool.h>
#include <stddef.h>

#define TRAY_MAX_DRIVES     64
#define TRAY_MAX_PASS_CHARS 512

typedef struct {
    WCHAR device[64];
    WCHAR size[32];
    WCHAR type[16];
    WCHAR uuid[48];
    WCHAR label[128];
    bool is_open;
    WCHAR letter;
    unsigned vol_num;
} tray_drive;

/* runner.c: finding and running winluks.exe */
void tray_find_winluks_exe(WCHAR* out, size_t out_cap);
bool tray_run_winluks(const WCHAR* exe, const WCHAR* args, const char* stdin_data, size_t stdin_len,
                      char* out, size_t out_cap, char* err_out, size_t err_cap, DWORD* exit_code);
void tray_utf8_to_wide(const char* src, WCHAR* dst, int dst_cap);

/* json.c: parsing the output of winluks --json */
int tray_parse_list_json(const char* json, tray_drive* out, int max_drives);
void tray_parse_open_json(const char* json, WCHAR* letter_out, WCHAR* fs_out, int fs_cap);

/* dialog.c: the passphrase dialog */
bool tray_prompt_password(HINSTANCE inst, const WCHAR* prompt_text, WCHAR* out, size_t out_cap);

/* actions.c: unlocking and locking volumes, and balloon notifications */
void tray_show_balloon(const NOTIFYICONDATAW* base_nid, const WCHAR* title, const WCHAR* msg, DWORD flags);
void tray_do_unlock(HINSTANCE inst, const WCHAR* exe, const NOTIFYICONDATAW* nid, const tray_drive* d);
void tray_do_lock(const WCHAR* exe, const NOTIFYICONDATAW* nid, const tray_drive* d);
