/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Declarations shared by the modules of winluks.exe. */

#pragma once

#include <stdio.h>
#include "winapi.h"
#include "luks_user.h"

#define EXIT_OK             0
#define EXIT_USAGE          1
#define EXIT_BADPASS        2
#define EXIT_UNSUPPORTED    3
#define EXIT_BUSY           4
#define EXIT_ERROR          5

#define MAX_PASSPHRASE      512
#define MAX_KEYFILE         (8 * 1024 * 1024)

/* main.c */
void cli_usage(void);

/* util.c */
void cli_print_error(const char* what, DWORD err);
void cli_hibernation_message(void);
void cli_removable_message(void);
int cli_exit_code_for(DWORD err);
void cli_format_uuid(const uint8_t* u, char* out);
const char* cli_mode_name(uint32_t mode);
void cli_format_size(uint64_t v, char* out, size_t len);
bool cli_parse_u64(const WCHAR* s, uint64_t* v);
void cli_json_str(const char* s);
// Prints text from a header. Control characters become question marks, as they could change what the
// console shows.
void cli_print_text(FILE* f, const char* s);
void cli_json_wstr(const WCHAR* ws);
bool cli_parse_json_only_flag(int argc, WCHAR** argv, bool* json);
int cli_need_control(HANDLE* ctl);
winluks_list_reply* cli_get_volumes(HANDLE ctl);
int cli_load_header(const WCHAR* devarg, const WCHAR* header_file, WCHAR* nt_path,
                    wl_reader* dev, wl_reader* hdr_rd, luks_header* hdr);

/* input.c */
int cli_read_passphrase(const char* prompt, uint8_t* out, size_t* outlen);
int cli_read_keyfile(const WCHAR* path, uint64_t offset, uint64_t size, uint8_t* out, size_t* outlen);

/* cmd_open.c */
typedef struct {
    const WCHAR* name;          // for messages
    const WCHAR* nt_path;
    WCHAR letter;               // or 0 for any
    const uint8_t* key;
    uint32_t key_len;
    // Puts a filesystem on the volume before anybody else gets to know about it. Returns an exit code.
    int (*fill)(WCHAR letter, void* ctx);
    void* ctx;
} cli_new_container;

// Opens a container that has just been created.
int cli_open_new(const cli_new_container* n);

/* Commands */
int cmd_version(int argc, WCHAR** argv);
int cmd_log(void);
int cmd_list(int argc, WCHAR** argv);
int cmd_status(int argc, WCHAR** argv);
int cmd_dump(int argc, WCHAR** argv);
int cmd_open(int argc, WCHAR** argv);
int cmd_format(int argc, WCHAR** argv);
int cmd_close(int argc, WCHAR** argv);
