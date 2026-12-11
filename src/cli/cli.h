/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Internal declarations shared across winluks.exe CLI modules. */

#pragma once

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
void cli_json_wstr(const WCHAR* ws);
bool cli_parse_json_only_flag(int argc, WCHAR** argv, bool* json);
int cli_need_control(HANDLE* ctl);
winluks_list_reply* cli_get_volumes(HANDLE ctl);
int cli_load_header(const WCHAR* devarg, const WCHAR* header_file, WCHAR* nt_path,
                    wl_reader* dev, wl_reader* hdr_rd, luks_header* hdr);

/* input.c */
int cli_read_passphrase(const char* prompt, uint8_t* out, size_t* outlen);
int cli_read_keyfile(const WCHAR* path, uint64_t offset, uint64_t size, uint8_t* out, size_t* outlen);

/* Commands */
int cmd_version(int argc, WCHAR** argv);
int cmd_log(void);
int cmd_list(int argc, WCHAR** argv);
int cmd_status(int argc, WCHAR** argv);
int cmd_dump(int argc, WCHAR** argv);
int cmd_open(int argc, WCHAR** argv);
int cmd_close(int argc, WCHAR** argv);
int cmd_install(int argc, WCHAR** argv);
int cmd_uninstall(void);
