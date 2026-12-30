# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi

cmake_minimum_required(VERSION 3.16)

project(winluks C RC)

if(NOT MINGW)
    message(FATAL_ERROR "WinLUKS is built with MinGW-w64 (see the Makefile)")
endif()

set(CMAKE_C_STANDARD 11)

set(COMMON_INC ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/common)

# --------------------------------------
# winluks.sys

add_library(winluks SHARED
    driver/main.c
    driver/volume.c
    driver/power.c
    driver/io.c
    common/luks_crypto.c
    common/luks_selftest.c
    common/luks_foreign.c
    common/sha256.c)

set_target_properties(winluks PROPERTIES PREFIX "" SUFFIX ".sys")
target_include_directories(winluks PRIVATE ${COMMON_INC} /usr/x86_64-w64-mingw32/include/ddk)
target_compile_definitions(winluks PRIVATE _KERNEL_MODE NTDDI_VERSION=0x0A000000 _WIN32_WINNT=0x0A00)
target_compile_options(winluks PRIVATE -Wall -Wextra -Werror-implicit-function-declaration -Werror=incompatible-pointer-types
    -Wno-unused-parameter -Wno-missing-field-initializers -Wno-expansion-to-defined
    -fno-builtin -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -mno-red-zone
    -fno-strict-aliasing -U__NO_INLINE__)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_definitions(winluks PRIVATE _DEBUG)
endif()
target_link_libraries(winluks ntoskrnl hal gcc)
target_link_options(winluks PRIVATE -nostdlib -Wl,--subsystem,native -Wl,--entry,DriverEntry
    -Wl,--file-alignment,0x1000 -Wl,--section-alignment,0x1000 -Wl,--exclude-all-symbols
    -Wl,--dynamicbase -Wl,--nxcompat -Wl,--image-base,0x140000000)

# --------------------------------------
# libluks (user mode)

set(ARGON2_SRC lib/argon2/argon2.c lib/argon2/core.c lib/argon2/encoding.c lib/argon2/thread.c
    lib/argon2/blake2/blake2b.c lib/argon2/opt.c)

add_library(luks STATIC
    lib/luks_af.c
    lib/luks_create.c
    lib/luks_hash.c
    lib/luks_header.c
    lib/luks_json.c
    lib/luks_util.c
    common/luks_crypto.c
    common/luks_foreign.c
    common/sha256.c
    ${ARGON2_SRC})
target_include_directories(luks PUBLIC ${COMMON_INC} ${CMAKE_SOURCE_DIR}/lib ${CMAKE_SOURCE_DIR}/lib/argon2)
target_compile_options(luks PRIVATE -Wall -Wno-unused-parameter)

# --------------------------------------
# winluks.exe

if(EXISTS ${CMAKE_SOURCE_DIR}/cli/main.c)
    add_executable(winluks-cli
        cli/main.c
        cli/util.c
        cli/input.c
        cli/cmd_info.c
        cli/cmd_open.c
        cli/cmd_close.c
        cli/cmd_format.c
        cli/target.c
        cli/cmd_service.c
        cli/winapi_driver.c
        cli/winapi_reader.c
        cli/winapi_device.c
        cli/winapi_mount.c
        cli/winluks.rc)
    set_target_properties(winluks-cli PROPERTIES OUTPUT_NAME winluks)
    target_include_directories(winluks-cli PRIVATE ${COMMON_INC} ${CMAKE_SOURCE_DIR}/cli)
    target_compile_definitions(winluks-cli PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_compile_options(winluks-cli PRIVATE -Wall -Wextra -Wno-unused-parameter -municode)
    target_link_options(winluks-cli PRIVATE -municode -static -static-libgcc)
    target_link_libraries(winluks-cli luks setupapi advapi32 user32 shell32 powrprof bcrypt)
endif()

# --------------------------------------
# winlukstray.exe

if(EXISTS ${CMAKE_SOURCE_DIR}/gui/main.c)
    add_executable(winluks-tray WIN32
        gui/main.c
        gui/runner.c
        gui/json.c
        gui/dialog.c
        gui/actions.c
        gui/winlukstray.rc)
    set_target_properties(winluks-tray PROPERTIES OUTPUT_NAME winlukstray)
    target_include_directories(winluks-tray PRIVATE ${CMAKE_SOURCE_DIR}/gui)
    target_compile_definitions(winluks-tray PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_compile_options(winluks-tray PRIVATE -Wall -Wextra -Wno-unused-parameter -municode)
    target_link_options(winluks-tray PRIVATE -mwindows -municode -static -static-libgcc)
    target_link_libraries(winluks-tray user32 gdi32 shell32)
endif()
