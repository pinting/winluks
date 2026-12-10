# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# make [BUILD_TYPE=Debug]  cross-compile winluks.sys, winluks.exe and winlukstray.exe
#                          with MinGW-w64, test-sign them and build winluks.cat into dist/
# make clean               remove build/ and dist/

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.ONESHELL:
.SILENT:

BUILD_TYPE ?= Release
BUILD := build/$(BUILD_TYPE)
CERT := build/test-signing

.PHONY: all clean

all:
	cmake -G Ninja -S src -B $(BUILD) -DCMAKE_BUILD_TYPE=$(BUILD_TYPE) -DCMAKE_SYSTEM_NAME=Windows \
		-DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc -DCMAKE_RC_COMPILER=x86_64-w64-mingw32-windres >/dev/null
	cmake --build $(BUILD)
	# Windows loads a test-signed PnP driver package with test signing on (bcdedit /set testsigning on)
	[ -f $(CERT).key ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout $(CERT).key -out $(CERT).crt \
		-days 3650 -subj "/CN=WinLUKS Test Signing" -addext basicConstraints=critical,CA:FALSE \
		-addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning >/dev/null 2>&1
	mkdir -p dist
	for f in winluks.sys winluks.exe winlukstray.exe; do
		rm -f dist/$$f
		osslsigncode sign -certs $(CERT).crt -key $(CERT).key -n WinLUKS -h sha256 -ph \
			-in $(BUILD)/$$f -out dist/$$f >/dev/null
	done
	cp src/inf/winluks.inf dist/winluks.inf
	openssl x509 -in $(CERT).crt -outform DER -out dist/winluks.cer
	python3 scripts/makecat.py dist/winluks.cat $(CERT).crt $(CERT).key dist/winluks.inf dist/winluks.sys
	cp scripts/install.bat scripts/uninstall.bat dist/
	cd dist && sha256sum winluks.sys winluks.inf winluks.cat winluks.cer winluks.exe winlukstray.exe install.bat uninstall.bat

clean:
	rm -rf build dist
