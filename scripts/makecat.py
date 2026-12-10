#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# Generates a signed Microsoft Security Catalog (.cat, version 2, SHA-256)
# for a Windows PnP driver package (.inf + .sys) using Python stdlib and
# OpenSSL, producing exact PKCS#7 v1 SignedData wrapping a CertificateTrustList
# accepted by Windows 10/11 WinVerifyTrust / CryptCAT / PnP DriverStore.
#
# Usage: makecat.py <out.cat> <cert.pem> <key.pem> <file1> [file2 ...]

import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time


# ---- Minimal ASN.1 DER encoder / parser ----

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


def der_seq(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der_tlv(0x31, b"".join(sorted(items)))


def der_int(n: int) -> bytes:
    if n == 0:
        b = b"\x00"
    else:
        b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return der_tlv(0x02, b)


def der_octets(b: bytes) -> bytes:
    return der_tlv(0x04, b)


def der_null() -> bytes:
    return b"\x05\x00"


def der_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
        else:
            enc = []
            while p:
                enc.append(p & 0x7F)
                p >>= 7
            enc.reverse()
            for i in range(len(enc) - 1):
                out.append(enc[i] | 0x80)
            out.append(enc[-1])
    return der_tlv(0x06, bytes(out))


def der_bmpstr(s: str) -> bytes:
    return der_tlv(0x1E, s.encode("utf-16-be"))


def der_utf16le_octets(s: str) -> bytes:
    return der_octets((s + "\x00").encode("utf-16-le"))


def der_utctime(t: float) -> bytes:
    s = time.strftime("%y%m%d%H%M%SZ", time.gmtime(t))
    return der_tlv(0x17, s.encode("ascii"))


def der_context(num: int, val: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | num
    return der_tlv(tag, val)


def der_read_tlv(data: bytes, off: int) -> tuple[int, int, int, int]:
    """Returns (tag, content_start, content_len, next_off)."""
    tag = data[off]
    lb = data[off + 1]
    if lb < 0x80:
        return tag, off + 2, lb, off + 2 + lb
    n = lb & 0x7F
    length = int.from_bytes(data[off + 2:off + 2 + n], "big")
    start = off + 2 + n
    return tag, start, length, start + length


def cert_issuer_and_serial(cert_der: bytes) -> tuple[bytes, bytes]:
    """Extract raw DER (issuer, serialNumber) from an X.509 certificate."""
    _, s0, _, _ = der_read_tlv(cert_der, 0)          # Certificate SEQUENCE
    _, off, _, _ = der_read_tlv(cert_der, s0)        # TBSCertificate SEQUENCE
    tag, _, _, nxt = der_read_tlv(cert_der, off)
    if tag == 0xA0:                                   # optional [0] version
        off = nxt
    # serialNumber
    _, _, _, nxt = der_read_tlv(cert_der, off)
    serial_tlv = cert_der[off:nxt]
    off = nxt
    # signature AlgorithmIdentifier
    _, _, _, off = der_read_tlv(cert_der, off)
    # issuer Name
    _, _, _, nxt = der_read_tlv(cert_der, off)
    issuer_tlv = cert_der[off:nxt]
    return issuer_tlv, serial_tlv


# ---- PE Authenticode SHA-256 digest ----

def pe_authenticode_digest(data: bytes, algo: str) -> bytes:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a PE file")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")

    coff_off = pe_off + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x20B:  # PE32+
        checksum_off = opt_off + 64
        dd_off = opt_off + 112
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
    elif magic == 0x10B:  # PE32
        checksum_off = opt_off + 64
        dd_off = opt_off + 96
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
    else:
        raise ValueError(f"Unknown PE optional header magic 0x{magic:x}")

    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    cert_dd_off = dd_off + 4 * 8
    cert_rva, cert_size = (0, 0)
    if num_rva > 4:
        cert_rva, cert_size = struct.unpack_from("<II", data, cert_dd_off)

    h = hashlib.new(algo)
    h.update(data[0:checksum_off])
    h.update(data[checksum_off + 4:cert_dd_off])
    h.update(data[cert_dd_off + 8:size_of_headers])

    sec_off = opt_off + opt_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
        if raw_size > 0:
            sections.append((raw_ptr, raw_size))
    sections.sort()

    sum_of_bytes = size_of_headers
    for raw_ptr, raw_size in sections:
        h.update(data[raw_ptr:raw_ptr + raw_size])
        sum_of_bytes += raw_size

    end_of_file = len(data) - cert_size if (cert_size > 0 and cert_rva == len(data) - cert_size) else len(data)
    if end_of_file > sum_of_bytes:
        h.update(data[sum_of_bytes:end_of_file])

    return h.digest()


# ---- Microsoft Security Catalog (CTL v2) ----

OID_PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA1 = "1.3.14.3.2.26"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"

OID_CTL = "1.3.6.1.4.1.311.10.1"
OID_CATALOG_LIST = "1.3.6.1.4.1.311.12.1.1"
OID_CATALOG_LIST_MEMBER = "1.3.6.1.4.1.311.12.1.2"
OID_CATALOG_LIST_MEMBER2 = "1.3.6.1.4.1.311.12.1.3"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_STATEMENT_TYPE = "1.3.6.1.4.1.311.2.1.11"
OID_SPC_SP_OPUS_INFO = "1.3.6.1.4.1.311.2.1.12"
OID_SPC_INDIVIDUAL_CODE_SIGNING = "1.3.6.1.4.1.311.2.1.21"
OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"
OID_SPC_LINK = "1.3.6.1.4.1.311.2.1.25"
OID_CAT_NAMEVALUE = "1.3.6.1.4.1.311.12.2.1"
OID_CAT_MEMBERINFO = "1.3.6.1.4.1.311.12.2.2"
OID_CAT_MEMBERINFO2 = "1.3.6.1.4.1.311.12.2.3"

GUID_CAT_PE_STR = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}"
GUID_CAT_FLAT_STR = "{DE351A42-8E59-11D0-8C47-00C04FC295EE}"


def cat_namevalue_attr(name: str, flags: int, value: str) -> bytes:
    val_seq = der_seq(
        der_bmpstr(name),
        der_int(flags),
        der_utf16le_octets(value),
    )
    return der_seq(der_oid(OID_CAT_NAMEVALUE), der_set(val_seq))


def cat_memberinfo_attr(guid_str: str) -> bytes:
    val_seq = der_seq(
        der_bmpstr(guid_str),
        der_int(0x200),
    )
    return der_seq(der_oid(OID_CAT_MEMBERINFO), der_set(val_seq))


def cat_memberinfo2_attr(is_pe: bool) -> bytes:
    # Matches Windows New-FileCatalog v2 / CryptCAT: [0] for PE images, [2] for flat files.
    return der_seq(der_oid(OID_CAT_MEMBERINFO2), der_set(der_tlv(0x80 if is_pe else 0x82, b"")))


def spc_indirect_data_attr(is_pe: bool, digest: bytes) -> bytes:
    if is_pe:
        spc_link = der_context(2, der_tlv(0x80, b""), constructed=True)
        pe_data = der_seq(
            der_tlv(0x03, b"\x05\xa0"),
            der_context(0, spc_link, constructed=True),
        )
        data_attr = der_seq(der_oid(OID_SPC_PE_IMAGE_DATA), pe_data)
    else:
        # SpcLink for flat files (matches Windows New-FileCatalog v2 / inf2cat)
        data_attr = der_seq(
            der_oid(OID_SPC_LINK),
            der_context(2, der_tlv(0x80, b""), constructed=True),
        )

    digest_info = der_seq(
        der_seq(der_oid(OID_SHA256), der_null()),
        der_octets(digest),
    )
    indirect = der_seq(data_attr, digest_info)
    return der_seq(der_oid(OID_SPC_INDIRECT_DATA), der_set(indirect))


def build_ctl_body(files: list[str]) -> bytes:
    subjects = []
    list_id_hash = hashlib.sha256()

    for path in files:
        with open(path, "rb") as f:
            raw = f.read()
        base = os.path.basename(path)
        ext = os.path.splitext(base)[1].lower()
        is_pe = ext in (".sys", ".exe", ".dll")
        digest1 = pe_authenticode_digest(raw, "sha1") if is_pe else hashlib.sha1(raw).digest()
        digest256 = pe_authenticode_digest(raw, "sha256") if is_pe else hashlib.sha256(raw).digest()
        list_id_hash.update(digest256)

        # Match Windows New-FileCatalog v2: emit both SHA-1 and SHA-256 entries per file
        attrs1 = der_set(
            cat_memberinfo2_attr(is_pe),
            cat_namevalue_attr("FilePath", 0x10010001, base),
        )
        subjects.append((digest1, der_seq(der_octets(digest1), attrs1)))

        attrs256 = der_set(
            spc_indirect_data_attr(is_pe, digest256),
            cat_memberinfo2_attr(is_pe),
            cat_namevalue_attr("FilePath", 0x10010001, base),
        )
        subjects.append((digest256, der_seq(der_octets(digest256), attrs256)))

    # CryptCAT performs binary search over trustedSubjects sorted by SubjectIdentifier bytes.
    subjects.sort(key=lambda item: item[0])
    subject_tlvs = [tlv for _, tlv in subjects]

    ctl_exts = der_context(0, der_seq(
        der_seq(
            der_oid(OID_CAT_NAMEVALUE),
            der_octets(der_seq(
                der_bmpstr("OS"),
                der_int(0x10010001),
                der_utf16le_octets("10_X64"),
            )),
        ),
        der_seq(
            der_oid(OID_CAT_NAMEVALUE),
            der_octets(der_seq(
                der_bmpstr("HWID1"),
                der_int(0x10010001),
                der_utf16le_octets("root\\winluks"),
            )),
        ),
    ), constructed=True)

    return b"".join([
        der_seq(der_oid(OID_CATALOG_LIST)),
        der_octets(list_id_hash.digest()[:16]),
        der_utctime(time.time()),
        der_seq(der_oid(OID_CATALOG_LIST_MEMBER2), der_null()),
        der_seq(*subject_tlvs),
        ctl_exts,
    ])


def rsa_sign_sha256(data: bytes, key_pem: str) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(data)
        in_path = tf.name
    try:
        return subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key_pem, in_path]
        )
    finally:
        os.unlink(in_path)


def main() -> int:
    if len(sys.argv) < 5:
        print("usage: makecat.py <out.cat> <cert.pem> <key.pem> <file1> [file2 ...]", file=sys.stderr)
        return 1

    out_cat, cert_pem, key_pem = sys.argv[1], sys.argv[2], sys.argv[3]
    files = sys.argv[4:]

    cert_der = subprocess.check_output(["openssl", "x509", "-in", cert_pem, "-outform", "DER"])
    issuer_tlv, serial_tlv = cert_issuer_and_serial(cert_der)

    ctl_body = build_ctl_body(files)
    ctl_seq = der_tlv(0x30, ctl_body)

    # PKCS#7 Authenticode rule: messageDigest hashes the inner value octets of the CTL SEQUENCE
    ctl_digest = hashlib.sha256(ctl_body).digest()

    auth_attrs_items = [
        der_seq(der_oid(OID_CONTENT_TYPE), der_set(der_oid(OID_CTL))),
        der_seq(der_oid(OID_SIGNING_TIME), der_set(der_utctime(time.time()))),
        der_seq(der_oid(OID_SPC_STATEMENT_TYPE), der_set(der_seq(der_oid(OID_SPC_INDIVIDUAL_CODE_SIGNING)))),
        der_seq(der_oid(OID_SPC_SP_OPUS_INFO), der_set(der_seq())),
        der_seq(der_oid(OID_MESSAGE_DIGEST), der_set(der_octets(ctl_digest))),
    ]
    # Sign the DER SET OF authenticatedAttributes (tag 0x31), embed as [0] IMPLICIT (tag 0xA0)
    auth_attrs_set = der_set(*auth_attrs_items)
    signature = rsa_sign_sha256(auth_attrs_set, key_pem)
    auth_attrs_implicit = der_context(0, auth_attrs_set[der_read_tlv(auth_attrs_set, 0)[1]:], constructed=True)

    sha256_alg = der_seq(der_oid(OID_SHA256), der_null())
    rsa_alg = der_seq(der_oid(OID_RSA_ENCRYPTION), der_null())

    signer_info = der_seq(
        der_int(1),
        der_seq(issuer_tlv, serial_tlv),
        sha256_alg,
        auth_attrs_implicit,
        rsa_alg,
        der_octets(signature),
    )

    content_info = der_seq(
        der_oid(OID_CTL),
        der_context(0, ctl_seq, constructed=True),
    )

    signed_data = der_seq(
        der_int(1),
        der_set(sha256_alg),
        content_info,
        der_context(0, cert_der, constructed=True),
        der_set(signer_info),
    )

    pkcs7 = der_seq(
        der_oid(OID_PKCS7_SIGNED_DATA),
        der_context(0, signed_data, constructed=True),
    )

    with open(out_cat, "wb") as f:
        f.write(pkcs7)

    return 0


if __name__ == "__main__":
    sys.exit(main())
