#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
"""Make PKCS#12 archives of many encrypted parts, for
GCERT_Limits::max_pkcs12_decryptions. No tool writes such an archive, so it is
assembled here (RFC 7292), with OpenSSL's `enc` for AES and Python's own
PBKDF2 and HMAC.

  parts-9.p12       nine encrypted SafeContents, each empty
  parts-10.p12      ten
  parts-9-key.p12   nine, and leaf.plain.p8 in a shrouded key bag

The password is `secret`.

Usage: make-pkcs12-parts-fixtures.py [tests/data/certs]
"""
import hashlib
import hmac
import subprocess
import sys

PASSWORD = b"secret"
ITERATIONS = 1000


def tlv(tag, value):
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + value


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def octets(value):
    return tlv(0x04, value)


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            chunk.append(0x80 | (arc & 0x7F))
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


NULL = tlv(0x05, b"")


def encrypt(index, plain):
    """PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC: (algorithm, ciphertext)."""
    salt = bytes([index]) * 16
    iv = bytes([0x80 + index]) * 16
    key = hashlib.pbkdf2_hmac("sha256", PASSWORD, salt, ITERATIONS, 32)
    ct = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                        input=plain, capture_output=True, check=True).stdout
    kdf = seq(oid("1.2.840.113549.1.5.12"),
              seq(octets(salt), integer(ITERATIONS), seq(oid("1.2.840.113549.2.9"), NULL)))
    scheme = seq(oid("2.16.840.1.101.3.4.1.42"), octets(iv))
    return seq(oid("1.2.840.113549.1.5.13"), seq(kdf, scheme)), ct


def data(content):
    return seq(oid("1.2.840.113549.1.7.1"), tlv(0xA0, octets(content)))


def encrypted(index):
    alg, ct = encrypt(index, seq())
    info = seq(oid("1.2.840.113549.1.7.1"), alg, tlv(0x80, ct))
    return seq(oid("1.2.840.113549.1.7.6"), tlv(0xA0, seq(integer(0), info)))


def shrouded(index, pkcs8):
    alg, ct = encrypt(index, pkcs8)
    bag = seq(oid("1.2.840.113549.1.12.10.1.2"), tlv(0xA0, seq(alg, octets(ct))))
    return data(seq(bag))


def mac_key(salt):
    """RFC 7292 appendix B.2, ID 3, SHA-256, one output block."""
    password = PASSWORD.decode().encode("utf-16-be") + b"\0\0"

    def fill(value):
        n = 64 * ((len(value) + 63) // 64)
        return (value * (n // len(value) + 1))[:n]

    block = bytes([3]) * 64 + fill(salt) + fill(password)
    for _ in range(ITERATIONS):
        block = hashlib.sha256(block).digest()
    return block


def pfx(contents):
    safe = seq(*contents)
    salt = b"\x5a" * 16
    digest = hmac.new(mac_key(salt), safe, hashlib.sha256).digest()
    mac = seq(seq(seq(oid("2.16.840.1.101.3.4.2.1"), NULL), octets(digest)),
              octets(salt), integer(ITERATIONS))
    return seq(integer(3), data(safe), mac)


def main(argv):
    out = argv[0] if argv else "tests/data/certs"
    with open(out + "/leaf.plain.p8", "rb") as f:
        key = f.read()
    nine = [encrypted(i) for i in range(9)]
    for name, contents in (("parts-9.p12", nine),
                           ("parts-10.p12", nine + [encrypted(9)]),
                           ("parts-9-key.p12", nine + [shrouded(9, key)])):
        with open(out + "/" + name, "wb") as f:
            f.write(pfx(contents))


if __name__ == "__main__":
    main(sys.argv[1:])
