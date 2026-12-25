#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Ghoti.io Certificate is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Turn an SLH-DSA file OpenSSL wrote into the HashSLH-DSA one it cannot write.

OpenSSL 3.5 signs pure SLH-DSA in certificates and has no HashSLH-DSA object
identifiers. It does sign a message exactly as given (message-encoding:0), and
HashSLH-DSA is pure SLH-DSA's internal signing over

    M' = 01 || 00 || DER(OID of the pre-hash) || PH(message)

(FIPS 205 algorithm 23, with the empty context). So the signature here is
OpenSSL's own, over an M' built from the standard by this file, which is not
the library under test. Every identifier and signature of one set is the same
length in both forms, so no DER length changes.

Used by tools/make-slhdsa-fixtures.sh and tools/oracle/openssl_kat.py, and the
reverse direction (is this library's HashSLH-DSA signature one OpenSSL
accepts?) by the latter.
"""

import hashlib
import subprocess
import sys

SETS = ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s",
        "sha2-256f", "shake-128s", "shake-128f", "shake-192s", "shake-192f",
        "shake-256s", "shake-256f"]

# The pre-hash of each set (RFC 9909 section 3): the last byte of its OID under
# 2.16.840.1.101.3.4.2, and the function.
SHA256 = (0x01, lambda m: hashlib.sha256(m).digest())
SHA512 = (0x03, lambda m: hashlib.sha512(m).digest())
SHAKE128 = (0x0b, lambda m: hashlib.shake_128(m).digest(32))
SHAKE256 = (0x0c, lambda m: hashlib.shake_256(m).digest(64))


def prehash_of(name):
    family, bits = name.split("-")
    small = bits.startswith("128")
    if family == "sha2":
        return SHA256 if small else SHA512
    return SHAKE128 if small else SHAKE256


def oid(last):
    """The DER of 2.16.840.1.101.3.4.3.last, a signature algorithm."""
    return bytes.fromhex("06096086480165030403") + bytes([last])


def pure_oid(name):
    return oid(20 + SETS.index(name))


def hash_oid(name):
    return oid(35 + SETS.index(name))


def rename(der, name):
    """Every identifier of the pure set in @p der made the HashSLH-DSA one."""
    return der.replace(pure_oid(name), hash_oid(name))


def message_of(name, message):
    last, function = prehash_of(name)
    oid_der = bytes.fromhex("060960864801650304" "02") + bytes([last])
    return b"\x01\x00" + oid_der + function(message)


def tlv(data, at):
    """(tag, start of contents, end) of the value at @p at."""
    length = data[at + 1]
    head = 2
    if length & 0x80:
        count = length & 0x7f
        length = int.from_bytes(data[at + 2:at + 2 + count], "big")
        head += count
    return data[at], at + head, at + head + length


def children(data, at):
    _, start, end = tlv(data, at)
    out = []
    while start < end:
        _, _, stop = tlv(data, start)
        out.append((start, stop))
        start = stop
    return out


def signed_parts(der):
    """The to-be-signed bytes and the signature's offset and end, of a
    Certificate, a CertificateList or an OCSPResponse."""
    top = children(der, 0)
    if len(top) == 2 and der[top[0][0]] == 0x0a:  # OCSPResponse
        response_bytes = children(der, top[1][0])[0]
        octets = children(der, response_bytes[0])[1]
        _, start, _ = tlv(der, octets[0])
        basic = children(der, start)
        tbs, sig = basic[0], basic[2]
    else:
        tbs, sig = top[0], top[2]
    _, start, end = tlv(der, sig[0])
    return der[tbs[0]:tbs[1]], start + 1, end  # past the unused-bits octet


def openssl(args, stdin=None):
    return subprocess.run(["openssl"] + args, input=stdin, capture_output=True,
                          check=True).stdout


def resign(der, name, key, work):
    """@p der under the HashSLH-DSA identifier, signed by OpenSSL with @p key."""
    der = rename(der, name)
    tbs, start, end = signed_parts(der)
    path = work + "/mprime"
    with open(path, "wb") as f:
        f.write(message_of(name, tbs))
    signature = openssl(["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in",
                         path, "-pkeyopt", "message-encoding:0"])
    if len(signature) != end - start:
        raise SystemExit("signature length changed")
    return der[:start] + signature + der[end:]


def run_here(args):
    return subprocess.run(["openssl"] + args, capture_output=True)


def verify(der, name, public_pem, work, run=run_here):
    """Does OpenSSL accept the HashSLH-DSA signature in @p der? @p run takes
    openssl's arguments and returns the finished process."""
    tbs, start, end = signed_parts(der)
    with open(work + "/mprime", "wb") as f:
        f.write(message_of(name, tbs))
    with open(work + "/signature", "wb") as f:
        f.write(der[start:end])
    done = run(["pkeyutl", "-verify", "-pubin", "-inkey", public_pem,
                "-rawin", "-in", work + "/mprime", "-pkeyopt",
                "message-encoding:0", "-sigfile", work + "/signature"])
    return done.returncode == 0


def main(argv):
    """slhdsa_prehash.py SET KEY IN OUT [OLD NEW]...

    OLD and NEW are certificates: each OLD found inside IN (an OCSP response
    carries its signer's) is replaced by NEW before IN is signed.
    """
    import tempfile
    name, key, source, target = argv[:4]
    with open(source, "rb") as f:
        der = f.read()
    for old, new in zip(argv[4::2], argv[5::2]):
        with open(old, "rb") as f:
            before = f.read()
        with open(new, "rb") as f:
            after = f.read()
        der = der.replace(before, after)
    with tempfile.TemporaryDirectory() as work:
        out = resign(der, name, key, work)
    with open(target, "wb") as f:
        f.write(out)


if __name__ == "__main__":
    main(sys.argv[1:])
