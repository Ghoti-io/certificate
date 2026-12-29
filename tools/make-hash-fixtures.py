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
# Make tests/data/hashes: what OpenSSL, the pinned oracle's version, writes
# under SHA-224, SHA-3 and SHAKE, and certificates signed with a SHAKE, which
# that version does not make and this script assembles.
#
#   rsa-<hash>.der, ec-<hash>.der   self-signed certificates
#   rsa-sha3-256.crl, rsa-sha3-256-ca.der   a CRL and its issuer
#   pss-shake*.der, ec-shake*.der   certificates whose TBSCertificate is
#                                   OpenSSL's, with the identifiers of RFC 8692
#                                   and a signature made here: RSASSA-PSS from
#                                   RFC 8017 9.1.1 with Python's SHAKE, ECDSA
#                                   by `openssl pkeyutl` over the digest
#   p8-<prf>.der                    one P-256 key under PBES2 with that PRF
#   sha224.p12                      an archive whose MacData uses SHA-224
#   cms-<name>.der                  detached SignedData over `message`
#
# The password is "fixture". Not deterministic: every run makes new keys.
#
# Usage: tools/make-hash-fixtures.py [outdir]   (default tests/data/hashes)

import hashlib
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "oracle"))
from openssl_kat import must, ossl, read_bytes  # noqa: E402


def tlv(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def items(der):
    """The whole encodings of a constructed value's members."""
    def split(at):
        n = der[at + 1]
        start = at + 2
        if n & 0x80:
            size = n & 0x7f
            n = int.from_bytes(der[start:start + size], "big")
            start += size
        return start, start + n

    at, end = split(0)
    out = []
    while at < end:
        stop = split(at)[1]
        out.append(der[at:stop])
        at = stop
    return out


def content(der):
    n = der[1]
    return der[2 + (n & 0x7f):] if n & 0x80 else der[2:]


def pss_sign(key_der, message, shake, h_len):
    """RSASSA-PSS-SHAKE (RFC 8702 3.2.1): the SHAKE is hash and mask, and the
    salt is as long as the digest."""
    numbers = [int.from_bytes(content(i), "big") for i in items(key_der)]
    n, d = numbers[1], numbers[3]
    bits = n.bit_length() - 1
    em_len = (bits + 7) // 8
    salt = os.urandom(h_len)
    h = shake(bytes(8) + shake(message).digest(h_len) + salt).digest(h_len)
    db = bytes(em_len - 2 * h_len - 2) + b"\x01" + salt
    mask = shake(h).digest(len(db))
    masked = bytearray(a ^ b for a, b in zip(db, mask))
    masked[0] &= 0xff >> (8 * em_len - bits)
    em = bytes(masked) + h + b"\xbc"
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(
        (n.bit_length() + 7) // 8, "big")


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                          os.path.join(HERE, "..", "tests", "data", "hashes"))
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        def tmp(name):
            return os.path.join(scratch, name)

        def keep(name):
            return tmp("out." + name)

        def run(*args):
            must(ossl(list(args), scratch), " ".join(args))

        def save(name, data):
            with open(os.path.join(out, name), "wb") as handle:
                handle.write(data)

        def save_from(name, source):
            save(name, read_bytes(source))

        def write(name, data):
            with open(tmp(name), "wb") as handle:
                handle.write(data)

        message = b"".join(b"line %d under another hash\n" % i
                           for i in range(40))
        write("message", message)
        save("message", message)

        run("genpkey", "-algorithm", "RSA", "-pkeyopt",
            "rsa_keygen_bits:2048", "-out", tmp("rsa.key"))
        run("genpkey", "-algorithm", "EC", "-pkeyopt",
            "ec_paramgen_curve:P-256", "-out", tmp("ec.key"))
        run("genpkey", "-algorithm", "ML-DSA-44", "-out", tmp("mldsa.key"))
        run("genpkey", "-algorithm", "SLH-DSA-SHAKE-128f", "-out",
            tmp("slh.key"))

        def certificate(name, key, digest, extra=()):
            run("req", "-x509", "-new", "-key", tmp(key + ".key"), "-subj",
                "/O=Ghoti.io/CN=" + name, "-days", "36500", *extra,
                *(["-" + digest] if digest else []), "-addext",
                "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
                "-out", tmp(name + ".pem"))
            run("x509", "-in", tmp(name + ".pem"), "-outform", "DER", "-out",
                keep(name))
            return read_bytes(keep(name))

        for key in ("rsa", "ec"):
            for digest in ("sha224", "sha3-224", "sha3-256", "sha3-384",
                           "sha3-512"):
                name = "%s-%s" % (key, digest)
                save(name + ".der", certificate(name, key, digest))

        # A list under SHA-3, and the certificate that signed it.
        save("rsa-sha3-256-ca.der", read_bytes(keep("rsa-sha3-256")))
        write("index", b"")
        write("ca.cnf", ("[ca]\ndefault_ca=a\n[a]\ndatabase=%s\n"
                         "default_md=sha3-256\ndefault_crl_days=36500\n"
                         % tmp("index")).encode())
        run("ca", "-config", tmp("ca.cnf"), "-gencrl", "-keyfile",
            tmp("rsa.key"), "-cert", tmp("rsa-sha3-256.pem"), "-out",
            tmp("crl.pem"))
        run("crl", "-in", tmp("crl.pem"), "-outform", "DER", "-out",
            keep("crl"))
        save_from("rsa-sha3-256.crl", keep("crl"))

        run("rsa", "-in", tmp("rsa.key"), "-traditional", "-outform", "DER",
            "-out", tmp("rsa.der"))
        for bits, shake, h_len, pss_last, ec_last in (
                (128, hashlib.shake_128, 32, 0x1e, 0x20),
                (256, hashlib.shake_256, 64, 0x1f, 0x21)):
            for kind, key, last in (("pss", "rsa", pss_last),
                                    ("ec", "ec", ec_last)):
                name = "%s-shake%d" % (kind, bits)
                base = certificate(name, key, "sha256")
                algorithm = tlv(0x30, tlv(0x06, bytes(
                    [0x2b, 6, 1, 5, 5, 7, 6, last])))
                fields = items(items(base)[0])
                fields[2] = algorithm
                tbs = tlv(0x30, b"".join(fields))
                if kind == "pss":
                    signature = pss_sign(read_bytes(tmp("rsa.der")), tbs,
                                         shake, h_len)
                else:
                    write("digest", shake(tbs).digest(h_len))
                    run("pkeyutl", "-sign", "-inkey", tmp("ec.key"), "-in",
                        tmp("digest"), "-out", keep("signature"))
                    signature = read_bytes(keep("signature"))
                save(name + ".der", tlv(0x30, tbs + algorithm
                                        + tlv(0x03, b"\0" + signature)))

        for prf, name in (("hmacWithSHA224", "sha224"),
                          ("hmac-sha3-224", "sha3-224"),
                          ("hmac-sha3-256", "sha3-256"),
                          ("hmac-sha3-384", "sha3-384"),
                          ("hmac-sha3-512", "sha3-512")):
            run("pkcs8", "-topk8", "-in", tmp("ec.key"), "-v2", "aes-256-cbc",
                "-v2prf", prf, "-passout", "pass:fixture", "-outform", "DER",
                "-out", keep(name))
            save_from("p8-%s.der" % name, keep(name))
        # The PrivateKeyInfo the others decrypt to; `pkey` would write SEC1.
        run("pkcs8", "-topk8", "-nocrypt", "-in", tmp("ec.key"), "-outform",
            "DER", "-out", keep("plain"))
        save_from("p8-plain.der", keep("plain"))
        run("pkcs12", "-export", "-inkey", tmp("ec.key"), "-in",
            tmp("ec-sha224.pem"), "-macalg", "sha224", "-passout",
            "pass:fixture", "-out", keep("p12"))
        save_from("sha224.p12", keep("p12"))

        for name, key, digest in (("rsa-sha224", "rsa", "sha224"),
                                  ("rsa-sha3-256", "rsa", "sha3-256"),
                                  ("ec-sha224", "ec", "sha224"),
                                  ("ec-sha3-384", "ec", "sha3-384"),
                                  ("mldsa-shake128", "mldsa", "shake128"),
                                  ("slh-shake128", "slh", "shake128")):
            cert = "cms-" + name
            certificate(cert, key, None)
            run("cms", "-sign", "-binary", "-in", tmp("message"), "-md",
                digest, "-signer", tmp(cert + ".pem"), "-inkey",
                tmp(key + ".key"), "-outform", "DER", "-out", keep(cert))
            save_from(cert + ".der", keep(cert))


if __name__ == "__main__":
    main()
