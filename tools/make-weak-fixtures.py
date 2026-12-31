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
# Make tests/data/weak: revocation evidence signed with MD5 and SHA-1, beside
# the same evidence signed with SHA-256. The library signs nothing with a hash
# that collides, so the DER is written here and OpenSSL (the pinned oracle's
# version) signs it. Every time is fixed, about NOW; only the keys differ from
# one run to the next.
#
#   ca.der, good.der (serial 0x10), bad.der (serial 0x11)
#   resp-<hash>.der              a delegated responder (ocspSigning, nocheck),
#                                one key, its certificate signed with <hash>
#   resp-checked.der             the same without nocheck, signed with SHA-256
#   signer.der (serial 0x30)     a second key of the CA's name, for CRLs only
#   signer-short.der (0x31), resp-short-<hash>.der
#                                the same two keys, certificates that end an
#                                hour after NOW
#   <name>.crl, <name>.ocsp      as the table in main() says
#
# <hash> is sha256, sha1, md5, or for a CRL and a response also mgf1:
# RSASSA-PSS over SHA-256 whose mask generation uses SHA-1.
#
# Usage: tools/make-weak-fixtures.py [outdir]   (default tests/data/weak)

import hashlib
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "oracle"))
from openssl_kat import der_items as items, der_tlv as tlv  # noqa: E402
from openssl_kat import must, ossl, read_bytes  # noqa: E402

NOW = 1700000000
HOUR = 3600
DAY = 86400


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7f]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7f))
            arc >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def utc(at):
    return tlv(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(at)).encode())


def gen(at):
    return tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(at)).encode())


def name(common):
    return seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0c, common.encode()))))


def extension(dotted, value, critical=False):
    return seq(oid(dotted), tlv(0x01, b"\xff") if critical else b"",
               tlv(0x04, value))


NULL = tlv(0x05, b"")
SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"), NULL)
ALGORITHMS = {
    "sha256": seq(oid("1.2.840.113549.1.1.11"), NULL),
    "sha1": seq(oid("1.2.840.113549.1.1.5"), NULL),
    "md5": seq(oid("1.2.840.113549.1.1.4"), NULL),
    # maskGenAlgorithm defaults to MGF1 with SHA-1, so it is left out.
    "mgf1": seq(oid("1.2.840.113549.1.1.10"),
                seq(tlv(0xa0, SHA256), tlv(0xa2, integer(32)))),
}
DIGEST = {
    "sha256": ["-sha256"], "sha1": ["-sha1"], "md5": ["-md5"],
    "mgf1": ["-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt",
             "rsa_pss_saltlen:32", "-sigopt", "rsa_mgf1_md:sha1"],
}


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                          os.path.join(HERE, "..", "tests", "data", "weak"))
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        def tmp(leaf_name):
            return os.path.join(scratch, leaf_name)

        def run(*args):
            must(ossl(list(args), scratch), " ".join(args))

        def save(file_name, data):
            with open(os.path.join(out, file_name), "wb") as handle:
                handle.write(data)

        spki = {}
        for who in ("ca", "leaf", "resp"):
            run("genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:2048", "-out", tmp(who + ".key"))
            run("pkey", "-in", tmp(who + ".key"), "-pubout", "-outform",
                "DER", "-out", tmp(who + ".pub"))
            spki[who] = read_bytes(tmp(who + ".pub"))

        def signature(who, how, data):
            with open(tmp("tbs"), "wb") as handle:
                handle.write(data)
            run("dgst", *DIGEST[how], "-sign", tmp(who + ".key"), "-out",
                tmp("sig"), tmp("tbs"))
            return tlv(0x03, b"\x00" + read_bytes(tmp("sig")))

        ca_name = name("weak ca")

        def certificate(serial, subject, key, how, extensions,
                        ends=NOW + 3650 * DAY):
            tbs = seq(tlv(0xa0, integer(2)), integer(serial), ALGORITHMS[how],
                      ca_name, seq(utc(NOW - 30 * DAY), utc(ends)),
                      subject, spki[key], tlv(0xa3, seq(*extensions)))
            return seq(tbs, ALGORITHMS[how], signature("ca", how, tbs))

        save("ca.der", certificate(1, ca_name, "ca", "sha256", [
            extension("2.5.29.19", seq(tlv(0x01, b"\xff")), True),
            extension("2.5.29.15", tlv(0x03, b"\x01\x06"), True)]))
        for leaf_name, serial in (("good", 0x10), ("bad", 0x11)):
            save(leaf_name + ".der", certificate(
                serial, name(leaf_name), "leaf", "sha256",
                [extension("2.5.29.19", seq())]))
        responders = {}
        for how in ("sha256", "sha1", "md5"):
            responders[how] = certificate(0x20 + len(responders),
                                          name("weak responder"), "resp", how, [
                extension("2.5.29.15", tlv(0x03, b"\x07\x80"), True),
                extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.9"))),
                extension("1.3.6.1.5.5.7.48.1.5", NULL)])
            save("resp-%s.der" % how, responders[how])

        checked = certificate(0x22 + len(responders), name("weak responder"),
                              "resp", "sha256", [
            extension("2.5.29.15", tlv(0x03, b"\x07\x80"), True),
            extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.9")))])
        save("resp-checked.der", checked)
        save("signer.der", certificate(0x30, ca_name, "resp", "sha256", [
            extension("2.5.29.15", tlv(0x03, b"\x01\x02"), True)]))

        save("signer-short.der", certificate(0x31, ca_name, "resp", "sha256", [
            extension("2.5.29.15", tlv(0x03, b"\x01\x02"), True)],
            ends=NOW + HOUR))
        short = {}
        for how in ("sha256", "sha1"):
            short[how] = certificate(0x32, name("weak responder"), "resp",
                                     "sha256", [
                extension("2.5.29.15", tlv(0x03, b"\x07\x80"), True),
                extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.9"))),
                extension("1.3.6.1.5.5.7.48.1.5", NULL)], ends=NOW + HOUR)

        # A delta is looked for only where the list or the certificate says
        # there may be one.
        freshest = extension("2.5.29.46", seq(seq(tlv(0xa0, tlv(
            0xa0, tlv(0x86, b"http://example.test/delta.crl"))))))

        def crl(file_name, how, entries, number, base=None, issued=NOW - HOUR,
                until=NOW + DAY, signer="ca"):
            """@p entries: (serial, reason or None[, revocationDate])."""
            listed = b""
            for serial, reason, *at in entries:
                ext = b"" if reason is None else seq(extension(
                    "2.5.29.21", tlv(0x0a, bytes([reason]))))
                listed += seq(integer(serial),
                              utc(at[0] if at else NOW - DAY), ext)
            extensions = [extension("2.5.29.20", integer(number))]
            if base is None:
                extensions.append(freshest)
            else:
                extensions.append(extension("2.5.29.27", integer(base), True))
            tbs = seq(integer(1), ALGORITHMS[how], ca_name, utc(issued),
                      utc(until), tlv(0x30, listed) if listed else b"",
                      tlv(0xa0, seq(*extensions)))
            save(file_name + ".crl",
                 seq(tbs, ALGORITHMS[how], signature(signer, how, tbs)))

        compromise, hold, remove = 1, 6, 8
        for how in ("sha256", "sha1", "md5", "mgf1"):
            crl("list-" + how, how, [(0x11, compromise)], 5)
        # Number 5 holds `bad`; a delta lifts the hold.
        crl("hold-sha256", "sha256", [(0x11, hold)], 5)
        for how in ("sha256", "sha1", "md5"):
            crl("delta-lift-" + how, how, [(0x11, remove)], 6, base=5)
            crl("delta-add-" + how, how, [(0x10, compromise)], 6, base=5)
        # Past its nextUpdate, and a delta that would keep it in force.
        for how in ("sha256", "sha1"):
            crl("old-" + how, how, [(0x11, compromise)], 5,
                issued=NOW - 10 * DAY, until=NOW - 5 * DAY)
        for how in ("sha256", "sha1"):
            crl("delta-empty-" + how, how, [], 6, base=5)
        # A later list, number 7, that lists nobody.
        for how in ("sha256", "sha1"):
            crl("empty-" + how, how, [], 7, issued=NOW - 60)
            # Later still, and it revokes `good`.
            crl("newer-" + how, how, [(0x10, compromise)], 9, issued=NOW - 30)
            # The CA revoking its CRL signer, and what that one says.
            crl("no-signer-" + how, how, [(0x30, compromise)], 5)
        # A list of the CA's older than any "no-signer", which lists nobody.
        crl("plain-sha256", "sha256", [], 4)
        crl("by-signer", "sha256", [(0x11, compromise)], 20, signer="resp")
        # Deltas numbered past "delta-add": an empty one, and one that puts
        # `bad` on hold at a later date.
        crl("delta-later-sha1", "sha1", [], 7, base=5)
        crl("delta-rehold-sha1", "sha1", [(0x11, hold, NOW - 60)], 7, base=5)
        crl("delta-hold-sha256", "sha256", [(0x10, hold)], 6, base=5)
        crl("delta-hold-sha1", "sha1", [(0x10, hold)], 6, base=5)
        crl("delta-later-sha256", "sha256", [], 7, base=5)
        # Deltas numbered past "empty": one that lists nobody, one that lists the
        # CRL signer; and a complete list that does.
        crl("delta-nine-sha1", "sha1", [], 9, base=5)
        crl("delta-no-signer-sha1", "sha1", [(0x30, compromise)], 9, base=5)
        crl("newer-no-signer-sha1", "sha1", [(0x30, compromise)], 9,
            issued=NOW - 30)
        # A later complete list that puts `bad` on hold.
        crl("newer-hold-sha1", "sha1", [(0x11, hold, NOW - 60)], 9,
            issued=NOW - 30)
        # MD5: a delta of a higher number that revokes `good` for good, and a
        # list and a delta past their nextUpdate.
        crl("delta-later-md5", "md5", [(0x10, compromise)], 8, base=5)
        crl("old-md5", "md5", [(0x11, compromise)], 5,
            issued=NOW - 10 * DAY, until=NOW - 5 * DAY)
        # By a CRL signer whose certificate ends before the list does.
        for how in ("sha256", "sha1"):
            crl("short-" + how, how, [(0x11, compromise)], 20, signer="resp")
        # The CA revoking the responder that is checked (0x25).
        for how in ("sha256", "sha1"):
            crl("no-responder-" + how, how, [(0x25, compromise)], 5)
        # SHA-1 only, about `bad` and about that responder: a list dated a day
        # ahead, which says nothing yet, and for the responder an older list,
        # past its nextUpdate, that revokes it for good.
        for which, serial in (("future-sha1", 0x11),
                              ("future-responder-sha1", 0x25)):
            crl(which, "sha1", [(serial, compromise)], 10,
                issued=NOW + DAY, until=NOW + 2 * DAY)
        crl("old-no-responder-sha1", "sha1", [(0x25, compromise)], 5,
            issued=NOW - 10 * DAY, until=NOW - 5 * DAY)

        def cert_id(serial):
            bits = items(spki["ca"])[1]  # the BIT STRING, header and all
            key_bits = bits[3 + (bits[1] & 0x7f if bits[1] & 0x80 else 0):]
            return seq(seq(oid("1.3.14.3.2.26"), NULL),
                       tlv(0x04, hashlib.sha1(ca_name).digest()),
                       tlv(0x04, hashlib.sha1(key_bits).digest()),
                       integer(serial))

        def ocsp(file_name, how, serial, revoked, signer="ca", certs=(),
                 issued=NOW - HOUR, reason=1, at=NOW - DAY, until=NOW + DAY):
            status = (tlv(0xa1, gen(at) + tlv(0xa0, tlv(0x0a, bytes([reason]))))
                      if revoked else tlv(0x80, b""))
            single = seq(cert_id(serial), status, gen(issued),
                         tlv(0xa0, gen(until)))
            responder = ca_name if signer == "ca" else name("weak responder")
            tbs = seq(tlv(0xa1, responder), gen(NOW - 60), seq(single))
            basic = seq(tbs, ALGORITHMS[how], signature(signer, how, tbs),
                        tlv(0xa0, seq(*certs)) if certs else b"")
            save(file_name + ".ocsp", seq(tlv(0x0a, b"\x00"), tlv(0xa0, seq(
                oid("1.3.6.1.5.5.7.48.1.1"), tlv(0x04, basic)))))

        for how in ("sha256", "sha1", "md5", "mgf1"):
            ocsp("good-" + how, how, 0x10, False)
            ocsp("revoked-" + how, how, 0x11, True)
        # Signed with SHA-256 by a delegated responder; what differs is how
        # its certificate was signed.
        for how in ("sha256", "sha1", "md5"):
            ocsp("delegated-good-" + how, "sha256", 0x10, False, "resp",
                 [responders[how]])
            ocsp("delegated-revoked-" + how, "sha256", 0x11, True, "resp",
                 [responders[how]])
        # Both certificates sent, the weak one first.
        ocsp("delegated-good-both", "sha256", 0x10, False, "resp",
             [responders["sha1"], responders["sha256"]])
        ocsp("delegated-good-checked", "sha256", 0x10, False, "resp", [checked])
        # Later than the good answers, and it revokes `good`.
        for how in ("sha256", "sha1"):
            ocsp("revokes-good-" + how, how, 0x10, True, issued=NOW - 30)
        ocsp("holds-bad-sha1", "sha1", 0x11, True, reason=hold, at=NOW - 2 * DAY)
        # Still in force once "revoked-sha256" is not.
        for how in ("sha256", "sha1"):
            ocsp("revoked-later-" + how, how, 0x11, True, until=NOW + 3 * DAY)
        ocsp("delegated-revoked-checked", "sha256", 0x11, True, "resp",
             [checked])
        ocsp("delegated-revoked-short-sha1", "sha1", 0x11, True, "resp",
             [short["sha1"]])

        # "mid", a CA under the CA, and a certificate of the CA's name that
        # mid certifies to sign lists: through mid it may not vouch for mid.
        def issued_by(serial, issuer, issuer_key, subject, key, extensions):
            tbs = seq(tlv(0xa0, integer(2)), integer(serial),
                      ALGORITHMS["sha256"], issuer,
                      seq(utc(NOW - 30 * DAY), utc(NOW + 3650 * DAY)),
                      subject, spki[key], tlv(0xa3, seq(*extensions)))
            return seq(tbs, ALGORITHMS["sha256"],
                       signature(issuer_key, "sha256", tbs))

        mid_name = name("weak mid")
        save("mid.der", issued_by(0x40, ca_name, "ca", mid_name, "leaf", [
            extension("2.5.29.19", seq(tlv(0x01, b"\xff")), True),
            extension("2.5.29.15", tlv(0x03, b"\x01\x06"), True)]))
        save("mid-signer.der", issued_by(
            0x41, mid_name, "leaf", ca_name, "resp",
            [extension("2.5.29.15", tlv(0x03, b"\x01\x02"), True)]))
        # mid's own list, about that signer: it is not revoked.
        tbs = seq(integer(1), ALGORITHMS["sha256"], mid_name, utc(NOW - HOUR),
                  utc(NOW + DAY),
                  tlv(0xa0, seq(extension("2.5.29.20", integer(1)))))
        save("mid-empty.crl", seq(tbs, ALGORITHMS["sha256"],
                                  signature("leaf", "sha256", tbs)))
        # The CA revokes mid, on a fresh list and on a stale one; that signer
        # says another reason, or another date.
        crl("mid-revoked", "sha256", [(0x40, compromise)], 5)
        crl("mid-revoked-old", "sha256", [(0x40, compromise, NOW - 6 * DAY)],
            4, issued=NOW - 10 * DAY, until=NOW - 5 * DAY)
        crl("mid-signer-early", "sha256", [(0x40, None, NOW - 9 * DAY)], 6,
            signer="resp")
        crl("mid-signer-hold", "sha256", [(0x40, hold, NOW - 60)], 6,
            signer="resp")


if __name__ == "__main__":
    main()
