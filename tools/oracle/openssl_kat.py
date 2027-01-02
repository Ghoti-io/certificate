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
"""Ask the pinned image whether it is the reference, then whether we match it.

SHA-256 of the three bytes 61 62 63 is the NIST known answer
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad. That
judges the oracle. What follows has OpenSSL write a certificate, a PEM block,
a PKCS#8 key, a PKCS#12 file, a CRL and an OCSP response, and has this
library read them. The example programs are built by `make check-oracle` and
named in GCERT_*_BIN.

The primitives under these encodings are judged in `security`, against
OpenSSL and Wycheproof there. This file judges the encodings.
"""

import base64
import datetime
import ipaddress
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare
import bc_cms
import montgomery_cms
import oracle_env

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import slhdsa_prehash

HERE = os.path.dirname(os.path.abspath(__file__))
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# Every implemented encoding with an outside judge. check_foundation
# requires this set to match primitives.txt. Each name is passed to saw()
# when that comparison actually runs, and finish() fails if one did not.
COVERED = (
    "der", "pem", "pkcs8", "x509", "crl", "ocsp", "pkcs12",
    "x509_verify", "ip", "chain", "policy", "key", "revocation", "cms", "tsp",
    "cms_envelope",
)
SEEN = set()


def saw(*idents):
    SEEN.update(idents)


def finish():
    missing = [name for name in COVERED if name not in SEEN]
    extra = sorted(name for name in SEEN if name not in COVERED)
    if missing or extra:
        sys.stderr.write(
            "oracle coverage missing %s extra %s\n" % (missing, extra))
        return 1
    return 0


def last_field(text):
    parts = text.strip().split()
    if not parts:
        raise SystemExit("oracle produced no digest")
    return parts[-1]


def main():
    compare.self_test()
    sha = subprocess.run(
        oracle_env.command("openssl", ["openssl", "dgst", "-sha256"]),
        input=b"abc", capture_output=True)
    if sha.returncode != 0:
        sys.stderr.write(sha.stderr.decode("utf-8", "replace"))
        return 1
    got = last_field(sha.stdout.decode("utf-8", "replace"))
    if not compare.hex_equal(got, SHA256_ABC):
        sys.stderr.write(
            "openssl SHA-256(\"abc\") is %s, NIST says %s\n" % (got, SHA256_ABC))
        return 1
    print("sha256(abc) %s" % got)
    only = [n for n in os.environ.get("GCERT_ORACLE_ONLY", "").split(",") if n]
    if only:
        # A development aid: run just these comparisons. It never reports
        # success for the target, because coverage is not checked.
        known = {"names": diff_names, "chain": diff_chain, "policy": diff_policy,
                 "signature": diff_signature, "revocation": diff_revocation,
                 "cms": diff_cms, "pss": diff_pss, "tsp": diff_tsp,
                 "envelope": diff_envelope}
        for name in only:
            if known[name]() != 0:
                return 1
        sys.stderr.write("GCERT_ORACLE_ONLY: ran %s only; this is not a pass\n" % ",".join(only))
        return 3
    return diff_certs()


MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


# The key in the PKCS#8, PKCS#12, CRL and OCSP comparisons, and the digest that
# signs with it.
CONTAINER_CURVES = (("prime256v1", "p256", "sha256"), ("secp521r1", "p521", "sha512"))


def openssl_unix(text):
    parts = text.split()
    if len(parts) != 5 or parts[4] != "GMT" or parts[0] not in MONTHS:
        raise ValueError(text)
    hour, minute, second = parts[2].split(":")
    moment = datetime.datetime(
        int(parts[3]), MONTHS[parts[0]], int(parts[1]),
        int(hour), int(minute), int(second),
        tzinfo=datetime.timezone.utc)
    return int(moment.timestamp())


def diff_certs():
    saw("der", "pem", "pkcs8", "x509")
    """OpenSSL writes a certificate, a PEM block, and a PKCS#8 key. This library reads them."""
    x509_bin = os.environ["GCERT_X509_BIN"]
    pem_bin = os.environ["GCERT_PEM_BIN"]
    pkcs8_bin = os.environ["GCERT_PKCS8_BIN"]
    der_bin = os.environ["GCERT_DER_BIN"]
    der_vec = os.path.join(oracle_env.ROOT, "tests", "data", "vectors", "der.vec")
    integer = None
    with open(der_vec, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("hex "):
                integer = line.split()[1]
    if integer != "020101":
        sys.stderr.write("der.vec integer is %s\n" % integer)
        return 1
    parsed = subprocess.run([der_bin, integer], capture_output=True, text=True)
    shown = subprocess.run(oracle_env.command("openssl", [
        "openssl", "asn1parse", "-inform", "DER"]),
        input=bytes.fromhex(integer), capture_output=True)
    if parsed.returncode != 0 or parsed.stdout.strip() != "0 0 2":
        sys.stderr.write("der tag is %s\n" % parsed.stdout.strip())
        return 1
    asn = shown.stdout.decode("utf-8", "replace")
    if shown.returncode != 0 or "prim: INTEGER" not in asn:
        sys.stderr.write(asn)
        return 1
    print("der integer 0 0 2")

    kinds = (
        ("rsa", ["-newkey", "rsa:2048", "-sha256"]),
        ("p256", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-sha256"]),
        ("p384", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
            "-sha384"]),
        ("p521", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp521r1",
            "-sha512"]),
        ("ed25519", ["-newkey", "ed25519"]),
        ("mldsa44", ["-newkey", "ML-DSA-44"]),
        ("mldsa65", ["-newkey", "ML-DSA-65"]),
        ("mldsa87", ["-newkey", "ML-DSA-87"]),
    ) + tuple(("slhdsa-" + name, ["-newkey", "SLH-DSA-" + name.upper()])
              for name in slhdsa_prehash.SETS)
    config = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = ext\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = oracle\n"
        "[ext]\n"
        "basicConstraints = critical,CA:TRUE\n")
    for kind, arguments in kinds:
        scratch = tempfile.mkdtemp(prefix="gcert-cert-")
        try:
            cfg = os.path.join(scratch, "openssl.cnf")
            key = os.path.join(scratch, "key.pem")
            cert = os.path.join(scratch, "cert.pem")
            der = os.path.join(scratch, "cert.der")
            pkcs8 = os.path.join(scratch, "key.der")
            with open(cfg, "w", encoding="utf-8") as handle:
                handle.write(config)
            made = subprocess.run(oracle_env.command("openssl", [
                "openssl", "req", "-x509", "-nodes", "-days", "2",
                "-config", cfg, "-keyout", key, "-out", cert] + arguments,
                scratch=scratch), capture_output=True)
            if made.returncode != 0:
                sys.stderr.write(made.stderr.decode("utf-8", "replace"))
                return 1
            written = subprocess.run(oracle_env.command("openssl", [
                "openssl", "x509", "-in", cert, "-outform", "DER", "-out", der,
            ], scratch=scratch), capture_output=True)
            if written.returncode != 0:
                sys.stderr.write(written.stderr.decode("utf-8", "replace"))
                return 1
            dates = subprocess.run(oracle_env.command("openssl", [
                "openssl", "x509", "-in", der, "-inform", "DER",
                "-noout", "-startdate", "-enddate",
            ], scratch=scratch), capture_output=True, text=True)
            if dates.returncode != 0:
                sys.stderr.write(dates.stderr)
                return 1
            start = end = None
            for line in dates.stdout.splitlines():
                if line.startswith("notBefore="):
                    start = openssl_unix(line.split("=", 1)[1])
                elif line.startswith("notAfter="):
                    end = openssl_unix(line.split("=", 1)[1])
            viewed = subprocess.run([x509_bin, der], capture_output=True, text=True)
            fields = viewed.stdout.split()
            if viewed.returncode != 0 or fields != [kind, str(start), str(end)]:
                sys.stderr.write("x509 %s is %r, openssl says %s %s\n" % (
                    kind, viewed.stdout.strip(), start, end))
                return 1
            with open(cert, "rb") as handle:
                pem_text = handle.read()
            decoded = subprocess.run([pem_bin], input=pem_text, capture_output=True)
            with open(der, "rb") as handle:
                der_bytes = handle.read()
            if decoded.returncode != 0 or decoded.stdout != der_bytes:
                sys.stderr.write("pem %s did not match the DER\n" % kind)
                return 1
            exported = subprocess.run(oracle_env.command("openssl", [
                "openssl", "pkcs8", "-topk8", "-nocrypt", "-in", key,
                "-outform", "DER", "-out", pkcs8,
            ], scratch=scratch), capture_output=True)
            if exported.returncode != 0:
                sys.stderr.write(exported.stderr.decode("utf-8", "replace"))
                return 1
            named = subprocess.run([pkcs8_bin, pkcs8], capture_output=True, text=True)
            if named.returncode != 0 or named.stdout.strip() != kind:
                sys.stderr.write("pkcs8 %s is %r\n" % (kind, named.stdout.strip()))
                return 1
            tagged = subprocess.run(
                [der_bin, der_bytes.hex()], capture_output=True, text=True)
            if tagged.returncode != 0 or tagged.stdout.strip() != "0 1 16":
                sys.stderr.write("cert %s tag is %r\n" % (kind, tagged.stdout.strip()))
                return 1
            print("cert %s %s %s" % (kind, start, end))
        finally:
            shutil.rmtree(scratch)
    if diff_pkcs8_encrypted() != 0 or diff_pkcs12() != 0 \
            or diff_crl() != 0 or diff_ocsp() != 0 or diff_names() != 0 \
            or diff_chain() != 0 or diff_policy() != 0 or diff_signature() != 0 \
            or diff_revocation() != 0 or diff_issue() != 0 or diff_key_write() != 0 \
            or diff_cms() != 0 or diff_hashes() != 0 or diff_pss() != 0 \
            or diff_tsp() != 0 or diff_envelope() != 0:
        return 1
    return finish()


CMS_SIGNERS = {
    "rsa": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha256"),
    "p256": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "sha384"),
    "p521": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "sha512"),
    "ed25519": (["-algorithm", "ED25519"], "sha512"),
}


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def diff_tsp():
    """Time-stamps both ways: `openssl ts -reply` answers this library's
    request and OpenSSL's, this library verifies the answers, and both say the
    same of them as `openssl ts -verify`, the wrong ones included."""
    saw("tsp")
    binary = os.path.abspath(os.environ["GCERT_TSP_BIN"])
    counts = {"verified": 0, "refused": 0}
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        def run(*args):
            must(ossl(list(args), scratch), " ".join(args))

        def ours(*args):
            done = subprocess.run([binary] + list(args), capture_output=True)
            if done.returncode not in (0, 1):
                raise SystemExit("timestamp %s: %s" % (
                    " ".join(args), done.stderr.decode("utf-8", "replace")))
            return done.returncode, done.stdout.decode("ascii")

        write(path("message"), "what is stamped\n" * 100)
        write(path("other"), "what is not\n")
        for who in ("ca", "tsa"):
            run("genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-out", path(who + ".key"))
        run("req", "-x509", "-new", "-key", path("ca.key"), "-subj",
            "/CN=tsp ca", "-days", "30", "-addext",
            "keyUsage=critical,keyCertSign", "-out", path("ca.pem"))
        write(path("tsa.ext"), "keyUsage=critical,digitalSignature\n"
              "extendedKeyUsage=critical,timeStamping\n")
        run("req", "-new", "-key", path("tsa.key"), "-subj", "/CN=tsp tsa",
            "-out", path("tsa.csr"))
        run("x509", "-req", "-in", path("tsa.csr"), "-CA", path("ca.pem"),
            "-CAkey", path("ca.key"), "-set_serial", "7", "-days", "30",
            "-extfile", path("tsa.ext"), "-out", path("tsa.pem"))
        to_der(scratch, path("tsa.pem"), path("tsa.der"))
        write(path("serial"), "01\n")
        write(path("tsa.cnf"), "\n".join([
            "[tsa]", "default_tsa = tsa1", "[tsa1]",
            "serial = " + path("serial"), "signer_cert = " + path("tsa.pem"),
            "signer_key = " + path("tsa.key"), "signer_digest = sha256",
            "default_policy = 1.2.3.4.1",
            "digests = sha256, sha384, sha512", "accuracy = secs:1",
            "tsa_name = yes", "ess_cert_id_alg = sha256", ""]))

        def reply(query, out, *extra):
            run("ts", "-reply", "-queryfile", path(query), "-config",
                path("tsa.cnf"), *extra, "-out", path(out))

        def theirs(out, how, token_only=False):
            args = ["ts", "-verify", "-in", path(out), "-CAfile",
                    path("ca.pem"), "-untrusted", path("tsa.pem")]
            args += how
            if token_only:
                args.append("-token_in")
            return ossl(args, scratch).returncode == 0

        def both(label, out, ours_how, theirs_how, expected, token_only=False):
            code, text = ours("verify", path(out), "--anchor", path("ca.pem"),
                              "--signer", path("tsa.der"), *ours_how)
            mine = code == 0 and "trust path-found" in text
            other = theirs(out, theirs_how, token_only)
            if mine != expected or other != expected:
                sys.stderr.write("tsp %s: ours %s (%s), openssl %s, want %s\n"
                                 % (label, mine, text.strip(), other,
                                    expected))
                raise SystemExit(1)
            counts["verified" if expected else "refused"] += 1

        # Our request, answered by OpenSSL.
        for cert_req in (True, False):
            name = "ours-cert" if cert_req else "ours-nocert"
            code, _ = ours("request", path("message"), path(name + ".tsq"),
                           *([] if cert_req else ["--no-cert"]))
            if code != 0:
                raise SystemExit("timestamp request failed")
            reply(name + ".tsq", name + ".tsr")
            both(name, name + ".tsr",
                 ["--request", path(name + ".tsq"), "--data",
                  path("message")],
                 ["-queryfile", path(name + ".tsq")], True)
        # Another request: another nonce.
        ours("request", path("message"), path("second.tsq"))
        both("wrong nonce", "ours-cert.tsr", ["--request", path("second.tsq")],
             ["-queryfile", path("second.tsq")], False)
        ours("request", path("other"), path("other.tsq"))
        both("wrong imprint", "ours-cert.tsr",
             ["--request", path("other.tsq")],
             ["-queryfile", path("other.tsq")], False)
        both("wrong data", "ours-cert.tsr", ["--data", path("other")],
             ["-data", path("other")], False)
        damaged = bytearray(read_bytes(path("ours-cert.tsr")))
        damaged[-1] ^= 1
        with open(path("damaged.tsr"), "wb") as handle:
            handle.write(bytes(damaged))
        both("damaged signature", "damaged.tsr", ["--data", path("message")],
             ["-data", path("message")], False)
        # OpenSSL's requests, and the token alone.
        for digest in ("sha256", "sha384", "sha512"):
            run("ts", "-query", "-data", path("message"), "-" + digest,
                "-cert", "-out", path(digest + ".tsq"))
            reply(digest + ".tsq", digest + ".tsr")
            both(digest, digest + ".tsr",
                 ["--request", path(digest + ".tsq")],
                 ["-queryfile", path(digest + ".tsq")], True)
            reply(digest + ".tsq", digest + ".tst", "-token_out")
            both(digest + " token", digest + ".tst",
                 ["--data", path("message")], ["-data", path("message")],
                 True, token_only=True)
        # A refusal is read as one.
        run("ts", "-query", "-data", path("message"), "-md5", "-out",
            path("md5.tsq"))
        reply("md5.tsq", "md5.tsr")
        code, text = ours("verify", path("md5.tsr"))
        if code != 1 or not text.startswith("refused status 2 fail-info 0x1"):
            raise SystemExit("tsp refusal read as %r" % text)
        counts["refused"] += 1
    print("tsp %d verified, %d refused, as openssl ts says" %
          (counts["verified"], counts["refused"]))
    return 0


# Recipients of the CMS EnvelopedData comparison: genpkey's arguments and the
# options that openssl cms -encrypt takes for the recipient, one set a run.
# OpenSSL 3.5's cms does not encrypt or decrypt for X25519, X448 or ML-KEM
# recipients; the first two are compared through montgomery_cms.py.
ENVELOPE_RECIPIENTS = {
    "rsa": (["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], (
        [], ["-keyopt", "rsa_padding_mode:oaep"],
        ["-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256",
         "-keyopt", "rsa_mgf1_md:sha256"])),
    "p256": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], (
        [], ["-keyopt", "ecdh_kdf_md:sha256"])),
    "p384": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], (
        ["-keyopt", "ecdh_kdf_md:sha384"],)),
    "p521": (["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], (
        ["-keyopt", "ecdh_kdf_md:sha512"],)),
    "bp256": (["-algorithm", "EC", "-pkeyopt",
               "ec_paramgen_curve:brainpoolP256r1"], (
        [], ["-keyopt", "ecdh_kdf_md:sha256"])),
    "bp384": (["-algorithm", "EC", "-pkeyopt",
               "ec_paramgen_curve:brainpoolP384r1"], (
        ["-keyopt", "ecdh_kdf_md:sha384"],)),
    "bp512": (["-algorithm", "EC", "-pkeyopt",
               "ec_paramgen_curve:brainpoolP512r1"], (
        ["-keyopt", "ecdh_kdf_md:sha512"],)),
}
ENVELOPE_CIPHERS = {
    "aes128-cbc": "-aes-128-cbc", "aes192-cbc": "-aes-192-cbc",
    "aes256-cbc": "-aes-256-cbc", "aes128-gcm": "-aes-128-gcm",
    "aes192-gcm": "-aes-192-gcm", "aes256-gcm": "-aes-256-gcm",
}
# Ciphers this library only decrypts.
ENVELOPE_OLD_CIPHERS = ("-des-ede3-cbc", "-des-cbc", "-rc2-40-cbc",
                        "-rc2-64-cbc", "-rc2-cbc", "-rc4")


def diff_envelope():
    """Each side decrypts what the other encrypted."""
    saw("cms_envelope")
    binary = os.path.abspath(os.environ["GCERT_ENVELOPE_BIN"])
    checked = 0
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        message = b"".join(b"line %d of what is encrypted\n" % i
                           for i in range(300))
        with open(path("message"), "wb") as handle:
            handle.write(message)
        for name, (genpkey, _) in ENVELOPE_RECIPIENTS.items():
            must(ossl(["genpkey"] + genpkey + ["-out", path(name + ".key")],
                      scratch), "genpkey")
            must(ossl(["req", "-x509", "-new", "-key", path(name + ".key"),
                       "-subj", "/CN=envelope " + name, "-days", "30",
                       "-addext", "subjectKeyIdentifier=hash",
                       "-out", path(name + ".pem")], scratch), "req -x509")
            to_der(scratch, path(name + ".pem"), path(name + ".der"))
        kek = bytes(range(32))
        with open(path("kek"), "wb") as handle:
            handle.write(kek)

        def agrees(out, what):
            if read_bytes(out) != message:
                raise SystemExit("envelope: other content after " + what)

        def ours_opens(sealed, args, what):
            out = path("opened")
            done = subprocess.run([binary, "decrypt", sealed, out] + args,
                                  capture_output=True)
            if done.returncode != 0:
                raise SystemExit("envelope decrypt failed: %s: %s" % (
                    what, done.stderr.decode("utf-8", "replace")))
            agrees(out, what)
            os.remove(out)

        def theirs_opens(sealed, args, what):
            out = path("plain")
            must(ossl(["cms", "-decrypt", "-binary", "-inform", "DER",
                       "-in", sealed, "-out", out] + args, scratch), what)
            agrees(out, what)
            os.remove(out)

        def keyed(name):
            return ["--key", path(name + ".key"),
                    "--certificate", path(name + ".der")]

        def theirs_keyed(name):
            return ["-recip", path(name + ".pem"),
                    "-inkey", path(name + ".key")]

        for name, (_, option_sets) in ENVELOPE_RECIPIENTS.items():
            flags = [[], ["--key-id"]]
            if name == "rsa":
                flags += [["--v15"]]
            for cipher, theirs in ENVELOPE_CIPHERS.items():
                for flag in flags:
                    sealed = path("ours.der")
                    subprocess.run([binary, "encrypt", path("message"), sealed,
                                    cipher] + flag + ["--to",
                                    path(name + ".der")], check=True)
                    theirs_opens(sealed, theirs_keyed(name),
                                 "openssl decrypts %s %s %s" % (
                                     name, cipher, flag))
                    checked += 1
                for options in option_sets:
                    sealed = path("theirs.der")
                    must(ossl(["cms", "-encrypt", "-binary", "-outform", "DER",
                               "-in", path("message"), "-out", sealed, theirs,
                               "-recip", path(name + ".pem")] + options,
                              scratch), "cms -encrypt " + name)
                    ours_opens(sealed, keyed(name), "openssl's %s %s %s" % (
                        name, cipher, options))
                    checked += 1
        ident = b"shared"
        secret = ["-secretkey", kek.hex(), "-secretkeyid", ident.hex()]
        for cipher, theirs in ENVELOPE_CIPHERS.items():
            sealed = path("kek.der")
            subprocess.run([binary, "encrypt", path("message"), sealed, cipher,
                            "--kek", path("kek"), "shared"], check=True)
            theirs_opens(sealed, secret, "openssl decrypts a kek " + cipher)
            must(ossl(["cms", "-encrypt", "-binary", "-outform", "DER",
                       "-in", path("message"), "-out", sealed, theirs]
                      + secret, scratch), "cms -encrypt kek")
            ours_opens(sealed, ["--kek", path("kek"), "--kek-id", "shared"],
                       "openssl's kek " + cipher)
            checked += 2
        for cipher in ENVELOPE_OLD_CIPHERS:
            sealed = path("old.der")
            must(ossl(["cms", "-encrypt", "-binary", "-provider", "default",
                       "-provider", "legacy", "-outform", "DER",
                       "-in", path("message"), "-out", sealed, cipher,
                       "-recip", path("rsa.pem")], scratch),
                 "cms -encrypt " + cipher)
            ours_opens(sealed, keyed("rsa"), "openssl's " + cipher)
            checked += 1
        # A password: openssl cms takes the wrap's cipher from the content's,
        # so what it writes is CBC; it reads what this library writes under
        # every content cipher.
        with open(path("password"), "wb") as handle:
            handle.write(b"a password for both sides")
        word = ["-pwri_password", "a password for both sides"]
        for cipher, theirs in ENVELOPE_CIPHERS.items():
            sealed = path("pwri.der")
            subprocess.run([binary, "encrypt", path("message"), sealed, cipher,
                            "--password", path("password"), "1000"],
                           check=True)
            theirs_opens(sealed, word, "openssl decrypts a password " + cipher)
            checked += 1
        for theirs in ("-aes-128-cbc", "-aes-192-cbc", "-aes-256-cbc",
                       "-des-ede3-cbc"):
            sealed = path("pwri.der")
            must(ossl(["cms", "-encrypt", "-binary", "-outform", "DER",
                       "-in", path("message"), "-out", sealed, theirs]
                      + word, scratch), "cms -encrypt password " + theirs)
            ours_opens(sealed, ["--password", path("password")],
                       "openssl's password " + theirs)
            checked += 1
        # Every recipient of one message, from either side.
        sealed = path("many.der")
        to = []
        for name in ENVELOPE_RECIPIENTS:
            to += ["--to", path(name + ".der")]
        subprocess.run([binary, "encrypt", path("message"), sealed,
                        "aes256-cbc"] + to, check=True)
        for name in ENVELOPE_RECIPIENTS:
            theirs_opens(sealed, theirs_keyed(name), "one of many " + name)
            checked += 1
        # X25519 and X448: OpenSSL's primitives in place of its cms.
        def run(args, data):
            return ossl(args, scratch, data)

        for name, algorithm in (("x25519", "X25519"), ("x448", "X448")):
            must(ossl(["genpkey", "-algorithm", algorithm, "-out",
                       path(name + ".key")], scratch), "genpkey")
            must(ossl(["pkey", "-in", path(name + ".key"), "-pubout", "-out",
                       path(name + ".pub")], scratch), "pkey")
            must(ossl(["pkey", "-in", path(name + ".key"), "-outform", "DER",
                       "-out", path(name + ".pk8")], scratch), "pkey")
            # Signed by another key: these cannot sign their own.
            must(ossl(["req", "-new", "-key", path("p256.key"), "-subj",
                       "/CN=envelope " + name, "-out", path(name + ".csr")],
                      scratch), "req")
            must(ossl(["x509", "-req", "-in", path(name + ".csr"), "-CA",
                       path("p256.pem"), "-CAkey", path("p256.key"),
                       "-force_pubkey", path(name + ".pub"), "-days", "30",
                       "-out", path(name + ".pem")], scratch), "x509")
            to_der(scratch, path(name + ".pem"), path(name + ".der"))
            certificate = read_bytes(path(name + ".der"))
            for cipher in ("aes128-cbc", "aes192-cbc", "aes256-cbc"):
                sealed = path("ours.der")
                subprocess.run([binary, "encrypt", path("message"), sealed,
                                cipher, "--to", path(name + ".der")],
                               check=True)
                content, _ = montgomery_cms.decompose(
                    read_bytes(sealed), path(name + ".key"), "PEM", run,
                    scratch)
                if content != message:
                    raise SystemExit("envelope: %s %s differs" % (name, cipher))
                checked += 1
            for scheme in sorted(montgomery_cms.SCHEMES):
                for ukm in (None, bytes(range(16))):
                    sealed = path("theirs.der")
                    with open(sealed, "wb") as handle:
                        handle.write(montgomery_cms.compose(
                            certificate, message, scheme, ukm, run=run,
                            scratch=scratch))
                    ours_opens(sealed, ["--private-key", path(name + ".pk8"),
                                        "--certificate", path(name + ".der")],
                               "composed %s %s" % (name, scheme))
                    checked += 1
    print("cms envelopes: %d agree" % checked)
    return bc_cms.diff(binary, lambda args, scratch: must(
        ossl(args, scratch), "openssl " + args[0]))


def diff_cms():
    """OpenSSL signs. This library takes the message apart, and OpenSSL
    verifies each signature over what this library says it covers."""
    saw("cms")
    binary = os.path.abspath(os.environ["GCERT_CMS_BIN"])
    checked = 0
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        message = b"".join(b"line %d of what is signed\n" % i for i in range(400))
        with open(path("message"), "wb") as handle:
            handle.write(message)
        serials = {}
        ders = {}
        for name, (genpkey, _) in CMS_SIGNERS.items():
            must(ossl(["genpkey"] + genpkey + ["-out", path(name + ".key")], scratch),
                 "genpkey")
            must(ossl(["req", "-x509", "-new", "-key", path(name + ".key"),
                       "-subj", "/CN=cms " + name, "-days", "30",
                       "-out", path(name + ".pem")], scratch), "req -x509")
            to_der(scratch, path(name + ".pem"), path(name + ".der"))
            ders[name] = read_bytes(path(name + ".der"))
            out = must(ossl(["x509", "-in", path(name + ".pem"), "-noout",
                             "-serial", "-pubkey"], scratch), "x509 -serial")
            text = out.stdout.decode("ascii")
            serials[name] = bytes.fromhex(
                text.split("=", 1)[1].split("\n", 1)[0]).lstrip(b"\0").hex()
            write(path(name + ".pub"), text.split("\n", 1)[1])

        def take_apart(message_path, out_dir):
            os.mkdir(out_dir)
            done = subprocess.run([binary, "extract", message_path, out_dir],
                                  capture_output=True)
            if done.returncode != 0:
                raise SystemExit("cms extract failed on %s: %s" % (
                    message_path, done.stderr.decode("utf-8", "replace")))
            signers = []
            for line in done.stdout.decode("ascii").splitlines():
                word, _, rest = line.partition(" ")
                if word == "signer":
                    signers.append({"index": int(rest.split()[0])})
                elif signers:
                    signers[-1].setdefault(word, rest)
            return done.stdout.decode("ascii"), signers

        def verifies(name, digest, signed_path, signature_path):
            if name == "ed25519":
                args = ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
                        path(name + ".pub"), "-in", signed_path,
                        "-sigfile", signature_path]
            else:
                args = ["dgst", "-" + digest, "-verify", path(name + ".pub"),
                        "-signature", signature_path, signed_path]
            return ossl(args, scratch).returncode == 0

        forms = (("detached", []), ("attached", ["-nodetach"]),
                 ("streamed", ["-nodetach", "-stream"]), ("keyid", ["-keyid"]),
                 ("noattr", ["-noattr"]), ("cades", ["-cades"]))
        cases = [([name], form, args) for name in CMS_SIGNERS
                 for form, args in forms
                 if not (name == "ed25519" and form == "noattr")]
        cases.append((["rsa", "p256"], "two", ["-nodetach", "-stream"]))
        for number, (names, form, args) in enumerate(cases):
            label = "%s %s" % ("+".join(names), form)
            signed = path("case%d.p7" % number)
            command = ["cms", "-sign", "-binary", "-in", path("message"),
                       "-outform", "DER", "-out", signed,
                       "-md", CMS_SIGNERS[names[0]][1]] + args
            for name in names:
                command += ["-signer", path(name + ".pem"),
                            "-inkey", path(name + ".key")]
            must(ossl(command, scratch), "cms -sign " + label)
            out_dir = path("case%d" % number)
            listing, signers = take_apart(signed, out_dir)

            def part(name):
                return read_bytes(os.path.join(out_dir, name))

            attached = "-nodetach" in args
            if attached != os.path.exists(os.path.join(out_dir, "content")):
                raise SystemExit("cms %s: detached or not is misread" % label)
            if attached and part("content") != message:
                raise SystemExit("cms %s: the content differs" % label)
            certs = sorted(part(n) for n in os.listdir(out_dir)
                           if n.startswith("cert"))
            if certs != sorted(ders[name] for name in names):
                raise SystemExit("cms %s: the certificates differ" % label)
            if len(signers) != len(names):
                raise SystemExit("cms %s: %d signers" % (label, len(signers)))
            matched = set()
            for signer in signers:
                prefix = os.path.join(out_dir, "signer%d" % signer["index"])
                if form == "keyid":
                    name = names[0]
                else:
                    name = [n for n in names if serials[n] == signer["serial"]][0]
                matched.add(name)
                # One digest for every signer of a message.
                digest = CMS_SIGNERS[names[0]][1]
                if form == "noattr":
                    ok = verifies(name, digest, path("message"),
                                  prefix + ".signature")
                else:
                    ok = (verifies(name, digest, prefix + ".input",
                                   prefix + ".signature") and
                          read_bytes(prefix + ".digest") ==
                          hashlib.new(digest, message).digest())
                if not ok:
                    raise SystemExit("cms %s: the signature of %s does not verify "
                                     "over what was reported" % (label, name))
                checked += 1
            if matched != set(names):
                raise SystemExit("cms %s: signers %s" % (label, sorted(matched)))

        # Signed attributes out of DER order, signed as they are sent. The
        # two forms this library reports must tell them apart.
        signed = path("case0.p7")
        listing, signers = take_apart(signed, path("order"))
        whole = read_bytes(signed)
        sorted_set = read_bytes(path("order/signer0.input"))
        signature = read_bytes(path("order/signer0.signature"))
        members = []
        body = sorted_set[2:] if sorted_set[1] < 128 else sorted_set[2 + (sorted_set[1] & 127):]
        head = len(sorted_set) - len(body)
        while body:
            if body[1] < 128:
                size = 2 + body[1]
            else:
                k = body[1] & 127
                size = 2 + k + int.from_bytes(body[2:2 + k], "big")
            members.append(body[:size])
            body = body[size:]
        turned = sorted_set[:head] + b"".join([members[1], members[0]] + members[2:])
        with open(path("turned"), "wb") as handle:
            handle.write(turned)
        must(ossl(["dgst", "-" + CMS_SIGNERS["rsa"][1], "-sign", path("rsa.key"),
                   "-out", path("turned.sig"), path("turned")], scratch), "dgst -sign")
        new_signature = read_bytes(path("turned.sig"))
        implicit = b"\xa0" + sorted_set[1:]
        if whole.count(implicit) != 1 or whole.count(signature) != 1:
            raise SystemExit("cms: cannot find what to replace")
        spliced = whole.replace(implicit, b"\xa0" + turned[1:]).replace(
            signature, new_signature)
        with open(path("turned.p7"), "wb") as handle:
            handle.write(spliced)
        listing, signers = take_apart(path("turned.p7"), path("turned.out"))
        prefix = path("turned.out/signer0")
        if "der 0" not in signers[0]["signed-attributes"]:
            raise SystemExit("cms: misordered attributes are reported as DER")
        if read_bytes(prefix + ".input") != sorted_set:
            raise SystemExit("cms: the DER form of misordered attributes differs")
        if read_bytes(prefix + ".received") != turned:
            raise SystemExit("cms: the received attributes differ")
        if not verifies("rsa", "sha256", prefix + ".received", prefix + ".signature"):
            raise SystemExit("cms: the received form does not verify")
        if verifies("rsa", "sha256", prefix + ".input", prefix + ".signature"):
            raise SystemExit("cms: a signature over another order verified")
        theirs = ossl(["cms", "-verify", "-binary", "-noverify", "-inform", "DER",
                       "-in", path("turned.p7"), "-content", path("message"),
                       "-out", os.devnull], scratch).returncode == 0
        print("cms: %d signatures verified over the reported octets; openssl cms "
              "-verify %s attributes signed out of DER order" % (
                  checked, "accepts" if theirs else "refuses"))
    return diff_cms_verify(binary)


# The SHA-2, SHA-3 and SHAKE verdicts: the key, what `openssl cms` can both
# sign and verify under it, and what only this library makes.
_SHA3 = ("sha3-224", "sha3-256", "sha3-384", "sha3-512")
_WIDE = ("sha3-256", "sha3-384", "sha3-512", "shake128", "shake256")
CMS_HASHES = (
    ("rsa", ("sha224",) + _SHA3, ("shake128", "shake256")),
    ("p256", ("sha224",) + _SHA3, ("shake128", "shake256")),
    ("p521", ("sha224",) + _SHA3, ("shake128", "shake256")),
    ("mldsa44", _WIDE, ()),
    ("slhshake", _WIDE, ()),
)


def pss_shake_verifies(key, message, signature, bits, scratch):
    """RSASSA-PSS-VERIFY (RFC 8017 9.1.2) with a SHAKE as hash and mask (RFC
    8702 3.2.1), for the signature no `openssl` command checks."""
    shake = hashlib.shake_128 if bits == 128 else hashlib.shake_256
    h_len = bits // 4
    text = must(ossl(["rsa", "-in", key, "-noout", "-modulus"], scratch),
                "rsa -modulus").stdout.decode("ascii")
    n = int(text.strip().split("=")[1], 16)
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    em = pow(int.from_bytes(signature, "big"), 65537, n).to_bytes(em_len, "big")
    masked, digest = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1]
    db = bytearray(a ^ b for a, b in
                   zip(masked, shake(digest).digest(len(masked))))
    db[0] &= 0xff >> (8 * em_len - em_bits)
    zeros = em_len - 2 * h_len - 2
    if em[-1] != 0xbc or db[:zeros + 1] != bytes(zeros) + b"\x01":
        return False
    salt = bytes(db[zeros + 1:])
    inner = bytes(8) + shake(message).digest(h_len) + salt
    return shake(inner).digest(h_len) == digest


def diff_cms_hashes(binary, scratch, ours, theirs, intact, path):
    """Each digest both ways, under the keys the verdicts above made."""
    made = 0
    for name, both, only_ours in CMS_HASHES:
        key, pem, der = (path(name + ".key"), path(name + ".pem"),
                         path(name + ".der"))
        for digest in both:
            signed = path("hash.p7")
            must(ossl(["cms", "-sign", "-binary", "-in", path("message"),
                       "-outform", "DER", "-out", signed, "-md", digest,
                       "-signer", pem, "-inkey", key], scratch),
                 "cms -sign %s %s" % (name, digest))
            intact("%s theirs %s" % (name, digest), ours(signed, "message"))
            options = [[digest]] + ([[digest, "pss"]] if name == "rsa" else [])
            for option in options:
                label = "%s ours %s" % (name, " ".join(option))
                signed = path("hash.p7")
                must(subprocess.run(
                    [binary, "sign", der, key, path("message"), signed,
                     "detached"] + option, capture_output=True), label)
                intact(label, ours(signed, "message"))
                if not theirs(signed, pem, "message", ["-cades"]):
                    raise SystemExit("cms %s: OpenSSL refuses it" % label)
                if theirs(signed, pem, "other", ["-cades"]):
                    raise SystemExit("cms %s: OpenSSL takes other content"
                                     % label)
                made += 1
            made += 1

        # The declared difference: OpenSSL's `cms` neither makes nor checks
        # RSA or ECDSA with a SHAKE. It still refuses, and the signature is
        # judged over the signed attributes: by `pkeyutl` for ECDSA, and by
        # the verification above for RSASSA-PSS.
        for digest in only_ours:
            bits = int(digest[len("shake"):])
            label = "%s ours %s" % (name, digest)
            signed = path("hash.p7")
            must(subprocess.run(
                [binary, "sign", der, key, path("message"), signed, "detached",
                 digest] + (["pss"] if name == "rsa" else []),
                capture_output=True), label)
            intact(label, ours(signed, "message"))
            if theirs(signed, pem, "message"):
                raise SystemExit("cms %s: OpenSSL now takes it; remove the "
                                 "declared difference" % label)
            parts = tempfile.mkdtemp(dir=scratch, prefix="parts")
            must(subprocess.run([binary, "extract", signed, parts],
                                capture_output=True), "extract")
            attributes = read_bytes(os.path.join(parts, "signer0.input"))
            signature = read_bytes(os.path.join(parts, "signer0.signature"))
            if name == "rsa":
                if not pss_shake_verifies(key, attributes, signature, bits,
                                          scratch):
                    raise SystemExit("cms %s: the signature is not one" % label)
            else:
                shake = hashlib.shake_128 if bits == 128 else hashlib.shake_256
                with open(path("digest"), "wb") as handle:
                    handle.write(shake(attributes).digest(bits // 4))
                public = path(name + ".pub")
                must(ossl(["x509", "-in", pem, "-pubkey", "-noout", "-out",
                           public], scratch), "x509 -pubkey")
                must(ossl(["pkeyutl", "-verify", "-pubin", "-inkey", public,
                           "-in", path("digest"), "-sigfile",
                           os.path.join(parts, "signer0.signature")], scratch),
                     "pkeyutl -verify " + label)
            made += 1
    return made


def der_tlv(tag, body):
    """One DER element."""
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def der_items(der):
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


PSS_PADDING = ["-sigopt", "rsa_padding_mode:pss"]


def pss_twins(scratch, path):
    """One RSA key under rsaEncryption (`rsa`), under id-RSASSA-PSS (`any`),
    and under id-RSASSA-PSS limited to MGF1 over SHA-384 (`lim`) or over
    SHA-256 (`lim256`), each with SHA-256 and a salt of 32 or more; a
    self-signed certificate of each, all of one name."""
    def run(*args):
        must(ossl(list(args), scratch), " ".join(args))

    def pk8(name):
        run("pkcs8", "-topk8", "-nocrypt", "-in", path(name + ".key"),
            "-outform", "DER", "-out", path(name + ".p8"))
        return read_bytes(path(name + ".p8"))

    run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
        "-out", path("rsa.key"))
    plain = der_items(pk8("rsa"))
    for name, mgf in (("lim", "sha384"), ("lim256", "sha256")):
        run("genpkey", "-algorithm", "RSA-PSS", "-pkeyopt",
            "rsa_keygen_bits:2048", "-pkeyopt", "rsa_pss_keygen_md:sha256",
            "-pkeyopt", "rsa_pss_keygen_mgf1_md:" + mgf, "-pkeyopt",
            "rsa_pss_keygen_saltlen:32", "-out", path("shape.key"))
        limit = der_items(pk8("shape"))[1]
        for twin, algorithm in ((name, limit),
                                ("any", der_tlv(0x30, der_items(limit)[0]))):
            with open(path(twin + ".p8"), "wb") as handle:
                handle.write(der_tlv(0x30, plain[0] + algorithm + plain[2]))
            run("pkey", "-inform", "DER", "-in", path(twin + ".p8"), "-out",
                path(twin + ".key"))
    for name in ("rsa", "any", "lim", "lim256"):
        run("req", "-x509", "-new", "-key", path(name + ".key"), "-subj",
            "/CN=twin", "-days", "30", "-set_serial", "4096", "-out",
            path(name + ".pem"))
        run("x509", "-in", path(name + ".pem"), "-outform", "DER", "-out",
            path(name + ".der"))


def diff_pss():
    """RSASSA-PSS and its parameters: what a signature says, which keys take
    it, and, the other way, what this library signs and writes."""
    bins = {name: os.environ.get("GCERT_%s_BIN" % name.upper(), "")
            for name in ("x509", "chain", "signature", "cms", "pkcs8")}
    if not all(bins.values()):
        sys.stderr.write("GCERT_*_BIN unset: the PSS comparison needs them\n")
        return 1
    scratch = tempfile.mkdtemp(prefix="pss")

    def path(name):
        return os.path.join(scratch, name)

    def run(*args):
        must(ossl(list(args), scratch), " ".join(args))

    def ours(name, *args):
        return subprocess.run([bins[name], *args], capture_output=True,
                              text=True)

    pss_twins(scratch, path)
    anchors = ("rsa", "any", "lim", "lim256")
    with open(path("message"), "wb") as handle:
        handle.write(b"a message under a salted signature\n")
    run("req", "-new", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-keyout", path("leaf.key"),
        "-subj", "/CN=leaf", "-out", path("leaf.csr"))

    signatures = [("pkcs1", None)]
    for digest, size in (("sha1", 20), ("sha224", 28), ("sha256", 32),
                         ("sha384", 48), ("sha512", 64)):
        for mgf in sorted({digest, "sha1", "sha256", "sha384"}):
            signatures.append(("%s-%s" % (digest, mgf), (digest, mgf, size)))
    for salt in (0, 20, 31, 33, 222):
        for mgf in ("sha256", "sha384"):
            signatures.append(("salt%d-%s" % (salt, mgf),
                               ("sha256", mgf, salt)))

    verdicts = accepted = 0
    for label, params in signatures:
        if params is None:
            options = ["-sha256"]
        else:
            digest, mgf, salt = params
            options = ["-" + digest, *PSS_PADDING, "-sigopt",
                       "rsa_mgf1_md:" + mgf, "-sigopt",
                       "rsa_pss_saltlen:%d" % salt]
        run("x509", "-req", "-in", path("leaf.csr"), "-CA", path("rsa.pem"),
            "-CAkey", path("rsa.key"), "-set_serial", "7", "-days", "30",
            *options, "-out", path("leaf.pem"))
        run("x509", "-in", path("leaf.pem"), "-outform", "DER", "-out",
            path("leaf.der"))
        shown = ours("x509", path("leaf.der"))
        lines = [line for line in shown.stdout.splitlines()
                 if line.startswith("signature-pss")]
        want = [] if params is None else ["signature-pss %s %s %d" % params]
        if shown.returncode != 0 or lines != want:
            raise SystemExit("pss %s: read as %r" % (label, shown.stdout))
        now = str(int(time.time()) + 60)  # past this leaf's notBefore
        for anchor in anchors:
            theirs = ossl(["verify", "-partial_chain", "-CAfile",
                           path(anchor + ".pem"), path("leaf.pem")],
                          scratch).returncode == 0
            mine = ours("chain", now, "0", path(anchor + ".pem"),
                        path("leaf.der")).returncode == 0
            # The declared difference: no link is trusted over SHA-1, for the
            # message or for the mask.
            sha1 = params is not None and "sha1" in params[:2]
            if mine != (theirs and not sha1):
                raise SystemExit("pss %s under %s: OpenSSL %s, here %s"
                                 % (label, anchor, theirs, mine))
            verdicts += 1
            accepted += mine
    # SHA-3 as a parameter: `openssl` signs data with it but writes no
    # certificate, so one is assembled around a signature it made.
    run("x509", "-req", "-in", path("leaf.csr"), "-CA", path("rsa.pem"),
        "-CAkey", path("rsa.key"), "-set_serial", "7", "-days", "30",
        "-sha256", *PSS_PADDING, "-outform", "DER", "-out", path("leaf.der"))
    tbs_fields = der_items(der_items(read_bytes(path("leaf.der")))[0])
    for digest, size, arc in (("sha3-224", 28, 7), ("sha3-256", 32, 8),
                              ("sha3-384", 48, 9), ("sha3-512", 64, 10)):
        # A SHA-3 identifier has no parameters (RFC 9688).
        hash_id = der_tlv(0x30, der_tlv(
            0x06, bytes.fromhex("6086480165030402") + bytes([arc])))
        mask_id = der_tlv(0x30, der_tlv(
            0x06, bytes.fromhex("2a864886f70d010108")) + hash_id)
        algorithm = der_tlv(0x30, der_tlv(
            0x06, bytes.fromhex("2a864886f70d01010a")) + der_tlv(
                0x30, der_tlv(0xa0, hash_id) + der_tlv(0xa1, mask_id)
                + der_tlv(0xa2, der_tlv(0x02, bytes([size])))))
        tbs = der_tlv(0x30, b"".join(tbs_fields[:2]) + algorithm
                      + b"".join(tbs_fields[3:]))
        with open(path("tbs"), "wb") as handle:
            handle.write(tbs)
        run("dgst", "-" + digest, "-sign", path("rsa.key"), "-sigopt",
            "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:%d" % size,
            "-sigopt", "rsa_mgf1_md:" + digest, "-out", path("sig"),
            path("tbs"))
        with open(path("leaf.der"), "wb") as handle:
            handle.write(der_tlv(0x30, tbs + algorithm + der_tlv(
                0x03, b"\0" + read_bytes(path("sig")))))
        run("x509", "-inform", "DER", "-in", path("leaf.der"), "-out",
            path("leaf.pem"))
        now = str(int(time.time()) + 60)
        for anchor in anchors:
            theirs = ossl(["verify", "-partial_chain", "-CAfile",
                           path(anchor + ".pem"), path("leaf.pem")],
                          scratch).returncode == 0
            mine = ours("chain", now, "0", path(anchor + ".pem"),
                        path("leaf.der")).returncode == 0
            # The limited keys name SHA-256.
            if mine != theirs or mine != (anchor in ("rsa", "any")):
                raise SystemExit("pss %s under %s: OpenSSL %s, here %s"
                                 % (digest, anchor, theirs, mine))
            verdicts += 1
            accepted += mine
    # A comparison in which nothing passes, or everything does, says nothing.
    if not 20 < accepted < verdicts - 20:
        raise SystemExit("pss: %d of %d accepted" % (accepted, verdicts))

    for digest, size in (("sha256", 32), ("sha384", 48), ("sha512", 64)):
        scheme = "rsa-pss-pss-" + digest
        run("x509", "-in", path("any.pem"), "-pubkey", "-noout", "-out",
            path("any.pub"))
        options = ["-sigopt", "rsa_padding_mode:pss", "-sigopt",
                   "rsa_pss_saltlen:%d" % size]
        must(ours("signature", "sign", path("any.key"), scheme,
                  path("message"), path("sig")), scheme)
        run("dgst", "-" + digest, "-verify", path("any.pub"), *options,
            "-signature", path("sig"), path("message"))
        run("dgst", "-" + digest, "-sign", path("any.key"), *options, "-out",
            path("sig"), path("message"))
        must(ours("signature", "verify", path("any.der"), scheme,
                  path("message"), path("sig")), "verify " + scheme)

    for name, digests in (("any", ("sha256", "sha384", "sha512")),
                          ("lim", ("sha256",)), ("lim256", ("sha256",))):
        must(ours("pkcs8", "write", path(name + ".key"), "-",
                  path("written.p8")), "pkcs8 write " + name)
        run("pkcs8", "-topk8", "-nocrypt", "-in", path(name + ".key"),
            "-outform", "DER", "-out", path("theirs.p8"))
        if read_bytes(path("written.p8")) != read_bytes(path("theirs.p8")):
            raise SystemExit("pss %s: the key is written differently" % name)
        for digest in digests:
            signed = path("signed.p7")
            must(ours("cms", "sign", path(name + ".der"), path(name + ".key"),
                      path("message"), signed, "detached", digest),
                 "cms sign %s %s" % (name, digest))
            run("cms", "-verify", "-binary", "-inform", "DER", "-in", signed,
                "-content", path("message"), "-certfile", path(name + ".pem"),
                "-CAfile", path(name + ".pem"), "-purpose", "any", "-out",
                path("content.out"))
            run("cms", "-sign", "-binary", "-in", path("message"), "-md",
                digest, "-signer", path(name + ".pem"), "-inkey",
                path(name + ".key"), "-keyopt", "rsa_padding_mode:pss",
                "-outform", "DER", "-out", signed)
            must(ours("cms", "verify", signed, "--content", path("message")),
                 "cms verify %s %s" % (name, digest))
    if ours("cms", "sign", path("lim.der"), path("lim.key"), path("message"),
            path("signed.p7"), "detached", "sha384").returncode == 0:
        raise SystemExit("pss: a limited key signed under another digest")
    print("pss %d path verdicts, %d accepted; keys, schemes and cms both ways"
          % (verdicts, accepted))
    return 0


def diff_hashes():
    """Certificates, encrypted keys and archives under SHA-224 and SHA-3, made
    by OpenSSL and judged here."""
    chain_bin = os.environ.get("GCERT_CHAIN_BIN", "")
    pkcs8_bin = os.environ.get("GCERT_PKCS8_BIN", "")
    pkcs12_bin = os.environ.get("GCERT_PKCS12_BIN", "")
    if not (chain_bin and pkcs8_bin and pkcs12_bin):
        sys.stderr.write("hashes: the chain, pkcs8 and pkcs12 examples are "
                         "needed\n")
        return 1
    made = 0
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        write(path("ca.ext"), "basicConstraints=critical,CA:true\n"
              "keyUsage=critical,keyCertSign\n")
        write(path("leaf.ext"), "keyUsage=critical,digitalSignature\n")
        keys = {"rsa": ["-algorithm", "RSA", "-pkeyopt",
                        "rsa_keygen_bits:2048"],
                "p384": ["-algorithm", "EC", "-pkeyopt",
                         "ec_paramgen_curve:P-384"]}
        for name, genpkey in keys.items():
            must(ossl(["genpkey"] + genpkey + ["-out", path(name + ".key")],
                      scratch), "genpkey")
        now = str(int(time.time()) + 60)
        for name in keys:
            for digest in ("sha224",) + _SHA3:
                key = path(name + ".key")
                must(ossl(["req", "-x509", "-new", "-key", key, "-subj",
                           "/CN=hash ca", "-days", "30", "-" + digest,
                           "-addext", "basicConstraints=critical,CA:true",
                           "-addext", "keyUsage=critical,keyCertSign", "-out",
                           path("ca.pem")], scratch), "req -x509")
                must(ossl(["req", "-new", "-key", key, "-subj", "/CN=leaf",
                           "-out", path("leaf.csr")], scratch), "req")
                must(ossl(["x509", "-req", "-in", path("leaf.csr"), "-CA",
                           path("ca.pem"), "-CAkey", key, "-days", "20",
                           "-" + digest, "-extfile", path("leaf.ext"), "-out",
                           path("leaf.pem")], scratch), "x509 -req")
                to_der(scratch, path("leaf.pem"), path("leaf.der"))
                done = subprocess.run(
                    [chain_bin, now, "0", path("ca.pem"), path("leaf.der")],
                    capture_output=True)
                if done.returncode != 0 or not done.stdout.startswith(b"ok"):
                    raise SystemExit("hashes %s %s: this library says %r"
                                     % (name, digest, done.stdout))
                made += 1

        for prf in ("hmacWithSHA224", "hmac-sha3-224", "hmac-sha3-256",
                    "hmac-sha3-384", "hmac-sha3-512"):
            must(ossl(["pkcs8", "-topk8", "-in", path("p384.key"), "-v2",
                       "aes-256-cbc", "-v2prf", prf, "-passout", "pass:word",
                       "-outform", "DER", "-out", path("p8")], scratch),
                 "pkcs8 " + prf)
            done = subprocess.run([pkcs8_bin, "decrypt", "word", path("p8")],
                                  capture_output=True, text=True)
            if done.returncode != 0 or done.stdout.strip() != "p384":
                raise SystemExit("hashes pkcs8 %s: %r" % (prf, done.stdout))
            made += 1

        must(ossl(["pkcs12", "-export", "-inkey", path("p384.key"), "-in",
                   path("ca.pem"), "-macalg", "sha224", "-passout",
                   "pass:word", "-out", path("p12")], scratch), "pkcs12")
        done = subprocess.run([pkcs12_bin, "word", path("p12")],
                              capture_output=True, text=True)
        if done.returncode != 0 or not done.stdout.startswith("p384"):
            raise SystemExit("hashes pkcs12 sha224: %r" % done.stdout)
        made += 1
    print("hashes: %d certificates, keys and archives agree" % made)
    return 0


# Keys OpenSSL makes for the verdicts: name, genpkey arguments, the digest
# `openssl cms -sign` is told (it has none of its own for the last three), and
# the options this library signs with besides detached and attached.
CMS_VERDICT_KEYS = (
    ("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha256",
     ([], ["pss"], ["key-id"], ["no-attributes"])),
    ("p256", CMS_SIGNERS["p256"][0], "sha256", ([], ["key-id"], ["no-attributes"])),
    ("p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha384",
     ([],)),
    ("p521", CMS_SIGNERS["p521"][0], "sha512", ([],)),
    ("ed25519", CMS_SIGNERS["ed25519"][0], "sha512", ([], ["no-attributes"])),
    ("mldsa44", ["-algorithm", "ML-DSA-44"], "sha512", ([], ["no-attributes"])),
    ("mldsa87", ["-algorithm", "ML-DSA-87"], "sha512", ([],)),
    ("slhsha2", ["-algorithm", "SLH-DSA-SHA2-128f"], "sha256", ([],)),
    ("slhshake", ["-algorithm", "SLH-DSA-SHAKE-128f"], "sha512", ([],)),
)


# The key types of CMS_VERDICT_KEYS whose signature takes no digest first.
CMS_PURE = ("ed25519", "mldsa44")


def diff_cms_verify(binary):
    """The verdicts, both ways: what OpenSSL signs this library verifies and
    what this library signs OpenSSL verifies; and what is changed afterwards,
    both refuse."""
    made = refused = 0
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        message = b"".join(b"line %d of what is signed\n" % i for i in range(400))
        for name in ("message", "other"):
            with open(path(name), "wb") as handle:
                handle.write(message if name == "message"
                             else message.replace(b"line", b"Line"))

        def ours(signed, content=None):
            command = [binary, "verify", signed]
            if content is not None:
                command += ["--content", path(content)]
            done = subprocess.run(command, capture_output=True)
            return done.returncode, done.stdout.decode("ascii", "replace")

        def theirs(signed, anchor, content=None, extra=()):
            command = ["cms", "-verify", "-binary", "-inform", "DER", "-in",
                       signed, "-CAfile", anchor, "-purpose", "any", "-out",
                       path("out")] + list(extra)
            if content is not None:
                command += ["-content", path(content)]
            done = ossl(command, scratch)
            return done.returncode == 0

        def intact(label, result):
            code, text = result
            if code != 0 or "integrity intact signature verifies problems 0 " \
                    not in text:
                raise SystemExit("cms %s: this library says %r" % (label, text))

        def not_good(label, result, *words):
            code, text = result
            if code == 0 or not all(word in text for word in words):
                raise SystemExit("cms %s: this library says %r" % (label, text))

        for name, genpkey, digest, options in CMS_VERDICT_KEYS:
            key, pem, der = (path(name + ".key"), path(name + ".pem"),
                             path(name + ".der"))
            must(ossl(["genpkey"] + genpkey + ["-out", key], scratch), "genpkey")
            must(ossl(["req", "-x509", "-new", "-key", key, "-subj",
                       "/CN=cms " + name, "-days", "30", "-addext",
                       "keyUsage=critical,digitalSignature", "-addext",
                       "basicConstraints=critical,CA:true", "-out", pem],
                      scratch), "req -x509")
            to_der(scratch, pem, der)

            # Theirs to ours.
            for form, args in (("detached", []), ("attached", ["-nodetach"]),
                               ("streamed", ["-nodetach", "-stream"]),
                               ("cades", ["-cades", "-nodetach"])):
                signed = path("theirs.p7")
                must(ossl(["cms", "-sign", "-binary", "-in", path("message"),
                           "-outform", "DER", "-out", signed, "-md", digest,
                           "-signer", pem, "-inkey", key] + args, scratch),
                     "cms -sign %s %s" % (name, form))
                intact("%s theirs %s" % (name, form),
                       ours(signed, None if "-nodetach" in args else "message"))
                made += 1

            # Ours to theirs.
            for option in options:
                for detached in ([], ["detached"]):
                    label = "%s ours %s" % (name, " ".join(option + detached))
                    signed = path("ours.p7")
                    done = subprocess.run(
                        [binary, "sign", der, key, path("message"), signed]
                        + option + detached, capture_output=True)
                    if done.returncode != 0:
                        raise SystemExit("cms %s: %s" % (label, done.stderr))
                    content = "message" if detached else None
                    intact(label, ours(signed, content))
                    # -cades checks the signing certificate attribute too.
                    extra = [] if "no-attributes" in option else ["-cades"]
                    if "key-id" in option:
                        extra += ["-certfile", pem]
                    made += 1
                    # OpenSSL's `cms` command neither signs nor verifies a
                    # message without signed attributes under a key that
                    # takes no digest, though RFC 8419 and RFC 9882 allow
                    # one. The declared difference: it still refuses, and the
                    # signature is judged over the content itself instead.
                    if "no-attributes" in option and name in CMS_PURE:
                        if theirs(signed, pem, content, extra):
                            raise SystemExit("cms %s: OpenSSL now takes it; "
                                             "remove the declared difference"
                                             % label)
                        parts = tempfile.mkdtemp(dir=scratch, prefix="parts")
                        must(subprocess.run([binary, "extract", signed, parts],
                                            capture_output=True), "extract")
                        public = path(name + ".pub")
                        must(ossl(["x509", "-in", pem, "-pubkey", "-noout",
                                   "-out", public], scratch), "x509 -pubkey")
                        must(ossl(["pkeyutl", "-verify", "-rawin", "-pubin",
                                   "-inkey", public, "-in", path("message"),
                                   "-sigfile", os.path.join(
                                       parts, "signer0.signature")], scratch),
                             "pkeyutl -verify " + label)
                        continue
                    if not theirs(signed, pem, content, extra):
                        raise SystemExit("cms %s: OpenSSL refuses it" % label)
                    if content is None and read_bytes(path("out")) != message:
                        raise SystemExit("cms %s: the content differs" % label)

                    # A time-stamp added afterwards disturbs nothing.
                    stamped = path("stamped.p7")
                    with open(path("token"), "wb") as handle:
                        handle.write(b"\x30\x03\x02\x01\x07")
                    done = subprocess.run(
                        [binary, "attach", signed, "0", path("token"), stamped],
                        capture_output=True)
                    if done.returncode != 0:
                        raise SystemExit("cms %s: attach %s" % (label, done.stderr))
                    intact(label + " stamped", ours(stamped, content))
                    if "time-stamps 1" not in ours(stamped, content)[1]:
                        raise SystemExit("cms %s: the time-stamp is lost" % label)
                    if not theirs(stamped, pem, content, extra):
                        raise SystemExit("cms %s: OpenSSL refuses it stamped" % label)

                    if detached:
                        # Other content.
                        not_good(label + " other content", ours(signed, "other"))
                        if theirs(signed, pem, "other", extra):
                            raise SystemExit("cms %s: OpenSSL takes other content" % label)
                        # One bit of the signature.
                        parts = tempfile.mkdtemp(dir=scratch, prefix="parts")
                        must(subprocess.run([binary, "extract", signed, parts],
                                            capture_output=True), "extract")
                        signature = read_bytes(os.path.join(parts, "signer0.signature"))
                        whole = read_bytes(signed)
                        broken = bytearray(signature)
                        broken[len(broken) // 2] ^= 4
                        with open(path("broken.p7"), "wb") as handle:
                            handle.write(whole.replace(signature, bytes(broken)))
                        not_good(label + " broken", ours(path("broken.p7"), content),
                                 "signature fails")
                        if theirs(path("broken.p7"), pem, content, extra):
                            raise SystemExit("cms %s: OpenSSL takes a broken signature" % label)
                        refused += 2

            # Weak digests verify here and are called weak.
            if name in ("rsa", "p256"):
                for weak in ("sha1", "md5") if name == "rsa" else ("sha1",):
                    signed = path("weak.p7")
                    must(ossl(["cms", "-sign", "-binary", "-in", path("message"),
                               "-outform", "DER", "-out", signed, "-md", weak,
                               "-nodetach", "-signer", pem, "-inkey", key],
                              scratch), "cms -sign " + weak)
                    # Verifies, and the example exits 1 for the weakness.
                    code, text = ours(signed)
                    if code != 1 or "integrity intact signature verifies " \
                            "problems 0 " not in text:
                        raise SystemExit("cms %s %s: this library says %r"
                                         % (name, weak, text))
                    # GCERT_CMS_WEAK_DIGEST, with GCERT_CMS_WEAK_MD5 for MD5.
                    if "weaknesses %d " % (9 if weak == "md5" else 1) not in text:
                        raise SystemExit("cms %s %s: not called weak" % (name, weak))
                    made += 1

        made += diff_cms_hashes(binary, scratch, ours, theirs, intact, path)

        # Parts moved between two messages of one signer over two contents.
        swapped = []
        for content in ("message", "other"):
            signed = path(content + ".p7")
            must(ossl(["cms", "-sign", "-binary", "-in", path(content),
                       "-outform", "DER", "-out", signed, "-md", "sha256",
                       "-signer", path("rsa.pem"), "-inkey", path("rsa.key")],
                      scratch), "cms -sign")
            parts = path(content + ".parts")
            os.mkdir(parts)
            must(subprocess.run([binary, "extract", signed, parts],
                                capture_output=True), "extract")
            swapped.append((read_bytes(signed),
                            b"\xa0" + read_bytes(parts + "/signer0.input")[1:],
                            read_bytes(parts + "/signer0.signature")))
        (first, first_attributes, first_signature) = swapped[0]
        (_, other_attributes, other_signature) = swapped[1]
        if len(first_attributes) != len(other_attributes):
            raise SystemExit("cms: the two attribute sets differ in length")
        for label, whole, words in (
                ("attributes swapped",
                 first.replace(first_attributes, other_attributes),
                 ("signature fails",)),
                ("attributes and signature swapped",
                 first.replace(first_attributes, other_attributes)
                 .replace(first_signature, other_signature),
                 ("integrity altered", "signature verifies"))):
            with open(path("swap.p7"), "wb") as handle:
                handle.write(whole)
            not_good(label, ours(path("swap.p7"), "message"), *words)
            if theirs(path("swap.p7"), path("rsa.pem"), "message"):
                raise SystemExit("cms %s: OpenSSL takes it" % label)
            refused += 1

        # The certificate replaced by another of the same key, name and serial:
        # only the signing certificate attribute can tell.
        serial = "0x1234"
        for name, days in (("first", "30"), ("second", "40")):
            must(ossl(["req", "-x509", "-new", "-key", path("rsa.key"), "-subj",
                       "/CN=cms twin", "-set_serial", serial, "-days", days,
                       "-out", path(name + ".pem")], scratch), "req -x509")
            to_der(scratch, path(name + ".pem"), path(name + ".der"))
        must(subprocess.run([binary, "sign", path("first.der"), path("rsa.key"),
                             path("message"), path("twin.p7")],
                            capture_output=True), "cms sign")
        intact("twin", ours(path("twin.p7")))
        whole = read_bytes(path("twin.p7"))
        first_cert = read_bytes(path("first.der"))
        second_cert = read_bytes(path("second.der"))
        if len(first_cert) != len(second_cert) or whole.count(first_cert) != 1:
            raise SystemExit("cms: cannot put the twin certificate in")
        with open(path("twinned.p7"), "wb") as handle:
            handle.write(whole.replace(first_cert, second_cert))
        not_good("twin", ours(path("twinned.p7")), "signature fails", "problems 800 ")
        if theirs(path("twinned.p7"), path("second.pem"), None, ["-cades"]):
            raise SystemExit("cms twin: OpenSSL -cades takes the other certificate")
        refused += 1
    print("cms: %d messages verified in both directions' verdicts, %d altered "
          "ones refused by both" % (made, refused))
    return 0


def diff_pkcs8_encrypted():
    for curve, kind, digest in CONTAINER_CURVES:
        if diff_pkcs8_encrypted_on(curve, kind, digest) != 0:
            return 1
    return 0


def diff_pkcs8_encrypted_on(curve, kind, digest):
    """OpenSSL encrypts a key. This library decrypts it and names the kind."""
    binary = os.environ["GCERT_PKCS8_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-p8-")
    try:
        key = os.path.join(scratch, "key.pem")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "genpkey", "-algorithm", "EC",
            "-pkeyopt", "ec_paramgen_curve:" + curve, "-out", key,
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        schemes = (
            ("pbes2", ["-v2", "aes-256-cbc"]),
            ("pbes1", ["-provider", "legacy", "-provider", "default",
                "-v1", "PBE-SHA1-3DES"]),
        )
        for name, arguments in schemes:
            out = os.path.join(scratch, name + ".p8")
            written = subprocess.run(oracle_env.command("openssl", [
                "openssl", "pkcs8", "-topk8", "-in", key, "-outform", "DER",
                "-out", out, "-passout", "pass:secret"] + arguments,
                scratch=scratch), capture_output=True)
            if written.returncode != 0:
                sys.stderr.write(written.stderr.decode("utf-8", "replace"))
                return 1
            named = subprocess.run(
                [binary, "decrypt", "secret", out], capture_output=True, text=True)
            if named.returncode != 0 or named.stdout.strip() != kind:
                sys.stderr.write("pkcs8 %s is %r\n" % (name, named.stdout.strip()))
                return 1
            print("pkcs8 %s %s" % (name, kind))
    finally:
        shutil.rmtree(scratch)
    return 0


def diff_pkcs12():
    for curve, kind, digest in CONTAINER_CURVES:
        if diff_pkcs12_on(curve, kind, digest) != 0:
            return 1
    return 0


def diff_pkcs12_on(curve, kind, digest):
    saw("pkcs12")
    binary = os.environ["GCERT_PKCS12_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-p12-")
    try:
        key = os.path.join(scratch, "key.pem")
        cert = os.path.join(scratch, "cert.pem")
        der = os.path.join(scratch, "cert.der")
        archive = os.path.join(scratch, "out.p12")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:" + curve, "-keyout", key,
            "-" + digest, "-out", cert, "-nodes", "-days", "2", "-subj", "/CN=oracle",
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        written = subprocess.run(oracle_env.command("openssl", [
            "openssl", "x509", "-in", cert, "-outform", "DER", "-out", der,
        ], scratch=scratch), capture_output=True)
        if written.returncode != 0:
            sys.stderr.write(written.stderr.decode("utf-8", "replace"))
            return 1
        with open(der, "rb") as handle:
            cert_hex = handle.read().hex()
        exported = subprocess.run(oracle_env.command("openssl", [
            "openssl", "pkcs12", "-export", "-inkey", key, "-in", cert,
            "-out", archive, "-passout", "pass:secret",
            "-keypbe", "AES-256-CBC", "-certpbe", "AES-256-CBC",
        ], scratch=scratch), capture_output=True)
        if exported.returncode != 0:
            sys.stderr.write(exported.stderr.decode("utf-8", "replace"))
            return 1
        opened = subprocess.run(
            [binary, "secret", archive], capture_output=True, text=True)
        lines = opened.stdout.splitlines()
        if opened.returncode != 0 or len(lines) != 2 or lines[0] != kind + " 1" \
                or not compare.hex_equal(lines[1], cert_hex):
            sys.stderr.write("pkcs12 is %r\n" % opened.stdout.strip())
            return 1
        print("pkcs12 %s 1" % kind)
    finally:
        shutil.rmtree(scratch)
    return 0


def diff_crl():
    for curve, kind, digest in CONTAINER_CURVES:
        if diff_crl_on(curve, kind, digest) != 0:
            return 1
    return 0


def diff_crl_on(curve, kind, digest):
    saw("crl")
    binary = os.environ["GCERT_CRL_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-crl-")
    try:
        key = os.path.join(scratch, "ca.key")
        cert = os.path.join(scratch, "ca.pem")
        der = os.path.join(scratch, "ca.der")
        crl_pem = os.path.join(scratch, "crl.pem")
        crl_der = os.path.join(scratch, "crl.der")
        config = os.path.join(scratch, "ca.cnf")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:" + curve, "-keyout", key,
            "-" + digest, "-out", cert, "-nodes", "-days", "2", "-subj", "/CN=ca",
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        with open(config, "w", encoding="utf-8") as handle:
            handle.write(
                "[ca]\ndefault_ca = CA_default\n"
                "[CA_default]\ndatabase = %s\ncrlnumber = %s\n"
                "default_md = %s\ndefault_crl_days = 1\n" % (
                    os.path.join(scratch, "index.txt"),
                    os.path.join(scratch, "crlnumber"), digest))
        with open(os.path.join(scratch, "index.txt"), "w", encoding="utf-8") as handle:
            handle.write("R\t270101120000Z\t260101120000Z\t01\tunknown\t/CN=leaf\n")
        with open(os.path.join(scratch, "crlnumber"), "w", encoding="utf-8") as handle:
            handle.write("02\n")
        issued = subprocess.run(oracle_env.command("openssl", [
            "openssl", "ca", "-gencrl", "-config", config,
            "-keyfile", key, "-cert", cert, "-out", crl_pem,
        ], scratch=scratch), capture_output=True)
        if issued.returncode != 0:
            sys.stderr.write(issued.stderr.decode("utf-8", "replace"))
            return 1
        written = subprocess.run(oracle_env.command("openssl", [
            "openssl", "crl", "-in", crl_pem, "-outform", "DER", "-out", crl_der,
        ], scratch=scratch), capture_output=True)
        if written.returncode != 0:
            sys.stderr.write(written.stderr.decode("utf-8", "replace"))
            return 1
        shown = subprocess.run(oracle_env.command("openssl", [
            "openssl", "x509", "-in", cert, "-outform", "DER", "-out", der,
        ], scratch=scratch), capture_output=True)
        dated = subprocess.run(oracle_env.command("openssl", [
            "openssl", "crl", "-in", crl_der, "-inform", "DER",
            "-noout", "-lastupdate",
        ], scratch=scratch), capture_output=True, text=True)
        if shown.returncode != 0 or dated.returncode != 0:
            sys.stderr.write(dated.stderr)
            return 1
        stamp = openssl_unix(dated.stdout.split("=", 1)[1].strip())
        opened = subprocess.run(
            [binary, crl_der, der, "01"], capture_output=True, text=True)
        if opened.returncode != 0 or opened.stdout.strip() != "signed %s" % stamp:
            sys.stderr.write("crl is %r, openssl says %s\n" % (
                opened.stdout.strip(), stamp))
            return 1
        print("crl %s signed %s" % (kind, stamp))
    finally:
        shutil.rmtree(scratch)
    return 0


def diff_ocsp():
    for curve, kind, digest in CONTAINER_CURVES:
        if diff_ocsp_on(curve, kind, digest) != 0:
            return 1
    return 0


def diff_ocsp_on(curve, kind, digest):
    saw("ocsp")
    binary = os.environ["GCERT_OCSP_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-ocsp-")
    try:
        key = os.path.join(scratch, "ca.key")
        cert = os.path.join(scratch, "ca.pem")
        der = os.path.join(scratch, "ca.der")
        leaf_key = os.path.join(scratch, "leaf.key")
        leaf_csr = os.path.join(scratch, "leaf.csr")
        leaf = os.path.join(scratch, "leaf.pem")
        request = os.path.join(scratch, "req.der")
        response = os.path.join(scratch, "resp.der")
        made = subprocess.run(oracle_env.command("openssl", [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:" + curve, "-keyout", key,
            "-" + digest, "-out", cert, "-nodes", "-days", "2", "-subj", "/CN=ca",
        ], scratch=scratch), capture_output=True)
        if made.returncode != 0:
            sys.stderr.write(made.stderr.decode("utf-8", "replace"))
            return 1
        asked = subprocess.run(oracle_env.command("openssl", [
            "openssl", "req", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:" + curve, "-keyout", leaf_key,
            "-out", leaf_csr, "-nodes", "-subj", "/CN=leaf",
        ], scratch=scratch), capture_output=True)
        if asked.returncode != 0:
            sys.stderr.write(asked.stderr.decode("utf-8", "replace"))
            return 1
        signed = subprocess.run(oracle_env.command("openssl", [
            "openssl", "x509", "-req", "-in", leaf_csr, "-CA", cert,
            "-CAkey", key, "-set_serial", "01", "-out", leaf, "-days", "1",
        ], scratch=scratch), capture_output=True)
        if signed.returncode != 0:
            sys.stderr.write(signed.stderr.decode("utf-8", "replace"))
            return 1
        requested = subprocess.run(oracle_env.command("openssl", [
            "openssl", "ocsp", "-issuer", cert, "-cert", leaf,
            "-reqout", request, "-no_nonce",
        ], scratch=scratch), capture_output=True)
        if requested.returncode != 0:
            sys.stderr.write(requested.stderr.decode("utf-8", "replace"))
            return 1
        with open(os.path.join(scratch, "index.txt"), "w", encoding="utf-8") as handle:
            handle.write("R\t270101120000Z\t260101120000Z\t01\tunknown\t/CN=leaf\n")
        answered = subprocess.run(oracle_env.command("openssl", [
            "openssl", "ocsp", "-index", os.path.join(scratch, "index.txt"),
            "-CA", cert, "-rsigner", cert, "-rkey", key, "-rmd", digest,
            "-reqin", request, "-respout", response, "-no_nonce",
        ], scratch=scratch), capture_output=True)
        if answered.returncode != 0:
            sys.stderr.write(answered.stderr.decode("utf-8", "replace"))
            return 1
        shown = subprocess.run(oracle_env.command("openssl", [
            "openssl", "x509", "-in", cert, "-outform", "DER", "-out", der,
        ], scratch=scratch), capture_output=True)
        text = subprocess.run(oracle_env.command("openssl", [
            "openssl", "ocsp", "-respin", response, "-text", "-noverify",
        ], scratch=scratch), capture_output=True, text=True)
        if shown.returncode != 0 or text.returncode != 0:
            sys.stderr.write(text.stderr)
            return 1
        when = None
        for line in text.stdout.splitlines():
            line = line.strip()
            if line.startswith("Revocation Time:"):
                when = openssl_unix(line.split(":", 1)[1].strip())
        if when is None:
            sys.stderr.write(text.stdout)
            return 1
        opened = subprocess.run(
            [binary, response, der, "01"], capture_output=True, text=True)
        if opened.returncode != 0 or opened.stdout.strip() != "revoked %s" % when:
            sys.stderr.write("ocsp is %r, openssl says %s\n" % (
                opened.stdout.strip(), when))
            return 1
        print("ocsp %s revoked %s" % (kind, when))
    finally:
        shutil.rmtree(scratch)
    return 0


# ---------------------------------------------------------------------------
# Names, chains, signatures and revocation: policy over the encodings above.
#
# Each comparison is a differential on a population this file makes, and each
# has a short list of *declared* differences: places where this library
# differs from the reference on purpose. A disagreement that is not on the
# list fails. A declared difference that stops happening also fails, because
# a list that no longer describes anything is how a rule gets silently dropped.
# ---------------------------------------------------------------------------



def ossl(args, scratch, stdin=None):
    return subprocess.run(
        oracle_env.command("openssl", ["openssl"] + args, scratch=scratch),
        input=stdin, capture_output=True)


def must(done, what):
    if done.returncode != 0:
        sys.stderr.write("%s failed:\n%s\n" % (
            what, done.stderr.decode("utf-8", "replace")))
        raise SystemExit(1)
    return done


def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def to_der(scratch, pem, der):
    must(ossl(["x509", "-in", pem, "-outform", "DER", "-out", der], scratch),
         "x509 -outform DER")


class Declared:
    """Counts of agreements and of each declared difference."""

    def __init__(self, label, allowed):
        self.label = label
        self.allowed = dict(allowed)
        self.seen = {name: 0 for name in allowed}
        self.agreed = 0

    def agree(self):
        self.agreed += 1

    def differ(self, name, detail):
        if name not in self.allowed:
            sys.stderr.write("%s: undeclared difference (%s): %s\n" % (
                self.label, name, detail))
            raise SystemExit(1)
        self.seen[name] += 1

    def finish(self):
        for name, count in self.seen.items():
            if count == 0:
                sys.stderr.write(
                    "%s: declared difference %r never happened; remove it "
                    "from the list or find out why\n" % (self.label, name))
                raise SystemExit(1)
        print("%s: %d agree%s" % (
            self.label, self.agreed,
            "".join(", %s x%d" % (k, v) for k, v in self.seen.items())))


def diff_names():
    saw("x509_verify", "ip")
    binary = os.environ["GCERT_NAMES_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-names-")
    try:
        key = os.path.join(scratch, "k.pem")
        must(ossl(["genpkey", "-algorithm", "EC", "-pkeyopt",
                   "ec_paramgen_curve:P-256", "-out", key], scratch), "genpkey")
        certs = {}

        def make(name, subject, san):
            pem = os.path.join(scratch, name + ".pem")
            der = os.path.join(scratch, name + ".der")
            args = ["req", "-x509", "-key", key, "-subj", subject, "-days", "2",
                    "-out", pem]
            if san:
                args += ["-addext", "subjectAltName=" + san]
            must(ossl(args, scratch), "req " + name)
            to_der(scratch, pem, der)
            certs[name] = (pem, der)

        make("dns", "/CN=ignored.example",
             "DNS:www.example.com,DNS:*.wild.example.org,DNS:exact.example.net,"
             "DNS:UPPER.Example.COM")
        make("weak", "/CN=x", "DNS:*.com,DNS:f*.partial.example,DNS:*.co.uk,"
             "DNS:*.*.example.org,DNS:*.example.net")
        make("addr", "/CN=x", "IP:192.0.2.1,IP:2001:db8::1,email:Alice@Example.com,"
             "URI:spiffe://example.org/web,DNS:host.example")
        make("cn", "/CN=cn.example.com", None)

        declared = Declared("names", {
            "partial wildcard": "OpenSSL matches f*.example, RFC 9525 does not",
            "absolute name": "a reference with a trailing dot is the same name here; OpenSSL refuses it",
        })

        def theirs(kind, cert, value):
            flag = {"dns": "-checkhost", "ip": "-checkip", "email": "-checkemail"}[kind]
            done = ossl(["x509", "-in", certs[cert][0], "-noout", flag, value], scratch)
            text = done.stdout.decode("utf-8", "replace")
            if "does match" in text:
                return True
            if "does NOT match" in text:
                return False
            sys.stderr.write("names: cannot read OpenSSL's answer %r\n" % text)
            raise SystemExit(1)

        def ours(kind, cert, value, extra=()):
            done = subprocess.run([binary, certs[cert][1], kind, value] + list(extra),
                                  capture_output=True, text=True)
            if done.returncode == 3:
                sys.stderr.write("names: %s\n" % done.stderr)
                raise SystemExit(1)
            return done.returncode == 0

        def compare(kind, cert, value, extra=(), why=None, lenient=None):
            a = ours(kind, cert, value, extra)
            b = theirs(kind, cert, value)
            if a == b:
                declared.agree()
            elif why is not None and b and not a:
                declared.differ(why, "%s %s %s" % (kind, cert, value))
            elif lenient is not None and a and not b:
                declared.differ(lenient, "%s %s %s" % (kind, cert, value))
            else:
                sys.stderr.write("names: %s %s %r: this library %s, OpenSSL %s\n" % (
                    kind, cert, value, a, b))
                raise SystemExit(1)

        cn = ("0", "cn")
        compare("dns", "dns", "www.example.com.", cn, lenient="absolute name")
        for host in ("www.example.com", "WWW.EXAMPLE.COM",
                     "example.com", "a.www.example.com", "x.wild.example.org",
                     "wild.example.org", "a.b.wild.example.org", "exact.example.net",
                     "exact.example.org", "upper.example.com", "UPPER.EXAMPLE.COM",
                     "ignored.example", "xwww.example.com",
                     "www.example.com.evil.example", "www-example.com"):
            compare("dns", "dns", host, cn)
        for host in ("ignored.example", "cn.example.com", "CN.Example.Com",
                     "other.example.com", "x.cn.example.com"):
            compare("dns", "cn", host, cn)
        for host in ("example.com", "foo.example.org", "x.y.example.org", "a.co.uk",
                     "foo.example.net", "example.net", "a.b.example.net"):
            compare("dns", "weak", host, cn)
        for host in ("foo.partial.example", "fxx.partial.example"):
            compare("dns", "weak", host, cn, why="partial wildcard")
        for value in ("192.0.2.1", "192.0.2.2", "192.0.2.10", "2001:db8::1",
                      "2001:0db8:0:0:0:0:0:1", "2001:DB8::1", "::1", "2001:db8::2",
                      "10.0.0.1"):
            compare("ip", "addr", value)
        for value in ("Alice@Example.com", "Alice@example.com", "Alice@EXAMPLE.COM",
                      "alice@example.com", "bob@example.com", "Alice@Example.org"):
            compare("email", "addr", value)
        declared.finish()

        # The address parser, against Python's. OpenSSL's command line says
        # "does match" for text it cannot parse (it prints the result of a
        # function that returns -1 for an error), so it cannot judge this half.
        zone = Declared("ip parse", {
            "zone id": "Python reads fe80::1%eth0; a certificate has no use for one",
        })
        texts = [
            "0.0.0.0", "255.255.255.255", "1.2.3.4", "192.0.2.1", "1.2.3", "1.2.3.4.5",
            "1.2.3.256", "01.2.3.4", "1.2.3.04", "1..2.3", ".1.2.3", "1.2.3.", "a.b.c.d",
            "0x1.2.3.4", "1.2.3.4/8", " 1.2.3.4", "1.2.3.4 ", "",
            "::", "::1", "1::", "1::2", "2001:db8::ff00:42:8329",
            "2001:0db8:0000:0000:0000:ff00:0042:8329", "::ffff:192.0.2.1", "::192.0.2.1",
            "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4",
            "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", ":", ":::", "1::2::3", "12345::",
            "g::", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "1::2:", "::1.2.3", "::1.2.3.4:5",
            "[::1]", "1:2:3:4:5:6:7:1.2.3.4", "::01.2.3.4", "1:2:3:4:5:6:7:8::",
            "::ffff:1.2.3.256", "FE80::1", "fe80::1%eth0", "1:2:3:4:5:6:7:8%1",
        ]
        for text in texts:
            done = subprocess.run([binary, certs["dns"][1], "ipparse", text],
                                  capture_output=True, text=True)
            got = done.stdout.strip()
            try:
                want = ipaddress.ip_address(text).packed.hex()
            except ValueError:
                want = "invalid"
            if got == want:
                zone.agree()
            elif "%" in text and want != "invalid" and got == "invalid":
                zone.differ("zone id", text)
            else:
                sys.stderr.write("ip parse %r: this library %r, Python %r\n" % (
                    text, got, want))
                raise SystemExit(1)
        zone.finish()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


class Pki:
    """A scratch directory of certificates made with the reference."""

    def __init__(self, scratch):
        self.dir = scratch
        self.serial = 100
        self.certs = {}

    def path(self, name, ext):
        return os.path.join(self.dir, "%s.%s" % (name, ext))

    def key(self, name, algo="ec"):
        args = {
            "ec": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
            "rsa1024": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"],
            "rsa2048": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        }[algo]
        must(ossl(["genpkey"] + args + ["-out", self.path(name, "key")], self.dir),
             "genpkey " + name)

    def cert(self, name, subject, signer=None, ca=False, pathlen=None, eku=None,
             nc=None, days=3650, algo="ec", digest="sha256", san=None, key_of=None,
             sections=None, printable=False, extra=None):
        """Issue `name`. `signer` is another name, or None for self-signed.
        `key_of` reuses another certificate's key (a reissue). `sections`
        maps a section name to its lines, for the dirName forms of `nc` and
        `san`. `printable` asks the request for PrintableString where a
        value allows it (the reference's default mask is UTF8String only).
        `extra` is more extension lines, as the configuration spells them."""
        keyname = key_of or name
        if key_of is None:
            self.key(name, algo)
        lines = ["[ext]"]
        if ca:
            lines.append("basicConstraints = critical,CA:TRUE" +
                         (",pathlen:%d" % pathlen if pathlen is not None else ""))
            lines.append("keyUsage = critical,keyCertSign,cRLSign")
        else:
            lines.append("basicConstraints = critical,CA:FALSE")
        if eku:
            lines.append("extendedKeyUsage = " + eku)
        if san:
            lines.append("subjectAltName = " + san)
        if nc:
            lines.append("nameConstraints = critical," + nc)
        lines.extend(extra or [])
        lines.append("subjectKeyIdentifier = hash")
        if signer:
            lines.append("authorityKeyIdentifier = keyid")
        for section, body in (sections or {}).items():
            lines.append("[%s]" % section)
            lines.extend(body)
        write(self.path(name, "cnf"), "\n".join(lines) + "\n")
        req = ["req", "-new", "-key", self.path(keyname, "key"), "-subj", subject,
               "-out", self.path(name, "csr")]
        if printable:
            write(self.path(name, "req"),
                  "[req]\ndistinguished_name = dn\nstring_mask = default\n[dn]\n")
            req += ["-config", self.path(name, "req")]
        must(ossl(req, self.dir), "req " + name)
        self.serial += 1
        if signer:
            args = ["x509", "-req", "-in", self.path(name, "csr"),
                    "-CA", self.path(signer, "pem"), "-CAkey", self.path(signer, "key"),
                    "-set_serial", str(self.serial)]
        else:
            args = ["x509", "-req", "-in", self.path(name, "csr"),
                    "-signkey", self.path(keyname, "key"),
                    "-set_serial", str(self.serial)]
        args += ["-days", str(days), "-" + digest, "-extfile", self.path(name, "cnf"),
                 "-extensions", "ext", "-out", self.path(name, "pem")]
        must(ossl(args, self.dir), "x509 -req " + name)
        to_der(self.dir, self.path(name, "pem"), self.path(name, "der"))
        # For a reissue the key file is the original's.
        if key_of is not None:
            shutil.copy(self.path(key_of, "key"), self.path(name, "key"))
        return name

    def bundle(self, name, members):
        with open(self.path(name, "pem"), "w", encoding="utf-8") as out:
            for member in members:
                with open(self.path(member, "pem"), "r", encoding="utf-8") as one:
                    out.write(one.read())
        return self.path(name, "pem")


def diff_chain():
    saw("chain")
    binary = os.environ["GCERT_CHAIN_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-chain-")
    try:
        pki = Pki(scratch)
        pki.cert("root", "/CN=root", ca=True)
        pki.cert("i1", "/CN=i1", "root", ca=True)
        pki.cert("i2", "/CN=i2", "i1", ca=True)
        pki.cert("leaf", "/CN=leaf", "i2", san="DNS:leaf.example.org")
        pki.cert("stray_root", "/CN=stray", ca=True)
        pki.cert("stray", "/CN=stray-sub", "stray_root", ca=True)
        pki.cert("other_root", "/CN=other-root", ca=True)
        # A re-issue of i1 that has already expired by the time we ask, and one
        # that is good, both with i1's key and name.
        pki.cert("i1_old", "/CN=i1", "root", ca=True, days=1, key_of="i1")
        pki.cert("i1_new", "/CN=i1", "root", ca=True, key_of="i1")
        # i1 signed by a second root: a cross-signature.
        pki.cert("root2", "/CN=root2", ca=True)
        pki.cert("i1_x", "/CN=i1", "root2", ca=True, key_of="i1")
        # A CA that forbids a CA below it, and a chain that has one.
        pki.cert("pl1", "/CN=pl1", "root", ca=True, pathlen=0)
        pki.cert("pl2", "/CN=pl2", "pl1", ca=True)
        pki.cert("pl_leaf", "/CN=pl-leaf", "pl2")
        # Name constraints.
        pki.cert("nc1", "/CN=nc1", "root", ca=True, nc="permitted;DNS:example.org")
        pki.cert("nc_ok", "/CN=nc-ok", "nc1", san="DNS:www.example.org")
        pki.cert("nc_bad", "/CN=nc-bad", "nc1", san="DNS:www.evil.example")
        # directoryName constraints: a subtree is the first RDNs of a name.
        pki.cert("dn1", "/O=Example/CN=dn1", "root", ca=True, nc="permitted;dirName:p",
                 sections={"p": ["O = Example"]})
        pki.cert("dn1_in", "/O=Example/OU=Unit/CN=in", "dn1")
        pki.cert("dn1_case", "/O=EXAMPLE/OU=Unit/CN=case", "dn1")
        pki.cert("dn1_out", "/O=Other/CN=out", "dn1")
        pki.cert("dn1_tail", "/CN=tail/O=Example", "dn1")
        pki.cert("dn1_san", "/O=Example/CN=san", "dn1", san="dirName:s",
                 sections={"s": ["O = Other", "CN = san"]})
        pki.cert("dn1_san_in", "/O=Example/CN=san-in", "dn1", san="dirName:s",
                 sections={"s": ["O = Example", "CN = elsewhere"]})
        # Two permitted subtrees: a name in either is permitted.
        pki.cert("dn2", "/CN=dn2", "root", ca=True,
                 nc="permitted;dirName:a,permitted;dirName:b",
                 sections={"a": ["O = Alpha"], "b": ["O = Beta"]})
        pki.cert("dn2_a", "/O=Alpha/CN=a", "dn2")
        pki.cert("dn2_b", "/O=Beta/CN=b", "dn2")
        pki.cert("dn2_c", "/O=Gamma/CN=c", "dn2")
        # An excluded subtree under a permitted one.
        pki.cert("dn3", "/CN=dn3", "root", ca=True,
                 nc="permitted;dirName:p,excluded;dirName:x",
                 sections={"p": ["O = Example"], "x": ["O = Example", "OU = Bad"]})
        pki.cert("dn3_good", "/O=Example/OU=Good/CN=g", "dn3")
        pki.cert("dn3_bad", "/O=Example/OU=Bad/CN=b", "dn3")
        pki.cert("dn3_bad_case", "/O=example/OU=bad/CN=b", "dn3")
        # rfc822Name constraints: a host, a domain below a dot, a mailbox.
        pki.cert("em_host", "/CN=em-host", "root", ca=True, nc="permitted;email:example.com")
        pki.cert("em_host_ok", "/CN=a", "em_host", san="email:a@EXAMPLE.com")
        pki.cert("em_host_sub", "/CN=a", "em_host", san="email:a@www.example.com")
        pki.cert("em_dn_with_san", "/CN=a/emailAddress=b@other.com", "em_host",
                 san="email:a@example.com")
        pki.cert("em_dn_only", "/CN=a/emailAddress=a@example.com", "em_host")
        pki.cert("em_not_mailbox", "/CN=a", "em_host", san="email:example.com")
        pki.cert("em_utf8_in", "/CN=a", "em_host",
                 san="otherName:1.3.6.1.5.5.7.8.9;UTF8:\u00fc@example.com")
        pki.cert("em_utf8_out", "/CN=a", "em_host",
                 san="otherName:1.3.6.1.5.5.7.8.9;UTF8:\u00fc@other.com")
        pki.cert("em_utf8_ascii", "/CN=a", "em_host",
                 san="otherName:1.3.6.1.5.5.7.8.9;UTF8:a@other.com")
        pki.cert("em_dom", "/CN=em-dom", "root", ca=True, nc="permitted;email:.example.com")
        pki.cert("em_dom_ok", "/CN=a", "em_dom", san="email:a@mx.example.com")
        pki.cert("em_dom_apex", "/CN=a", "em_dom", san="email:a@example.com")
        pki.cert("em_box", "/CN=em-box", "root", ca=True, nc="permitted;email:root@example.com")
        pki.cert("em_box_ok", "/CN=a", "em_box", san="email:root@Example.COM")
        pki.cert("em_box_case", "/CN=a", "em_box", san="email:Root@example.com")
        pki.cert("em_box_utf8", "/CN=a", "em_box",
                 san="otherName:1.3.6.1.5.5.7.8.9;UTF8:\u00fc@example.com")
        pki.cert("em_nobox", "/CN=em-nobox", "root", ca=True, nc="excluded;email:root@example.com")
        pki.cert("em_nobox_utf8", "/CN=a", "em_nobox",
                 san="otherName:1.3.6.1.5.5.7.8.9;UTF8:\u00fc@example.com")
        pki.cert("em_nobox_other", "/CN=a", "em_nobox", san="email:admin@example.com")
        pki.cert("em_noevil", "/CN=em-noevil", "root", ca=True, nc="excluded;email:evil.com")
        pki.cert("em_noevil_literal", "/CN=a", "em_noevil", san="email:a@[192.0.2.1]")
        pki.cert("em_noevil_dot", "/CN=a", "em_noevil", san="email:a@evil.com.")
        pki.cert("em_host_literal", "/CN=a", "em_host", san="email:a@[192.0.2.1]")
        pki.cert("em_nobox_quoted", "/CN=a", "em_nobox", san='email:\\"root\\"@example.com')
        # URI constraints.
        pki.cert("uri_dom", "/CN=uri-dom", "root", ca=True, nc="permitted;URI:.example.com")
        pki.cert("uri_dom_ok", "/CN=a", "uri_dom", san="URI:https://u@www.example.com:8443/x")
        pki.cert("uri_dom_apex", "/CN=a", "uri_dom", san="URI:http://example.com/")
        pki.cert("uri_dom_urn", "/CN=a", "uri_dom", san="URI:urn:example:a")
        pki.cert("uri_noevil", "/CN=uri-noevil", "root", ca=True, nc="excluded;URI:evil.com")
        pki.cert("uri_noevil_hit", "/CN=a", "uri_noevil", san="URI:ftp://EVIL.com:21/")
        pki.cert("uri_noevil_ip", "/CN=a", "uri_noevil", san="URI:http://192.0.2.1/")
        pki.cert("uri_noevil_dot", "/CN=a", "uri_noevil", san="URI:http://evil.com./")
        pki.cert("uri_noevil_hex", "/CN=a", "uri_noevil", san="URI:http://0x7f000001/")
        pki.cert("uri_noevil_backslash", "/CN=a", "uri_noevil",
                 san="URI:http://evil.com\\\\@good.com/")
        # iPAddress constraints.
        pki.cert("ip10", "/CN=ip10", "root", ca=True, nc="permitted;IP:10.0.0.0/255.0.0.0")
        pki.cert("ip10_ok", "/CN=a", "ip10", san="IP:10.1.2.3")
        pki.cert("ip10_out", "/CN=a", "ip10", san="IP:11.1.2.3")
        pki.cert("ip10_v6", "/CN=a", "ip10", san="IP:2001:db8::1")
        pki.cert("ip_notest3", "/CN=ip-notest3", "root", ca=True,
                 nc="excluded;IP:203.0.113.0/255.255.255.0")
        pki.cert("ip_notest3_mapped", "/CN=a", "ip_notest3", san="IP:::ffff:203.0.113.7")
        pki.cert("ip_nomapped", "/CN=ip-nomapped", "root", ca=True,
                 nc="excluded;IP:::ffff:203.0.113.0/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00")
        pki.cert("ip_nomapped_v4", "/CN=a", "ip_nomapped", san="IP:203.0.113.4")
        pki.cert("ip_nodoc6", "/CN=ip-nodoc6", "root", ca=True,
                 nc="excluded;IP:2001:db8::/ffff:ffff::")
        pki.cert("ip_nodoc6_hit", "/CN=a", "ip_nodoc6", san="IP:2001:db8::5")
        pki.cert("ip_nodoc6_miss", "/CN=a", "ip_nodoc6", san="IP:2001:db9::5")
        pki.cert("ip_sparse", "/CN=ip-sparse", "root", ca=True,
                 nc="permitted;IP:10.0.0.0/255.0.255.0")
        pki.cert("ip_sparse_leaf", "/CN=a", "ip_sparse", san="IP:10.1.0.3")
        # dNSName: leading dot, wildcard, commonName.
        pki.cert("dns_below", "/CN=dns-below", "root", ca=True, nc="permitted;DNS:.example.com")
        pki.cert("dns_below_ok", "/CN=a", "dns_below", san="DNS:www.example.com")
        pki.cert("dns_below_apex", "/CN=a", "dns_below", san="DNS:example.com")
        pki.cert("dns_noevil_dot", "/CN=dns-noevil-dot", "root", ca=True,
                 nc="excluded;DNS:.evil.com")
        pki.cert("dns_noevil_dot_sub", "/CN=a", "dns_noevil_dot", san="DNS:www.evil.com")
        pki.cert("dns_noevil_dot_apex", "/CN=a", "dns_noevil_dot", san="DNS:evil.com")
        pki.cert("dns_noevil", "/CN=dns-noevil", "root", ca=True,
                 nc="excluded;DNS:evil.example.com")
        pki.cert("dns_noevil_wild", "/CN=a", "dns_noevil", san="DNS:*.example.com")
        pki.cert("dns_noevil_cn", "/CN=www.evil.example.com", "dns_noevil")
        pki.cert("dns_noevil_cn_wild", "/CN=*.evil.example.com", "dns_noevil")
        pki.cert("dns_noevil_trail", "/CN=a", "dns_noevil", san="DNS:evil.example.com.")
        pki.cert("dns_noevil_cn_beside", "/CN=www.evil.example.com", "dns_noevil",
                 san="DNS:www.fine.example")
        pki.cert("dns_deep", "/CN=dns-deep", "root", ca=True, nc="excluded;DNS:a.evil.example.com")
        pki.cert("dns_deep_wild", "/CN=a", "dns_deep", san="DNS:*.example.com")
        pki.cert("dns_perm_cn_out", "/CN=www.other.com", "nc1")
        pki.cert("dns_perm_cn_user", "/CN=jsmith", "nc1")
        pki.cert("dns_perm_cn_ip", "/CN=www.other.com", "nc1", san="IP:192.0.2.1")
        # The forms neither side compares.
        pki.cert("rid", "/CN=rid", "root", ca=True, nc="permitted;RID:1.2.3")
        pki.cert("rid_dns", "/CN=a", "rid", san="DNS:a.example")
        pki.cert("rid_rid", "/CN=a", "rid", san="RID:1.2.3")
        # One issuer name written two ways by two certificates for one key:
        # the leaf names its issuer in capitals with a doubled space, and as
        # a PrintableString, where the CA in the pool calls itself
        # "Mixed Case CA" in a UTF8String. RFC 5280 7.1 makes them one name.
        pki.cert("mix", "/O=Example/CN=Mixed Case CA", "root", ca=True)
        pki.cert("mix_alias", "/O=EXAMPLE/CN=MIXED  CASE CA", "root", ca=True, key_of="mix",
                 printable=True)
        pki.cert("mix_leaf", "/CN=mix-leaf", "mix_alias")
        pki.cert("mix_other", "/O=Example/CN=Mixed Case CB", "root", ca=True, key_of="mix")
        pki.cert("mix_other_leaf", "/CN=mix-other-leaf", "mix_other")
        # Purposes.
        pki.cert("eku_client", "/CN=eku-client", "i2", eku="clientAuth")
        pki.cert("eku_server", "/CN=eku-server", "i2", eku="serverAuth")
        # A signer that is not a CA.
        pki.cert("notca", "/CN=notca", "root")
        pki.cert("notca_leaf", "/CN=notca-leaf", "notca")
        # Impostor: i2's name, another key.
        pki.cert("i2_fake", "/CN=i2", "i1", ca=True)
        # A root that has expired, and a leaf under it.
        pki.cert("dead_root", "/CN=dead", ca=True, days=1)
        pki.cert("dead_leaf", "/CN=dead-leaf", "dead_root")
        # Weak: a 1024-bit RSA intermediate, and a SHA-1 one.
        pki.cert("rsa_root", "/CN=rsa-root", ca=True, algo="rsa2048")
        pki.cert("rsa_weak", "/CN=rsa-weak", "rsa_root", ca=True, algo="rsa1024")
        pki.cert("rsa_weak_leaf", "/CN=rsa-weak-leaf", "rsa_weak")
        pki.cert("sha1_i", "/CN=sha1-i", "rsa_root", ca=True, algo="rsa2048", digest="sha1")
        pki.cert("sha1_leaf", "/CN=sha1-leaf", "sha1_i")

        # Taken once every certificate exists: issuing them through the
        # container takes long enough that a clock read first would put the
        # last ones' notBefore after "now".
        now = int(time.time())
        declared = Declared("chain", {
            "weak RSA key": "OpenSSL accepts a 1024-bit key at its default level; this library requires 2048",
            "SHA-1 signature": "OpenSSL accepts a SHA-1 link at its default level; this library refuses it",
            "alternative issuer": "OpenSSL takes the first issuer of that name and does not go back; this library tries the others",
            "address-literal mailbox": "OpenSSL accepts a mailbox at an address literal under an rfc822Name exclusion; this library refuses it under any rfc822Name constraint, as RFC 5280 refuses a URI whose host is an address",
            "SmtpUTF8Mailbox under an excluded mailbox": "OpenSSL never matches an SmtpUTF8Mailbox to a mailbox base; RFC 9598 compares the domain, which this library does for an exclusion",
            "URI with an IP host": "RFC 5280 4.2.1.10 says a URI whose host is an IP address MUST be rejected under a URI constraint; OpenSSL accepts it under an exclusion",
            "trailing dot": "OpenSSL lets a host with a trailing dot escape an exclusion of the same host; this library drops one trailing dot first",
            "IPv4-mapped address": "OpenSSL does not test an IPv4-mapped IPv6 address against an excluded IPv4 range; this library does",
            "excluded leading-dot dNSName": "OpenSSL reads an excluded .x as the names below x; this library also excludes x (RFC 5280 does not define a leading dot for dNSName)",
            "wildcard against an excluded host": "OpenSSL accepts *.D under an exclusion of one name it stands for; this library refuses it",
            "wildcard commonName": "OpenSSL does not treat a wildcard commonName as a host name; this library constrains it, since its host-name fallback can match it",
            "URI userinfo": "OpenSSL takes the host after the last @ whatever the userinfo holds; this library refuses a userinfo character RFC 3986 does not allow, which a URL parser can read as ending the authority",
            "quoted local-part": "OpenSSL compares a quoted local-part byte for byte, so \"root\"@D escapes an exclusion of root@D; RFC 5321 4.1.2 makes them the same mailbox, and this library unquotes before comparing",
            "non-contiguous mask": "OpenSSL accepts an iPAddress base whose mask is not contiguous; this library refuses it as malformed (CIDR)",
        })

        def run_ours(anchors, leaf, pool, t, purpose):
            args = [binary, str(t), purpose, pki.bundle("anchors", anchors),
                    pki.path(leaf, "der")] + [pki.path(p, "der") for p in pool]
            done = subprocess.run(args, capture_output=True, text=True)
            if done.returncode == 2:
                sys.stderr.write("chain: %s\n" % done.stderr)
                raise SystemExit(1)
            return done.returncode == 0, done.stdout.strip()

        def run_theirs(anchors, leaf, pool, t, purpose, partial):
            args = ["verify", "-attime", str(t), "-no-CApath", "-no-CAstore",
                    "-CAfile", pki.bundle("anchors", anchors)]
            if pool:
                args += ["-untrusted", pki.bundle("pool", pool)]
            if purpose != "0":
                args += ["-purpose", "ssl" + purpose]
            if partial:
                args += ["-partial_chain"]
            args += [pki.path(leaf, "pem")]
            done = ossl(args, scratch)
            return done.returncode == 0, (done.stdout + done.stderr).decode("utf-8", "replace")

        def case(label, anchors, leaf, pool, t=None, purpose="0", partial=False, why=None,
                 expect=None, lenient=None):
            t = t if t is not None else now + 60
            a, a_text = run_ours(anchors, leaf, pool, t, purpose)
            b, b_text = run_theirs(anchors, leaf, pool, t, purpose, partial)
            if expect is not None and (a != expect or b != expect):
                sys.stderr.write("chain %s: expected %s, this library %s (%s), OpenSSL %s (%s)\n" % (
                    label, expect, a, a_text, b, b_text.strip()))
                raise SystemExit(1)
            if a == b:
                declared.agree()
            elif why is not None and b and not a:
                declared.differ(why, label)
            elif lenient is not None and a and not b:
                declared.differ(lenient, label)
            else:
                sys.stderr.write("chain %s: this library %s (%s), OpenSSL %s (%s)\n" % (
                    label, a, a_text, b, b_text.strip()))
                raise SystemExit(1)

        later = now + 10 * 86400
        case("in order", ["root"], "leaf", ["i2", "i1"], expect=True)
        case("reversed", ["root"], "leaf", ["i1", "i2"], expect=True)
        case("with extras", ["root"], "leaf", ["stray", "i1", "stray_root", "i2", "i1"], expect=True)
        case("root in the pool only", [], "leaf", ["i2", "i1", "root"], expect=False)
        case("missing intermediate", ["root"], "leaf", ["i2"], expect=False)
        case("no pool", ["root"], "leaf", [], expect=False)
        case("an intermediate as the anchor", ["i1"], "leaf", ["i2"], partial=True, expect=True)
        case("unknown root", ["other_root"], "leaf", ["i2", "i1", "root"], expect=False)
        case("expired reissue only", ["root"], "leaf", ["i2", "i1_old"], t=later, expect=False)
        case("expired reissue beside a good one", ["root"], "leaf", ["i2", "i1_old", "i1_new"],
             t=later, expect=True)
        case("good one first, then the expired", ["root"], "leaf", ["i2", "i1_new", "i1_old"],
             t=later, expect=True)
        case("cross-signed, the usable one first", ["root2"], "leaf", ["i2", "i1_x", "i1"],
             expect=True)
        case("cross-signed, the usable one last", ["root2"], "leaf", ["i2", "i1", "i1_x"],
             lenient="alternative issuer")
        case("cross-signed, only the unknown one", ["root2"], "leaf", ["i2", "i1"], expect=False)
        case("pathlen 0 with a CA below", ["root"], "pl_leaf", ["pl2", "pl1"], expect=False)
        case("name constraint, permitted", ["root"], "nc_ok", ["nc1"], expect=True)
        case("name constraint, excluded", ["root"], "nc_bad", ["nc1"], expect=False)
        case("dirName constraint, inside", ["root"], "dn1_in", ["dn1"], expect=True)
        case("dirName constraint, inside in other case", ["root"], "dn1_case", ["dn1"],
             expect=True)
        case("dirName constraint, outside", ["root"], "dn1_out", ["dn1"], expect=False)
        case("dirName constraint, matched only by the last RDN", ["root"], "dn1_tail", ["dn1"],
             expect=False)
        case("dirName constraint, a SAN directoryName outside", ["root"], "dn1_san", ["dn1"],
             expect=False)
        case("dirName constraint, a SAN directoryName inside", ["root"], "dn1_san_in", ["dn1"],
             expect=True)
        case("two permitted dirNames, the first", ["root"], "dn2_a", ["dn2"], expect=True)
        case("two permitted dirNames, the second", ["root"], "dn2_b", ["dn2"], expect=True)
        case("two permitted dirNames, neither", ["root"], "dn2_c", ["dn2"], expect=False)
        case("excluded dirName inside permitted, clear", ["root"], "dn3_good", ["dn3"],
             expect=True)
        case("excluded dirName inside permitted, hit", ["root"], "dn3_bad", ["dn3"],
             expect=False)
        case("excluded dirName inside permitted, hit in other case", ["root"], "dn3_bad_case",
             ["dn3"], expect=False)
        case("rfc822 host, in another case", ["root"], "em_host_ok", ["em_host"], expect=True)
        case("rfc822 host, a host below it", ["root"], "em_host_sub", ["em_host"], expect=False)
        case("rfc822, subject emailAddress outside beside a SAN inside", ["root"],
             "em_dn_with_san", ["em_host"], expect=False)
        case("rfc822, subject emailAddress inside, no SAN", ["root"], "em_dn_only", ["em_host"],
             expect=True)
        case("rfc822, a SAN that is not a mailbox", ["root"], "em_not_mailbox", ["em_host"],
             expect=False)
        case("rfc822 host, SmtpUTF8Mailbox inside", ["root"], "em_utf8_in", ["em_host"],
             expect=True)
        case("rfc822 host, SmtpUTF8Mailbox outside", ["root"], "em_utf8_out", ["em_host"],
             expect=False)
        case("rfc822 host, SmtpUTF8Mailbox with an ASCII local-part", ["root"], "em_utf8_ascii",
             ["em_host"], expect=False)
        case("rfc822 domain, below it", ["root"], "em_dom_ok", ["em_dom"], expect=True)
        case("rfc822 domain, the domain itself", ["root"], "em_dom_apex", ["em_dom"],
             expect=False)
        case("rfc822 mailbox, host in another case", ["root"], "em_box_ok", ["em_box"],
             expect=True)
        case("rfc822 mailbox, local-part in another case", ["root"], "em_box_case", ["em_box"],
             expect=False)
        case("rfc822 mailbox, SmtpUTF8Mailbox at its host", ["root"], "em_box_utf8", ["em_box"],
             expect=False)
        case("rfc822 excluded mailbox, another mailbox at its host", ["root"], "em_nobox_other",
             ["em_nobox"], expect=True)
        case("rfc822 excluded mailbox, SmtpUTF8Mailbox at its host", ["root"], "em_nobox_utf8",
             ["em_nobox"], why="SmtpUTF8Mailbox under an excluded mailbox")
        case("rfc822 excluded host, a mailbox at an address literal", ["root"],
             "em_noevil_literal", ["em_noevil"], why="address-literal mailbox")
        case("URI domain, below it with userinfo and port", ["root"], "uri_dom_ok", ["uri_dom"],
             expect=True)
        case("URI domain, the domain itself", ["root"], "uri_dom_apex", ["uri_dom"],
             expect=False)
        case("URI domain, a URI with no authority", ["root"], "uri_dom_urn", ["uri_dom"],
             expect=False)
        case("URI excluded host, in another case", ["root"], "uri_noevil_hit", ["uri_noevil"],
             expect=False)
        case("URI excluded host, an IP host", ["root"], "uri_noevil_ip", ["uri_noevil"],
             why="URI with an IP host")
        case("URI excluded host, with a trailing dot", ["root"], "uri_noevil_dot", ["uri_noevil"],
             why="trailing dot")
        case("URI excluded host, a hex IPv4 host", ["root"], "uri_noevil_hex", ["uri_noevil"],
             why="URI with an IP host")
        case("URI excluded host, a backslash in the userinfo", ["root"], "uri_noevil_backslash",
             ["uri_noevil"], why="URI userinfo")
        case("rfc822 excluded host, with a trailing dot", ["root"], "em_noevil_dot",
             ["em_noevil"], why="trailing dot")
        case("rfc822 host, a mailbox at an address literal", ["root"], "em_host_literal",
             ["em_host"], expect=False)
        case("rfc822 excluded mailbox, the same mailbox quoted", ["root"], "em_nobox_quoted",
             ["em_nobox"], why="quoted local-part")
        case("iPAddress, IPv4 under an excluded IPv4-mapped range", ["root"], "ip_nomapped_v4",
             ["ip_nomapped"], why="IPv4-mapped address")
        case("iPAddress, IPv6 inside an exclusion", ["root"], "ip_nodoc6_hit", ["ip_nodoc6"],
             expect=False)
        case("iPAddress, IPv6 outside an exclusion", ["root"], "ip_nodoc6_miss", ["ip_nodoc6"],
             expect=True)
        case("iPAddress, a mask that is not contiguous", ["root"], "ip_sparse_leaf", ["ip_sparse"],
             why="non-contiguous mask")
        case("dNSName excluded, a commonName host beside a dNSName", ["root"],
             "dns_noevil_cn_beside", ["dns_noevil"], expect=True)
        case("dNSName excluded two labels down, a wildcard above it", ["root"], "dns_deep_wild",
             ["dns_deep"], expect=True)
        case("iPAddress, inside", ["root"], "ip10_ok", ["ip10"], expect=True)
        case("iPAddress, outside", ["root"], "ip10_out", ["ip10"], expect=False)
        case("iPAddress, IPv6 under an IPv4 permission", ["root"], "ip10_v6", ["ip10"],
             expect=False)
        case("iPAddress, IPv4-mapped under an IPv4 exclusion", ["root"], "ip_notest3_mapped",
             ["ip_notest3"], why="IPv4-mapped address")
        case("dNSName permitted .x, below it", ["root"], "dns_below_ok", ["dns_below"],
             expect=True)
        case("dNSName permitted .x, x itself", ["root"], "dns_below_apex", ["dns_below"],
             expect=False)
        case("dNSName excluded .x, below it", ["root"], "dns_noevil_dot_sub", ["dns_noevil_dot"],
             expect=False)
        case("dNSName excluded .x, x itself", ["root"], "dns_noevil_dot_apex",
             ["dns_noevil_dot"], why="excluded leading-dot dNSName")
        case("dNSName excluded, a wildcard that stands for it", ["root"], "dns_noevil_wild",
             ["dns_noevil"], why="wildcard against an excluded host")
        case("dNSName excluded, with a trailing dot", ["root"], "dns_noevil_trail",
             ["dns_noevil"], why="trailing dot")
        case("dNSName excluded, a commonName host and no SAN", ["root"], "dns_noevil_cn",
             ["dns_noevil"], expect=False)
        case("dNSName excluded, a wildcard commonName and no SAN", ["root"],
             "dns_noevil_cn_wild", ["dns_noevil"], why="wildcard commonName")
        case("dNSName permitted, a commonName host outside and no SAN", ["root"],
             "dns_perm_cn_out", ["nc1"], expect=False)
        case("dNSName permitted, a one-label commonName", ["root"], "dns_perm_cn_user", ["nc1"],
             expect=True)
        case("dNSName permitted, a commonName host outside and only an IP SAN", ["root"],
             "dns_perm_cn_ip", ["nc1"], expect=False)
        case("registeredID constraint, no registeredID name", ["root"], "rid_dns", ["rid"],
             expect=True)
        case("registeredID constraint, a registeredID name", ["root"], "rid_rid", ["rid"],
             expect=False)
        case("issuer named in another case, spacing and string type", ["root"], "mix_leaf",
             ["mix"], expect=True)
        case("issuer whose name differs by a letter", ["root"], "mix_other_leaf", ["mix"],
             expect=False)
        case("client auth, asked for server", ["root"], "eku_client", ["i2", "i1"],
             purpose="server", expect=False)
        case("client auth, asked for client", ["root"], "eku_client", ["i2", "i1"],
             purpose="client", expect=True)
        case("server auth, asked for server", ["root"], "eku_server", ["i2", "i1"],
             purpose="server", expect=True)
        case("no extended key usage, asked for server", ["root"], "leaf", ["i2", "i1"],
             purpose="server", expect=True)
        case("a signer that is not a CA", ["root"], "notca_leaf", ["notca"], expect=False)
        case("an impostor with the right name", ["root"], "leaf", ["i2_fake", "i1"], expect=False)
        case("an impostor beside the real one", ["root"], "leaf", ["i2_fake", "i1", "i2"],
             expect=True)
        case("leaf not yet valid", ["root"], "leaf", ["i2", "i1"], t=now - 86400, expect=False)
        case("leaf long expired", ["root"], "leaf", ["i2", "i1"], t=now + 4000 * 86400,
             expect=False)
        case("expired anchor", ["dead_root"], "dead_leaf", [], t=later, expect=False)
        case("a live anchor", ["dead_root"], "dead_leaf", [], t=now + 60, expect=True)
        case("1024-bit RSA intermediate", ["rsa_root"], "rsa_weak_leaf", ["rsa_weak"],
             why="weak RSA key")
        case("SHA-1 intermediate", ["rsa_root"], "sha1_leaf", ["sha1_i"], why="SHA-1 signature")
        declared.finish()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


# RFC 5280 6.1's policy inputs as `openssl verify` spells them, and the PKITS
# paths of sections 4.8 to 4.12. Each path is run under every input below:
# the PKITS sub-tests are among them, and the rest are free.
NIST = "2.16.840.1.101.3.2.1.48."
ANY_POLICY = "2.5.29.32.0"
POLICY_INPUTS = (
    ("default", [], ()),
    ("explicit", [], ("-explicit_policy",)),
    ("{P1}", ["1"], ()),
    ("{P2}", ["2"], ()),
    ("{P6}", ["6"], ()),
    ("explicit {P1,P2}", ["1", "2"], ("-explicit_policy",)),
    ("explicit {P2}", ["2"], ("-explicit_policy",)),
    ("inhibit_map", [], ("-inhibit_map",)),
    ("inhibit_any", [], ("-inhibit_any",)),
    ("{P1} inhibit_map inhibit_any", ["1"], ("-inhibit_map", "-inhibit_any")),
)

# Each PKITS policy path: intermediates from the anchor's end, then the leaf.
PKITS_POLICY_PATHS = (
    ("GoodCACert", "ValidCertificatePathTest1EE"),
    ("NoPoliciesCACert", "AllCertificatesNoPoliciesTest2EE"),
    ("GoodCACert PoliciesP2subCACert", "DifferentPoliciesTest3EE"),
    ("GoodCACert GoodsubCACert", "DifferentPoliciesTest4EE"),
    ("GoodCACert PoliciesP2subCA2Cert", "DifferentPoliciesTest5EE"),
    ("PoliciesP1234CACert PoliciesP1234subCAP123Cert PoliciesP1234subsubCAP123P12Cert",
     "OverlappingPoliciesTest6EE"),
    ("PoliciesP123CACert PoliciesP123subCAP12Cert PoliciesP123subsubCAP12P1Cert",
     "DifferentPoliciesTest7EE"),
    ("PoliciesP12CACert PoliciesP12subCAP1Cert PoliciesP12subsubCAP1P2Cert",
     "DifferentPoliciesTest8EE"),
    ("PoliciesP123CACert PoliciesP123subCAP12Cert PoliciesP123subsubCAP12P2Cert "
     "PoliciesP123subsubsubCAP12P2P1Cert", "DifferentPoliciesTest9EE"),
    ("PoliciesP12CACert", "AllCertificatesSamePoliciesTest10EE"),
    ("anyPolicyCACert", "AllCertificatesanyPolicyTest11EE"),
    ("PoliciesP3CACert", "DifferentPoliciesTest12EE"),
    ("PoliciesP123CACert", "AllCertificatesSamePoliciesTest13EE"),
    ("anyPolicyCACert", "AnyPolicyTest14EE"),
    ("", "UserNoticeQualifierTest15EE"),
    ("GoodCACert", "UserNoticeQualifierTest16EE"),
    ("GoodCACert", "UserNoticeQualifierTest17EE"),
    ("PoliciesP12CACert", "UserNoticeQualifierTest18EE"),
    ("", "UserNoticeQualifierTest19EE"),
    ("GoodCACert", "CPSPointerQualifierTest20EE"),
    ("requireExplicitPolicy10CACert requireExplicitPolicy10subCACert "
     "requireExplicitPolicy10subsubCACert requireExplicitPolicy10subsubsubCACert",
     "ValidrequireExplicitPolicyTest1EE"),
    ("requireExplicitPolicy5CACert requireExplicitPolicy5subCACert "
     "requireExplicitPolicy5subsubCACert requireExplicitPolicy5subsubsubCACert",
     "ValidrequireExplicitPolicyTest2EE"),
    ("requireExplicitPolicy4CACert requireExplicitPolicy4subCACert "
     "requireExplicitPolicy4subsubCACert requireExplicitPolicy4subsubsubCACert",
     "InvalidrequireExplicitPolicyTest3EE"),
    ("requireExplicitPolicy0CACert requireExplicitPolicy0subCACert "
     "requireExplicitPolicy0subsubCACert requireExplicitPolicy0subsubsubCACert",
     "ValidrequireExplicitPolicyTest4EE"),
    ("requireExplicitPolicy7CACert requireExplicitPolicy7subCARE2Cert "
     "requireExplicitPolicy7subsubCARE2RE4Cert requireExplicitPolicy7subsubsubCARE2RE4Cert",
     "InvalidrequireExplicitPolicyTest5EE"),
    ("requireExplicitPolicy2CACert requireExplicitPolicy2SelfIssuedCACert",
     "ValidSelfIssuedrequireExplicitPolicyTest6EE"),
    ("requireExplicitPolicy2CACert requireExplicitPolicy2SelfIssuedCACert "
     "requireExplicitPolicy2subCACert", "InvalidSelfIssuedrequireExplicitPolicyTest7EE"),
    ("requireExplicitPolicy2CACert requireExplicitPolicy2SelfIssuedCACert "
     "requireExplicitPolicy2subCACert requireExplicitPolicy2SelfIssuedsubCACert",
     "InvalidSelfIssuedrequireExplicitPolicyTest8EE"),
    ("Mapping1to2CACert", "ValidPolicyMappingTest1EE"),
    ("Mapping1to2CACert", "InvalidPolicyMappingTest2EE"),
    ("P12Mapping1to3CACert P12Mapping1to3subCACert P12Mapping1to3subsubCACert",
     "ValidPolicyMappingTest3EE"),
    ("P12Mapping1to3CACert P12Mapping1to3subCACert P12Mapping1to3subsubCACert",
     "InvalidPolicyMappingTest4EE"),
    ("P1Mapping1to234CACert P1Mapping1to234subCACert", "ValidPolicyMappingTest5EE"),
    ("P1Mapping1to234CACert P1Mapping1to234subCACert", "ValidPolicyMappingTest6EE"),
    ("MappingFromanyPolicyCACert", "InvalidMappingFromanyPolicyTest7EE"),
    ("MappingToanyPolicyCACert", "InvalidMappingToanyPolicyTest8EE"),
    ("PanyPolicyMapping1to2CACert", "ValidPolicyMappingTest9EE"),
    ("GoodCACert GoodsubCAPanyPolicyMapping1to2CACert", "InvalidPolicyMappingTest10EE"),
    ("GoodCACert GoodsubCAPanyPolicyMapping1to2CACert", "ValidPolicyMappingTest11EE"),
    ("P12Mapping1to3CACert", "ValidPolicyMappingTest12EE"),
    ("P1anyPolicyMapping1to2CACert", "ValidPolicyMappingTest13EE"),
    ("P1anyPolicyMapping1to2CACert", "ValidPolicyMappingTest14EE"),
    ("inhibitPolicyMapping0CACert inhibitPolicyMapping0subCACert",
     "InvalidinhibitPolicyMappingTest1EE"),
    ("inhibitPolicyMapping1P12CACert inhibitPolicyMapping1P12subCACert",
     "ValidinhibitPolicyMappingTest2EE"),
    ("inhibitPolicyMapping1P12CACert inhibitPolicyMapping1P12subCACert "
     "inhibitPolicyMapping1P12subsubCACert", "InvalidinhibitPolicyMappingTest3EE"),
    ("inhibitPolicyMapping1P12CACert inhibitPolicyMapping1P12subCACert "
     "inhibitPolicyMapping1P12subsubCACert", "ValidinhibitPolicyMappingTest4EE"),
    ("inhibitPolicyMapping5CACert inhibitPolicyMapping5subCACert "
     "inhibitPolicyMapping5subsubCACert inhibitPolicyMapping5subsubsubCACert",
     "InvalidinhibitPolicyMappingTest5EE"),
    ("inhibitPolicyMapping1P12CACert inhibitPolicyMapping1P12subCAIPM5Cert "
     "inhibitPolicyMapping1P12subsubCAIPM5Cert", "InvalidinhibitPolicyMappingTest6EE"),
    ("inhibitPolicyMapping1P1CACert inhibitPolicyMapping1P1SelfIssuedCACert "
     "inhibitPolicyMapping1P1subCACert", "ValidSelfIssuedinhibitPolicyMappingTest7EE"),
    ("inhibitPolicyMapping1P1CACert inhibitPolicyMapping1P1SelfIssuedCACert "
     "inhibitPolicyMapping1P1subCACert inhibitPolicyMapping1P1subsubCACert",
     "InvalidSelfIssuedinhibitPolicyMappingTest8EE"),
    ("inhibitPolicyMapping1P1CACert inhibitPolicyMapping1P1SelfIssuedCACert "
     "inhibitPolicyMapping1P1subCACert inhibitPolicyMapping1P1subsubCACert",
     "InvalidSelfIssuedinhibitPolicyMappingTest9EE"),
    ("inhibitPolicyMapping1P1CACert inhibitPolicyMapping1P1SelfIssuedCACert "
     "inhibitPolicyMapping1P1subCACert inhibitPolicyMapping1P1SelfIssuedsubCACert",
     "InvalidSelfIssuedinhibitPolicyMappingTest10EE"),
    ("inhibitPolicyMapping1P1CACert inhibitPolicyMapping1P1SelfIssuedCACert "
     "inhibitPolicyMapping1P1subCACert inhibitPolicyMapping1P1SelfIssuedsubCACert",
     "InvalidSelfIssuedinhibitPolicyMappingTest11EE"),
    ("inhibitAnyPolicy0CACert", "InvalidinhibitAnyPolicyTest1EE"),
    ("inhibitAnyPolicy0CACert", "ValidinhibitAnyPolicyTest2EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1subCA1Cert", "inhibitAnyPolicyTest3EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1subCA1Cert", "InvalidinhibitAnyPolicyTest4EE"),
    ("inhibitAnyPolicy5CACert inhibitAnyPolicy5subCACert inhibitAnyPolicy5subsubCACert",
     "InvalidinhibitAnyPolicyTest5EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1subCAIAP5Cert",
     "InvalidinhibitAnyPolicyTest6EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1SelfIssuedCACert inhibitAnyPolicy1subCA2Cert",
     "ValidSelfIssuedinhibitAnyPolicyTest7EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1SelfIssuedCACert inhibitAnyPolicy1subCA2Cert "
     "inhibitAnyPolicy1subsubCA2Cert", "InvalidSelfIssuedinhibitAnyPolicyTest8EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1SelfIssuedCACert inhibitAnyPolicy1subCA2Cert "
     "inhibitAnyPolicy1SelfIssuedsubCA2Cert", "ValidSelfIssuedinhibitAnyPolicyTest9EE"),
    ("inhibitAnyPolicy1CACert inhibitAnyPolicy1SelfIssuedCACert inhibitAnyPolicy1subCA2Cert",
     "InvalidSelfIssuedinhibitAnyPolicyTest10EE"),
)

PKITS_WHEN = 1306886400

# Where OpenSSL is more permissive than this library (it accepts a path this
# library refuses, or accepts it for more policies), by the run's label, with
# the reason. Each must happen.
POLICY_DIFFERENCES = {
    "anyPolicy beside a mapping under inhibit": (
        ("PKITS ValidPolicyMappingTest11EE inhibit_any",
         "anchor's policy extensions inhibit_any"),
        "the intermediate asserts only anyPolicy and maps P1 to P2; with "
        "anyPolicy inhibited RFC 5280 6.1.3 (d)(2) does not let it match P1, "
        "so the tree ends there (the path is refused if an explicit policy is "
        "required, and otherwise valid for no policy). OpenSSL counts the "
        "mapped issuer-domain policy as asserted and reports P1."),
}
# When both refuse: this library's reason and OpenSSL's verify error number.
POLICY_REFUSALS = {
    ("rejected", 43): "no policy survives where one is required: this "
    "library's chain refusal and OpenSSL's 'no explicit policy'",
    ("unknown-issuer", 42): "PKITS 4.10.7 and 4.10.8, whose CA maps from or "
    "to anyPolicy (RFC 5280 4.2.1.5 forbids it): this library refuses that "
    "certificate at parse, so the builder finds no issuer for the leaf, and "
    "OpenSSL refuses it at verification as an invalid policy extension",
    ("Limit exceeded", "check_policy"): "a tree that triples at every level: "
    "this library stops at max_policy_nodes and OpenSSL at its own bound, "
    "which it reports as a library error with no verify code",
}
POLICY_DECLARED = {name: reason for name, (_, reason) in POLICY_DIFFERENCES.items()}


def der_to_pem(der_path, pem_path):
    with open(der_path, "rb") as handle:
        body = base64.b64encode(handle.read()).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    write(pem_path, "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) +
          "\n-----END CERTIFICATE-----\n")


def ours_policy(binary, policies, flags, t, anchors_pem, leaf_der, pool_der):
    """(accepted, explicit, set) from the example; the set is a sorted tuple
    of dotted OIDs, or ("any",)."""
    args = [binary] + [a for p in policies for a in ("-policy", p)] + list(flags)
    args += ["-policy_print", str(t), "0", anchors_pem, leaf_der] + list(pool_der)
    done = subprocess.run(args, capture_output=True, text=True)
    if done.returncode == 2:
        sys.stderr.write("chain: %s\n" % done.stderr)
        raise SystemExit(1)
    lines = done.stdout.strip().splitlines()
    if done.returncode != 0:
        # A refusal is exit 1 and one "fail <reason>" line; anything else
        # (a crash, a signal) must not read as agreeing with a refusal.
        if done.returncode != 1 or len(lines) != 1 or not lines[0].startswith("fail "):
            sys.stderr.write("chain exited %d: %r %r\n" % (
                done.returncode, done.stdout, done.stderr))
            raise SystemExit(1)
        return False, None, lines[0][len("fail "):], done.stdout.strip()
    if len(lines) != 3 or not lines[1].startswith("explicit ") \
            or not lines[2].startswith("policies"):
        sys.stderr.write("chain -policy_print printed %r\n" % done.stdout)
        raise SystemExit(1)
    found = tuple(lines[2].split()[1:])
    return True, lines[1] == "explicit 1", found, done.stdout.strip()


def theirs_policy(scratch, policies, flags, t, anchors_pem, leaf_pem, pool_pem):
    """The same from `openssl verify -policy_print`. OpenSSL takes no
    -policy to mean an empty user-initial-policy-set rather than any-policy
    (with -explicit_policy it then refuses every path), so the RFC's default
    input is spelled as -policy anyPolicy."""
    args = ["verify", "-attime", str(t), "-no-CApath", "-no-CAstore", "-CAfile", anchors_pem]
    if pool_pem:
        args += ["-untrusted", pool_pem]
    for p in policies or [ANY_POLICY]:
        args += ["-policy", p]
    args += list(flags) + ["-policy_print", leaf_pem]
    done = ossl(args, scratch)
    text = (done.stdout + done.stderr).decode("utf-8", "replace")
    if done.returncode != 0:
        # The first "error N at" line names why; a refusal without one is a
        # load or usage failure, never an answer.
        code = None
        for line in text.splitlines():
            if line.startswith("error ") and " at " in line:
                code = line.split()[1]
                break
        if code is None and any(
                line.split(":")[4:5] == ["check_policy"] for line in text.splitlines()):
            # OpenSSL's own bound on the tree (and its out-of-memory) ends
            # policy checking with a library error and no verify code.
            return False, None, "check_policy", text
        if code is None or not code.isdigit():
            sys.stderr.write("openssl verify refused without a verdict:\n%s\n" % text)
            raise SystemExit(1)
        return False, None, int(code), text
    explicit = None
    found = []
    section = None
    for line in text.splitlines():
        if line.startswith("Require explicit Policy: "):
            explicit = line.split(": ", 1)[1].strip() == "True"
        elif line.startswith("Authority Policies:"):
            section = "authority"
        elif line.startswith("User Policies:"):
            section = "user"
        elif section == "user" and line.startswith("  Policy: "):
            value = line.split(": ", 1)[1].strip()
            found.append("any" if value == "X509v3 Any Policy" else value)
        elif not line.startswith(" "):
            section = None
    if explicit is None:
        sys.stderr.write("openssl -policy_print printed no indicator:\n%s\n" % text)
        raise SystemExit(1)
    return True, explicit, tuple(sorted(found)), text


def diff_policy():
    saw("policy")
    binary = os.environ["GCERT_CHAIN_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-policy-")
    declared = Declared("policy", POLICY_DECLARED)
    undeclared = []
    refusals = {}
    try:
        def compare_one(label, ours, theirs):
            a_ok, a_exp, a_set, a_text = ours
            b_ok, b_exp, b_set, b_text = theirs
            if a_ok and b_ok and a_exp == b_exp and a_set == b_set:
                declared.agree()
                return
            if not a_ok and not b_ok:
                # Both refused: the reasons must be a pair this table
                # explains, so a refusal for an unrelated cause on one side
                # does not count as agreement.
                pair = (a_set, b_set)
                if pair in POLICY_REFUSALS:
                    refusals[pair] = refusals.get(pair, 0) + 1
                    declared.agree()
                    return
            for name, (labels, _) in POLICY_DIFFERENCES.items():
                if label in labels and b_ok and (not a_ok or (
                        a_exp == b_exp and set(a_set) < set(b_set))):
                    declared.differ(name, label)
                    return
            # Every undeclared difference is listed before the run fails.
            undeclared.append(
                "policy %s: this library %s explicit %s set %s (%s); "
                "OpenSSL %s explicit %s set %s (%s)" % (
                    label, a_ok, a_exp, a_set, a_text, b_ok, b_exp, b_set,
                    " | ".join(x for x in b_text.splitlines()
                               if x and not x.startswith("Emulate"))))

        # PKITS: every 4.8 to 4.12 path under every input.
        pkits = os.path.join(os.path.dirname(os.path.dirname(HERE)), "tools", "pkits",
                             "data", "certs")
        if not os.path.isfile(os.path.join(pkits, "TrustAnchorRootCertificate.crt")):
            sys.stderr.write("policy: PKITS is not in %s: run tools/pkits/fetch.sh\n" % pkits)
            return 1

        def pem_of(name):
            out = os.path.join(scratch, name + ".pem")
            if not os.path.exists(out):
                der_to_pem(os.path.join(pkits, name + ".crt"), out)
            return out

        anchor = pem_of("TrustAnchorRootCertificate")
        pkits_runs = 0
        for mids, leaf in PKITS_POLICY_PATHS:
            mids = mids.split()
            pool_pem = None
            if mids:
                pool_pem = os.path.join(scratch, "pool.pem")
                with open(pool_pem, "w", encoding="utf-8") as out:
                    for m in mids:
                        with open(pem_of(m), "r", encoding="utf-8") as one:
                            out.write(one.read())
            for label, numbers, flags in POLICY_INPUTS:
                policies = [NIST + n for n in numbers]
                compare_one(
                    "PKITS %s %s" % (leaf, label),
                    ours_policy(binary, policies, flags, PKITS_WHEN, anchor,
                                os.path.join(pkits, leaf + ".crt"),
                                [os.path.join(pkits, m + ".crt") for m in mids]),
                    theirs_policy(scratch, policies, flags, PKITS_WHEN, anchor, pem_of(leaf),
                                  pool_pem))
                pkits_runs += 1
        print("policy: %d PKITS runs" % pkits_runs)

        # Generated: shapes PKITS does not have.
        pki = Pki(scratch)
        p = {n: "1.3.6.1.4.1.55555.1.%d" % n for n in range(1, 10)}
        pki.cert("root", "/CN=policy-root", ca=True)
        # The anchor's own policy extensions: RFC 5280 6.1 does not process
        # the anchor, so neither should restrict the path.
        pki.cert("root_pc", "/CN=policy-root-pc", ca=True, extra=[
            "certificatePolicies = " + p[9],
            "policyConstraints = critical,requireExplicitPolicy:0,inhibitPolicyMapping:0",
            "inhibitAnyPolicy = critical,0"])
        pki.cert("pc_ca", "/CN=pc-ca", "root_pc", ca=True, extra=[
            "certificatePolicies = 2.5.29.32.0", "policyMappings = %s:%s" % (p[1], p[2])])
        pki.cert("pc_leaf", "/CN=pc-leaf", "pc_ca", extra=["certificatePolicies = " + p[2]])
        pki.cert("pc_bare", "/CN=pc-bare", "pc_ca")
        # One policy throughout, then a leaf with none.
        pki.cert("a", "/CN=a", "root", ca=True, extra=["certificatePolicies = %s,%s" % (p[1], p[2])])
        pki.cert("a_leaf", "/CN=a-leaf", "a", extra=["certificatePolicies = " + p[1]])
        pki.cert("a_any", "/CN=a-any", "a", extra=["certificatePolicies = 2.5.29.32.0"])
        pki.cert("a_none", "/CN=a-none", "a")
        # requireExplicitPolicy in an intermediate, counted down.
        pki.cert("r1", "/CN=r1", "root", ca=True, extra=[
            "certificatePolicies = " + p[1], "policyConstraints = requireExplicitPolicy:1"])
        pki.cert("r1_mid", "/CN=r1-mid", "r1", ca=True)
        pki.cert("r1_leaf", "/CN=r1-leaf", "r1_mid")
        pki.cert("r1_direct", "/CN=r1-direct", "r1")
        # A self-issued intermediate between: it does not count.
        pki.cert("r1_self", "/CN=r1", "r1", ca=True, extra=["certificatePolicies = " + p[1]])
        pki.cert("r1_self_leaf", "/CN=r1-self-leaf", "r1_self")
        # Mapping, one to two, and chained.
        pki.cert("m", "/CN=m", "root", ca=True, extra=[
            "certificatePolicies = %s,%s" % (p[1], p[3]),
            "policyMappings = critical,%s:%s,%s:%s" % (p[1], p[4], p[1], p[5])])
        pki.cert("m2", "/CN=m2", "m", ca=True, extra=[
            "certificatePolicies = %s,%s" % (p[5], p[3]), "policyMappings = %s:%s" % (p[5], p[6])])
        pki.cert("m2_leaf", "/CN=m2-leaf", "m2", extra=["certificatePolicies = %s,%s" % (p[6], p[3])])
        pki.cert("m_leaf4", "/CN=m-leaf4", "m", extra=["certificatePolicies = " + p[4]])
        # inhibitPolicyMapping and inhibitAnyPolicy with a skip of one.
        pki.cert("ipm", "/CN=ipm", "root", ca=True, extra=[
            "certificatePolicies = 2.5.29.32.0", "policyConstraints = inhibitPolicyMapping:1",
            "inhibitAnyPolicy = 1"])
        pki.cert("ipm_map", "/CN=ipm-map", "ipm", ca=True, extra=[
            "certificatePolicies = 2.5.29.32.0", "policyMappings = %s:%s" % (p[1], p[2])])
        pki.cert("ipm_map2", "/CN=ipm-map2", "ipm_map", ca=True, extra=[
            "certificatePolicies = %s" % p[2], "policyMappings = %s:%s" % (p[2], p[3])])
        pki.cert("ipm_leaf_any", "/CN=ipm-leaf-any", "ipm_map", extra=[
            "certificatePolicies = 2.5.29.32.0"])
        pki.cert("ipm_leaf2", "/CN=ipm-leaf2", "ipm_map", extra=["certificatePolicies = " + p[2]])
        pki.cert("ipm_leaf3", "/CN=ipm-leaf3", "ipm_map2", extra=[
            "certificatePolicies = %s,%s" % (p[2], p[3])])
        # A tree that grows by three per level: past both libraries' bounds.
        pols = ",".join(p[n] for n in (1, 2, 3))
        maps = ",".join("%s:%s" % (p[a], p[b]) for a in (1, 2, 3) for b in (1, 2, 3))
        above = "root"
        wide = []
        for level in range(8):
            name = "w%d" % level
            pki.cert(name, "/CN=%s" % name, above, ca=True, extra=[
                "certificatePolicies = " + pols, "policyMappings = " + maps])
            wide.append(name)
            above = name
        pki.cert("w_leaf", "/CN=w-leaf", above, extra=["certificatePolicies = " + p[1]])
        now = int(time.time()) + 60

        generated = [
            ("anchor's policy extensions", ["root_pc"], "pc_leaf", ["pc_ca"]),
            ("anchor's policy extensions, bare leaf", ["root_pc"], "pc_bare", ["pc_ca"]),
            ("one policy", ["root"], "a_leaf", ["a"]),
            ("anyPolicy leaf", ["root"], "a_any", ["a"]),
            ("leaf without policies", ["root"], "a_none", ["a"]),
            ("requireExplicitPolicy 1, two below", ["root"], "r1_leaf", ["r1_mid", "r1"]),
            ("requireExplicitPolicy 1, one below", ["root"], "r1_direct", ["r1"]),
            ("requireExplicitPolicy 1, self-issued between", ["root"], "r1_self_leaf",
             ["r1_self", "r1"]),
            ("chained mappings", ["root"], "m2_leaf", ["m2", "m"]),
            ("one to two mapping", ["root"], "m_leaf4", ["m"]),
            ("inhibitAnyPolicy 1, anyPolicy leaf", ["root"], "ipm_leaf_any", ["ipm_map", "ipm"]),
            ("inhibitPolicyMapping 1, mapping in reach", ["root"], "ipm_leaf2",
             ["ipm_map", "ipm"]),
            ("inhibitPolicyMapping 1, mapping out of reach", ["root"], "ipm_leaf3",
             ["ipm_map2", "ipm_map", "ipm"]),
            ("a tree past the bound", ["root"], "w_leaf", list(reversed(wide))),
        ]
        generated_runs = 0
        for label, anchors, leaf, pool in generated:
            anchors_pem = pki.bundle("anchors", anchors)
            pool_pem = pki.bundle("pool", pool) if pool else None
            for input_label, numbers, flags in POLICY_INPUTS:
                policies = [p[int(n)] for n in numbers]
                compare_one(
                    "%s %s" % (label, input_label),
                    ours_policy(binary, policies, flags, now, anchors_pem, pki.path(leaf, "der"),
                                [pki.path(x, "der") for x in pool]),
                    theirs_policy(scratch, policies, flags, now, anchors_pem,
                                  pki.path(leaf, "pem"), pool_pem))
                generated_runs += 1
        print("policy: %d generated runs" % generated_runs)
        if undeclared:
            sys.stderr.write("\n".join(undeclared) + "\n")
            raise SystemExit(1)
        for pair in POLICY_REFUSALS:
            if pair not in refusals:
                sys.stderr.write("policy: refusal pair %r never happened\n" % (pair,))
                raise SystemExit(1)
        print("policy: both refused, by reason (this library, OpenSSL error): %s" % ", ".join(
            "%s/%s x%d" % (a, b, n) for (a, b), n in sorted(refusals.items())))
        declared.finish()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


def diff_signature():
    saw("key")
    binary = os.environ["GCERT_SIGNATURE_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-sig-")
    try:
        message = os.path.join(scratch, "msg")
        with open(message, "wb") as handle:
            handle.write(os.urandom(777))
        kinds = (
            ("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha256",
             [("rsa-pkcs1-sha256", "sha256", []), ("rsa-pkcs1-sha384", "sha384", []),
              ("rsa-pkcs1-sha512", "sha512", []),
              ("rsa-pss-sha256", "sha256", "pss"), ("rsa-pss-sha384", "sha384", "pss"),
              ("rsa-pss-sha512", "sha512", "pss")]),
            # TLS 1.2 reads an ECDSA scheme as a hash alone, so both curves
            # sign with all three hashes; P-256 with SHA-384 or SHA-512 is
            # the case where the digest is cut to the group order.
            ("p256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "sha256",
             [("ecdsa-p256-sha256", "sha256", []),
              ("tls12-ecdsa-sha256", "sha256", []), ("tls12-ecdsa-sha384", "sha384", []),
              ("tls12-ecdsa-sha512", "sha512", [])]),
            ("p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha384",
             [("ecdsa-p384-sha384", "sha384", []),
              ("tls12-ecdsa-sha256", "sha256", []), ("tls12-ecdsa-sha384", "sha384", []),
              ("tls12-ecdsa-sha512", "sha512", [])]),
            ("p521", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "sha512",
             [("ecdsa-p521-sha512", "sha512", []),
              ("tls12-ecdsa-sha256", "sha256", []), ("tls12-ecdsa-sha384", "sha384", []),
              ("tls12-ecdsa-sha512", "sha512", [])]),
            ("ed25519", ["-algorithm", "ED25519"], "sha256", [("ed25519", None, [])]),
            ("mldsa44", ["-algorithm", "ML-DSA-44"], None, [("mldsa44", None, [])]),
            ("mldsa65", ["-algorithm", "ML-DSA-65"], None, [("mldsa65", None, [])]),
            ("mldsa87", ["-algorithm", "ML-DSA-87"], None, [("mldsa87", None, [])]),
        ) + tuple(("slhdsa-" + name, ["-algorithm", "SLH-DSA-" + name.upper()], None,
                   [("slhdsa-" + name, None, [])]) for name in slhdsa_prehash.SETS)

        def pss(digest):
            return ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest",
                    "-sigopt", "rsa_mgf1_md:" + digest]

        count = 0
        for name, genargs, cert_digest, schemes in kinds:
            key = os.path.join(scratch, name + ".key")
            pub = os.path.join(scratch, name + ".pub")
            cert = os.path.join(scratch, name + ".pem")
            der = os.path.join(scratch, name + ".der")
            must(ossl(["genpkey"] + genargs + ["-out", key], scratch), "genpkey " + name)
            must(ossl(["pkey", "-in", key, "-pubout", "-out", pub], scratch), "pkey")
            must(ossl(["req", "-x509", "-key", key, "-subj", "/CN=" + name, "-days", "2",
                       "-out", cert] + ([] if name == "ed25519" or cert_digest is None
                                        else ["-" + cert_digest]),
                      scratch), "req " + name)
            to_der(scratch, cert, der)
            for scheme, digest, mode in schemes:
                opts = pss(digest) if mode == "pss" else []
                # Ours signs; the reference verifies.
                sig = os.path.join(scratch, "ours.sig")
                done = subprocess.run([binary, "sign", key, scheme, message, sig],
                                      capture_output=True)
                if done.returncode != 0:
                    sys.stderr.write("signature sign %s: %s\n" % (scheme, done.stderr.decode()))
                    raise SystemExit(1)

                def theirs_verify(path):
                    if digest is None:
                        return ossl(["pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
                                     "-in", message, "-sigfile", path], scratch)
                    return ossl(["dgst", "-" + digest, "-verify", pub, "-signature", path]
                                + opts + [message], scratch)

                if theirs_verify(sig).returncode != 0:
                    sys.stderr.write("signature: OpenSSL does not verify what this library signed (%s)\n"
                                     % scheme)
                    raise SystemExit(1)
                with open(sig, "rb") as handle:
                    raw = bytearray(handle.read())
                raw[-1] ^= 1
                tampered = os.path.join(scratch, "tampered.sig")
                with open(tampered, "wb") as handle:
                    handle.write(raw)
                if theirs_verify(tampered).returncode == 0:
                    sys.stderr.write("signature: OpenSSL accepts a damaged signature (%s)\n" % scheme)
                    raise SystemExit(1)
                if subprocess.run([binary, "verify", der, scheme, message, tampered],
                                  capture_output=True).returncode == 0:
                    sys.stderr.write("signature: this library accepts a damaged signature (%s)\n"
                                     % scheme)
                    raise SystemExit(1)
                # The reference signs; ours verifies.
                theirs_sig = os.path.join(scratch, "theirs.sig")
                if digest is None:
                    made = ossl(["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message,
                                 "-out", theirs_sig], scratch)
                else:
                    made = ossl(["dgst", "-" + digest, "-sign", key, "-out", theirs_sig]
                                + opts + [message], scratch)
                must(made, "reference signs " + scheme)
                checked = subprocess.run([binary, "verify", der, scheme, message, theirs_sig],
                                         capture_output=True, text=True)
                if checked.returncode != 0:
                    sys.stderr.write("signature: this library does not verify OpenSSL's %s\n"
                                     % scheme)
                    raise SystemExit(1)
                count += 1
        print("signature: %d schemes agree in both directions, a damaged signature refused by both"
              % count)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0



def diff_key_write():
    """Keys this library writes are OpenSSL's keys, and OpenSSL's are read.

    For every private key type OpenSSL makes that this library reads: the
    PrivateKeyInfo this library writes, and its encrypted forms, give OpenSSL
    the public key of the original; an encrypted key OpenSSL writes is read and
    written back; and a signature over a digest verifies there. The pinned
    release has no HashSLH-DSA, whose form is the pure one's.
    """
    saw("key", "pkcs8", "pem")
    binary = os.environ["GCERT_PKCS8_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-write-")

    def run(args, what):
        done = subprocess.run([binary] + args, capture_output=True, text=True)
        if done.returncode != 0:
            sys.stderr.write("pkcs8 %s: exit %s %s\n" % (what, done.returncode, done.stderr))
            raise SystemExit(1)
        return done.stdout.strip()

    def public(path, what, extra=()):
        return must(ossl(["pkey", "-in", path, "-pubout"] + list(extra), scratch),
                    "reference reads " + what).stdout

    def differs(name, what, got, want):
        if got != want:
            sys.stderr.write("%s: %s has another public key\n" % (name, what))
            raise SystemExit(1)

    try:
        kinds = [
            ("rsa2048", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
            ("rsa4096", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"]),
            ("p256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
            ("p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]),
            ("p521", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
            ("ed25519", ["-algorithm", "ED25519"]),
        ]
        for bits in ("44", "65", "87"):
            for form in ("seed-only", "priv-only", "seed-priv"):
                kinds.append(("mldsa%s-%s" % (bits, form), [
                    "-provparam", "ml-dsa.output_formats=" + form,
                    "-algorithm", "ML-DSA-" + bits]))
        for name in slhdsa_prehash.SETS:
            kinds.append(("slhdsa-" + name, ["-algorithm", "SLH-DSA-" + name.upper()]))
        prfs = ("hmacWithSHA256", "hmacWithSHA384", "hmacWithSHA512")
        ciphers = ("aes-256-cbc", "aes-192-cbc", "aes-128-cbc")
        for index, (name, genargs) in enumerate(kinds):
            key = os.path.join(scratch, name + ".key")
            ours = os.path.join(scratch, name + ".der")
            sealed = os.path.join(scratch, name + ".sealed")
            theirs = os.path.join(scratch, name + ".enc")
            back = os.path.join(scratch, name + ".back")
            must(ossl(["genpkey"] + genargs + ["-out", key], scratch), "genpkey " + name)
            want = public(key, name)

            run(["write", key, "-", ours], "write " + name)
            differs(name, "the written key",
                    public(ours, name, ["-inform", "DER"]), want)

            run(["seal", key, "-", sealed, "secret", str(index % 3 + 1),
                 str(index // 3 % 3 + 1)], "seal " + name)
            differs(name, "the encrypted key",
                    public(sealed, name, ["-passin", "pass:secret"]), want)

            must(ossl(["pkcs8", "-topk8", "-in", key, "-out", theirs,
                       "-passout", "pass:secret", "-v2", ciphers[index % 3],
                       "-v2prf", prfs[index // 3 % 3]], scratch), "pkcs8 " + name)
            run(["write", theirs, "secret", back], "open " + name)
            differs(name, "the key opened from OpenSSL's file",
                    public(back, name, ["-inform", "DER"]), want)
        for label in ("rsa2048", "rsa4096"):
            must(ossl(["pkey", "-inform", "DER", "-in",
                       os.path.join(scratch, label + ".der"), "-check", "-noout"],
                      scratch), "check " + label)

        made = os.path.join(scratch, "made.pem")
        run(["generate", made, "secret"], "generate")
        must(ossl(["pkey", "-in", made, "-passin", "pass:secret", "-check", "-noout"],
                  scratch), "reference checks a generated key")

        digest_path = os.path.join(scratch, "digest")
        sig_path = os.path.join(scratch, "sig")
        pss = ["-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:digest"]
        schemes = (
            ("rsa2048", "0x0401", "sha256", []),
            ("rsa2048", "0x0501", "sha384", []),
            ("rsa2048", "0x0601", "sha512", []),
            ("rsa2048", "0x0804", "sha256", pss),
            ("rsa2048", "0x0805", "sha384", pss),
            ("rsa2048", "0x0806", "sha512", pss),
            ("p256", "0x0403", "sha256", []),
            ("p384", "0x0503", "sha384", []),
            ("p521", "0x0603", "sha512", []),
            ("p256", "0x0603", "sha512", []),
            ("p521", "0x0403", "sha256", []),
        )
        for name, scheme, hash_name, options in schemes:
            key = os.path.join(scratch, name + ".key")
            digest = hashlib.new(hash_name, b"sample").digest()
            with open(digest_path, "wb") as handle:
                handle.write(digest)
            signature = run(["sign-digest", key, "-", scheme, digest.hex()],
                            "sign-digest %s %s" % (name, scheme))
            with open(sig_path, "wb") as handle:
                handle.write(bytes.fromhex(signature))
            must(ossl(["pkeyutl", "-verify", "-inkey", key, "-in", digest_path,
                       "-sigfile", sig_path, "-pkeyopt", "digest:" + hash_name]
                      + options, scratch), "verify %s %s" % (name, scheme))
        print("key-write %d kinds" % len(kinds))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


def diff_issue():
    """This library issues a self-signed certificate; OpenSSL reads and verifies it."""
    saw("x509", "x509_verify", "key")
    binary = os.environ["GCERT_ISSUE_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-issue-")
    try:
        kinds = [
            ("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
            ("p256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
            ("p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]),
            ("p521", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
            ("ed25519", ["-algorithm", "ED25519"]),
        ]
        # Each of RFC 9881's private key forms: the seed, the expanded key, both.
        for bits in ("44", "65", "87"):
            for form in ("seed-only", "priv-only", "seed-priv"):
                kinds.append(("mldsa%s-%s" % (bits, form), [
                    "-provparam", "ml-dsa.output_formats=" + form,
                    "-algorithm", "ML-DSA-" + bits]))
        for name in slhdsa_prehash.SETS:
            kinds.append(("slhdsa-" + name, ["-algorithm", "SLH-DSA-" + name.upper()]))
        # An id-RSASSA-PSS key, unlimited and limited (the limit's mask digest
        # or salt unlike the defaults), and an rsaEncryption key signing PSS.
        # No SHA-3 limit: the pinned OpenSSL does not write such a key.
        pss = ["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"]
        kinds.append(("rsa-pss", pss))
        for label, md, mgf, salt in (("sha256", "sha256", "sha256", "32"),
                                     ("sha384", "sha384", "sha384", "64"),
                                     ("mixed", "sha512", "sha256", "20")):
            kinds.append(("rsa-pss-" + label, pss + [
                "-pkeyopt", "rsa_pss_keygen_md:" + md,
                "-pkeyopt", "rsa_pss_keygen_mgf1_md:" + mgf,
                "-pkeyopt", "rsa_pss_keygen_saltlen:" + salt]))
        kinds.append(("rsa-signs-pss", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]))
        for name, genargs in kinds:
            key = os.path.join(scratch, name + ".key")
            der = os.path.join(scratch, name + ".der")
            pem = os.path.join(scratch, name + ".pem")
            must(ossl(["genpkey"] + genargs + ["-out", key], scratch), "genpkey " + name)
            extra = ["pss"] if name == "rsa-signs-pss" else []
            done = subprocess.run([binary, key, der] + extra, capture_output=True, text=True)
            if done.returncode != 0:
                sys.stderr.write("issue %s: %s\n" % (name, done.stderr))
                return 1
            if "pss" in name:
                text = ossl(["x509", "-inform", "DER", "-in", der, "-noout", "-text"], scratch)
                must(text, "reference prints " + name)
                if b"Signature Algorithm: rsassaPss" not in text.stdout:
                    sys.stderr.write("issue %s: not signed with RSASSA-PSS\n" % name)
                    return 1
            must(ossl(["x509", "-inform", "DER", "-in", der, "-out", pem], scratch),
                 "reference reads " + name)
            must(ossl(["verify", "-check_ss_sig", "-x509_strict", "-CAfile", pem, pem], scratch),
                 "reference verifies " + name)
            theirs = ossl(["pkey", "-in", key, "-pubout"], scratch)
            ours = ossl(["x509", "-in", pem, "-noout", "-pubkey"], scratch)
            must(theirs, "pkey " + name)
            must(ours, "x509 -pubkey " + name)
            if theirs.stdout != ours.stdout:
                sys.stderr.write("issue %s: the certificate has another public key\n" % name)
                return 1
        print("issue: OpenSSL verifies %d certificates this library issued" % len(kinds))
        if diff_issue_hash_slhdsa(binary, scratch) != 0:
            return 1
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


def diff_issue_hash_slhdsa(binary, scratch):
    """The same under the HashSLH-DSA identifiers, which OpenSSL does not
    have: the key is OpenSSL's under the other identifier, and OpenSSL checks
    the signature over the message slhdsa_prehash builds."""
    for name in slhdsa_prehash.SETS:
        pure_key = os.path.join(scratch, name + ".pure.key")
        key = os.path.join(scratch, name + ".hash.key")
        der = os.path.join(scratch, name + ".hash.der")
        public = os.path.join(scratch, name + ".hash.pub")
        must(ossl(["genpkey", "-algorithm", "SLH-DSA-" + name.upper(), "-out", pure_key],
                  scratch), "genpkey " + name)
        with open(pure_key, "r", encoding="ascii") as handle:
            body = "".join(line for line in handle.read().split()
                           if "-" not in line and line not in ("PRIVATE", "KEY"))
        info = base64.b64decode(body)
        pure_oid = slhdsa_prehash.pure_oid(name)
        if info.count(pure_oid) != 1:
            sys.stderr.write("issue hash-%s: no identifier to replace\n" % name)
            return 1
        info = info.replace(pure_oid, slhdsa_prehash.hash_oid(name))
        write(key, "-----BEGIN PRIVATE KEY-----\n%s-----END PRIVATE KEY-----\n"
              % base64.encodebytes(info).decode("ascii"))
        done = subprocess.run([binary, key, der], capture_output=True, text=True)
        if done.returncode != 0:
            sys.stderr.write("issue hash-%s: %s\n" % (name, done.stderr))
            return 1
        must(ossl(["pkey", "-in", pure_key, "-pubout", "-out", public], scratch),
             "pkey " + name)
        with open(der, "rb") as handle:
            certificate = handle.read()
        # The public key is PK.seed and PK.root, the second half of the key.
        public_len = 32 if "128" in name else 48 if "192" in name else 64
        if info[-public_len:] not in certificate:
            sys.stderr.write("issue hash-%s: the certificate has another public key\n" % name)
            return 1
        if not slhdsa_prehash.verify(certificate, name, public, scratch,
                                     lambda args: ossl(args, scratch)):
            sys.stderr.write("issue hash-%s: the reference refuses the signature\n" % name)
            return 1
        damaged = certificate[:-1] + bytes([certificate[-1] ^ 1])
        if slhdsa_prehash.verify(damaged, name, public, scratch,
                                 lambda args: ossl(args, scratch)):
            sys.stderr.write("issue hash-%s: the reference accepts a damaged one\n" % name)
            return 1
    print("issue: OpenSSL verifies %d HashSLH-DSA signatures this library made"
          % len(slhdsa_prehash.SETS))
    return 0


# PKITS 4.4 (CRLs), 4.14 (distribution points) and 4.15 (delta CRLs), as
# tests/unit/test_pkits.cpp runs them: the path (intermediates from the
# anchor's end, then the leaf), every list PKITS supplies for a CA on the
# path, for a CRL issuer a distribution point names and for the anchor, and
# the CRL signers PKITS supplies besides the path.
PKITS_CRL_ROWS = (
    ("4.4.1", False, "NoCRLCACert", "InvalidMissingCRLTest1EE",
     "TrustAnchorRootCRL", ""),
    ("4.4.2", False, "GoodCACert RevokedsubCACert", "InvalidRevokedCATest2EE",
     "GoodCACRL RevokedsubCACRL TrustAnchorRootCRL", ""),
    ("4.4.3", False, "GoodCACert", "InvalidRevokedEETest3EE",
     "GoodCACRL TrustAnchorRootCRL", ""),
    ("4.4.4", False, "BadCRLSignatureCACert", "InvalidBadCRLSignatureTest4EE",
     "BadCRLSignatureCACRL TrustAnchorRootCRL", ""),
    ("4.4.5", False, "BadCRLIssuerNameCACert", "InvalidBadCRLIssuerNameTest5EE",
     "BadCRLIssuerNameCACRL TrustAnchorRootCRL", ""),
    ("4.4.6", False, "WrongCRLCACert", "InvalidWrongCRLTest6EE",
     "TrustAnchorRootCRL WrongCRLCACRL", ""),
    ("4.4.7", True, "TwoCRLsCACert", "ValidTwoCRLsTest7EE",
     "TrustAnchorRootCRL TwoCRLsCABadCRL TwoCRLsCAGoodCRL", ""),
    ("4.4.8", False, "UnknownCRLEntryExtensionCACert", "InvalidUnknownCRLEntryExtensionTest8EE",
     "TrustAnchorRootCRL UnknownCRLEntryExtensionCACRL", ""),
    ("4.4.9", False, "UnknownCRLExtensionCACert", "InvalidUnknownCRLExtensionTest9EE",
     "TrustAnchorRootCRL UnknownCRLExtensionCACRL", ""),
    ("4.4.10", False, "UnknownCRLExtensionCACert", "InvalidUnknownCRLExtensionTest10EE",
     "TrustAnchorRootCRL UnknownCRLExtensionCACRL", ""),
    ("4.4.11", False, "OldCRLnextUpdateCACert", "InvalidOldCRLnextUpdateTest11EE",
     "OldCRLnextUpdateCACRL TrustAnchorRootCRL", ""),
    ("4.4.12", False, "pre2000CRLnextUpdateCACert", "Invalidpre2000CRLnextUpdateTest12EE",
     "TrustAnchorRootCRL pre2000CRLnextUpdateCACRL", ""),
    ("4.4.13", True, "GeneralizedTimeCRLnextUpdateCACert", "ValidGeneralizedTimeCRLnextUpdateTest13EE",
     "GeneralizedTimeCRLnextUpdateCACRL TrustAnchorRootCRL", ""),
    ("4.4.14", True, "NegativeSerialNumberCACert", "ValidNegativeSerialNumberTest14EE",
     "NegativeSerialNumberCACRL TrustAnchorRootCRL", ""),
    ("4.4.15", False, "NegativeSerialNumberCACert", "InvalidNegativeSerialNumberTest15EE",
     "NegativeSerialNumberCACRL TrustAnchorRootCRL", ""),
    ("4.4.16", True, "LongSerialNumberCACert", "ValidLongSerialNumberTest16EE",
     "LongSerialNumberCACRL TrustAnchorRootCRL", ""),
    ("4.4.17", True, "LongSerialNumberCACert", "ValidLongSerialNumberTest17EE",
     "LongSerialNumberCACRL TrustAnchorRootCRL", ""),
    ("4.4.18", False, "LongSerialNumberCACert", "InvalidLongSerialNumberTest18EE",
     "LongSerialNumberCACRL TrustAnchorRootCRL", ""),
    ("4.4.19", True, "SeparateCertificateandCRLKeysCertificateSigningCACert", "ValidSeparateCertificateandCRLKeysTest19EE",
     "SeparateCertificateandCRLKeysCRL TrustAnchorRootCRL", "SeparateCertificateandCRLKeysCRLSigningCert"),
    ("4.4.20", False, "SeparateCertificateandCRLKeysCertificateSigningCACert", "InvalidSeparateCertificateandCRLKeysTest20EE",
     "SeparateCertificateandCRLKeysCRL TrustAnchorRootCRL", "SeparateCertificateandCRLKeysCRLSigningCert"),
    ("4.4.21", False, "SeparateCertificateandCRLKeysCA2CertificateSigningCACert", "InvalidSeparateCertificateandCRLKeysTest21EE",
     "SeparateCertificateandCRLKeysCA2CRL TrustAnchorRootCRL", "SeparateCertificateandCRLKeysCA2CRLSigningCert"),
    ("4.14.1", True, "distributionPoint1CACert", "ValiddistributionPointTest1EE",
     "TrustAnchorRootCRL distributionPoint1CACRL", ""),
    ("4.14.2", False, "distributionPoint1CACert", "InvaliddistributionPointTest2EE",
     "TrustAnchorRootCRL distributionPoint1CACRL", ""),
    ("4.14.3", False, "distributionPoint1CACert", "InvaliddistributionPointTest3EE",
     "TrustAnchorRootCRL distributionPoint1CACRL", ""),
    ("4.14.4", True, "distributionPoint1CACert", "ValiddistributionPointTest4EE",
     "TrustAnchorRootCRL distributionPoint1CACRL", ""),
    ("4.14.5", True, "distributionPoint2CACert", "ValiddistributionPointTest5EE",
     "TrustAnchorRootCRL distributionPoint2CACRL", ""),
    ("4.14.6", False, "distributionPoint2CACert", "InvaliddistributionPointTest6EE",
     "TrustAnchorRootCRL distributionPoint2CACRL", ""),
    ("4.14.7", True, "distributionPoint2CACert", "ValiddistributionPointTest7EE",
     "TrustAnchorRootCRL distributionPoint2CACRL", ""),
    ("4.14.8", False, "distributionPoint2CACert", "InvaliddistributionPointTest8EE",
     "TrustAnchorRootCRL distributionPoint2CACRL", ""),
    ("4.14.9", False, "distributionPoint2CACert", "InvaliddistributionPointTest9EE",
     "TrustAnchorRootCRL distributionPoint2CACRL", ""),
    ("4.14.10", True, "NoissuingDistributionPointCACert", "ValidNoissuingDistributionPointTest10EE",
     "NoissuingDistributionPointCACRL TrustAnchorRootCRL", ""),
    ("4.14.11", False, "onlyContainsUserCertsCACert", "InvalidonlyContainsUserCertsTest11EE",
     "TrustAnchorRootCRL onlyContainsUserCertsCACRL", ""),
    ("4.14.12", False, "onlyContainsCACertsCACert", "InvalidonlyContainsCACertsTest12EE",
     "TrustAnchorRootCRL onlyContainsCACertsCACRL", ""),
    ("4.14.13", True, "onlyContainsCACertsCACert", "ValidonlyContainsCACertsTest13EE",
     "TrustAnchorRootCRL onlyContainsCACertsCACRL", ""),
    ("4.14.14", False, "onlyContainsAttributeCertsCACert", "InvalidonlyContainsAttributeCertsTest14EE",
     "TrustAnchorRootCRL onlyContainsAttributeCertsCACRL", ""),
    ("4.14.15", False, "onlySomeReasonsCA1Cert", "InvalidonlySomeReasonsTest15EE",
     "TrustAnchorRootCRL onlySomeReasonsCA1compromiseCRL onlySomeReasonsCA1otherreasonsCRL", ""),
    ("4.14.16", False, "onlySomeReasonsCA1Cert", "InvalidonlySomeReasonsTest16EE",
     "TrustAnchorRootCRL onlySomeReasonsCA1compromiseCRL onlySomeReasonsCA1otherreasonsCRL", ""),
    ("4.14.17", False, "onlySomeReasonsCA2Cert", "InvalidonlySomeReasonsTest17EE",
     "TrustAnchorRootCRL onlySomeReasonsCA2CRL1 onlySomeReasonsCA2CRL2", ""),
    ("4.14.18", True, "onlySomeReasonsCA3Cert", "ValidonlySomeReasonsTest18EE",
     "TrustAnchorRootCRL onlySomeReasonsCA3compromiseCRL onlySomeReasonsCA3otherreasonsCRL", ""),
    ("4.14.19", True, "onlySomeReasonsCA4Cert", "ValidonlySomeReasonsTest19EE",
     "TrustAnchorRootCRL onlySomeReasonsCA4compromiseCRL onlySomeReasonsCA4otherreasonsCRL", ""),
    ("4.14.20", False, "onlySomeReasonsCA4Cert", "InvalidonlySomeReasonsTest20EE",
     "TrustAnchorRootCRL onlySomeReasonsCA4compromiseCRL onlySomeReasonsCA4otherreasonsCRL", ""),
    ("4.14.21", False, "onlySomeReasonsCA4Cert", "InvalidonlySomeReasonsTest21EE",
     "TrustAnchorRootCRL onlySomeReasonsCA4compromiseCRL onlySomeReasonsCA4otherreasonsCRL", ""),
    ("4.14.22", True, "indirectCRLCA1Cert", "ValidIDPwithindirectCRLTest22EE",
     "TrustAnchorRootCRL indirectCRLCA1CRL", ""),
    ("4.14.23", False, "indirectCRLCA1Cert", "InvalidIDPwithindirectCRLTest23EE",
     "TrustAnchorRootCRL indirectCRLCA1CRL", ""),
    ("4.14.24", True, "indirectCRLCA2Cert", "ValidIDPwithindirectCRLTest24EE",
     "TrustAnchorRootCRL indirectCRLCA1CRL", "indirectCRLCA1Cert"),
    ("4.14.25", True, "indirectCRLCA2Cert", "ValidIDPwithindirectCRLTest25EE",
     "TrustAnchorRootCRL indirectCRLCA1CRL", "indirectCRLCA1Cert"),
    ("4.14.26", False, "indirectCRLCA2Cert", "InvalidIDPwithindirectCRLTest26EE",
     "TrustAnchorRootCRL indirectCRLCA1CRL", "indirectCRLCA1Cert"),
    ("4.14.27", False, "indirectCRLCA2Cert", "InvalidcRLIssuerTest27EE",
     "GoodCACRL TrustAnchorRootCRL", "GoodCACert"),
    ("4.14.28", True, "indirectCRLCA3Cert", "ValidcRLIssuerTest28EE",
     "TrustAnchorRootCRL indirectCRLCA3CRL indirectCRLCA3cRLIssuerCRL", "indirectCRLCA3cRLIssuerCert"),
    ("4.14.29", True, "indirectCRLCA3Cert", "ValidcRLIssuerTest29EE",
     "TrustAnchorRootCRL indirectCRLCA3CRL indirectCRLCA3cRLIssuerCRL", "indirectCRLCA3cRLIssuerCert"),
    ("4.14.30", True, "indirectCRLCA4Cert", "ValidcRLIssuerTest30EE",
     "TrustAnchorRootCRL indirectCRLCA4cRLIssuerCRL", "indirectCRLCA4cRLIssuerCert"),
    ("4.14.31", False, "indirectCRLCA6Cert", "InvalidcRLIssuerTest31EE",
     "TrustAnchorRootCRL indirectCRLCA5CRL", "indirectCRLCA5Cert"),
    ("4.14.32", False, "indirectCRLCA6Cert", "InvalidcRLIssuerTest32EE",
     "TrustAnchorRootCRL indirectCRLCA5CRL", "indirectCRLCA5Cert"),
    ("4.14.33", True, "indirectCRLCA6Cert", "ValidcRLIssuerTest33EE",
     "TrustAnchorRootCRL indirectCRLCA5CRL", "indirectCRLCA5Cert"),
    ("4.14.34", False, "indirectCRLCA5Cert", "InvalidcRLIssuerTest34EE",
     "TrustAnchorRootCRL indirectCRLCA5CRL", ""),
    ("4.14.35", False, "indirectCRLCA5Cert", "InvalidcRLIssuerTest35EE",
     "TrustAnchorRootCRL indirectCRLCA5CRL", ""),
    ("4.15.1", False, "deltaCRLIndicatorNoBaseCACert", "InvaliddeltaCRLIndicatorNoBaseTest1EE",
     "TrustAnchorRootCRL deltaCRLIndicatorNoBaseCACRL", ""),
    ("4.15.2", True, "deltaCRLCA1Cert", "ValiddeltaCRLTest2EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.3", False, "deltaCRLCA1Cert", "InvaliddeltaCRLTest3EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.4", False, "deltaCRLCA1Cert", "InvaliddeltaCRLTest4EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.5", True, "deltaCRLCA1Cert", "ValiddeltaCRLTest5EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.6", False, "deltaCRLCA1Cert", "InvaliddeltaCRLTest6EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.7", True, "deltaCRLCA1Cert", "ValiddeltaCRLTest7EE",
     "TrustAnchorRootCRL deltaCRLCA1CRL deltaCRLCA1deltaCRL", ""),
    ("4.15.8", True, "deltaCRLCA2Cert", "ValiddeltaCRLTest8EE",
     "TrustAnchorRootCRL deltaCRLCA2CRL deltaCRLCA2deltaCRL", ""),
    ("4.15.9", False, "deltaCRLCA2Cert", "InvaliddeltaCRLTest9EE",
     "TrustAnchorRootCRL deltaCRLCA2CRL deltaCRLCA2deltaCRL", ""),
    ("4.15.10", False, "deltaCRLCA3Cert", "InvaliddeltaCRLTest10EE",
     "TrustAnchorRootCRL deltaCRLCA3CRL deltaCRLCA3deltaCRL", ""),
)

# CRLReason by the name `openssl crl -text` prints (RFC 5280 5.3.1).
CRL_REASONS = {
    "Unspecified": 0, "Key Compromise": 1, "CA Compromise": 2,
    "Affiliation Changed": 3, "Superseded": 4, "Cessation Of Operation": 5,
    "Certificate Hold": 6, "Remove From CRL": 8, "Privilege Withdrawn": 9,
    "AA Compromise": 10,
}


def crl_reasons_theirs(scratch, crl_pem):
    """Serial (upper-case hex, as printed) to the reason `openssl crl` reads."""
    done = must(ossl(["crl", "-in", crl_pem, "-noout", "-text"], scratch), "crl -text")
    out = {}
    serial = None
    lines = done.stdout.decode().splitlines()
    for i, line in enumerate(lines):
        text = line.strip()
        if text.startswith("Serial Number:"):
            serial = text.split(":", 1)[1].strip().upper()
            out[serial] = -1
        elif text.startswith("X509v3 CRL Reason Code:") and serial is not None:
            out[serial] = CRL_REASONS[lines[i + 1].strip()]
    return out


def diff_crls(binary, scratch, pki, declared):
    """RFC 5280 6.3 against `openssl verify -crl_check_all -use_deltas`: the
    PKITS CRL sections, then lists `openssl ca` writes with every reason it
    knows, certificateHold among them, and with issuingDistributionPoint's
    onlyContainsUserCerts and onlyContainsCACerts."""

    def verdict_theirs(when, anchor_pem, untrusted, lists, leaf_pem):
        args = ["verify", "-crl_check_all", "-use_deltas", "-extended_crl", "-attime",
                str(when), "-no-CApath", "-no-CAstore", "-CAfile", anchor_pem]
        if untrusted:
            pool = os.path.join(scratch, "crl-untrusted.pem")
            with open(pool, "w", encoding="utf-8") as out:
                for pem in untrusted:
                    with open(pem, "r", encoding="utf-8") as one:
                        out.write(one.read())
            args += ["-untrusted", pool]
        for pem in lists:
            args += ["-CRLfile", pem]
        done = ossl(args + [leaf_pem], scratch)
        text = (done.stdout + done.stderr).decode()
        if done.returncode == 0 and "[CRL path] error" in text:
            # `openssl verify` goes on after an error to report every one, and
            # so prints OK after refusing the CRL issuer.
            return "unusable", text
        if done.returncode == 0:
            return "good", text
        if "certificate revoked" in text:
            return "revoked", text
        return "unusable", text

    def verdict_ours(when, anchor_der, path_der, lists_der, pool_der):
        argv = [binary, "path", str(when), anchor_der] + list(path_der)
        for der in lists_der:
            argv += ["--crl", der]
        for der in pool_der:
            argv += ["--pool", der]
        done = subprocess.run(argv, capture_output=True, text=True)
        if done.returncode == 3:
            sys.stderr.write("revoke path: %s\n" % done.stderr)
            raise SystemExit(1)
        words = done.stdout.split()
        status = "unusable" if words[0] == "invalid-path" else words[0]
        return status, done.stdout.strip()

    # PKITS: this library must give each row PKITS's answer; OpenSSL's
    # answer is compared with it.
    pkits = os.path.join(os.path.dirname(os.path.dirname(HERE)), "tools", "pkits", "data")
    if not os.path.isfile(os.path.join(pkits, "certs", "TrustAnchorRootCertificate.crt")):
        sys.stderr.write("revocation: PKITS is not in %s: run tools/pkits/fetch.sh\n" % pkits)
        raise SystemExit(1)

    def pkits_pem(kind, name):
        out = os.path.join(scratch, "pkits-%s.pem" % name)
        if not os.path.exists(out):
            if kind == "certs":
                der_to_pem(os.path.join(pkits, "certs", name + ".crt"), out)
            else:
                must(ossl(["crl", "-inform", "DER", "-in",
                           os.path.join(pkits, "crls", name + ".crl"), "-out", out], scratch),
                     "crl pem")
        return out

    def pkits_der(kind, name):
        return os.path.join(pkits, kind, name + (".crt" if kind == "certs" else ".crl"))

    anchor = "TrustAnchorRootCertificate"
    for row_id, valid, mids, leaf, lists, extra in PKITS_CRL_ROWS:
        mids = mids.split()
        lists = lists.split()
        extra = extra.split()
        ours, ours_text = verdict_ours(
            PKITS_WHEN, pkits_der("certs", anchor),
            [pkits_der("certs", m) for m in mids + [leaf]],
            [pkits_der("crls", c) for c in lists], [pkits_der("certs", e) for e in extra])
        theirs, theirs_text = verdict_theirs(
            PKITS_WHEN, pkits_pem("certs", anchor),
            [pkits_pem("certs", m) for m in mids + extra],
            [pkits_pem("crls", c) for c in lists], pkits_pem("certs", leaf))
        if (ours == "good") != valid:
            sys.stderr.write("crl PKITS %s: this library %s, PKITS says %s\n"
                             % (row_id, ours_text, "valid" if valid else "invalid"))
            raise SystemExit(1)
        if ours == theirs:
            declared.agree()
        elif ours == "unusable" and theirs == "revoked" and "[CRL path]" in theirs_text:
            declared.differ("crl-signer-revoked", row_id)
        elif ours == "good" and theirs == "unusable" and "[CRL path]" in theirs_text:
            declared.differ("crl-issuer-path", row_id)
        elif ours_text.startswith("invalid-path") and theirs == "revoked" and not valid:
            declared.differ("negative-serial", row_id)
        else:
            sys.stderr.write("crl PKITS %s: this library %s, OpenSSL %s\n%s\n"
                             % (row_id, ours_text, theirs, theirs_text))
            raise SystemExit(1)

    # `openssl ca` populations: root -> sub -> leaves, a list from each CA.
    now = int(time.time())
    pki.cert("crlroot", "/CN=crl-root", ca=True)
    pki.cert("crlsub", "/CN=crl-sub", "crlroot", ca=True)
    reasons = ("unspecified", "keyCompromise", "CACompromise", "affiliationChanged",
               "superseded", "cessationOfOperation", "certificateHold")
    leaves = ["crlgood"] + ["crl-%s" % r for r in reasons]
    for name in leaves:
        pki.cert(name, "/CN=%s" % name, "crlsub")

    def serial(name):
        done = must(ossl(["x509", "-in", pki.path(name, "pem"), "-noout", "-serial"],
                         scratch), "serial")
        return done.stdout.decode().strip().split("=")[1].upper()

    def gencrl(ca, rows, out, exts=None):
        db = os.path.join(scratch, out + ".index")
        number = os.path.join(scratch, out + ".number")
        write(db, "".join(rows))
        write(number, "01\n")
        cnf = os.path.join(scratch, out + ".cnf")
        body = ("[ca]\ndefault_ca = c\n[c]\ndatabase = %s\ncrlnumber = %s\n"
                "default_md = sha256\ndefault_crl_days = 30\n" % (db, number))
        if exts:
            body += "[crlexts]\nissuingDistributionPoint = critical, @idp\n[idp]\n%s\n" % exts
        write(cnf, body)
        args = ["ca", "-config", cnf, "-keyfile", pki.path(ca, "key"), "-cert",
                pki.path(ca, "pem"), "-gencrl", "-out", pki.path(out, "pem")]
        if exts:
            args += ["-crlexts", "crlexts"]
        must(ossl(args, scratch), "ca -gencrl " + out)
        must(ossl(["crl", "-in", pki.path(out, "pem"), "-outform", "DER", "-out",
                   pki.path(out, "der")], scratch), "crl der " + out)

    stamp = "300101120000Z"
    when = "%s" % time.strftime("%y%m%d%H%M%SZ", time.gmtime(now - 86400))
    sub_rows = ["V\t%s\t\t%s\tunknown\t/CN=crlgood\n" % (stamp, serial("crlgood"))]
    for r in reasons:
        field = when + "," + r + (",holdInstructionReject" if r == "certificateHold" else "")
        sub_rows.append("R\t%s\t%s\t%s\tunknown\t/CN=crl-%s\n" % (stamp, field, serial("crl-" + r), r))
    gencrl("crlsub", sub_rows, "crlsublist")
    gencrl("crlroot", [], "crlrootlist")
    gencrl("crlsub", sub_rows, "crlsubuser", "onlyuser = TRUE")
    gencrl("crlsub", sub_rows, "crlsubca", "onlyCA = TRUE")
    gencrl("crlroot", [], "crlrootca", "onlyCA = TRUE")
    gencrl("crlroot", [], "crlrootuser", "onlyuser = TRUE")
    listed = crl_reasons_theirs(scratch, pki.path("crlsublist", "pem"))
    # Checked a minute after the lists were written: `now` was read before,
    # and a list whose thisUpdate is a second after the instant it is checked
    # at is not yet valid to OpenSSL, which has no skew.
    now = int(time.time()) + 60

    def population(label, leaf, lists, want_reason):
        ours, ours_text = verdict_ours(now, pki.path("crlroot", "der"),
                                       [pki.path("crlsub", "der"), pki.path(leaf, "der")],
                                       [pki.path(c, "der") for c in lists], [])
        theirs, theirs_text = verdict_theirs(now, pki.path("crlroot", "pem"),
                                             [pki.path("crlsub", "pem")],
                                             [pki.path(c, "pem") for c in lists],
                                             pki.path(leaf, "pem"))
        if ours != theirs:
            sys.stderr.write("crl %s: this library %s, OpenSSL %s\n%s\n"
                             % (label, ours_text, theirs, theirs_text))
            raise SystemExit(1)
        if ours == "revoked" and int(ours_text.split()[1]) != want_reason:
            sys.stderr.write("crl %s: this library reads reason %s, OpenSSL %d\n"
                             % (label, ours_text.split()[1], want_reason))
            raise SystemExit(1)
        declared.agree()
        return ours

    for name in leaves:
        want = listed.get(serial(name))
        got = population("reasons " + name, name, ["crlrootlist", "crlsublist"],
                         -2 if want is None else want)
        if (got == "good") != (name == "crlgood"):
            sys.stderr.write("crl reasons %s: %s\n" % (name, got))
            raise SystemExit(1)
    # issuingDistributionPoint: in scope, or not, for the leaf and for sub.
    idp_cases = (
        ("user list, leaf", "crlgood", ["crlrootlist", "crlsubuser"], "good"),
        ("user list, revoked leaf", "crl-keyCompromise", ["crlrootlist", "crlsubuser"],
         "revoked"),
        ("CA list, leaf", "crlgood", ["crlrootlist", "crlsubca"], "unusable"),
        ("CA list, sub", "crlgood", ["crlrootca", "crlsublist"], "good"),
        ("user list, sub", "crlgood", ["crlrootuser", "crlsublist"], "unusable"),
    )
    for label, leaf, lists, want in idp_cases:
        if population(label, leaf, lists, listed.get(serial(leaf), -2)) != want:
            sys.stderr.write("crl %s: expected %s\n" % (label, want))
            raise SystemExit(1)

    # The unit tests' builder writes what `openssl ca` cannot: deltas (with
    # removeFromCRL), indirect lists, partitions by reason and a large list,
    # each with the answer RFC 5280 6.3 gives.
    built = os.path.join(scratch, "built")
    os.mkdir(built)
    done = subprocess.run([os.environ["GCERT_CRL_POPULATION_BIN"],
                           "--gtest_filter=CrlOracle.WriteThePopulations"],
                          env=dict(os.environ, GCERT_CRL_ORACLE_DIR=built),
                          capture_output=True, text=True)
    if done.returncode != 0 or not os.path.isfile(os.path.join(built, "cases.txt")):
        sys.stderr.write("the populations were not written:\n%s%s\n" % (done.stdout, done.stderr))
        raise SystemExit(1)

    def built_pem(name):
        out = os.path.join(built, name + ".pem")
        if not os.path.exists(out):
            if name not in ("root.der", "ca.der", "leaf.der", "ica.der", "indirect-leaf.der") and \
                    not name.startswith("signer-"):
                must(ossl(["crl", "-inform", "DER", "-in", os.path.join(built, name), "-out",
                           out], scratch), "crl pem " + name)
            else:
                der_to_pem(os.path.join(built, name), out)
        return out

    def split(field):
        return [f for f in field.split(",") if f]

    with open(os.path.join(built, "cases.txt"), "r", encoding="utf-8") as handle:
        cases = [line.rstrip("\n").split("\t") for line in handle if line.strip()]
    if len(cases) < 10:
        sys.stderr.write("only %d built populations\n" % len(cases))
        raise SystemExit(1)
    built_when = 1700000000
    for label, path_f, lists_f, pool_f, want in cases:
        path_f, lists_f, pool_f = split(path_f), split(lists_f), split(pool_f)
        ours, ours_text = verdict_ours(
            built_when, os.path.join(built, "root.der"), [os.path.join(built, f) for f in path_f],
            [os.path.join(built, f) for f in lists_f], [os.path.join(built, f) for f in pool_f])
        got = ours_text if ours == "revoked" else ours
        if got != want:
            sys.stderr.write("crl built %s: this library %s, RFC 5280 6.3 says %s\n"
                             % (label, ours_text, want))
            raise SystemExit(1)
        theirs, theirs_text = verdict_theirs(
            built_when, built_pem("root.der"), [built_pem(f) for f in path_f[:-1] + pool_f],
            [built_pem(f) for f in lists_f], built_pem(path_f[-1]))
        # A list that is only expired: OpenSSL must be answering for the
        # expiry, or its agreement says nothing about it.
        if label in ("stale list, keyCompromise", "stale list, no reason", "stale list, hold",
                     "stale list, another certificate") and \
                "CRL has expired" not in theirs_text:
            sys.stderr.write("crl built %s: OpenSSL does not call the list expired\n%s\n"
                             % (label, theirs_text))
            raise SystemExit(1)
        if ours == theirs:
            declared.agree()
        elif label == "stale list, hold" and ours == "unusable" and theirs == "revoked":
            declared.differ("stale-crl-hold", label)
        elif label == "delta alone" and ours == "revoked" and theirs == "unusable":
            declared.differ("delta-alone", label)
        elif label == "no numbers, one expired, entry new" and ours == "revoked" and \
                theirs == "good":
            declared.differ("stale-crl-later", label)
        elif label.startswith("signer no keyUsage, no CA, ") and ours == "unusable" and \
                theirs == label.rsplit(", ", 1)[1]:
            declared.differ("crl-signer-no-ca", label)
        elif label.startswith("signer ") and ours == "unusable" and theirs == "revoked" and \
                "[CRL path] error" in theirs_text:
            declared.differ("crl-signer-refused", label)
        elif label == "delta, no freshestCRL" and theirs == "good":
            declared.differ("delta-without-freshest", label)
        else:
            sys.stderr.write("crl built %s: this library %s, OpenSSL %s\n%s\n"
                             % (label, ours_text, theirs, theirs_text))
            raise SystemExit(1)

    # `revoke path` itself: a list that does not parse is left out and
    # named; one it cannot read, one past GCERT_Limits::max_crl_bytes and
    # too many pool certificates are refused.
    path_args = [binary, "path", str(built_when), os.path.join(built, "root.der"),
                 os.path.join(built, "ca.der"), os.path.join(built, "leaf.der"),
                 "--crl", os.path.join(built, "root-list.der"),
                 "--crl", os.path.join(built, "base-hold.der")]
    junk = os.path.join(scratch, "junk.der")
    with open(junk, "wb") as handle:
        handle.write(b"\x30\x03\x02\x01")
    done = subprocess.run(path_args + ["--crl", junk], capture_output=True, text=True)
    if done.returncode != 1 or done.stdout.strip() != "revoked 6" or "skipping" not in done.stderr:
        sys.stderr.write("revoke path with a list that does not parse: %d %r %r\n"
                         % (done.returncode, done.stdout, done.stderr))
        raise SystemExit(1)
    huge = os.path.join(scratch, "huge.der")
    with open(huge, "wb") as handle:
        handle.truncate(64 * 1024 * 1024 + 1)
    for label, extra in (("a directory", ["--crl", scratch]), ("a list too large", ["--crl", huge]),
                         ("too many pool certificates",
                          ["--pool", os.path.join(built, "ica.der")] * 33)):
        done = subprocess.run(path_args + extra, capture_output=True, text=True)
        if done.returncode != 3:
            sys.stderr.write("revoke path with %s: exit %d %r %r\n"
                             % (label, done.returncode, done.stdout, done.stderr))
            raise SystemExit(1)


def diff_revocation():
    saw("revocation")
    binary = os.environ["GCERT_REVOKE_BIN"]
    scratch = tempfile.mkdtemp(prefix="gcert-revoke-")
    try:
        pki = Pki(scratch)
        pki.cert("ca", "/CN=rev-ca", ca=True, algo="rsa2048")
        pki.cert("good", "/CN=rev-good", "ca", algo="rsa2048")
        pki.cert("revoked", "/CN=rev-revoked", "ca", algo="rsa2048")
        pki.cert("unknown", "/CN=rev-unknown", "ca", algo="rsa2048")
        pki.cert("responder", "/CN=rev-responder", "ca", algo="rsa2048", eku="OCSPSigning")
        pki.cert("plain", "/CN=rev-plain", "ca", algo="rsa2048")
        pki.cert("other", "/CN=rev-ca", ca=True, algo="rsa2048")
        pki.cert("foreign", "/CN=rev-foreign", "other", algo="rsa2048", eku="OCSPSigning")
        # RFC 6960 4.2.2.2.1: a responder that says it need not be checked.
        pki.cert("nocheck", "/CN=rev-nocheck", "ca", algo="rsa2048", eku="OCSPSigning",
                 extra=["noCheck = ignored"])
        # The CA's database: good and revoked are in it, unknown is not.
        db = os.path.join(scratch, "index.txt")
        write(db, "")
        write(os.path.join(scratch, "crlnumber"), "01\n")
        config = os.path.join(scratch, "revca.cnf")
        write(config,
              "[ca]\ndefault_ca = c\n[c]\ndatabase = %s\ncrlnumber = %s\ndefault_md = sha256\n"
              "default_crl_days = 30\n" % (db, os.path.join(scratch, "crlnumber")))

        def serial_of(name):
            done = must(ossl(["x509", "-in", pki.path(name, "pem"), "-noout", "-serial"],
                             scratch), "serial")
            return done.stdout.decode().strip().split("=")[1]

        stamp = "270101120000Z"
        write(db, "V\t%s\t\t%s\tunknown\t/CN=rev-good\nR\t%s\t260101120000Z\t%s\tunknown\t/CN=rev-revoked\n"
              % (stamp, serial_of("good"), stamp, serial_of("revoked")))
        must(ossl(["ca", "-config", config, "-keyfile", pki.path("ca", "key"), "-cert", pki.path("ca", "pem"),
                   "-gencrl", "-out", pki.path("crl", "pem")], scratch), "ca -gencrl")
        must(ossl(["crl", "-in", pki.path("crl", "pem"), "-outform", "DER", "-out",
                   pki.path("crl", "der")], scratch), "crl der")
        now = int(time.time())

        # CRL: the reference's verdict is `openssl verify -crl_check`.
        declared = Declared("revocation", {
            # A delegated responder with no id-pkix-ocsp-nocheck and no CRL
            # that covers it. OpenSSL trusts the answer; RFC 6960 4.2.2.2.1
            # leaves the responder's own revocation to the client, and this
            # library will not call it good until that has been checked.
            "responder-unchecked": "a delegated responder whose own status is unknown",
            # PKITS 4.4.21: the CRL issuer's own certificate is revoked. Both
            # refuse the path; OpenSSL reports it as the certificate being
            # revoked, this library as the list being unusable (its signer is
            # revoked), which says nothing about the certificate itself.
            "crl-signer-revoked": "a list whose signer is revoked: revoked, or unusable",
            # PKITS 4.14.30, which PKITS says is valid: OpenSSL does not
            # validate the path of the indirect CRL issuer and refuses it.
            "crl-issuer-path": "an indirect CRL issuer's path OpenSSL does not build",
            # PKITS 4.4.15: the end entity's serial is negative. This library
            # refuses the certificate (RFC 5280 4.1.2.2: the serial MUST be
            # positive) before any list is read; OpenSSL reads it, and finds
            # it on the list.
            "negative-serial": "a negative serial: refused, or found revoked",
            # A delta the caller offered, with no freshestCRL on the
            # certificate or the complete list. RFC 5280 6.3.3 (a)(1)(ii)
            # makes freshestCRL the reason to fetch a delta, and this library
            # reads one it is handed (GCERT_RevocationPolicy::use_deltas);
            # OpenSSL reads a delta only when freshestCRL points at deltas.
            "delta-without-freshest": "a delta offered without freshestCRL: read, or ignored",
            # An expired list that revokes the certificate, beside one issued
            # before it that is still in force and does not name it. The later
            # list is the issuer's later word, and a permanent revocation does
            # not expire; OpenSSL prefers the list in force.
            "stale-crl-later": "a later expired list that revokes, beside an older in force",
            # A delta that revokes the certificate, with no complete list. The
            # delta is searched first (RFC 5280 6.3.3 (i)), so its entry
            # stands whatever that list holds; OpenSSL looks for a complete
            # list before it reads any delta.
            "delta-alone": "a delta alone that revokes: revoked, or no list",
            # A CRL signer with no keyUsage whose basicConstraints says that it
            # is no CA. RFC 5280 6.3.3 (f): "If a key usage extension is
            # present in the CRL issuer's certificate, verify that the
            # cRLSign bit is set", and nothing when it is absent. This library
            # refuses it on purpose, or any end entity's certificate of the
            # right name could sign lists; OpenSSL follows the RFC.
            "crl-signer-no-ca": "a CRL signer with no keyUsage that is no CA: refused, or taken",
            # A list that revokes, whose signer has a keyUsage without cRLSign.
            # Both refuse the signer; `openssl verify` goes on and reports the
            # certificate revoked as well.
            "crl-signer-refused": "a revoking list whose signer may not sign it: unusable, or revoked",
            # An expired list that has the certificate on hold. A CA may
            # have lifted the hold since (RFC 5280 5.3.1), so this library
            # calls the list no evidence. `openssl verify` reports both that
            # the list has expired and that the certificate is revoked,
            # whatever the reason.
            "stale-crl-hold": "a hold on an expired list: unusable, or expired and revoked",
        })

        def crl_theirs(leaf, crl_pem):
            done = ossl(["verify", "-crl_check", "-no-CApath", "-no-CAstore", "-CAfile",
                         pki.path("ca", "pem"), "-CRLfile", crl_pem, pki.path(leaf, "pem")],
                        scratch)
            text = (done.stdout + done.stderr).decode()
            if done.returncode == 0:
                return "good"
            if "certificate revoked" in text:
                return "revoked"
            return "unusable"

        def crl_ours(leaf, crl_der):
            done = subprocess.run([binary, "crl", crl_der, pki.path("ca", "der"),
                                   pki.path(leaf, "der"), str(now)], capture_output=True,
                                  text=True)
            if done.returncode == 3:
                sys.stderr.write("revoke: %s\n" % done.stderr)
                raise SystemExit(1)
            return done.stdout.split()[0]

        tampered_der = pki.path("crl_bad", "der")
        with open(pki.path("crl", "der"), "rb") as handle:
            raw = bytearray(handle.read())
        raw[-2] ^= 1
        with open(tampered_der, "wb") as handle:
            handle.write(raw)
        for leaf in ("good", "revoked"):
            a = crl_ours(leaf, pki.path("crl", "der"))
            b = crl_theirs(leaf, pki.path("crl", "pem"))
            if a != b:
                sys.stderr.write("crl %s: this library %s, OpenSSL %s\n" % (leaf, a, b))
                raise SystemExit(1)
            declared.agree()
        # A damaged list is not evidence of anything: the good leaf is not
        # called good on its strength.
        if crl_ours("good", tampered_der) != "unusable":
            sys.stderr.write("crl: a damaged list was believed\n")
            raise SystemExit(1)
        declared.agree()

        # OCSP, against `openssl ocsp`.
        def respond(name, leaf, signer, extra=(), digest="-sha256", req=None):
            if req is None:
                req = pki.path(name, "req")
                must(ossl(["ocsp", digest, "-issuer", pki.path("ca", "pem"), "-cert",
                           pki.path(leaf, "pem"), "-reqout", req], scratch), "ocsp req")
            must(ossl(["ocsp", "-index", db, "-CA", pki.path("ca", "pem"), "-rsigner",
                       pki.path(signer, "pem"), "-rkey", pki.path(signer, "key"),
                       "-reqin", req, "-respout", pki.path(name, "resp"), "-ndays", "7"]
                      + list(extra), scratch), "ocsp respond " + name)
            return pki.path(name, "resp")

        def ocsp_theirs(resp, leaf, verify_other=None, digest="-sha256"):
            args = ["ocsp", "-respin", resp, digest, "-issuer", pki.path("ca", "pem"), "-cert",
                    pki.path(leaf, "pem"), "-CAfile", pki.path("ca", "pem"), "-no_nonce"]
            if verify_other:
                args += ["-verify_other", pki.path(verify_other, "pem")]
            done = ossl(args, scratch)
            text = (done.stdout + done.stderr).decode()
            if "Response verify OK" not in text:
                return "unusable"
            for word in ("good", "revoked"):
                if (".pem: %s" % word) in text:
                    return word
            return "unusable"        # unknown, or nothing it recognises

        def ocsp_ours(resp_path, leaf, responder=None, extra=(), full=False):
            der = resp_path + ".der"
            shutil.copy(resp_path, der)
            args = [binary, "ocsp", der, pki.path("ca", "der"), pki.path(leaf, "der"), str(now)]
            if responder:
                args += ["--responder", pki.path(responder, "der")]
            done = subprocess.run(args + list(extra), capture_output=True, text=True)
            if done.returncode == 3:
                sys.stderr.write("revoke: %s\n" % done.stderr)
                raise SystemExit(1)
            return done.stdout.strip() if full else done.stdout.split()[0]

        def request(name, leaf, hash_name=None, nonce=None):
            """A request this library built."""
            out = pki.path(name, "req")
            args = [binary, "request", pki.path("ca", "der"), pki.path(leaf, "der"), out]
            if hash_name:
                args += ["--hash", hash_name]
            if nonce:
                args += ["--nonce", nonce]
            done = subprocess.run(args, capture_output=True, text=True)
            if done.returncode != 0:
                sys.stderr.write("revoke request: %s\n" % done.stderr)
                raise SystemExit(1)
            return out

        def nonce_verdict(req, resp):
            """OpenSSL's nonce check of `resp` against the request `req`:
            "ok", "mismatch" for its own nonce verdict, or "other"."""
            done = ossl(["ocsp", "-reqin", req, "-respin", resp, "-CAfile",
                         pki.path("ca", "pem")], scratch)
            text = (done.stdout + done.stderr).decode()
            if "Nonce Verify error" in text:
                return "mismatch"
            if done.returncode == 0 and "Response verify OK" in text and \
                    "nonce" not in text.lower():
                return "ok"
            return "other"

        def nonce_theirs(req, resp):
            return nonce_verdict(req, resp) == "ok"

        def same(label, a, b, want):
            if a != b or a != want:
                sys.stderr.write("ocsp %s: this library %s, OpenSSL %s, expected %s\n"
                                 % (label, a, b, want))
                raise SystemExit(1)
            declared.agree()

        cases = [
            ("good by the CA", "good", "ca", None, None, "good"),
            ("revoked by the CA", "revoked", "ca", None, None, "revoked"),
            ("unknown to the CA", "unknown", "ca", None, None, "unusable"),
            ("good by a delegated responder", "good", "responder", None, "responder", "good"),
            ("good by a responder that is not checked", "good", "nocheck", None, None, "good"),
            ("a responder with no OCSP signing", "good", "plain", None, "plain", "unusable"),
            ("signed by another CA of the same name", "good", "other", None, None, "unusable"),
            ("a responder another CA issued", "good", "foreign", None, "foreign", "unusable"),
        ]
        crl_arg = ["--responder-crl", pki.path("crl", "der")]
        for index, (label, leaf, signer, _x, other, want) in enumerate(cases):
            name = "resp%d" % index
            # The nocheck responder is found in the response's certs.
            extra = ["-resp_no_certs"] if signer not in ("ca", "nocheck") else []
            resp = respond(name, leaf, signer, extra)
            a = ocsp_ours(resp, leaf, other, crl_arg if signer == "responder" else ())
            b = ocsp_theirs(resp, leaf, other)
            same(label, a, b, want)
            if signer == "responder":
                # Without the CRL that covers the responder.
                a = ocsp_ours(resp, leaf, other, full=True)
                if a != "unusable responder-unchecked" or b != "good":
                    sys.stderr.write("ocsp %s without its CRL: this library %s, OpenSSL %s\n"
                                     % (label, a, b))
                    raise SystemExit(1)
                declared.differ("responder-unchecked", label)

        # A byKey ResponderID (RFC 6960 4.2.2.3), which OpenSSL writes for
        # -resp_key_id: read and checked here.
        resp = respond("bykey", "revoked", "ca", ["-resp_key_id"])
        text = must(ossl(["ocsp", "-respin", resp, "-resp_text", "-noverify"], scratch),
                    "ocsp -resp_text").stdout.decode()
        rid = [line for line in text.splitlines() if "Responder Id:" in line]
        if len(rid) != 1 or "CN" in rid[0]:
            sys.stderr.write("-resp_key_id did not write a byKey ResponderID:\n%s\n" % text)
            raise SystemExit(1)
        same("byKey ResponderID", ocsp_ours(resp, "revoked"), ocsp_theirs(resp, "revoked"),
             "revoked")

        # A SHA-384 CertID, in OpenSSL's request and answered by it.
        for leaf in ("good", "revoked"):
            resp = respond("sha384-" + leaf, leaf, "ca", digest="-sha384")
            same("sha384 " + leaf, ocsp_ours(resp, leaf), ocsp_theirs(resp, leaf, digest="-sha384"),
                 leaf)

        # Requests built here, read by OpenSSL.
        nonce = "0123456789abcdef" * 4
        other_nonce = "fedcba9876543210" * 4
        plain_req = request("req-plain", "good")
        text = must(ossl(["ocsp", "-reqin", plain_req, "-req_text"], scratch),
                    "ocsp -req_text").stdout.decode()
        if "Hash Algorithm: sha1" not in text or "Nonce" in text:
            sys.stderr.write("a default request reads as:\n%s\n" % text)
            raise SystemExit(1)
        declared.agree()
        nonce_req = request("req-nonce", "good", "sha256", nonce)
        text = must(ossl(["ocsp", "-reqin", nonce_req, "-req_text"], scratch),
                    "ocsp -req_text").stdout.decode()
        flat = re.sub(r"[^0-9A-F]", "", text.upper())
        if "Hash Algorithm: sha256" not in text or "OCSP Nonce" not in text or \
                nonce.upper() not in flat:
            sys.stderr.write("a request with a nonce reads as:\n%s\n" % text)
            raise SystemExit(1)
        declared.agree()

        # The nonce, echoed by OpenSSL: the same nonce is accepted by both,
        # another one refused by both.
        resp = respond("nonce", "good", "ca", req=nonce_req)
        a = ocsp_ours(resp, "good", extra=["--nonce", nonce, "--require-nonce"])
        b = ocsp_theirs(resp, "good", digest="-sha256") if nonce_theirs(nonce_req, resp) \
            else "unusable"
        same("nonce echoed", a, b, "good")
        other_req = request("req-other", "good", "sha256", other_nonce)
        a = ocsp_ours(resp, "good", extra=["--nonce", other_nonce], full=True)
        b = nonce_verdict(other_req, resp)
        if a != "unusable nonce" or b != "mismatch":
            sys.stderr.write("ocsp nonce mismatched: this library %s, OpenSSL %s\n" % (a, b))
            raise SystemExit(1)
        declared.agree()

        # The GET URL decodes to the request (RFC 6960 A.1: base64, then
        # URL-encoded).
        base = "http://ocsp.example/"
        with open(nonce_req, "rb") as handle:
            raw_req = handle.read()
        done = subprocess.run([binary, "url", base, nonce_req], capture_output=True, text=True)
        url = done.stdout.strip()
        if done.returncode != 0 or not url.startswith(base) or \
                base64.b64decode(urllib.parse.unquote(url[len(base):]), validate=True) != raw_req \
                or re.search(r"[+/=]", url[len(base):]):
            sys.stderr.write("revoke url: %r\n" % url)
            raise SystemExit(1)
        declared.agree()

        # The round trip: a request built here, sent over HTTP to `openssl
        # ocsp -port` on the loopback address, answered, and checked here.
        trip_req = request("req-trip", "revoked", None, nonce)
        trip_resp = pki.path("trip", "resp")
        # A port the kernel says is free. In the container the loopback is
        # the container's own, but in host mode it is shared.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        script = (
            "openssl ocsp -index %s -CA %s -rsigner %s -rkey %s -port %d "
            "-nrequest 1 -ndays 7 >/dev/null 2>&1 & "
            "for i in 1 2 3 4 5 6 7 8 9 10; do "
            "openssl ocsp -reqin %s -url http://127.0.0.1:%d -respout %s -noverify "
            ">/dev/null 2>&1 && break; sleep 1; done; wait"
            % (db, pki.path("ca", "pem"), pki.path("ca", "pem"), pki.path("ca", "key"),
               port, trip_req, port, trip_resp))
        done = subprocess.run(oracle_env.command("openssl", ["timeout", "60", "sh", "-c", script],
                                                 scratch=scratch), capture_output=True)
        if done.returncode != 0 or not os.path.exists(trip_resp):
            sys.stderr.write("the round trip failed:\n%s\n"
                             % (done.stdout + done.stderr).decode("utf-8", "replace"))
            raise SystemExit(1)
        a = ocsp_ours(trip_resp, "revoked", extra=["--nonce", nonce, "--require-nonce"])
        b = ocsp_theirs(trip_resp, "revoked", digest="-sha1") if nonce_theirs(trip_req, trip_resp) \
            else "unusable"
        same("round trip", a, b, "revoked")
        diff_crls(binary, scratch, pki, declared)
        declared.finish()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
