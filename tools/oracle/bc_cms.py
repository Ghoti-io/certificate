# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2027 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Ghoti.io Certificate is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""AuthEnvelopedData with AES-CCM, each side opening what the other made.

OpenSSL's cms command refuses AES-CCM, so the reference is Bouncy Castle,
through BcCms.java. The keys and certificates are OpenSSL's. Every recipient
type the library has is in it at each key size, except X25519 and X448, and so
are Bouncy Castle's messages with every nonce and tag length RFC 5084 allows.
Bouncy Castle 1.80 does neither of those two: it refuses this library's
messages ("key invalid in message") and cannot make one. Their key management
does not depend on the content cipher, and montgomery_cms.py judges it.
"""

import itertools
import os
import subprocess
import tempfile

import oracle_env

CLASSPATH = ":".join("/usr/share/java/%s.jar" % name
                     for name in ("bcprov", "bcpkix", "bcutil"))
BITS = ("128", "192", "256")
TAGS = (4, 6, 8, 10, 12, 14, 16)
NONCES = range(7, 14)
EC = {"p256": "P-256", "p384": "P-384", "p521": "P-521",
      "bp256": "brainpoolP256r1", "bp384": "brainpoolP384r1",
      "bp512": "brainpoolP512r1"}
# dhSinglePass-stdDH-sha*kdf-scheme (RFC 5753).
X963 = ("1.3.132.1.11.1", "1.3.132.1.11.2", "1.3.132.1.11.3")
TST_INFO = "1.2.840.113549.1.9.16.1.4"


def tlv(tag, body):
    return bytes([tag, len(body)]) + body


def ccm_parameters(nonce, tag):
    """CCMParameters in DER: a DEFAULT of 12 is left out."""
    body = tlv(0x04, bytes(range(1, nonce + 1)))
    if tag != 12:
        body += tlv(0x02, bytes([tag]))
    return tlv(0x30, body)


class Reference:
    """One Bouncy Castle process, given a command a line."""

    def __init__(self, scratch):
        self.process = subprocess.Popen(
            oracle_env.command("bouncycastle", [
                "java", "-cp", CLASSPATH, "tools/oracle/BcCms.java"],
                scratch=scratch),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, *words):
        self.process.stdin.write("\t".join(words) + "\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().rstrip("\n")
        if answer != "ok" and not answer.startswith("refused "):
            raise SystemExit("bouncycastle answered %r to %s" % (answer, words))
        return answer

    def must(self, *words):
        answer = self.ask(*words)
        if answer != "ok":
            raise SystemExit("bouncycastle %s: %s" % (words, answer))

    def close(self):
        self.process.stdin.close()
        if self.process.wait() != 0:
            raise SystemExit("bouncycastle exited %d" % self.process.returncode)


def diff(binary, openssl):
    """`openssl(args, scratch)` runs the openssl reference and must succeed."""
    checked = 0
    with tempfile.TemporaryDirectory() as scratch:
        def path(name):
            return os.path.join(scratch, name)

        def put(name, data):
            with open(path(name), "wb") as handle:
                handle.write(data)
            return path(name)

        def read(name):
            with open(path(name), "rb") as handle:
                return handle.read()

        message = b"".join(b"line %d of what is encrypted\n" % i
                           for i in range(300))
        put("message", message)
        put("kek", bytes(range(32)))
        put("password", b"a test password")

        def certify(name, genpkey):
            openssl(["genpkey"] + genpkey + ["-out", path(name + ".key")],
                    scratch)
            openssl(["pkey", "-in", path(name + ".key"), "-pubout", "-out",
                     path(name + ".pub")], scratch)
            openssl(["pkey", "-in", path(name + ".key"), "-outform", "DER",
                     "-out", path(name + ".pk8")], scratch)
            # Signed by one CA, because an agreement or KEM key signs nothing.
            openssl(["req", "-new", "-key", path("ca.key"), "-subj",
                     "/CN=envelope " + name, "-out", path(name + ".csr")],
                    scratch)
            openssl(["x509", "-req", "-in", path(name + ".csr"), "-CA",
                     path("ca.pem"), "-CAkey", path("ca.key"), "-force_pubkey",
                     path(name + ".pub"), "-days", "30", "-extfile",
                     path("leaf.ext"), "-out", path(name + ".pem")], scratch)
            openssl(["x509", "-in", path(name + ".pem"), "-outform", "DER",
                     "-out", path(name + ".der")], scratch)

        openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                 path("ca.key"), "-out", path("ca.pem"), "-subj",
                 "/CN=envelope CA", "-days", "30"], scratch)
        put("leaf.ext", b"subjectKeyIdentifier=hash\n")
        certify("rsa", ["-algorithm", "RSA", "-pkeyopt",
                        "rsa_keygen_bits:2048"])
        for name, curve in EC.items():
            certify(name, ["-algorithm", "EC", "-pkeyopt",
                           "ec_paramgen_curve:" + curve])
        for size in ("512", "768", "1024"):
            certify("mlkem" + size, ["-algorithm", "ML-KEM-" + size])
            # Bouncy Castle 1.80 takes the wrong octets from the form with
            # both seed and expanded key, OpenSSL's default, so it is given
            # the expanded key alone. The library is given the default.
            openssl(["pkey", "-in", path("mlkem%s.key" % size), "-provparam",
                     "ml-kem.output_formats=priv-only", "-out",
                     path("mlkem%s.bc.key" % size)], scratch)

        reference = Reference(scratch)

        def same(what):
            if read("opened") != message:
                raise SystemExit("ccm: other content after " + what)
            os.remove(path("opened"))

        def ours(args):
            return subprocess.run([binary] + args, capture_output=True)

        def ours_seals(bits, to):
            done = ours(["encrypt", path("message"), path("ours.der"),
                         "aes%s-ccm" % bits] + to)
            if done.returncode != 0:
                raise SystemExit("ccm encrypt %s: %s" % (to, done.stderr))

        def ours_opens(args, what, min_tag=None):
            if min_tag is not None:
                # Refused by default, opened when the caller says so.
                done = ours(["decrypt", path("theirs.der"), path("opened")] +
                            args)
                if done.returncode != 1 or b"limit" not in done.stderr.lower():
                    raise SystemExit("ccm: a short tag was not refused: " +
                                     what)
                args = args + ["--min-tag", str(min_tag)]
            done = ours(["decrypt", path("theirs.der"), path("opened")] + args +
                        ["--authenticated-only"])
            if done.returncode != 0:
                raise SystemExit("ccm decrypt failed: %s: %s" % (
                    what, done.stderr.decode("utf-8", "replace")))
            same(what)

        # name: how ours encrypts to it, how theirs does, and each one's key.
        recipients = []
        recipients.append(("rsa", [
            ["--to", path("rsa.der")], ["--v15", "--to", path("rsa.der")],
            ["--key-id", "--to", path("rsa.der")]], [
            ["rsa", path("rsa.der"), style]
            for style in ("v15", "sha1", "sha256", "v15-kid")],
            ["--key", path("rsa.key"), "--certificate", path("rsa.der")],
            ["rsa", path("rsa.key"), path("rsa.der")]))
        for name in EC:
            recipients.append((name, [["--to", path(name + ".der")]],
                [["agree", path(name + ".der"), scheme] for scheme in X963],
                ["--key", path(name + ".key"), "--certificate",
                 path(name + ".der")],
                ["agree", path(name + ".key"), path(name + ".der")]))
        recipients.append(("kek", [["--kek", path("kek"), "shared"]],
            [["kek", path("kek"), "shared"]],
            ["--kek", path("kek")], ["kek", path("kek")]))
        recipients.append(("password",
            [["--password", path("password"), "2048"]],
            [["password", path("password")]],
            ["--password", path("password")],
            ["password", path("password")]))
        for size in ("512", "768", "1024"):
            name = "mlkem" + size
            recipients.append((name, [["--to", path(name + ".der")]],
                [["kem", path(name + ".der")]],
                ["--private-key", path(name + ".pk8"), "--certificate",
                 path(name + ".der")],
                ["kem", path(name + ".bc.key")]))

        for (name, mine, theirs, my_key, their_key), bits in \
                itertools.product(recipients, BITS):
            for to in mine:
                ours_seals(bits, to)
                reference.must("decrypt", path("ours.der"), path("opened"),
                               *their_key)
                same("bouncycastle opens %s %s %s" % (name, bits, to))
                checked += 1
            for to in theirs:
                reference.must("encrypt", bits, path("message"),
                               path("theirs.der"), "-", "-", *to)
                ours_opens(my_key, "%s %s %s" % (name, bits, to))
                checked += 1

        kek_theirs = ["kek", path("kek"), "shared"]
        # Every nonce and tag length, DEFAULT ones among them, with an
        # authenticated attribute and without.
        for nonce, tag, kind in itertools.product(NONCES, TAGS,
                                                  ("-", TST_INFO)):
            reference.must("encrypt", "128", path("message"),
                           path("theirs.der"),
                           ccm_parameters(nonce, tag).hex(), kind, *kek_theirs)
            if ccm_parameters(nonce, tag) not in read("theirs.der"):
                raise SystemExit("ccm: bouncycastle did not use %d/%d"
                                 % (nonce, tag))
            ours_opens(["--kek", path("kek")], "nonce %d tag %d %s"
                       % (nonce, tag, kind), 4 if tag < 8 else None)
            checked += 1

        # Both must refuse an altered tag, or "opens" above means nothing.
        ours_seals("256", ["--kek", path("kek"), "shared"])
        altered = bytearray(read("ours.der"))
        altered[-1] ^= 1
        put("ours.der", bytes(altered))
        if reference.ask("decrypt", path("ours.der"), path("opened"), "kek",
                         path("kek")) == "ok":
            raise SystemExit("ccm: bouncycastle opened an altered tag")
        if ours(["decrypt", path("ours.der"), path("opened"), "--kek",
                 path("kek")]).returncode != 1:
            raise SystemExit("ccm: an altered tag was not refused")
        checked += 1
        reference.close()
    print("cms aes-ccm: %d agree with bouncycastle" % checked)
    return 0
