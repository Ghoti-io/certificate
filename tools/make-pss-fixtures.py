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
# Make tests/data/pss: RSASSA-PSS as OpenSSL, the pinned oracle's version,
# writes it.
#
# One RSA key pair stands behind every "twin": the same numbers under
# rsaEncryption (`rsa`), under id-RSASSA-PSS with no parameters (`any`), and
# under id-RSASSA-PSS limited to SHA-256, MGF1 with SHA-384 and a salt of 32 or
# more (`lim`). The twins are made here by writing the identifier into the
# PrivateKeyInfo, so that what one signs can be offered to another. Their
# certificates share a name and a serial number.
#
#   <key>.p8                        the PrivateKeyInfo (also `sha1`, limited to
#                                   SHA-1 and a salt of 20: the defaults)
#   <key>.der                       a self-signed certificate
#   s-<name>.der                    self-signed by a twin, under other parameters
#   leaf-<issuer>.der               a P-256 certificate issued by <issuer>
#   <issuer>.crl                    a CRL of <issuer>
#   <issuer>.ocsp, <issuer>.req     an OCSP response about that leaf
#   ku-encipher.der                 an id-RSASSA-PSS key whose usage is encipherment
#   small.der, leaf-small.der       a 1024-bit key and what it issued
#   p8-enc.der, lim.p12             `lim` encrypted
#   cms-<name>.der                  detached SignedData over `message`
#   tls-<hash>.sig                  what `openssl dgst` signs `message` with
#
# The password is "fixture". Not deterministic: every run makes new keys.
#
# Usage: tools/make-pss-fixtures.py [outdir]   (default tests/data/pss)

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "oracle"))
from openssl_kat import der_items as items, der_tlv as tlv  # noqa: E402
from openssl_kat import must, ossl, read_bytes  # noqa: E402

RESTRICTED = ["-pkeyopt", "rsa_pss_keygen_md:sha256",
              "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha384",
              "-pkeyopt", "rsa_pss_keygen_saltlen:32"]
PSS = ["-sigopt", "rsa_padding_mode:pss"]


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                          os.path.join(HERE, "..", "tests", "data", "pss"))
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        def tmp(name):
            return os.path.join(scratch, name)

        def run(*args):
            must(ossl(list(args), scratch), " ".join(args))

        def write(name, data):
            with open(tmp(name), "wb") as handle:
                handle.write(data)

        def save(name, data):
            with open(os.path.join(out, name), "wb") as handle:
                handle.write(data)

        def save_from(name, source):
            save(name, read_bytes(tmp(source)))

        def key(name, *options):
            run("genpkey", *options, "-out", tmp(name + ".key"))

        def pk8(name):
            run("pkcs8", "-topk8", "-nocrypt", "-in", tmp(name + ".key"),
                "-outform", "DER", "-out", tmp(name + ".p8"))
            return read_bytes(tmp(name + ".p8"))

        def pem_of(name, der):
            write(name + ".p8", der)
            run("pkey", "-inform", "DER", "-in", tmp(name + ".p8"), "-out",
                tmp(name + ".key"))

        def self_signed(name, signer, *extra, usage="digitalSignature,"
                        "keyCertSign,cRLSign", subject=None, serial="4096"):
            run("req", "-x509", "-new", "-key", tmp(signer + ".key"), "-subj",
                "/O=Ghoti.io/CN=" + (subject or signer), "-days", "36500",
                "-set_serial", serial, "-addext",
                "keyUsage=critical," + usage, *extra, "-out",
                tmp(name + ".pem"))
            run("x509", "-in", tmp(name + ".pem"), "-outform", "DER", "-out",
                tmp(name + ".der"))
            save_from(name + ".der", name + ".der")

        message = b"".join(b"line %d under a salted signature\n" % i
                           for i in range(40))
        write("message", message)
        save("message", message)

        rsa_options = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
        pss_options = ["-algorithm", "RSA-PSS", "-pkeyopt",
                       "rsa_keygen_bits:2048"]
        key("rsa", *rsa_options)
        key("shape", *pss_options, *RESTRICTED)
        key("sha1", *pss_options, "-pkeyopt", "rsa_pss_keygen_md:sha1",
            "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha1", "-pkeyopt",
            "rsa_pss_keygen_saltlen:20")
        key("mgf1", *pss_options, "-pkeyopt", "rsa_pss_keygen_md:sha256",
            "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha1", "-pkeyopt",
            "rsa_pss_keygen_saltlen:20")
        key("ed", "-algorithm", "ED25519")
        key("ec", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")

        plain = items(pk8("rsa"))
        limit = items(pk8("shape"))[1]
        pss_oid = items(limit)[0]
        pem_of("any", tlv(0x30, plain[0] + tlv(0x30, pss_oid) + plain[2]))
        pem_of("lim", tlv(0x30, plain[0] + limit + plain[2]))
        for name in ("rsa", "any", "lim", "sha1"):
            save(name + ".p8", pk8(name))

        # The twins' certificates, all of one name and serial number.
        for name, extra in (("rsa", []), ("any", []), ("lim", [])):
            self_signed(name, name, *extra, subject="twin")
        self_signed("sha1", "sha1", "-sha1", subject="sha1")
        # Limited to SHA-256 with a mask over SHA-1.
        save("mgf1.p8", pk8("mgf1"))
        self_signed("mgf1", "mgf1", subject="mgf1")
        self_signed("ed", "ed", subject="ed")

        # Self-signed by a twin under other parameters.
        for name, signer, digest, mgf, salt in (
                ("rsa-sha1", "rsa", "sha1", "sha1", "20"),
                ("rsa-sha224", "rsa", "sha224", "sha224", "28"),
                ("rsa-sha384", "rsa", "sha384", "sha384", "48"),
                ("rsa-sha512", "rsa", "sha512", "sha512", "64"),
                ("rsa-mgf384-salt0", "rsa", "sha256", "sha384", "0"),
                ("rsa-salt20", "rsa", "sha256", "sha256", "20"),
                ("rsa-mgfsha1", "rsa", "sha256", "sha1", "32"),
                ("rsa-saltmax", "rsa", "sha256", "sha256", "222"),
                ("any-sha512", "any", "sha512", "sha512", "64"),
                ("lim-salt48", "lim", "sha256", "sha384", "48")):
            options = list(PSS) + ["-sigopt", "rsa_mgf1_md:" + mgf,
                                   "-sigopt", "rsa_pss_saltlen:" + salt,
                                   "-" + digest]
            self_signed("s-" + name, signer, *options, subject="twin")
        self_signed("s-rsa-pkcs1", "rsa", "-sha256", subject="twin")

        run("req", "-new", "-key", tmp("ec.key"), "-subj",
            "/O=Ghoti.io/CN=leaf", "-out", tmp("leaf.csr"))
        write("leaf.ext", b"keyUsage=critical,digitalSignature\n"
              b"basicConstraints=CA:FALSE\n")

        def leaf(name, issuer, *options):
            if "-CAkey" not in options:
                options = ("-CAkey", tmp(issuer + ".key"), *options)
            run("x509", "-req", "-in", tmp("leaf.csr"), "-CA",
                tmp(issuer + ".pem"),
                "-set_serial", "7", "-days", "36500", "-extfile",
                tmp("leaf.ext"), *options, "-outform", "DER", "-out",
                tmp(name + ".der"))
            save_from(name + ".der", name + ".der")
            run("x509", "-inform", "DER", "-in", tmp(name + ".der"), "-out",
                tmp(name + ".pem"))

        leaf("leaf-rsa", "rsa", "-sha256", *PSS)
        leaf("leaf-any", "any")
        leaf("leaf-lim", "lim")
        leaf("leaf-sha1", "sha1", "-sha1")
        leaf("leaf-mgfsha1", "rsa", "-sha256", *PSS, "-sigopt",
             "rsa_mgf1_md:sha1")

        for issuer, extra, digest in (("any", [], "sha256"),
                                      ("lim", [], "sha256"),
                                      ("rsa", ["rsa_padding_mode:pss"],
                                       "sha384")):
            write("index", b"")
            options = "".join("sigopt=%s\n" % o for o in extra)
            write("ca.cnf", ("[ca]\ndefault_ca=a\n[a]\ndatabase=%s\n"
                             "default_md=%s\ndefault_crl_days=36500\n"
                             % (tmp("index"), digest)).encode())
            sigopts = [a for o in extra for a in ("-sigopt", o)]
            run("ca", "-config", tmp("ca.cnf"), "-gencrl", "-keyfile",
                tmp(issuer + ".key"), "-cert", tmp(issuer + ".pem"), *sigopts,
                "-out", tmp("crl.pem"))
            run("crl", "-in", tmp("crl.pem"), "-outform", "DER", "-out",
                tmp("crl.der"))
            save_from(issuer + ".crl", "crl.der")

            run("ocsp", "-issuer", tmp(issuer + ".pem"), "-cert",
                tmp("leaf-%s.pem" % issuer), "-no_nonce", "-reqout",
                tmp("req.der"))
            rsigopts = [a for o in extra for a in ("-rsigopt", o)]
            run("ocsp", "-index", tmp("index"), "-CA", tmp(issuer + ".pem"),
                "-rsigner", tmp(issuer + ".pem"), "-rkey",
                tmp(issuer + ".key"), "-rmd", digest, *rsigopts, "-reqin",
                tmp("req.der"), "-ndays", "36500", "-respout",
                tmp("resp.der"))
            save_from(issuer + ".ocsp", "resp.der")

        self_signed("ku-encipher", "any", usage="keyEncipherment",
                    subject="encipher")
        # The same as a leaf, under an issuer that is in order.
        run("pkey", "-in", tmp("any.key"), "-pubout", "-out", tmp("any.pub"))
        for name, usage in (("psskey-signs", "digitalSignature"),
                            ("psskey-enciphers", "keyEncipherment")):
            write("usage.ext", ("keyUsage=critical,%s\n" % usage).encode())
            run("x509", "-req", "-in", tmp("leaf.csr"), "-force_pubkey",
                tmp("any.pub"), "-CA", tmp("rsa.pem"), "-CAkey",
                tmp("rsa.key"), "-set_serial", "8", "-days", "36500",
                "-extfile", tmp("usage.ext"), "-sha256", "-outform", "DER",
                "-out", tmp(name + ".der"))
            save_from(name + ".der", name + ".der")
        key("small", "-algorithm", "RSA-PSS", "-pkeyopt",
            "rsa_keygen_bits:1024")
        self_signed("small", "small", subject="small")
        leaf("leaf-small", "small")

        # Usages of an end entity, and of an authority, with the same key.
        for name, usage, constraints in (
                ("psskey-certsign", "keyCertSign,cRLSign", "CA:FALSE"),
                ("psskey-nonrepudiation", "nonRepudiation", "CA:FALSE"),
                ("psskey-authority", "keyCertSign,cRLSign", "critical,CA:TRUE")):
            write("usage.ext", ("keyUsage=critical,%s\nbasicConstraints=%s\n"
                                % (usage, constraints)).encode())
            run("x509", "-req", "-in", tmp("leaf.csr"), "-force_pubkey",
                tmp("any.pub"), "-CA", tmp("rsa.pem"), "-CAkey",
                tmp("rsa.key"), "-set_serial", "9", "-days", "36500",
                "-extfile", tmp("usage.ext"), "-sha256", "-outform", "DER",
                "-out", tmp(name + ".der"))
            save_from(name + ".der", name + ".der")

        # An anchor that says only that its key signs certificates.
        write("usage.ext", b"keyUsage=critical,keyCertSign\n")
        run("x509", "-req", "-in", tmp("leaf.csr"), "-force_pubkey",
            tmp("any.pub"), "-signkey", tmp("any.key"), "-set_serial", "10",
            "-days", "36500", "-extfile", tmp("usage.ext"), "-outform", "DER",
            "-out", tmp("nobc.der"))
        save_from("nobc.der", "nobc.der")
        run("x509", "-inform", "DER", "-in", tmp("nobc.der"), "-out",
            tmp("nobc.pem"))
        leaf("leaf-nobc", "nobc", "-CAkey", tmp("any.key"))

        run("pkcs8", "-topk8", "-in", tmp("lim.key"), "-v2", "aes-256-cbc",
            "-passout", "pass:fixture", "-outform", "DER", "-out",
            tmp("p8-enc.der"))
        save_from("p8-enc.der", "p8-enc.der")
        run("pkcs12", "-export", "-inkey", tmp("lim.key"), "-in",
            tmp("lim.pem"), "-passout", "pass:fixture", "-out",
            tmp("lim.p12"))
        save_from("lim.p12", "lim.p12")

        # Without the padding asked for, this OpenSSL names rsaEncryption
        # over a PSS signature, which it then refuses to verify itself.
        padded = ["-keyopt", "rsa_padding_mode:pss"]
        for name, signer, digest, options in (
                ("any-misnamed", "any", "sha256", []),
                ("any", "any", "sha512", padded),
                ("lim", "lim", "sha256", padded),
                ("rsa-pkcs1", "rsa", "sha256", []),
                ("rsa-pss", "rsa", "sha256",
                 ["-keyopt", "rsa_padding_mode:pss",
                  "-keyopt", "rsa_pss_saltlen:32"]),
                ("rsa-mgfsha1", "rsa", "sha256",
                 ["-keyopt", "rsa_padding_mode:pss",
                  "-keyopt", "rsa_pss_saltlen:32",
                  "-keyopt", "rsa_mgf1_md:sha1"]),
                ("small", "small", "sha256", padded),
                ("rsa-pss-salt20", "rsa", "sha256",
                 ["-keyopt", "rsa_padding_mode:pss",
                  "-keyopt", "rsa_pss_saltlen:20",
                  "-keyopt", "rsa_mgf1_md:sha384"])):
            run("cms", "-sign", "-binary", "-in", tmp("message"), "-md",
                digest, "-signer", tmp(signer + ".pem"), "-inkey",
                tmp(signer + ".key"), *options, "-nocerts", "-outform", "DER",
                "-out", tmp("cms.der"))
            save_from("cms-%s.der" % name, "cms.der")

        for digest, salt in (("sha256", "32"), ("sha384", "48"),
                             ("sha512", "64")):
            run("dgst", "-" + digest, "-sign", tmp("any.key"), "-sigopt",
                "rsa_pss_saltlen:" + salt, "-sigopt", "rsa_mgf1_md:" + digest,
                "-out", tmp("tls.sig"), tmp("message"))
            save_from("tls-%s.sig" % digest, "tls.sig")


if __name__ == "__main__":
    main()
