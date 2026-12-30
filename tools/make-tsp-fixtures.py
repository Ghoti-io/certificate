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
# Make tests/data/tsp: time-stamp queries and responses as `openssl ts`, the
# pinned oracle's version, writes them.
#
#   message                    what is stamped
#   ca.der, tsa.der            the authority's certificate and its issuer
#   tsa.key.pem                the authority's key, a test key: the tests
#                              sign tokens of their own with it
#   noeku, loose, broad, unknown, server, keyuse, san .der
#                              other certificates for that key: no
#                              extendedKeyUsage, a non-critical one, one with a
#                              second purpose (broad and unknown), one for TLS
#                              servers, a keyUsage that forbids signing, and
#                              one with a URI name
#   <name>.tsq, <name>.tsr     a query and the response to it:
#     cert          SHA-256, a nonce, certReq, ESSCertIDv2
#     nocert        no certReq, so the token carries no certificate
#     essv1         SHA-512 imprint, no nonce, the policy 1.2.3.4.2, and a
#                   signingCertificate attribute (SHA-1) instead of V2
#     sha1          a SHA-1 imprint
#     badalg        an MD5 imprint, which the authority refuses
#     badpolicy     a policy it does not have, which it refuses
#
# Not deterministic: every run makes new keys, times and serial numbers.
#
# Usage: tools/make-tsp-fixtures.py [outdir]   (default tests/data/tsp)

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "oracle"))
from openssl_kat import must, ossl, read_bytes  # noqa: E402

CONFIG = """
[tsa]
default_tsa = tsa1

[tsa1]
serial = %(serial)s
signer_cert = %(cert)s
signer_key = %(key)s
signer_digest = %(digest)s
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.2
digests = %(digests)s
accuracy = secs:1, millisecs:500, microsecs:100
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = %(ess)s
"""


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                          os.path.join(HERE, "..", "tests", "data", "tsp"))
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

        message = b"What was here at this time.\n"
        write("message", message)
        save("message", message)
        for who in ("ca", "tsa"):
            run("genpkey", "-algorithm", "EC", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-out", tmp(who + ".key"))
        run("req", "-x509", "-new", "-key", tmp("ca.key"), "-subj",
            "/CN=tsp fixture ca", "-days", "7300", "-sha256", "-addext",
            "keyUsage=critical,keyCertSign,cRLSign", "-out", tmp("ca.pem"))
        write("tsa.ext", b"keyUsage=critical,digitalSignature\n"
              b"extendedKeyUsage=critical,timeStamping\n"
              b"basicConstraints=CA:false\n")
        run("req", "-new", "-key", tmp("tsa.key"), "-subj",
            "/CN=tsp fixture authority", "-out", tmp("tsa.csr"))
        run("x509", "-req", "-in", tmp("tsa.csr"), "-CA", tmp("ca.pem"),
            "-CAkey", tmp("ca.key"), "-set_serial", "7", "-days", "7300",
            "-sha256", "-extfile", tmp("tsa.ext"), "-out", tmp("tsa.pem"))
        for who in ("ca", "tsa"):
            run("x509", "-in", tmp(who + ".pem"), "-outform", "DER", "-out",
                tmp(who + ".der"))
            save(who + ".der", read_bytes(tmp(who + ".der")))
        save("tsa.key.pem", read_bytes(tmp("tsa.key")))
        usual = "keyUsage=critical,digitalSignature\n"
        stamping = "extendedKeyUsage=critical,timeStamping\n"
        for name, extensions in (
                ("noeku", usual),
                ("loose", usual + "extendedKeyUsage=timeStamping\n"),
                ("broad", usual +
                 "extendedKeyUsage=critical,timeStamping,emailProtection\n"),
                ("unknown", usual +
                 "extendedKeyUsage=critical,timeStamping,1.2.3.4\n"),
                ("server", usual + "extendedKeyUsage=critical,serverAuth\n"),
                ("keyuse", "keyUsage=critical,keyEncipherment\n" + stamping),
                ("san", usual + stamping +
                 "subjectAltName=URI:urn:example:tsa\n")):
            write(name + ".ext", extensions.encode())
            run("x509", "-req", "-in", tmp("tsa.csr"), "-CA", tmp("ca.pem"),
                "-CAkey", tmp("ca.key"), "-set_serial", "8", "-days", "7300",
                "-sha256", "-extfile", tmp(name + ".ext"), "-outform", "DER",
                "-out", tmp(name + ".der"))
            save(name + ".der", read_bytes(tmp(name + ".der")))
        # ECDSA has no MD5 identifier, so the weak signatures are by RSA.
        run("genpkey", "-algorithm", "RSA", "-pkeyopt",
            "rsa_keygen_bits:2048", "-out", tmp("rsa.key"))
        run("req", "-new", "-key", tmp("rsa.key"), "-subj",
            "/CN=tsp fixture rsa authority", "-out", tmp("rsa.csr"))
        run("x509", "-req", "-in", tmp("rsa.csr"), "-CA", tmp("ca.pem"),
            "-CAkey", tmp("ca.key"), "-set_serial", "9", "-days", "7300",
            "-sha256", "-extfile", tmp("tsa.ext"), "-out", tmp("rsa.pem"))
        write("serial", b"0100\n")
        usual_digests = "sha1, sha256, sha384, sha512"
        for name, who, digest, digests, ess in (
                ("v2.cnf", "tsa", "sha256", usual_digests, "sha256"),
                ("v1.cnf", "tsa", "sha256", usual_digests, "sha1"),
                ("md5.cnf", "tsa", "sha256", "md5", "sha256"),
                ("signed-md5.cnf", "rsa", "md5", usual_digests, "sha256"),
                ("signed-sha1.cnf", "rsa", "sha1", usual_digests, "sha256")):
            write(name, (CONFIG % {
                "serial": tmp("serial"), "cert": tmp(who + ".pem"),
                "key": tmp(who + ".key"), "ess": ess, "digest": digest,
                "digests": digests}).encode())

        def exchange(name, config, *query):
            run("ts", "-query", "-data", tmp("message"), *query, "-out",
                tmp(name + ".tsq"))
            run("ts", "-reply", "-queryfile", tmp(name + ".tsq"), "-config",
                tmp(config), "-out", tmp(name + ".tsr"))
            save(name + ".tsq", read_bytes(tmp(name + ".tsq")))
            save(name + ".tsr", read_bytes(tmp(name + ".tsr")))

        exchange("cert", "v2.cnf", "-sha256", "-cert")
        exchange("nocert", "v2.cnf", "-sha256")
        exchange("essv1", "v1.cnf", "-sha512", "-cert", "-no_nonce",
                 "-tspolicy", "1.2.3.4.2")
        exchange("sha1", "v2.cnf", "-sha1", "-cert")
        exchange("badalg", "v2.cnf", "-md5", "-cert")
        exchange("md5imprint", "md5.cnf", "-md5", "-cert")
        exchange("md5signed", "signed-md5.cnf", "-sha256", "-cert")
        exchange("sha1signed", "signed-sha1.cnf", "-sha256", "-cert")
        exchange("badpolicy", "v2.cnf", "-sha256", "-tspolicy", "1.2.3.4.9")


if __name__ == "__main__":
    main()
