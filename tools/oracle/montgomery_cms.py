# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
"""CMS EnvelopedData for X25519 and X448 recipients (RFC 8418), composed and
taken apart with OpenSSL's primitives.

OpenSSL's cms command does neither for these keys. Its pkeyutl, kdf and enc
commands do the key agreement, the derivation, the AES key wrap and the content
cipher, so the only thing written here is the DER around them, from RFC 5652
and RFC 5753. It shares no code with the library.

As a program it makes one message, for the test fixtures:
    montgomery_cms.py <cert.der> <content> <out> <scheme> [<ukm-hex>]
where <scheme> is x963-sha256, x963-sha512, hkdf-sha256 and so on.
"""

import os
import subprocess
import sys
import tempfile


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    size = (n.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + n.to_bytes(size, "big") + body


def items(der):
    """The (tag, body, whole) of each value in a run of DER."""
    out = []
    at = 0
    while at < len(der):
        tag = der[at]
        n = der[at + 1]
        head = 2
        if n & 0x80:
            size = n & 0x7f
            n = int.from_bytes(der[at + 2:at + 2 + size], "big")
            head += size
        out.append((tag, der[at + head:at + head + n], der[at:at + head + n]))
        at += head + n
    return out


def oid(text):
    arcs = [int(x) for x in text.split(".")]
    body = bytearray()
    for arc in [arcs[0] * 40 + arcs[1]] + arcs[2:]:
        part = [arc & 0x7f]
        arc >>= 7
        while arc:
            part.append(0x80 | (arc & 0x7f))
            arc >>= 7
        body.extend(reversed(part))
    return tlv(0x06, bytes(body))


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def integer(n):
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


CURVES = {"1.3.101.110": 32, "1.3.101.111": 56}
SCHEMES = {
    "x963-sha256": "1.3.132.1.11.1", "x963-sha384": "1.3.132.1.11.2",
    "x963-sha512": "1.3.132.1.11.3",
    "hkdf-sha256": "1.2.840.113549.1.9.16.3.19",
    "hkdf-sha384": "1.2.840.113549.1.9.16.3.20",
    "hkdf-sha512": "1.2.840.113549.1.9.16.3.21",
}
WRAPS = {16: "2.16.840.1.101.3.4.1.5", 24: "2.16.840.1.101.3.4.1.25",
         32: "2.16.840.1.101.3.4.1.45"}
CBC = {16: "2.16.840.1.101.3.4.1.2", 24: "2.16.840.1.101.3.4.1.22",
       32: "2.16.840.1.101.3.4.1.42"}
DATA = "1.2.840.113549.1.7.1"
ENVELOPED = "1.2.840.113549.1.7.3"


def openssl(run, args, data=None):
    done = run(args, data) if run else subprocess.run(
        ["openssl"] + args, input=data, capture_output=True)
    if done.returncode != 0:
        raise SystemExit("openssl %s: %s" % (
            args[0], done.stderr.decode("utf-8", "replace")))
    return done.stdout


def scratch_file(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def derive(run, directory, key_path, key_form, peer_spki):
    peer = scratch_file(directory, "peer.der", peer_spki)
    return openssl(run, ["pkeyutl", "-derive", "-inkey", key_path, "-keyform",
                    key_form, "-peerkey", peer, "-peerform", "DER"])


def kek_of(run, scheme, z, wrap_alg, ukm, length):
    """The key-encryption key from the shared secret (RFC 8418 section 2)."""
    info = seq(wrap_alg,
               tlv(0xa0, tlv(0x04, ukm)) if ukm is not None else b"",
               tlv(0xa2, tlv(0x04, (length * 8).to_bytes(4, "big"))))
    kind, digest = scheme.split("-")
    args = ["kdf", "-keylen", str(length), "-kdfopt", "digest:" + digest,
            "-binary"]
    if kind == "x963":
        args += ["-kdfopt", "hexsecret:" + z.hex(),
                 "-kdfopt", "hexinfo:" + info.hex(), "X963KDF"]
    else:
        args += ["-kdfopt", "hexkey:" + z.hex(),
                 "-kdfopt", "hexinfo:" + info.hex()]
        if ukm:
            args += ["-kdfopt", "hexsalt:" + ukm.hex()]
        args += ["HKDF"]
    return openssl(run, args)


def aes(run, cipher, decrypt, key, iv, data, pad):
    args = ["enc", "-" + cipher, "-K", key.hex(), "-iv", iv.hex()]
    if decrypt:
        args.append("-d")
    if not pad:
        args.append("-nopad")
    return openssl(run, args, data)


def ecb(run, key, decrypt, block):
    args = ["enc", "-aes-%d-ecb" % (len(key) * 8), "-K", key.hex(), "-nopad"]
    if decrypt:
        args.append("-d")
    return openssl(run, args, block)


# openssl enc refuses the wrap ciphers, so RFC 3394's loop is here, over
# OpenSSL's AES a block at a time.
def wrap(run, kek, cek):
    a = bytes([0xa6] * 8)
    r = [cek[i:i + 8] for i in range(0, len(cek), 8)]
    for j in range(6):
        for i in range(len(r)):
            block = ecb(run, kek, False, a + r[i])
            t = len(r) * j + i + 1
            a = (int.from_bytes(block[:8], "big") ^ t).to_bytes(8, "big")
            r[i] = block[8:]
    return a + b"".join(r)


def unwrap(run, kek, wrapped):
    a = wrapped[:8]
    r = [wrapped[i:i + 8] for i in range(8, len(wrapped), 8)]
    for j in reversed(range(6)):
        for i in reversed(range(len(r))):
            t = len(r) * j + i + 1
            a = (int.from_bytes(a, "big") ^ t).to_bytes(8, "big")
            block = ecb(run, kek, True, a + r[i])
            a = block[:8]
            r[i] = block[8:]
    if a != bytes([0xa6] * 8):
        raise SystemExit("montgomery: the content key did not unwrap")
    return b"".join(r)


def certificate_parts(der):
    """A certificate's issuer, serial INTEGER and SubjectPublicKeyInfo."""
    tbs = items(items(items(der)[0][1])[0][1])
    at = 1 if tbs[0][0] == 0xa0 else 0
    serial = tbs[at][2]
    issuer = tbs[at + 2][2]
    spki = items(tbs[at + 5][1])
    algorithm = items(spki[0][1])[0][2]
    return issuer, serial, algorithm, spki[1][1][1:]


def compose(certificate, content, scheme, ukm=None, key_len=16, run=None,
            scratch=None):
    """A CBC EnvelopedData for the holder of the certificate's key."""
    issuer, serial, algorithm, public = certificate_parts(certificate)
    name = next(n for n in CURVES if oid(n) == algorithm)
    genpkey = "X25519" if CURVES[name] == 32 else "X448"
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        key = os.path.join(directory, "ephemeral")
        openssl(run, ["genpkey", "-algorithm", genpkey, "-out", key])
        ephemeral = openssl(run, ["pkey", "-in", key, "-pubout", "-outform",
                             "DER"])
        ephemeral = items(items(ephemeral)[0][1])[1][1][1:]
        peer = seq(seq(algorithm), tlv(0x03, b"\0" + public))
        z = derive(run, directory, key, "PEM", peer)
    cek = os.urandom(key_len)
    wrap_alg = seq(oid(WRAPS[key_len]))
    kek = kek_of(run, scheme, z, wrap_alg, ukm, key_len)
    wrapped = wrap(run, kek, cek)
    iv = os.urandom(16)
    sealed = aes(run, "aes-%d-cbc" % (key_len * 8), False, cek, iv, content, True)
    originator = tlv(0xa0, tlv(0xa1, seq(algorithm)
                               + tlv(0x03, b"\0" + ephemeral)))
    kari = tlv(0xa1, b"".join([
        integer(3), originator,
        tlv(0xa1, tlv(0x04, ukm)) if ukm is not None else b"",
        seq(oid(SCHEMES[scheme]), wrap_alg),
        seq(seq(seq(issuer, serial), tlv(0x04, wrapped)))]))
    body = seq(integer(2), tlv(0x31, kari),
               seq(oid(DATA), seq(oid(CBC[key_len]), tlv(0x04, iv)),
                   tlv(0x80, sealed)))
    return seq(oid(ENVELOPED), tlv(0xa0, body))


def decompose(message, key_path, key_form, run=None, scratch=None):
    """The content of a CBC EnvelopedData with one such recipient."""
    top = items(items(message)[0][1])
    if top[0][2] != oid(ENVELOPED):
        raise SystemExit("montgomery: not EnvelopedData")
    body = items(items(top[1][1])[0][1])
    recipients = items(body[1][1])
    if len(recipients) != 1 or recipients[0][0] != 0xa1:
        raise SystemExit("montgomery: not one key agreement recipient")
    kari = items(recipients[0][1])
    if kari[0][2] != integer(3):
        raise SystemExit("montgomery: recipient version is not 3")
    originator = items(items(kari[1][1])[0][1])
    algorithm = items(originator[0][1])
    if len(algorithm) != 1:
        raise SystemExit("montgomery: originator algorithm has parameters")
    public = originator[1][1][1:]
    ukm = None
    at = 2
    if kari[at][0] == 0xa1:
        ukm = items(kari[at][1])[0][1]
        at += 1
    key_alg = items(kari[at][1])
    scheme = next(n for n, o in SCHEMES.items() if oid(o) == key_alg[0][2])
    wrap_alg = key_alg[1][2]
    length = next(n for n, o in WRAPS.items() if seq(oid(o)) == wrap_alg)
    wrapped = items(items(items(kari[at + 1][1])[0][1])[1][2])[0][1]
    content = items(body[2][1])
    cipher = items(content[1][1])
    key_len = next(n for n, o in CBC.items() if oid(o) == cipher[0][2])
    peer = seq(seq(algorithm[0][2]), tlv(0x03, b"\0" + public))
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        z = derive(run, directory, key_path, key_form, peer)
    kek = kek_of(run, scheme, z, wrap_alg, ukm, length)
    cek = unwrap(run, kek, wrapped)
    if len(cek) != key_len:
        raise SystemExit("montgomery: content key of another length")
    return aes(run, "aes-%d-cbc" % (key_len * 8), True, cek, cipher[1][1],
               content[2][1], True), scheme


def main():
    certificate, content, out, scheme = sys.argv[1:5]
    ukm = bytes.fromhex(sys.argv[5]) if len(sys.argv) > 5 else None
    with open(certificate, "rb") as handle:
        der = handle.read()
    with open(content, "rb") as handle:
        plain = handle.read()
    with open(out, "wb") as handle:
        handle.write(compose(der, plain, scheme, ukm))


if __name__ == "__main__":
    main()
