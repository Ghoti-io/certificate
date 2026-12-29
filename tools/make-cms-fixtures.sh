#!/bin/bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Ghoti.io Certificate is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
# Make the CMS SignedData fixtures with OpenSSL, the pinned oracle's version
# (run it in that image, so the BER shapes are that version's).
#
#   message            the signed content, long enough that a streamed
#                      encoding cuts it into several segments
#   ca.der, rsa.der, p256.der, ed25519.der   the certificates (no keys are kept)
#   crl.der            a CRL from that CA
#   serialc8.der       a certificate whose serial number is 200, one octet with
#                      its high bit set behind a zero
#   <name>.der         DER messages; <name>.ber the streamed ones, which have
#                      indefinite lengths and carry the content
#
# Not deterministic: every run makes new keys and signing times. The tests
# check this library's reading against what is in the files.
#
# Usage: tools/make-cms-fixtures.sh [outdir]   (default tests/data/cms)
set -eu

OUT="${1:-tests/data/cms}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >/dev/null 2>&1 || { echo "failed: $*" >&2; exit 1; }; }

i=0
while [ $i -lt 200 ]; do
  printf 'line %03d of the signed message\n' $i
  i=$((i + 1))
done > "$OUT/message"

printf 'basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n' > ca.ext
q openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem \
  -subj "/O=Ghoti.io/CN=CMS test CA" -days 36500 -sha256
q openssl x509 -in ca.pem -outform DER -out "$OUT/ca.der"

leaf() { # name genpkey-args...
  local name=$1
  shift
  q openssl genpkey "$@" -out "$name.key"
  q openssl req -new -key "$name.key" -subj "/O=Ghoti.io/CN=$name signer" -out "$name.csr"
  printf 'subjectKeyIdentifier=hash\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=emailProtection\n' > leaf.ext
  q openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -sha256 \
    -days 36500 -extfile leaf.ext -out "$name.pem"
  q openssl x509 -in "$name.pem" -outform DER -out "$OUT/$name.der"
}
leaf rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
leaf p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
leaf ed25519 -algorithm ED25519

sign() { # out args...
  local out=$1
  shift
  q openssl cms -sign -binary -in "$OUT/message" -certfile ca.pem \
    -outform DER -out "$OUT/$out" "$@"
}
RSA=(-signer rsa.pem -inkey rsa.key)
EC=(-signer p256.pem -inkey p256.key)

sign attached.der "${RSA[@]}" -nodetach -md sha256
sign detached.der "${RSA[@]}" -md sha256
sign attached.ber "${RSA[@]}" -nodetach -stream -md sha256
sign keyid.der "${RSA[@]}" -keyid -md sha384
sign two.der "${RSA[@]}" "${EC[@]}" -nodetach -md sha256
sign two.ber "${RSA[@]}" "${EC[@]}" -nodetach -stream -md sha256
sign noattr.der "${EC[@]}" -noattr -md sha256
sign cades.der "${EC[@]}" -cades -md sha512
sign pss.der "${RSA[@]}" -keyopt rsa_padding_mode:pss -md sha256
sign eddsa.der -signer ed25519.pem -inkey ed25519.key -nodetach -md sha512
sign tstinfo.der "${EC[@]}" -nodetach -md sha256 \
  -econtent_type 1.2.840.113549.1.9.16.1.4
sign nocerts.der "${EC[@]}" -nocerts -md sha256

q openssl smime -sign -binary -in "$OUT/message" -signer rsa.pem -inkey rsa.key \
  -outform DER -out "$OUT/smime.der" -md sha1

: > index.txt
printf '01\n' > crlnumber
cat > ca.cnf <<'CNF'
[ca]
default_ca=d
[d]
database=index.txt
crlnumber=crlnumber
default_md=sha256
default_crl_days=36500
CNF
q openssl ca -config ca.cnf -gencrl -keyfile ca.key -cert ca.pem -out crl.pem
q openssl crl -in crl.pem -outform DER -out "$OUT/crl.der"
q openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout serial.key -subj "/O=Ghoti.io/CN=serial 200" -set_serial 200 \
  -days 36500 -outform DER -out "$OUT/serialc8.der"
q openssl crl2pkcs7 -in crl.pem -certfile ca.pem -certfile rsa.pem \
  -outform DER -out "$OUT/bundle.der"

# What a verifier has to read and no signer should make now, and the
# post-quantum signatures. OpenSSL has no default digest for the latter.
leaf rsa1024 -algorithm RSA -pkeyopt rsa_keygen_bits:1024
sign rsa1024.der -signer rsa1024.pem -inkey rsa1024.key -nodetach -md sha1
sign md5.der "${RSA[@]}" -nodetach -md md5
sign ecsha1.der "${EC[@]}" -nodetach -md sha1
leaf mldsa -algorithm ML-DSA-65
sign mldsa.der -signer mldsa.pem -inkey mldsa.key -nodetach -md sha512
leaf slhsha2 -algorithm SLH-DSA-SHA2-128f
sign slhsha2.der -signer slhsha2.pem -inkey slhsha2.key -nodetach -md sha256
leaf slhshake -algorithm SLH-DSA-SHAKE-128f
sign slhshake.der -signer slhshake.pem -inkey slhshake.key -nodetach -md sha512
