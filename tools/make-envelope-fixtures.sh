#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Make tests/data/envelope: recipients' certificates and keys, and messages that
# openssl cms (3.5.7) encrypted to them. The keys are test values with no use
# anywhere else. Run it where the openssl in PATH is that version:
#   tools/make-envelope-fixtures.sh tests/data/envelope
# Every run makes new keys, so the whole directory changes together.
# openssl 3.5 does not encrypt to X25519 or ML-KEM, so those recipients have
# keys here and no message. rfc9936.der and rfc9936-seed.pk8 are the example of
# RFC 9936 appendix C and are not made here; rfc9936.pk8 is that key with the
# expanded form beside the seed.
set -eu

OUT=${1:?usage: make-envelope-fixtures.sh <directory>}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >/dev/null 2>&1 || { echo "failed: $*" >&2; exit 1; }; }

i=0
while [ $i -lt 20 ]; do
  printf 'line %03d of the encrypted message\n' $i
  i=$((i + 1))
done > "$OUT/message"

q openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem \
  -subj "/O=Ghoti.io/CN=envelope test CA" -days 36500 -sha256

leaf() { # name genpkey-args...
  name=$1
  shift
  q openssl genpkey "$@" -out "$name.key"
  q openssl pkey -in "$name.key" -pubout -out "$name.pub"
  printf 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > leaf.ext
  q openssl req -new -key ca.key -subj "/O=Ghoti.io/CN=$name recipient" -out "$name.csr"
  q openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -sha256 \
    -force_pubkey "$name.pub" -days 36500 -extfile leaf.ext -out "$name.pem"
  q openssl x509 -in "$name.pem" -outform DER -out "$OUT/$name.der"
}
leaf rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
# Short on purpose: encrypting to it has to be asked for.
leaf rsa1024 -algorithm RSA -pkeyopt rsa_keygen_bits:1024
leaf other -algorithm RSA -pkeyopt rsa_keygen_bits:2048
leaf p256 -algorithm EC -pkeyopt ec_paramgen_curve:P-256
leaf p384 -algorithm EC -pkeyopt ec_paramgen_curve:P-384
leaf p521 -algorithm EC -pkeyopt ec_paramgen_curve:P-521
leaf x25519 -algorithm X25519
leaf mlkem512 -algorithm ML-KEM-512
leaf mlkem768 -algorithm ML-KEM-768
leaf mlkem1024 -algorithm ML-KEM-1024
for name in rsa other p256 p384 p521; do cp "$name.key" "$OUT/$name.key.pem"; done
for name in x25519 mlkem512 mlkem768 mlkem1024; do
  q openssl pkey -in "$name.key" -outform DER -out "$OUT/$name.pk8"
done

enc() { # output cipher-and-options... -- recipient-options...
  out=$1
  shift
  q openssl cms -encrypt -binary -provider default -provider legacy \
    -in "$OUT/message" -outform DER -out "$OUT/to-$out.der" "$@"
}
enc rsa-v15-aes128 -aes-128-cbc -recip rsa.pem
enc rsa-v15-aes256-gcm -aes-256-gcm -recip rsa.pem
enc rsa-oaep-sha1 -aes-128-cbc -recip rsa.pem -keyopt rsa_padding_mode:oaep
enc rsa-oaep-sha256 -aes-192-cbc -recip rsa.pem -keyopt rsa_padding_mode:oaep \
  -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256
enc rsa-keyid -aes-256-cbc -keyid -recip rsa.pem
enc two-rsa -aes-128-cbc -recip other.pem -recip rsa.pem
enc p256-aes128 -aes-128-cbc -recip p256.pem
enc p256-sha256 -aes-256-cbc -recip p256.pem -keyopt ecdh_kdf_md:sha256
enc p384-gcm -aes-256-gcm -recip p384.pem -keyopt ecdh_kdf_md:sha384
enc p521 -aes-192-cbc -keyid -recip p521.pem -keyopt ecdh_kdf_md:sha512
enc p256-des3 -des-ede3-cbc -recip p256.pem
printf '0123456789abcdef0123456789abcdef' > "$OUT/kek"
KEKHEX=$(od -v -An -tx1 "$OUT/kek" | tr -d ' \n')
# "shared" in hex.
enc kek-aes256 -aes-128-cbc -secretkey "$KEKHEX" -secretkeyid 736861726564
enc kek-gcm -aes-128-gcm -secretkey "$KEKHEX" -secretkeyid 736861726564
enc des3 -des-ede3-cbc -recip rsa.pem
enc des -des-cbc -recip rsa.pem
enc rc2-40 -rc2-40-cbc -recip rsa.pem
enc rc2-64 -rc2-64-cbc -recip rsa.pem
enc rc2-128 -rc2-cbc -recip rsa.pem
enc rc4 -rc4 -recip rsa.pem
q openssl cms -encrypt -binary -stream -indef -in "$OUT/message" -outform DER \
  -out "$OUT/to-streamed.ber" -aes-128-cbc -recip rsa.pem
