#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Add to tests/data/envelope the Brainpool, X25519 and X448 recipients and
# messages. The Brainpool messages are openssl cms's (3.5). It encrypts to no
# X25519 or X448 key, so those messages are composed from its pkeyutl, kdf and
# enc commands by tools/oracle/montgomery_cms.py. It reads the message and the
# x25519.der that make-envelope-fixtures.sh made, so run it after that:
#   tools/make-envelope-curve-fixtures.sh tests/data/envelope
set -eu

OUT=${1:?usage: make-envelope-curve-fixtures.sh <directory>}
OUT=$(cd "$OUT" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >/dev/null 2>&1 || { echo "failed: $*" >&2; exit 1; }; }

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
leaf bp256 -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1
leaf bp384 -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP384r1
leaf bp512 -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP512r1
leaf x448 -algorithm X448
for name in bp256 bp384 bp512; do cp "$name.key" "$OUT/$name.key.pem"; done
q openssl pkey -in x448.key -outform DER -out "$OUT/x448.pk8"

enc() { # output cipher-and-options... -- recipient-options...
  out=$1
  shift
  q openssl cms -encrypt -binary -in "$OUT/message" -outform DER \
    -out "$OUT/to-$out.der" "$@"
}
enc bp256-sha1 -aes-128-cbc -recip bp256.pem
enc bp256 -aes-128-gcm -recip bp256.pem -keyopt ecdh_kdf_md:sha256
enc bp384 -aes-256-cbc -recip bp384.pem -keyopt ecdh_kdf_md:sha384
enc bp512 -aes-256-gcm -recip bp512.pem -keyopt ecdh_kdf_md:sha512

compose() { # output certificate scheme [ukm]
  out=$1
  cert=$2
  shift 2
  q python3 -I "$HERE/oracle/montgomery_cms.py" "$OUT/$cert.der" "$OUT/message" \
    "$OUT/to-$out.der" "$@"
}
compose x25519-x963 x25519 x963-sha256
compose x25519-hkdf x25519 hkdf-sha256 00112233445566778899aabbccddeeff
compose x448-x963 x448 x963-sha512
compose x448-hkdf x448 hkdf-sha512
