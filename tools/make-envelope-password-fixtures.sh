#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Add to tests/data/envelope the password recipients' messages, openssl cms's
# (3.5): PBKDF2 with HMAC-SHA-1 and id-alg-PWRI-KEK with the content's cipher.
# It gives the wrap no other cipher, so it makes none with AES-GCM content. Run
# it after
# make-envelope-fixtures.sh, whose message it encrypts:
#   tools/make-envelope-password-fixtures.sh tests/data/envelope
set -eu

OUT=${1:?usage: make-envelope-password-fixtures.sh <directory>}
OUT=$(cd "$OUT" && pwd)

enc() { # output options...
  out=$1
  shift
  openssl cms -encrypt -binary -in "$OUT/message" -outform DER \
    -out "$OUT/to-pwri-$out.der" -pwri_password "a test password" "$@"
}
enc aes128 -aes-128-cbc
enc aes256 -aes-256-cbc
enc des3 -des-ede3-cbc
