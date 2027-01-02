#!/bin/sh
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2027 Corey Pennycuff
#
# This file is part of Ghoti.io Certificate.
#
# Add to tests/data/envelope the AES-CCM messages, Bouncy Castle 1.80's:
# openssl cms does not encrypt with AES-CCM. It reads the message, the kek and
# the certificates that the other fixture scripts made, so run it after them,
# where java and the Bouncy Castle jars are, as in the image of
# tools/oracle/containers/bouncycastle:
#   tools/make-envelope-ccm-fixtures.sh tests/data/envelope
set -eu

OUT=${1:?usage: make-envelope-ccm-fixtures.sh <directory>}
OUT=$(cd "$OUT" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
JARS=${BC_JARS:-/usr/share/java}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'a test password' > "$TMP/password"

# A line of tools/oracle/BcCms.java's commands: output, bits, parameters,
# content type, recipient.
enc() {
  out=$1
  bits=$2
  parameters=$3
  type=$4
  shift 4
  printf 'encrypt\t%s\t%s\t%s\t%s\t%s' "$bits" "$OUT/message" \
    "$OUT/to-$out.der" "$parameters" "$type"
  for word in "$@"; do printf '\t%s' "$word"; done
  printf '\n'
}
{
  enc ccm-rsa 128 - - rsa "$OUT/rsa.der" sha256
  enc ccm-p256 192 - - agree "$OUT/p256.der" 1.3.132.1.11.1
  enc ccm-kek 256 - - kek "$OUT/kek" shared
  enc ccm-pwri 256 - - password "$TMP/password"
  enc ccm-mlkem512 256 - - kem "$OUT/mlkem512.der"
  # A 13-octet nonce, a 4-octet tag, and an authenticated content type.
  enc ccm-short-tag 128 3012040d0102030405060708090a0b0c0d020104 \
    1.2.840.113549.1.9.16.1.4 kek "$OUT/kek" shared
} | java -cp "$JARS/bcprov.jar:$JARS/bcpkix.jar:$JARS/bcutil.jar" \
  "$HERE/oracle/BcCms.java" > "$TMP/answers"
if grep -v '^ok$' "$TMP/answers" >&2; then
  exit 1
fi
