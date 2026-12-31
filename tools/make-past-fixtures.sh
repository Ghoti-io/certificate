#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (c) 2026 Corey Pennycuff
#
# Regenerate tests/data/past: two OCSP responses that date the revocation of
# one certificate differently, one signed with SHA-256 and one with SHA-1, and
# a hold of it with the good answer issued after that lifts it, for the check
# of a past instant. Needs openssl; run from the library's root.
set -euo pipefail

out="$PWD/tests/data/past"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$out"
cd "$work"

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -keyout ca.key -out ca.pem \
  -subj /CN=past-ca -not_before 20200101000000Z -not_after 20491231000000Z \
  -addext basicConstraints=critical,CA:TRUE 2>/dev/null
printf 'basicConstraints=CA:FALSE\n' > leaf.cnf
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -subj /CN=past-leaf -out leaf.csr 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -sha256 -set_serial 0x11 \
  -extfile leaf.cnf -not_before 20200101000000Z -not_after 20491231000000Z -out leaf.pem 2>/dev/null
openssl x509 -in ca.pem -outform der -out "$out/ca.der"
openssl x509 -in leaf.pem -outform der -out "$out/leaf.der"

respond() {  # name, revocation date, digest
  printf 'R\t491231000000Z\t%s\t11\tunknown\t/CN=past-leaf\n' "$2" > index.txt
  openssl ocsp -issuer ca.pem -cert leaf.pem -no_nonce -reqout req.der >/dev/null
  openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -rmd "$3" \
    -reqin req.der -respout "$out/$1.ocsp" -ndays 3650 -resp_no_certs >/dev/null
}
respond revoked-1113-sha256 231113000000Z,keyCompromise sha256
respond revoked-1110-sha1 231110000000Z,keyCompromise sha1
respond hold-sha256 231113000000Z,certificateHold sha256
sleep 2  # the answer that lifts the hold is issued after it
printf 'V\t491231000000Z\t\t11\tunknown\t/CN=past-leaf\n' > index.txt
openssl ocsp -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -rmd sha256 \
  -reqin req.der -respout "$out/good-sha256.ocsp" -ndays 3650 -resp_no_certs >/dev/null
