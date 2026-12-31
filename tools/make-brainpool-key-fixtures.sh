#!/bin/bash
# Make the Brainpool and Ed448 private-key fixtures with OpenSSL (3.5).
#
# For each of bp256, bp384, bp512 and ed448:
#   <k>.pk8.pem     a PKCS #8 private key
#   <k>.enc.pem     the same, encrypted under `hunter2`
#   <k>.sec1.pem    the SEC1 form (not for ed448, which has none)
#   <k>.cert.der    a self-signed certificate over it
#
# Not deterministic: every run makes new keys.
#
# Usage: tools/make-brainpool-key-fixtures.sh [outdir]
#        (default tests/data/brainpool-keys)
set -eu

OUT="${1:-tests/data/brainpool-keys}"
mkdir -p "$OUT"

make_set() { # name genpkey-arguments...
  local n="$1"
  shift
  openssl genpkey "$@" -out "$OUT/$n.pk8.pem"
  openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:hunter2 -in "$OUT/$n.pk8.pem" \
    -out "$OUT/$n.enc.pem"
  openssl req -x509 -new -key "$OUT/$n.pk8.pem" -days 36500 -subj "/CN=$n" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyCertSign,cRLSign" \
    -outform der -out "$OUT/$n.cert.der"
}
for c in 256 384 512; do
  make_set "bp$c" -algorithm EC -pkeyopt "ec_paramgen_curve:brainpoolP${c}r1"
  openssl ec -in "$OUT/bp$c.pk8.pem" -out "$OUT/bp$c.sec1.pem" 2>/dev/null
done
make_set ed448 -algorithm ED448
