#!/bin/bash
# Make the Brainpool and Ed448 verification fixtures with OpenSSL (3.5).
#
# For each of bp256, bp384, bp512 and ed448:
#   <k>-ca.der            a self-signed CA
#   <k>-leaf.der          a leaf it issued
#   <k>-revoked.der       another, which <k>.crl and <k>-revoked.ocsp revoke
#   <k>.crl               the CA's revocation list
#   <k>-leaf.ocsp         the CA's OCSP response for the leaf (good)
#   <k>-revoked.ocsp      the CA's OCSP response for the revoked one
#   <k>.cms               a message the leaf signed, content inside
#   <k>-noattr.cms        the same without signed attributes (NIST-style
#                         ECDSA and Ed448 alike; absent if OpenSSL refuses)
#   ed448-sha512.cms      a message with the digest RFC 8419 does not allow
#   <k>.tsr               a time-stamp response of a time-stamping leaf (absent
#                         if OpenSSL cannot make one for the key)
# and `content`, what was signed and stamped.
#
# Not deterministic: every run makes new keys. Lifetimes are a century.
#
# Usage: tools/make-brainpool-ed448-fixtures.sh [outdir]
#        (default tests/data/brainpool)
set -eu

OUT="${1:-tests/data/brainpool}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
printf 'signed with a curve of RFC 5639 or RFC 8032\n' > "$OUT/content"

make_set() { # name digest genpkey-arguments...
  local n="$1" md="$2" digest=() rmd=() signmd=()
  shift 2
  if [ "$md" != none ]; then
    digest=("-$md"); rmd=(-rmd "$md"); signmd=(-md "$md")
  fi
  rm -rf demoCA
  mkdir demoCA
  : > demoCA/index.txt
  echo 1000 > demoCA/serial
  echo 1000 > demoCA/crlnumber
  cat > ca.cnf <<CNF
[ca]
default_ca = CA_default
[CA_default]
dir = $TMP/demoCA
database = \$dir/index.txt
new_certs_dir = \$dir
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = default
default_days = 36500
default_crl_days = 36500
policy = policy_any
unique_subject = no
[policy_any]
commonName = supplied
[v3_leaf]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,emailProtection
subjectAltName = DNS:www.example.com
[v3_tsa]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
[tsa]
default_tsa = t
[t]
serial = $TMP/tsaserial
default_policy = 1.2.3.4.1
digests = sha256,sha384,sha512
signer_digest = ${md/none/sha512}
ess_cert_id_alg = sha256
CNF
  for k in ca leaf tsa; do q openssl genpkey "$@" -out "$k.key"; done
  q openssl req -x509 -new "${digest[@]}" -key ca.key -out ca.pem -days 36500 -subj "/CN=$n-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
  q openssl x509 -in ca.pem -outform der -out "$OUT/$n-ca.der"
  local name ext key
  for name in leaf revoked tsa; do
    ext=v3_leaf; key=leaf.key
    if [ "$name" = tsa ]; then ext=v3_tsa; key=tsa.key; fi
    q openssl req -new "${digest[@]}" -key "$key" -subj "/CN=$n-$name" -out "$name.csr"
    q openssl ca -batch -notext -config ca.cnf "${signmd[@]}" -cert ca.pem -keyfile ca.key \
      -extensions "$ext" -in "$name.csr" -out "$name.pem"
    if [ "$name" != tsa ]; then
      q openssl x509 -in "$name.pem" -outform der -out "$OUT/$n-$name.der"
    fi
  done
  q openssl ca -config ca.cnf "${signmd[@]}" -cert ca.pem -keyfile ca.key -revoke revoked.pem
  q openssl ca -config ca.cnf "${signmd[@]}" -cert ca.pem -keyfile ca.key -gencrl -out crl.pem
  q openssl crl -in crl.pem -outform der -out "$OUT/$n.crl"
  for name in leaf revoked; do
    q openssl ocsp -issuer ca.pem -cert "$name.pem" -reqout req.der
    q openssl ocsp -index demoCA/index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key \
      "${rmd[@]}" -reqin req.der -respout "$OUT/$n-$name.ocsp" -ndays 36500
  done
  # OpenSSL has no default digest for Ed448, and writes id-shake256 for it.
  local cmsmd=()
  if [ "$md" = none ]; then cmsmd=(-md shake256); fi
  q openssl cms -sign -binary -nodetach "${cmsmd[@]}" -in "$OUT/content" -signer leaf.pem -inkey leaf.key \
    -outform der -out "$OUT/$n.cms"
  openssl cms -sign -binary -nodetach "${cmsmd[@]}" -noattr -in "$OUT/content" -signer leaf.pem \
    -inkey leaf.key -outform der -out "$OUT/$n-noattr.cms" 2>log || rm -f "$OUT/$n-noattr.cms"
  echo 01 > tsaserial
  q openssl ts -query -data "$OUT/content" -sha512 -cert -out req.tsq
  openssl ts -reply -config ca.cnf -queryfile req.tsq -signer tsa.pem -inkey tsa.key \
    -out "$OUT/$n.tsr" >log 2>&1 || true
  if [ "$md" = none ]; then
    # A digest OpenSSL must refuse: RFC 8419 has SHAKE256 with Ed448.
    q openssl cms -sign -binary -nodetach -md sha512 -in "$OUT/content" -signer leaf.pem \
      -inkey leaf.key -outform der -out "$OUT/$n-sha512.cms"
  fi
  # `ts -reply` writes a rejection, and succeeds, for a key it cannot sign with.
  openssl ts -reply -in "$OUT/$n.tsr" -text 2>/dev/null | grep -q '^Status: Granted' ||
    { echo "no time-stamp for $n"; rm -f "$OUT/$n.tsr"; }
}

ec() { make_set "$1" "$2" -algorithm EC -pkeyopt "ec_paramgen_curve:$3"; }
ec bp256 sha256 brainpoolP256r1
ec bp384 sha384 brainpoolP384r1
ec bp512 sha512 brainpoolP512r1
make_set ed448 none -algorithm ED448

echo "wrote $(ls "$OUT" | wc -l) fixtures to $OUT"
