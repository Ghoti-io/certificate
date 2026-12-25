#!/bin/bash
# Make the ML-DSA fixtures with OpenSSL 3.5 or later, which reads and writes
# the encodings of RFC 9881.
#
# For each N in 44, 65, 87:
#   mldsaN.both.pem      PKCS#8, seed and expanded key (OpenSSL's default)
#   mldsaN.seed.pem      PKCS#8, the seed form
#   mldsaN.expanded.pem  PKCS#8, the expandedKey form
#   mldsaN.enc.pem       the first of these, encrypted under `password`
#   mldsaN-ca.der        a self-signed CA with that key
#   mldsaN-leaf.der      a leaf that CA issued, and mldsaN-leaf.pem its key
#   mldsaN-revoked.der   another, which mldsaN.crl and mldsaN-revoked.ocsp revoke
#   mldsaN.crl           the CA's revocation list
#   mldsaN-leaf.ocsp     the CA's OCSP response for the leaf (good)
#   mldsaN-revoked.ocsp  the CA's OCSP response for the revoked one
#   mldsaN-delegated.ocsp  a good response signed by a delegated ML-DSA responder
#   mldsaN.p12           the leaf, its key and the CA, under `password`
#   mldsaN.sig           OpenSSL's signature of `message` with the CA's key
# and: mldsaN-badku.der, a leaf whose keyUsage RFC 9881 section 5 forbids, and
# mldsaN-badku-ca.der, a self-signed CA with one;
# p256-under-mldsa.der, an ECDSA leaf under the ML-DSA-65 CA; ec-ca.der and
# mldsa-under-ec.der, an ML-DSA-44 leaf under an ECDSA CA.
#
# Not deterministic: every run makes new keys. The tests read the dates from
# what they parse, and lifetimes are a century.
#
# Usage: tools/make-mldsa-fixtures.sh [outdir]   (default tests/data/mldsa)
set -eu

OUT="${1:-tests/data/mldsa}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

printf 'the quick brown fox' > "$OUT/message"
printf 'hunter2' > "$OUT/password"
q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
der() { q openssl x509 -in "$1" -outform der -out "$OUT/$2"; }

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
extendedKeyUsage = serverAuth,clientAuth
subjectAltName = DNS:www.example.com
[v3_badku]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
[v3_responder]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored
[req]
distinguished_name = dn
prompt = no
[dn]
CN = x
CNF

mkca() { # name keyfile
  q openssl req -x509 -new -key "$2" -out "$1.pem" -days 36500 -subj "/CN=$1" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
}
issue() { # ca cakey name keyfile section
  q openssl req -new -key "$4" -subj "/CN=$3" -out "$3.csr"
  q openssl ca -batch -notext -config ca.cnf -cert "$1.pem" -keyfile "$2" -extensions "$5" \
    -in "$3.csr" -out "$3.pem"
}
respond() { # ca signer signerkey cert outfile
  q openssl ocsp -issuer "$1.pem" -cert "$4" -reqout req.der
  q openssl ocsp -index demoCA/index.txt -CA "$1.pem" -rsigner "$2.pem" -rkey "$3" \
    -reqin req.der -respout "$OUT/$5" -ndays 36500
}

for n in 44 65 87; do
  : > demoCA/index.txt
  alg="ML-DSA-$n"
  q openssl genpkey -algorithm $alg -out ca$n.key
  for form in seed-priv:both seed-only:seed priv-only:expanded; do
    q openssl pkey -provparam ml-dsa.output_formats=${form%:*} -in ca$n.key \
      -out "$OUT/mldsa$n.${form#*:}.pem"
  done
  q openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:hunter2 -in ca$n.key -out "$OUT/mldsa$n.enc.pem"
  mkca mldsa$n-ca ca$n.key
  der mldsa$n-ca.pem mldsa$n-ca.der
  q openssl genpkey -algorithm $alg -out leaf$n.key
  cp leaf$n.key "$OUT/mldsa$n-leaf.pem"
  issue mldsa$n-ca ca$n.key mldsa$n-leaf leaf$n.key v3_leaf
  der mldsa$n-leaf.pem mldsa$n-leaf.der
  issue mldsa$n-ca ca$n.key mldsa$n-badku leaf$n.key v3_badku
  der mldsa$n-badku.pem mldsa$n-badku.der
  q openssl req -x509 -new -key ca$n.key -out badku-ca.pem -days 36500 -subj "/CN=mldsa$n-badku-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,keyAgreement"
  der badku-ca.pem mldsa$n-badku-ca.der
  issue mldsa$n-ca ca$n.key mldsa$n-revoked leaf$n.key v3_leaf
  der mldsa$n-revoked.pem mldsa$n-revoked.der
  q openssl genpkey -algorithm $alg -out resp$n.key
  issue mldsa$n-ca ca$n.key mldsa$n-responder resp$n.key v3_responder
  q openssl ca -config ca.cnf -cert mldsa$n-ca.pem -keyfile ca$n.key -revoke mldsa$n-revoked.pem
  q openssl ca -config ca.cnf -cert mldsa$n-ca.pem -keyfile ca$n.key -gencrl -out crl.pem
  q openssl crl -in crl.pem -outform der -out "$OUT/mldsa$n.crl"
  respond mldsa$n-ca mldsa$n-ca ca$n.key mldsa$n-leaf.pem mldsa$n-leaf.ocsp
  respond mldsa$n-ca mldsa$n-ca ca$n.key mldsa$n-revoked.pem mldsa$n-revoked.ocsp
  respond mldsa$n-ca mldsa$n-responder resp$n.key mldsa$n-leaf.pem mldsa$n-delegated.ocsp
  q openssl pkcs12 -export -inkey leaf$n.key -in mldsa$n-leaf.pem -certfile mldsa$n-ca.pem \
    -passout pass:hunter2 -out "$OUT/mldsa$n.p12"
  q openssl pkeyutl -sign -inkey ca$n.key -rawin -in "$OUT/message" -out "$OUT/mldsa$n.sig"
done

q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.key
issue mldsa65-ca ca65.key p256-under-mldsa ec.key v3_leaf
der p256-under-mldsa.pem p256-under-mldsa.der
q openssl req -x509 -new -key ec.key -out ec-ca.pem -days 36500 -subj "/CN=ec-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
der ec-ca.pem ec-ca.der
issue ec-ca ec.key mldsa-under-ec leaf44.key v3_leaf
der mldsa-under-ec.pem mldsa-under-ec.der

echo "wrote $(ls "$OUT" | wc -l) ML-DSA fixtures to $OUT"
