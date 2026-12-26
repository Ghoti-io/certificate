#!/bin/bash
# Make the P-521 revocation and container fixtures with OpenSSL.
#
#   p521-ca.der          a self-signed CA with a P-521 key
#   p521-leaf.der        a leaf it issued (ecdsa-with-SHA512), with
#   p521-leaf.pem        its key, and p521.enc.pem that key under `password`
#   p521-revoked.der     another leaf, which p521.crl and
#                        p521-revoked.ocsp revoke
#   p521.crl             the CA's revocation list
#   p521-leaf.ocsp       the CA's OCSP response for the leaf (good)
#   p521-revoked.ocsp    the CA's OCSP response for the revoked one
#   p521-delegated.ocsp  a good response signed by a delegated P-521 responder
#   p521.p12             the leaf, its key and the CA, under `password`
#   p384-under-p521.der  a P-384 leaf under the P-521 CA
#   p384-ca.der          a P-384 CA, and p521-under-p384.der a P-521 leaf of it
#
# Not deterministic: every run makes new keys. The tests read the dates from
# what they parse, and lifetimes are a century.
#
# Usage: tools/make-p521-fixtures.sh [outdir]   (default tests/data/p521)
set -eu

OUT="${1:-tests/data/p521}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

printf 'hunter2' > "$OUT/password"
q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
der() { q openssl x509 -in "$1" -outform der -out "$OUT/$2"; }
genkey() { q openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$1" -out "$2"; }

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
default_md = sha512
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
[v3_responder]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored
CNF

mkca() { # name keyfile digest
  q openssl req -x509 -new "-$3" -key "$2" -out "$1.pem" -days 36500 -subj "/CN=$1" \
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
    -rmd sha512 -reqin req.der -respout "$OUT/$5" -ndays 36500
}

genkey P-521 ca.key
mkca p521-ca ca.key sha512
der p521-ca.pem p521-ca.der
genkey P-521 leaf.key
cp leaf.key "$OUT/p521-leaf.pem"
q openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:hunter2 -in leaf.key -out "$OUT/p521.enc.pem"
issue p521-ca ca.key p521-leaf leaf.key v3_leaf
der p521-leaf.pem p521-leaf.der
issue p521-ca ca.key p521-revoked leaf.key v3_leaf
der p521-revoked.pem p521-revoked.der
genkey P-521 resp.key
issue p521-ca ca.key p521-responder resp.key v3_responder
q openssl ca -config ca.cnf -cert p521-ca.pem -keyfile ca.key -revoke p521-revoked.pem
q openssl ca -config ca.cnf -cert p521-ca.pem -keyfile ca.key -gencrl -out crl.pem
q openssl crl -in crl.pem -outform der -out "$OUT/p521.crl"
respond p521-ca p521-ca ca.key p521-leaf.pem p521-leaf.ocsp
respond p521-ca p521-ca ca.key p521-revoked.pem p521-revoked.ocsp
respond p521-ca p521-responder resp.key p521-leaf.pem p521-delegated.ocsp
q openssl pkcs12 -export -inkey leaf.key -in p521-leaf.pem -certfile p521-ca.pem \
  -passout pass:hunter2 -out "$OUT/p521.p12"

genkey P-384 p384.key
issue p521-ca ca.key p384-under-p521 p384.key v3_leaf
der p384-under-p521.pem p384-under-p521.der
mkca p384-ca p384.key sha384
der p384-ca.pem p384-ca.der
issue p384-ca p384.key p521-under-p384 leaf.key v3_leaf
der p521-under-p384.pem p521-under-p384.der

echo "wrote $(ls "$OUT" | wc -l) P-521 fixtures to $OUT"
