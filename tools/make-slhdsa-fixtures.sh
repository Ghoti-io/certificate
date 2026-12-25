#!/bin/bash
# Make the SLH-DSA fixtures with OpenSSL 3.5 or later, which reads and writes
# the encodings of RFC 9909 for pure SLH-DSA. It has no HashSLH-DSA object
# identifiers, so tools/slhdsa_prehash.py turns its files into those, with
# OpenSSL still making every signature.
#
# For each of the twelve sets S:
#   S.key.pem            a PKCS#8 key
#   S-ca.der             a self-signed CA with it
#   hash-S.key.pem       the same key under the HashSLH-DSA identifier
#   hash-S-ca.der        a self-signed HashSLH-DSA CA with it
# For sha2-128f (quick to sign) and sha2-256f (the longest signature, 49856
# bytes), and for hash-sha2-128f:
#   P-leaf.der, P-leaf.key.pem   a leaf the CA issued, with a P-256 key
#   P-revoked.der        another, which P.crl and P-revoked.ocsp revoke
#   P.crl                the CA's revocation list
#   P-leaf.ocsp          the CA's OCSP response for the leaf (good)
#   P-revoked.ocsp       the CA's OCSP response for the revoked one
#   P-delegated.ocsp     a good response signed by a delegated SLH-DSA responder
# and for the pure two, P.enc.pem (the CA key encrypted under `password`) and
# P.p12 (the leaf, its key and the CA, under `password`).
# Besides: sha2-128f-badku-ca.der and hash-sha2-128f-badku-ca.der, self-signed
# CAs whose keyUsage holds a bit RFC 9909 section 6 forbids beside keyCertSign;
# slh-under-ec.der, a leaf with an SLH-DSA key under ec-ca.der; and
# nosign-leaf.der under nosign-ca.der, the same kind of leaf with a keyUsage
# that names no signing use and no forbidden one.
#
# Not deterministic: every run makes new keys. The tests read the dates from
# what they parse, and lifetimes are a century.
#
# Usage: tools/make-slhdsa-fixtures.sh [outdir]   (default tests/data/slhdsa)
set -eu

TOOLS="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-tests/data/slhdsa}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"

printf 'the quick brown fox' > "$OUT/message"
printf 'hunter2' > "$OUT/password"
q() { "$@" >log 2>&1 || { cat log >&2; echo "failed: $*" >&2; exit 1; }; }
der() { q openssl x509 -in "$1" -outform der -out "$OUT/$2"; }
pem() { q openssl x509 -inform der -in "$1" -out "$2"; }
hashed() { PYTHONDONTWRITEBYTECODE=1 python3 "$TOOLS/slhdsa_prehash.py" "$@"; }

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
[v3_responder]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored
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
    -reqin req.der -respout "$5" -ndays 36500
}
algorithm() { echo "SLH-DSA-$(echo "$1" | tr '[:lower:]' '[:upper:]' | sed 's/\([SF]\)$/\L\1/')"; }

SETS="sha2-128s sha2-128f sha2-192s sha2-192f sha2-256s sha2-256f
      shake-128s shake-128f shake-192s shake-192f shake-256s shake-256f"
for s in $SETS; do
  q openssl genpkey -algorithm "$(algorithm $s)" -out "$OUT/$s.key.pem"
  mkca $s-ca "$OUT/$s.key.pem"
  der $s-ca.pem $s-ca.der
  # The same key and CA as HashSLH-DSA.
  q openssl pkey -in "$OUT/$s.key.pem" -outform der -out key.der
  python3 - "$TOOLS" $s key.der renamed.der <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
sys.dont_write_bytecode = True
import slhdsa_prehash as p
data = p.rename(open(sys.argv[3], "rb").read(), sys.argv[2])
open(sys.argv[4], "wb").write(data)
PY
  { echo '-----BEGIN PRIVATE KEY-----'; openssl base64 -in renamed.der; echo '-----END PRIVATE KEY-----'; } \
    > "$OUT/hash-$s.key.pem"
  hashed $s "$OUT/$s.key.pem" "$OUT/$s-ca.der" "$OUT/hash-$s-ca.der"
done

q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf.key
q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.key

full() { # set
  s=$1
  : > demoCA/index.txt
  key="$OUT/$s.key.pem"
  cp leaf.key "$OUT/$s-leaf.key.pem"
  issue $s-ca "$key" $s-leaf leaf.key v3_leaf
  der $s-leaf.pem $s-leaf.der
  issue $s-ca "$key" $s-revoked leaf.key v3_leaf
  der $s-revoked.pem $s-revoked.der
  q openssl genpkey -algorithm "$(algorithm $s)" -out $s-resp.key
  issue $s-ca "$key" $s-responder $s-resp.key v3_responder
  q openssl ca -config ca.cnf -cert $s-ca.pem -keyfile "$key" -revoke $s-revoked.pem
  q openssl ca -config ca.cnf -cert $s-ca.pem -keyfile "$key" -gencrl -out crl.pem
  q openssl crl -in crl.pem -outform der -out "$OUT/$s.crl"
  respond $s-ca $s-ca "$key" $s-leaf.pem "$OUT/$s-leaf.ocsp"
  respond $s-ca $s-ca "$key" $s-revoked.pem "$OUT/$s-revoked.ocsp"
  respond $s-ca $s-responder $s-resp.key $s-leaf.pem "$OUT/$s-delegated.ocsp"
  q openssl pkcs8 -topk8 -v2 aes-256-cbc -passout pass:hunter2 -in "$key" -out "$OUT/$s.enc.pem"
  q openssl pkcs12 -export -inkey leaf.key -in $s-leaf.pem -certfile $s-ca.pem \
    -passout pass:hunter2 -out "$OUT/$s.p12"
}
full sha2-128f
full sha2-256f

# HashSLH-DSA's copy of the sha2-128f set: each certificate, then what was
# signed about them.
s=sha2-128f
h=hash-$s
key="$OUT/$s.key.pem"
cp leaf.key "$OUT/$h-leaf.key.pem"
for c in leaf revoked; do
  hashed $s "$key" "$OUT/$s-$c.der" "$OUT/$h-$c.der"
done
q openssl x509 -in $s-responder.pem -outform der -out responder.der
hashed $s "$key" responder.der hash-responder.der
hashed $s "$key" "$OUT/$s.crl" "$OUT/$h.crl"
for c in leaf revoked; do
  hashed $s "$key" "$OUT/$s-$c.ocsp" "$OUT/$h-$c.ocsp" "$OUT/$s-ca.der" "$OUT/$h-ca.der"
done
# The delegated response is signed with the responder's key.
hashed $s $s-resp.key "$OUT/$s-delegated.ocsp" "$OUT/$h-delegated.ocsp" \
  responder.der hash-responder.der

q openssl genpkey -algorithm "$(algorithm $s)" -out badku.key
q openssl req -x509 -new -key badku.key -out badku-ca.pem -days 36500 -subj "/CN=$s-badku-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,keyAgreement"
der badku-ca.pem $s-badku-ca.der
hashed $s badku.key "$OUT/$s-badku-ca.der" "$OUT/hash-$s-badku-ca.der"

q openssl req -x509 -new -key ec.key -out ec-ca.pem -days 36500 -subj "/CN=ec-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
der ec-ca.pem ec-ca.der
issue ec-ca ec.key slh-under-ec "$OUT/$s.key.pem" v3_leaf
der slh-under-ec.pem slh-under-ec.der

# An EC CA of its own, so that the leaf's keyUsage is all there is to refuse:
# the value is a BIT STRING of one zero byte, which OpenSSL writes as given.
q openssl req -x509 -new -key ec.key -out nosign-ca.pem -days 36500 -subj "/CN=nosign-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
der nosign-ca.pem nosign-ca.der
cat >>ca.cnf <<CNF
[v3_nosign]
basicConstraints = CA:FALSE
keyUsage = critical,DER:03:02:00:00
CNF
issue nosign-ca ec.key nosign-leaf "$OUT/$s.key.pem" v3_nosign
der nosign-leaf.pem nosign-leaf.der

echo "wrote $(ls "$OUT" | wc -l) SLH-DSA fixtures to $OUT"
