#!/bin/bash
# Make the revocation fixtures: one CA, three leaves, a CRL, and OCSP responses.
#
# The CA is `rev-ca`. `rev-good` and `rev-revoked` are leaves it issued, and
# `rev-revoked` is on the CRL and revoked in OCSP. The OCSP responses are made
# by the CA itself and, for the delegated case, by `rev-responder`, which the CA
# signed with id-kp-OCSPSigning. `rev-no-eku-responder` is signed by the CA and
# has no extendedKeyUsage, so it is not a responder. `rev-other-ca` is a second CA
# with the same subject name and a different key, for the wrong-key case.
# `rev-nocheck-responder` is a delegated responder with id-pkix-ocsp-nocheck.
#
# Every request but one carries OpenSSL's default nonce (16 octets), which the
# responder echoes; `rev-ocsp-good-no-nonce` is answered to a request without
# one. `rev-ocsp-good-sha384` answers a SHA-384 CertID. The delegated
# responses made with `-resp_no_certs` leave the responder's certificate out;
# `rev-ocsp-delegated-certs` and `rev-ocsp-nocheck` carry it in `certs`.
#
# Not deterministic: every run makes new keys and serials. The tests read the
# dates from what they parse and choose the instant from those, so nothing
# here expires and a rerun does not break them. Lifetimes are a century.
#
# Options, all off by default (the output without them is what the tests
# read, and does not change), each additive:
#   --ocsp-url URL   give the leaves an authorityInfoAccess with an OCSP URI
#                    of URL (RFC 5280 section 4.2.2.1), so that a live
#                    responder at URL can be asked about them
#   --crl-url URL    give the leaves a crlDistributionPoints with a URI of
#                    URL (section 4.2.1.13), so that a live server at URL can
#                    be asked for the list
#   --client-auth    give the leaves extendedKeyUsage = clientAuth, for use
#                    as client certificates
#   --keep-keys      also write (never counted in the fixtures reported) each certificate as rev-NAME.pem and its
#                    private key as rev-NAME.key.pem (unencrypted), for ca,
#                    good, revoked, unknown, responder, nocheck, plain and
#                    foreign: what a live responder is run with
#   --keep-index     also write the CA's database as rev-index.txt, with
#                    `rev-revoked` revoked in it, for `openssl ocsp -index`
#
# Usage: tools/make-revocation-fixtures.sh [options] [outdir]
#        (default outdir tests/data/certs)
set -eu

OCSP_URL=
CRL_URL=
CLIENT_AUTH=0
KEEP_KEYS=0
KEEP_INDEX=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ocsp-url) [ $# -ge 2 ] || { echo "--ocsp-url needs a URL" >&2; exit 2; }; OCSP_URL=$2; shift 2 ;;
    --crl-url) [ $# -ge 2 ] || { echo "--crl-url needs a URL" >&2; exit 2; }; CRL_URL=$2; shift 2 ;;
    --client-auth) CLIENT_AUTH=1; shift ;;
    --keep-keys) KEEP_KEYS=1; shift ;;
    --keep-index) KEEP_INDEX=1; shift ;;
    --) shift; break ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
# A URL goes into an OpenSSL configuration file, where $ expands a variable,
# a comma ends a value and a semicolon, quote, backslash or # means something
# else again. Only what a URL needs and the file leaves alone is accepted.
for u in "$OCSP_URL" "$CRL_URL"; do
  case "$u" in
    *[[:space:]]*) echo "a URL may not contain whitespace" >&2; exit 2 ;;
  esac
  if printf '%s' "$u" | grep -q '[^]A-Za-z0-9._~:/?&=%+@[-]'; then
    echo "a URL may contain only letters, digits and these: . _ ~ : / ? & = % + @ [ ] -" >&2
    exit 2
  fi
done

OUT="${1:-tests/data/certs}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
cd "$TMP"

FIXTURES=0
der() { openssl x509 -in "$1" -outform der -out "$OUT/$2"; FIXTURES=$((FIXTURES + 1)); }
q() { "$@" >/dev/null 2>&1; }

# What the options add to the leaves' extensions: nothing unless asked.
LEAF_EXT=
[ -z "$OCSP_URL" ] || LEAF_EXT="${LEAF_EXT}authorityInfoAccess = OCSP;URI:$OCSP_URL
"
[ -z "$CRL_URL" ] || LEAF_EXT="${LEAF_EXT}crlDistributionPoints = URI:$CRL_URL
"
[ "$CLIENT_AUTH" = 0 ] || LEAF_EXT="${LEAF_EXT}extendedKeyUsage = clientAuth
"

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
default_md = sha256
default_days = 36500
default_crl_days = 36500
policy = policy_any
copy_extensions = none
unique_subject = no
[policy_any]
commonName = supplied
[v3_leaf]
basicConstraints = CA:FALSE
$LEAF_EXT
[v3_responder]
basicConstraints = CA:FALSE
extendedKeyUsage = OCSPSigning
[v3_nocheck]
basicConstraints = CA:FALSE
extendedKeyUsage = OCSPSigning
noCheck = ignored
[req]
distinguished_name = dn
prompt = no
[dn]
CN = x
CNF

# The CA, and a second CA with the same name and another key.
q openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 36500 \
  -subj "/CN=rev-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
q openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 36500 \
  -subj "/CN=rev-ca" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

issue() { # name subject ext-section
  q openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2"
  q openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -in "$1.csr" -out "$1.pem" \
    -notext -extensions "$3"
}
issue_by() { # name subject ext-section cacert cakey
  q openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2"
  q openssl x509 -req -in "$1.csr" -CA "$4" -CAkey "$5" -set_serial "$6" -days 36500 \
    -out "$1.pem" -extfile ca.cnf -extensions "$3"
}
issue good rev-good v3_leaf
issue revoked rev-revoked v3_leaf
issue responder rev-responder v3_responder
issue nocheck rev-nocheck-responder v3_nocheck
issue plain rev-plain-responder v3_leaf

issue_by foreign rev-foreign-responder v3_responder other.pem other.key 7001
issue_by unknown rev-unknown v3_leaf ca.pem ca.key 7002

q openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke revoked.pem
q openssl ca -batch -config ca.cnf -cert ca.pem -keyfile ca.key -gencrl -out ca.crl.pem

req() { # name cert -> request for that certificate
  q openssl ocsp -sha256 -issuer ca.pem -cert "$2" -reqout "$1.req"
}
resp() { # name request signer-cert signer-key [extra args]
  local name=$1 reqf=$2 cert=$3 key=$4
  shift 4
  q openssl ocsp -index demoCA/index.txt -CA ca.pem -rsigner "$cert" -rkey "$key" \
    -reqin "$reqf" -respout "$name.resp" -ndays 36500 "$@"
}

req good good.pem
req unknown unknown.pem
req revoked revoked.pem
resp ocsp-good good.req ca.pem ca.key
resp ocsp-revoked revoked.req ca.pem ca.key
resp ocsp-delegated good.req responder.pem responder.key -resp_no_certs
resp ocsp-plain-delegate good.req plain.pem plain.key -resp_no_certs
resp ocsp-other-signed good.req other.pem other.key -resp_no_certs
resp ocsp-foreign good.req foreign.pem foreign.key -resp_no_certs
resp ocsp-unknown unknown.req ca.pem ca.key

resp ocsp-delegated-certs good.req responder.pem responder.key
resp ocsp-nocheck good.req nocheck.pem nocheck.key

# SHA-1 CertID, as a stapled response from an older responder has.
q openssl ocsp -sha1 -issuer ca.pem -cert good.pem -reqout good1.req
resp ocsp-good-sha1 good1.req ca.pem ca.key
# SHA-384, which a responder echoes when asked in it.
q openssl ocsp -sha384 -issuer ca.pem -cert good.pem -reqout good384.req
resp ocsp-good-sha384 good384.req ca.pem ca.key
# No nonce asked for, so none echoed.
q openssl ocsp -sha256 -issuer ca.pem -cert good.pem -reqout good-nn.req -no_nonce
resp ocsp-good-no-nonce good-nn.req ca.pem ca.key

der ca.pem rev-ca.der
der other.pem rev-other-ca.der
der good.pem rev-good.der
der revoked.pem rev-revoked.der
der responder.pem rev-responder.der
der nocheck.pem rev-nocheck-responder.der
der plain.pem rev-plain-responder.der
der foreign.pem rev-foreign-responder.der
der unknown.pem rev-unknown.der
openssl crl -in ca.crl.pem -outform der -out "$OUT/rev-ca.crl"
FIXTURES=$((FIXTURES + 1))
for r in ocsp-good ocsp-revoked ocsp-delegated ocsp-plain-delegate ocsp-other-signed ocsp-good-sha1 \
    ocsp-foreign ocsp-unknown ocsp-delegated-certs ocsp-nocheck ocsp-good-sha384 ocsp-good-no-nonce; do
  cp "$r.resp" "$OUT/rev-$r.der"
  FIXTURES=$((FIXTURES + 1))
done
if [ "$KEEP_KEYS" = 1 ]; then
  # Nothing private is ever written with another user's access: the mask
  # is closed before the first key is copied, not the mode fixed after.
  umask 077
  for n in good revoked unknown responder nocheck plain foreign; do
    cp "$n.pem" "$OUT/rev-$n.pem"
    cp "$n.key" "$OUT/rev-$n.key.pem"
  done
  cp ca.pem "$OUT/rev-ca.pem"
  cp ca.key "$OUT/rev-ca.key.pem"
  chmod 600 "$OUT"/rev-*.key.pem
fi
if [ "$KEEP_INDEX" = 1 ]; then
  cp demoCA/index.txt "$OUT/rev-index.txt"
fi
echo "wrote $FIXTURES revocation fixtures to $OUT"
