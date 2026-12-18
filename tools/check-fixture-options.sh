#!/bin/bash
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Check the options of tools/make-revocation-fixtures.sh: off, they change
# nothing about what it writes; on, a leaf names the responder and the list
# it was given, can be a client certificate, and the keys and the CA's
# database are kept. Then show that the check can fail: the same check on a
# copy of the generator that leaves the URLs out must not pass.
#
# Needs openssl. Run from the library root, by `make check-fixture-options`.

set -u

GEN=tools/make-revocation-fixtures.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf 'check-fixture-options: %s\n' "$1" >&2
  return 1
}

text() { openssl x509 -inform der -in "$1" -noout -text; }

# verify GENERATOR DIR: both runs of one generator, and what they must hold.
verify() {
  gen=$1 dir=$2
  mkdir -p "$dir/plain" "$dir/opts"
  bash "$gen" "$dir/plain" >/dev/null 2>&1 || { fail "the default run failed"; return 1; }
  bash "$gen" --ocsp-url http://127.0.0.1:8801 --crl-url http://127.0.0.1:8802/rev-ca.crl \
    --client-auth --keep-keys --keep-index "$dir/opts" >/dev/null 2>&1 \
    || { fail "the run with options failed"; return 1; }

  # Off: the files the tests read, and nothing about URLs, usages or keys.
  want=$(cd tests/data/certs && ls rev-* | grep -v '^rev-ext.der$' | LC_ALL=C sort)  # rev-ext.der is make-ocsp-ext.py's
  got=$(cd "$dir/plain" && ls | LC_ALL=C sort)
  [ "$want" = "$got" ] || { fail "the default run wrote other files than tests/data/certs holds"; return 1; }
  for n in good revoked unknown; do
    t=$(text "$dir/plain/rev-$n.der")
    case $t in
      *"Authority Information Access"*|*"CRL Distribution Points"*|*"Client Authentication"*)
        fail "the default run gave rev-$n an extension it was not asked for"; return 1 ;;
    esac
  done

  # On.
  for n in good revoked unknown; do
    t=$(text "$dir/opts/rev-$n.der")
    case $t in *"OCSP - URI:http://127.0.0.1:8801"*) ;; *) fail "rev-$n has no OCSP URI"; return 1 ;; esac
    case $t in *"URI:http://127.0.0.1:8802/rev-ca.crl"*) ;; *) fail "rev-$n has no CRL URI"; return 1 ;; esac
    case $t in *"TLS Web Client Authentication"*) ;; *) fail "rev-$n is not a client certificate"; return 1 ;; esac
  done
  for n in good revoked unknown responder nocheck plain foreign ca; do
    [ -f "$dir/opts/rev-$n.pem" ] && [ -f "$dir/opts/rev-$n.key.pem" ] \
      || { fail "rev-$n's certificate or key was not kept"; return 1; }
    a=$(openssl pkey -in "$dir/opts/rev-$n.key.pem" -pubout 2>/dev/null)
    b=$(openssl x509 -in "$dir/opts/rev-$n.pem" -noout -pubkey 2>/dev/null)
    [ -n "$a" ] && [ "$a" = "$b" ] || { fail "rev-$n's key is not its certificate's"; return 1; }
  done
  [ "$(grep -c '^R' "$dir/opts/rev-index.txt")" = 1 ] \
    && grep '^R' "$dir/opts/rev-index.txt" | grep -q '/CN=rev-revoked' \
    || { fail "the kept database does not hold rev-revoked as the one revoked"; return 1; }
  # The default run kept none of these.
  for f in rev-index.txt rev-ca.key.pem rev-good.pem; do
    [ ! -e "$dir/plain/$f" ] || { fail "the default run wrote $f"; return 1; }
  done
  return 0
}

# A bad option is refused, not ignored.
bash "$GEN" --nonsense "$TMP/x" >/dev/null 2>&1 && { fail "an unknown option was accepted"; exit 1; }
bash "$GEN" --ocsp-url "http://a b" "$TMP/x" >/dev/null 2>&1 && { fail "a URL with a space was accepted"; exit 1; }

verify "$GEN" "$TMP/real" || exit 1

# The plant: a generator that leaves the leaves' URLs out.
python3 - "$GEN" "$TMP/planted.sh" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
n = s.count('[ -z "$OCSP_URL" ] || LEAF_EXT=')
s = re.sub(r'\[ -z "\$(OCSP|CRL)_URL" \] \|\| LEAF_EXT="[^"]*"\n', '', s)
if n != 1:
    sys.exit(3)
open(sys.argv[2], 'w').write(s)
PY
[ $? = 0 ] || { fail "the plant could not be made"; exit 1; }
if cmp -s "$GEN" "$TMP/planted.sh"; then
  fail "the plant changed nothing, so this check cannot fail"; exit 1
fi
if verify "$TMP/planted.sh" "$TMP/planted" 2>/dev/null; then
  fail "a generator with no URLs in its leaves passed, so this check cannot fail"
  exit 1
fi
echo "check-fixture-options: the options change nothing when off, work when on, and a generator without the URLs fails"
