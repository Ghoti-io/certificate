#!/bin/bash
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Check the options of tools/make-revocation-fixtures.sh: off, they change
# nothing about what it writes (the names, and every certificate's subject,
# issuer, extensions and algorithms, with only what is random left out); on,
# a leaf names the responder and the list it was given, can be a client
# certificate, and the keys and the CA's database are kept, readable by their
# owner alone and ignored by git; a URL that would change the generator's
# OpenSSL configuration is refused. Then show that the check can fail: the
# same check on copies of the generator (and of the ignore file) with each of
# those left out must not pass.
#
# Needs openssl and git. Run from the library root, by
# `make check-fixture-options`.

set -u

GEN=tools/make-revocation-fixtures.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() {
  printf 'check-fixture-options: %s\n' "$1" >&2
  return 1
}

text() { openssl x509 -inform der -in "$1" -noout -text; }

# A certificate with what is random in it taken out: the serial, the dates,
# the public key, the signature, and every key identifier. What is left is
# what the generator decides: names, usages, extensions, algorithms.
shape() {
  openssl x509 -inform der -in "$1" -noout -text \
    -certopt no_serial,no_validity,no_pubkey,no_sigdump |
    sed -E 's/([0-9A-Fa-f]{2}:)+[0-9A-Fa-f]{2}/HEX/g; s/^( *)keyid:.*/\1keyid:HEX/' |
    grep -v -E '^ *(Public-Key|Modulus|Exponent)'
}

# verify GENERATOR DIR: both runs of one generator, and what they must hold.
verify() {
  gen=$1 dir=$2
  mkdir -p "$dir/plain" "$dir/opts"
  # Under an ordinary mask, so that a key's mode is the generator's doing.
  ( umask 022; bash "$gen" "$dir/plain" >/dev/null 2>&1 ) || { fail "the default run failed"; return 1; }
  ( umask 022; bash "$gen" --ocsp-url http://127.0.0.1:8801 --crl-url http://127.0.0.1:8802/rev-ca.crl \
      --client-auth --keep-keys --keep-index "$dir/opts" >/dev/null 2>&1 ) \
    || { fail "the run with options failed"; return 1; }

  # Off: the files the tests read, and nothing about URLs, usages or keys.
  want=$(cd tests/data/certs && ls rev-* | grep -v '^rev-ext.der$' | LC_ALL=C sort)  # rev-ext.der is make-ocsp-ext.py's
  got=$(cd "$dir/plain" && ls | LC_ALL=C sort)
  [ "$want" = "$got" ] || { fail "the default run wrote other files than tests/data/certs holds"; return 1; }
  # Every certificate the tests read has the shape the committed one has.
  for f in rev-ca rev-other-ca rev-good rev-revoked rev-unknown rev-responder \
      rev-nocheck-responder rev-plain-responder rev-foreign-responder; do
    a=$(shape "tests/data/certs/$f.der") b=$(shape "$dir/plain/$f.der")
    [ -n "$a" ] && [ "$a" = "$b" ] || { fail "the default $f is not shaped like the committed one"; return 1; }
  done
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
    m=$(stat -c %a "$dir/opts/rev-$n.key.pem")
    [ "$m" = 600 ] || { fail "rev-$n.key.pem has mode $m, not 600"; return 1; }
  done
  [ "$(grep -c '^R' "$dir/opts/rev-index.txt")" = 1 ] \
    && grep '^R' "$dir/opts/rev-index.txt" | grep -q '/CN=rev-revoked' \
    || { fail "the kept database does not hold rev-revoked as the one revoked"; return 1; }
  # The default run kept none of these.
  for f in rev-index.txt rev-ca.key.pem rev-good.pem; do
    [ ! -e "$dir/plain/$f" ] || { fail "the default run wrote $f"; return 1; }
  done

  # What a URL may not say, because it goes into an OpenSSL configuration.
  for u in 'http://a/$x' 'http://a,b/' 'http://a;b/' 'http://a/#x' 'http://a/"x' "http://a/'x" \
      'http://a/\x' 'http://a/ x' 'http://a/
x'; do
    for o in --ocsp-url --crl-url; do
      if bash "$gen" "$o" "$u" "$dir/refused" >/dev/null 2>&1; then
        fail "$o accepted a URL that changes the configuration: $u"; return 1
      fi
    done
  done

  # The count it reports is the fixtures, whatever was kept besides.
  c1=$(bash "$gen" "$dir/count1" 2>&1 | sed -n 's/^wrote \([0-9]*\) .*/\1/p')
  c2=$(bash "$gen" --keep-keys --keep-index "$dir/count2" 2>&1 | sed -n 's/^wrote \([0-9]*\) .*/\1/p')
  [ -n "$c1" ] && [ "$c1" = "$c2" ] && [ "$c1" = "$(ls "$dir/count1" | wc -l)" ] \
    || { fail "the reported count ($c1, $c2) is not the number of fixtures"; return 1; }
  return 0
}

# ignored IGNOREFILE: what git does with the kept output, in the directory
# the tracked fixtures are in, under that ignore file.
ignored() {
  r="$TMP/repo.$RANDOM"
  mkdir -p "$r/tests/data/certs" && cp "$1" "$r/.gitignore" && git -C "$r" init -q || return 1
  for f in rev-ca.key.pem rev-good.key.pem rev-foreign.key.pem rev-ca.pem rev-index.txt; do
    git -C "$r" check-ignore -q "tests/data/certs/$f" || { fail "git does not ignore $f"; return 1; }
  done
  for f in rev-ca.der rev-ca.crl rev-ocsp-good.der; do
    git -C "$r" check-ignore -q "tests/data/certs/$f" && { fail "git ignores the fixture $f"; return 1; }
  done
  return 0
}

# A bad option is refused, not ignored.
bash "$GEN" --nonsense "$TMP/x" >/dev/null 2>&1 && { fail "an unknown option was accepted"; exit 1; }

verify "$GEN" "$TMP/real" || exit 1
ignored .gitignore || exit 1

# plant NAME OLD NEW: a copy of the generator with one edit, which must exist
# once. planted NAME: that copy must not pass.
plant() {
  python3 - "$GEN" "$TMP/$1.sh" "$2" "$3" <<'PY'
import sys
s = open(sys.argv[1]).read()
if s.count(sys.argv[3]) != 1:
    sys.exit(3)
open(sys.argv[2], 'w').write(s.replace(sys.argv[3], sys.argv[4]))
PY
  [ $? = 0 ] || { fail "plant $1 could not be made"; exit 1; }
}
planted() {
  if verify "$TMP/$1.sh" "$TMP/$1" 2>/dev/null; then
    fail "the generator with the defect '$1' passed, so this check cannot fail"; exit 1
  fi
}

# The leaves' URLs left out.
python3 - "$GEN" "$TMP/no-urls.sh" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
n = s.count('[ -z "$OCSP_URL" ] || LEAF_EXT=')
s = re.sub(r'\[ -z "\$(OCSP|CRL)_URL" \] \|\| LEAF_EXT="[^"]*"\n', '', s)
if n != 1:
    sys.exit(3)
open(sys.argv[2], 'w').write(s)
PY
[ $? = 0 ] || { fail "the plant no-urls could not be made"; exit 1; }
if cmp -s "$GEN" "$TMP/no-urls.sh"; then
  fail "the plant changed nothing, so this check cannot fail"; exit 1
fi
planted no-urls

# A default leaf that gains a usage nobody asked for.
plant default-usage 'basicConstraints = CA:FALSE
$LEAF_EXT' 'basicConstraints = CA:FALSE
keyUsage = digitalSignature
$LEAF_EXT'
planted default-usage

# A URL never examined.
plant urls-unchecked "grep -q '[^]A-Za-z0-9._~:/?&=%+@[-]'" "grep -q 'NEVER_MATCHES_ANYTHING'"
planted urls-unchecked

# A key left to the mask's mercy: no mask, no chmod, a copy that takes its mode
# from the mask (cat creates the file new).
python3 - "$GEN" "$TMP/open-keys.sh" <<'PY'
import sys
s = open(sys.argv[1]).read()
for old, new in (("  umask 077\n", ""), ('  chmod 600 "$OUT"/rev-*.key.pem\n', ""),
                 ('cp "$n.key" "$OUT/rev-$n.key.pem"', 'cat "$n.key" > "$OUT/rev-$n.key.pem"'),
                 ('cp ca.key "$OUT/rev-ca.key.pem"', 'cat ca.key > "$OUT/rev-ca.key.pem"')):
    if s.count(old) != 1:
        sys.exit(3)
    s = s.replace(old, new)
open(sys.argv[2], 'w').write(s)
PY
[ $? = 0 ] || { fail "the plant open-keys could not be made"; exit 1; }
planted open-keys

# An ignore file without the kept names.
grep -v -e '^tests/data/certs/rev-\*\.pem$' -e '^tests/data/certs/rev-index\.txt$' .gitignore > "$TMP/ignore-less"
if cmp -s .gitignore "$TMP/ignore-less"; then
  fail "the ignore plant changed nothing"; exit 1
fi
if ignored "$TMP/ignore-less" 2>/dev/null; then
  fail "an ignore file without the kept names passed, so this check cannot fail"; exit 1
fi
echo "check-fixture-options: the options change nothing when off, work when on, and a generator without the URLs, with a changed default, with unchecked URLs or with open keys fails, as does an ignore file without the kept names"
