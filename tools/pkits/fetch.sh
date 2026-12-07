#!/bin/sh
#
# fetch.sh: download the NIST Public Key Interoperability Test Suite (PKITS)
# data into tools/pkits/data/, check it, and unpack its certificates and CRLs.
#
# tests/unit/test_pkits.cpp runs the PKITS paths from sections 4.3
# (verifying name chaining) and 4.13 (name constraints) against
# gcert_x509_path, and fails, naming this script, when the data is missing.
# The archive is pinned by SHA-256 so that the test measures the published
# suite and not whatever the server hands out today.
#
# Needs the network the first time; the download is kept (and gitignored).
# Only certs/ and crls/ are unpacked: the PKCS #12, S/MIME and LDIF copies in
# the archive carry the same certificates in other wrappers.

set -eu
here=$(cd "$(dirname "$0")" && pwd)
zip="$here/data/PKITS_data.zip"
want=592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665
url=https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip
mkdir -p "$here/data"
# A download that was interrupted leaves a .part file; it is never the suite.
rm -f "$zip.part"
if [ ! -f "$zip" ]; then
  # Bounded: a stalled server must fail the gate, not hang it.
  trap 'rm -f "$zip.part"' EXIT INT TERM
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
    "$url" -o "$zip.part"
  mv "$zip.part" "$zip"
  trap - EXIT INT TERM
fi
have=$(sha256sum "$zip" | cut -d' ' -f1)
if [ "$have" != "$want" ]; then
  echo "fetch.sh: $zip has SHA-256 $have, expected $want" >&2
  echo "fetch.sh: delete it and run again, or raise the pin deliberately" >&2
  exit 1
fi
# Unpack into a fresh directory and move it into place, so that a run that
# stops halfway never leaves a partial set that looks complete. Member names
# are checked before anything is written: only plain files directly under
# certs/ or crls/ are taken.
stage="$here/data/.unpack"
rm -rf "$stage"
python3 -I - "$zip" "$stage" <<'PY'
import os, re, sys, zipfile
src, dest = sys.argv[1], sys.argv[2]
ok = re.compile(r'^(certs|crls)/[A-Za-z0-9._-]+$')
with zipfile.ZipFile(src) as z:
    taken = 0
    for info in z.infolist():
        if info.is_dir() or not ok.match(info.filename):
            continue
        path = os.path.join(dest, info.filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with z.open(info) as f, open(path, 'wb') as out:
            out.write(f.read())
        taken += 1
    if taken == 0:
        sys.exit('fetch.sh: no certs/ or crls/ members in ' + src)
PY
for d in certs crls; do
  if [ ! -d "$stage/$d" ]; then
    echo "fetch.sh: $zip has no $d/ members" >&2
    exit 1
  fi
done
for d in certs crls; do
  rm -rf "$here/data/$d"
  mv "$stage/$d" "$here/data/$d"
done
rm -rf "$stage"
