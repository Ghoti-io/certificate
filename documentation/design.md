# Design

`certificate` is the suite's library for the encodings a certificate and its
key travel in. It was the certificate half of `security` until 2026-10-06,
when the code was moved here without a change in behaviour (`security`
commit `7c810c2` is the last state it was in there). The prefix is `GCERT_` /
`gcert_`. The package is `ghoti.io-certificate-0`, the include path
`<ghoti.io/certificate/...>`. It depends on `cutil` and on `security`.

It is a library of its own because the code had no dependent outside
`security`, so the extraction was as cheap as it would ever be; `archive`, `color` and `audio`
depend on `security` for hashes and AES and should not inherit X.509; and the
TLS library is written against this API rather than against a primitives
library that happens to hold a parser.

---

## 1. What has to be true of a call

| Property | How it is enforced |
| --- | --- |
| A malformed encoding is refused, not guessed | The parsers reject an indefinite length, a non-minimal length or tag, a truncated value, and a critical extension they do not understand. `tests/unit/test_negative.cpp` mutates good inputs at every position and requires a refusal or a specific, explained acceptance. |
| A wrong signature is a failure | A signature check returns `GCERT_ERR_MISMATCH`, never a boolean. `src/core/sec_result.h` is where the primitives' `GSEC_ERR_MISMATCH` becomes this library's, and `test_core.cpp` plants a conversion that maps it to success and requires the tests to notice. |
| The two result enums do not drift | `GCERT_Result` and `GSEC_Result` have the same members in the same order, and C converts between enums silently. The conversion is a switch, and a test checks that the counts agree, that every member maps to the member of the same name and number, and that a value in neither enum is `GCERT_ERR_INTERNAL`. |
| A file cannot ask for unbounded work | `GCERT_Limits::max_pbe_iterations` caps the password-based derivation a PKCS#8 or PKCS#12 file names, default 10,000,000 (about nine seconds). The count is in the file, so it is an attacker's number when the file is. |
| Nothing in the library prints a secret | `gcert_result_string` returns one of a fixed table of static strings. There is no `_dump` for a key. |
| Secret bytes are not compared with `memcmp` | `tools/check-secret.py` scans `src/`, including comments, and rejects `memcmp`, `bcmp`, `timingsafe_bcmp`, cutil's Mersenne Twister, a userspace device node, `RAND_bytes`, and the `printf` family. The scanner is run against a plant of its own. |
| The exploit mitigations are on | `check-harden`, as in `security`. |
| A declaration has a judge | `check-foundation` reads the registry in `tools/oracle/primitives.txt` and the headers. An `implemented` row needs a declaration, a vector file hashed in `tests/data/vectors/MANIFEST`, and an entry in the oracle probe's coverage set; the planted `ssh_cert` row is `excluded` and a declaration for it must be rejected. |

A zero length is success and does not read the pointers. A null pointer with a
positive length is `GCERT_ERR_INVALID`, before any load.

## 2. What is implemented

| Function | Contract |
| --- | --- |
| `gcert_der_tlv` | One DER value, viewed inside the caller's buffer, with no allocation. An indefinite length, a non-minimal length or tag, and a truncated value are `GCERT_ERR_CORRUPT`. Bytes after the value are not an error; the caller advances by `total_len`. |
| `gcert_pem_decode`, `gcert_pem_encode` | The first PEM block in, and one block out at 64 characters to the line. Neither output is NUL-terminated, and the decoded bytes are not a string. |
| `gcert_pkcs8_parse`, `gcert_pkcs8_decrypt` | An unencrypted PrivateKeyInfo, and an EncryptedPrivateKeyInfo under PBES2 or PBES1. The result is the RSA factors or the elliptic scalar. An Ed25519 seed is the raw 32 bytes or one octet string around them, which is what OpenSSL and RFC 8410 write. The password bytes are used as given. |
| `gcert_pkcs12_open` | A PFX, RFC 7292, and MacData is required rather than optional: an archive with none is `GCERT_ERR_UNSUPPORTED`, because nothing about it is authenticated and any success would read as approval. The MAC turns the UTF-8 password into the BMP string with the trailing two zero bytes; a PBES2 or PBES1 bag uses the UTF-8 bytes themselves. A wrong password fails the MAC. The key and the certificates are views of the caller's scratch buffer, or of the input where a bag was not encrypted. |
| `gcert_x509_parse`, `gcert_x509_signed_by` | One certificate, viewed in the caller's buffer, and its signature checked with the primitives. A critical extension this parser does not understand is rejected. certificatePolicies is read and not enforced. |
| `gcert_x509_path`, `gcert_x509_purpose`, `gcert_x509_hostname` | A chain the caller arranged, intermediates **anchor's side first**, then the leaf, at a Unix second, with both ends of each validity period inclusive. It refuses what RFC 5280 does not require a validator to refuse, because the caller of this function is making a trust decision: a link signed with MD5 or SHA-1, an RSA key below `GCERT_X509_RSA_MIN_BITS`, and an anchor outside its own dates - section 6.1 treats the anchor as trusted input, and an expired root is a thing that happens. `purpose`, when it is not 0, is one `GCERT_X509_EKU_*` bit the leaf's extendedKeyUsage must permit; `gcert_x509_purpose` is the same test for a caller that would rather apply it itself. A certificate with no extendedKeyUsage permits everything, one naming anyExtendedKeyUsage permits everything, and one naming only purposes this parser has no bit for permits nothing. An anchor with no basicConstraints is trusted as a CA, and one that says it is not a CA is rejected. Name constraints on dNSName and directoryName are applied and any other type is `GCERT_ERR_UNSUPPORTED`; directoryName constraints are applied wrongly, as item 4 of section 7 says. The path does not check revocation. A wildcard is only the entire leftmost label. |
| `gcert_x509_issue` | A certificate built and signed with P-256, P-384, Ed25519, or RSA. The result parses with `gcert_x509_parse`. A failure wipes the output. |
| `gcert_crl_parse`, `gcert_crl_signed_by`, `gcert_crl_contains` | A revocation list, its signature, and a serial lookup where a hit is `GCERT_OK` and an absent serial is `GCERT_ERR_MISMATCH`. Fetching the list stays with the caller. |
| `gcert_ocsp_parse`, `gcert_ocsp_signed_by`, `gcert_ocsp_status` | A basic response, RFC 6960. The caller supplies the issuer-name and issuer-key hashes; a CertID that is not in the response is `GCERT_ERR_MISMATCH`. `GCERT_Ocsp::produced_at` and `GCERT_Ocsp_Single`'s `this_update` and `next_update` are what make the response's age visible. Fetching the response, comparing those times against a clock, and a responder the issuer delegated to all stay with the caller; a delegated response fails closed. |
| `gcert_trust_*` | A store of anchors, each a copy of the caller's bytes. `add_der` is strict and de-duplicates; `add_pem` and `add_file` read a bundle and **count** what they could not use (`skipped`) without failing, because an operating system's bundle always has a few; `add_system` reads the first of `SSL_CERT_FILE` (not when setuid), the Debian, Fedora, openSUSE and BSD/macOS bundle paths, or the Windows ROOT store. `find_issuers` returns candidates by subject, key-identifier matches first, then unknown, then mismatches, which are ordered last and not excluded because a mismatch is a sign of a wrong key and not proof. |
| `gcert_chain_build` | A path from a leaf through a pool to a trust anchor. Search depth first, anchors before pool entries; every candidate that reaches an anchor is handed to `gcert_x509_path` and **that answer is the verdict**, so the builder cannot accept what the path check would refuse. Bounded by `GCERT_Limits::max_chain_pool` and `max_chain_attempts`. A refusal carries the most informative reason found. A root the peer sent is never trusted for being sent. An intermediate may be an anchor. |
| `gcert_x509_verify_dns`, `_ip`, `_uri`, `_email`, `_host`, `gcert_ip_parse` | RFC 9525. A reference of one type is matched against entries of that type only, so `192.0.2.1` never matches a dNSName that spells it. A wildcard is the whole leftmost label, matches exactly one label, and needs `wildcard_min_labels` (default 2) after the star; there is no public-suffix list. The common name is read only if the caller asks. |
| `gcert_crl_check`, `gcert_ocsp_check`, `gcert_revocation_verdict` | The checks around crl.h and ocsp.h. Each returns good, revoked or unusable-with-a-reason and never an error for evidence it cannot use; the verdict is one function: any revoked refuses, otherwise any good accepts, otherwise the policy (hard fail by default). A delegated OCSP responder must be signed by the issuer, in force, and carry id-kp-OCSPSigning itself. Delta, indirect and partitioned CRLs are refused by the parser, not misread here. |
| `gcert_key_from_pkcs8`, `gcert_key_from_pem`, `gcert_key_sign`, `gcert_key_matches`, `gcert_key_public`, `gcert_x509_verify_signature` | A private key and signing by TLS 1.3 scheme (RSA PKCS#1 and PSS, ECDSA P-256/P-384, Ed25519) with DER ECDSA signatures; the matching verify against a certificate; the key's public half, in the form `gcert_x509_issue` takes. The key is wiped on free and on a failed load; an RSA key is round-tripped at load. |
| `gcert_key_scheme_fits_tls12`, `gcert_key_sign_tls12`, `gcert_x509_verify_signature_tls12` | The same, by TLS 1.2 scheme: see "TLS 1.2 signature schemes" below. |
| `gcert_x509_san_next`, `gcert_x509_name_attr` | Every subjectAltName entry, strictly, including kinds this library does not interpret; and a name's attributes by kind and index, returned only when the string encoding is one it can vouch for. |
| `gcert_x509_eku_next` | Every purpose extendedKeyUsage names, as the OID's content octets, in encoded order and literally: duplicates are reported twice and anyExtendedKeyUsage is reported as itself. It is what a TLS 1.3 client matches a server's `oid_filters` with (RFC 8446 4.2.5), where a purpose may have no `GCERT_X509_EKU_*` bit. A certificate with no extendedKeyUsage has no entries and permits every purpose, which `eku_set` tells apart from an empty list. The parser and the walk share one check of the extension's shape, run whole when a walk starts, so a malformed value yields no purposes rather than the ones before the defect; later calls read one purpose each, so a walk is linear in the extension's size (checking whole on every call made a maximal one take 7.8 seconds). |
| `gcert_selftest` | A DER header and a PEM round trip. The parsers with no writer are in `check_foundation.py`'s `SELFTEST_EXCLUDED`, with the reason: their known answers are fixtures and vector files. |
| `gcert_allocator_default`, `gcert_limits_default`, `gcert_result_string`, `gcert_version_string`, `gcert_version_number` | As in every library of the suite. |

The public umbrella is `certificate.h`.

### How names are compared

Every comparison of two distinguished names here is byte for byte over the
DER: a certificate's issuer against a candidate's subject in path building
and in the trust store's issuer search, a CRL's issuer against its
certificate's issuer, and a directoryName name constraint against a subject,
RDN by RDN. RFC 5280 section 4.1.2.6 requires a CA to encode its subject in
the issuer field of everything it issues exactly as it is encoded in its own
certificate, and in a PKI that does so byte equality and the RFC 4518
comparison of section 7.1 give the same answer.

TLS's `certificate_authorities` (RFC 8446 4.2.4, RFC 5246 7.4.4) is matched
the same way, and this library adds no other comparison for it. The list
exists so a client can pick a chain the server will accept. A server built
on this library fills it from its anchors' subjects and validates by byte
equality, so a byte-equal match predicts its verdict exactly, and a looser
match would prefer chains that server refuses. Against a server that compares
more loosely, a name that differs only in encoding costs a preference the
RFCs make a SHOULD, never a wrong verdict.

Byte equality refuses some chains RFC 5280 section 7.1 would accept: a CA
whose name was re-encoded does not chain. That fails closed. Where it does
not is item 4 of section 7.

### TLS 1.2 signature schemes

TLS 1.2 and TLS 1.3 name signature algorithms with the same SignatureScheme
code points, and read the ECDSA ones differently. In TLS 1.3, 0x0403 is ECDSA
on P-256 with SHA-256 and 0x0503 is P-384 with SHA-384. In TLS 1.2
(RFC 5246 section 7.4.1.4.1, as RFC 8446 section 4.2.3 and RFC 8422 section
5.1.3 update it), an ECDSA code point names the hash only, and the key may be
on any curve the peer offered: a P-384 key signs a ServerKeyExchange with
SHA-256 under 0x0403. The `_tls12` functions read it that way. The message is
hashed with the code point's hash (0x04 SHA-256, 0x05 SHA-384, 0x06 SHA-512)
and the digest is signed or verified on the key's own curve, cut to the group
order's length. The signature is the DER ECDSA-Sig-Value with the same
strictness as TLS 1.3. The 1.3 functions are unchanged, and refuse 0x0603,
which in TLS 1.3 means a P-521 key.

Both readings come from one table in `src/key/key.c` and share one signing
and one verifying path, so they cannot drift apart. Separate functions,
rather than a version argument, keep the 1.3 calls as they were and leave no
way to pick a reading by passing a variable.

The TLS 1.2 functions accept exactly these code points, and every other one
is `GCERT_ERR_UNSUPPORTED`:

| Code points | Scheme | Key |
| --- | --- | --- |
| 0x0401, 0x0501, 0x0601 | RSASSA-PKCS1-v1_5 with SHA-256, SHA-384, SHA-512 | RSA |
| 0x0403, 0x0503, 0x0603 | ECDSA with SHA-256, SHA-384, SHA-512 | P-256 or P-384 |
| 0x0804, 0x0805, 0x0806 | RSASSA-PSS (rsae) with SHA-256, SHA-384, SHA-512 | RSA |
| 0x0807 | Ed25519 | Ed25519 |

The refused code points fall in three groups:

- **MD5 and SHA-1** in every family (0x0101, 0x0102, 0x0103, 0x0201, 0x0202,
  0x0203), as RFC 9155 requires of TLS 1.2. This is about handshake
  signatures only: what a certificate chain may be signed with is
  `gcert_x509_path`'s decision and is not changed by it.
- **SHA-224** (0x0301, 0x0302, 0x0303) and **DSA** (0x0402, 0x0502, 0x0602),
  because no TLS profile this library serves allows them; RFC 8446 section
  4.2.3 does not define them.
- **rsa_pss_pss** and **Ed448**, because this library reads neither key.

Whether the key's curve is one the peer offered in `supported_groups`
(RFC 8422 section 5.1.3) is the caller's check, made when the handshake
chooses a key. These functions sign or verify on whichever curve the key is
on.

## 3. The stack an embedder has to have

Everything works in automatic storage. Measured with `-fstack-usage` at `-O2`
in `security` before the move: `gcert_x509_path` 5,712 bytes in one frame. The
signature check under it is `security`'s, and the deepest chain through a
private-key operation is recorded in `security`'s design document; issuance
signs, so it is on that chain. A thread with a small stack that issues
certificates needs to read that number.

## 4. The corpus and the oracle

Known-answer files under `tests/data/vectors/` are scored by the unit tests
with no container, and `MANIFEST` is their SHA-256. The container is OpenSSL
3.5.7, built here and pinned by the base digest and the apt version.
`make check-oracle` requires the image; what it compares is
[oracles.md](oracles.md). A difference fails the target.

The oracle is a differential as well as a set of known answers: for names,
chains, signatures and revocation it builds a population with OpenSSL, runs
both, and requires the answers to agree except where the difference is
declared in `tools/oracle/openssl_kat.py` and happens (see
[oracles.md](oracles.md)).

The fuzz targets under `tests/fuzz/` are libFuzzer with ASan and UBSan, one for
each parser and one each for names, identities, the trust store, path building
and key loading; the last two check properties (a built path is accepted by the
path check; a loaded key signs with every scheme that fits it, under both the
TLS 1.3 and the TLS 1.2 reading, and is refused every scheme that does not;
each signature verifies, under the reading it was made for, against a
certificate issued for the key's public half (`gcert_key_public`), and does
not verify over another message). The seeds of
the first seven moved with them. `make fuzz-run-<name>` hands that
directory to libFuzzer as its corpus, so a campaign writes its own units there
too.

## 5. Departures from the suite conventions

The suite's libraries share a set of conventions. This one departs from them
in these ways:

- No `GCERT_Stream`. A caller already holds the buffer.
- No `_dump` of a secret.
- `GCERT_ERR_MISMATCH` is added to the result vocabulary, for the same reason `security` added it: a signature that does not match is the answer a verifier exists to give.
- No constant-time gate yet. See section 7.

## 6. What this library does not hold

A handshake, a socket, a fetch of a CRL or an OCSP response, and an algorithm.
The algorithms are `security`'s, and a new one needs a named caller in writing
there.

## 7. What is next

Done since the move: the trust store, path building, names, identity
extraction, the revocation checks, key loading, ECDSA certificate signatures
with SHA-256, SHA-384 or SHA-512 on either curve (a P-384 root signed with
SHA-256 used to be reported as unsupported), signing and verifying by the
TLS 1.2 reading of the signature schemes, and the two audit items (`host_ok` was shadowed and is gone, with its comment; the
`sig_key` check is tested by what it does read, under ASan).

Open:

1. **Revocation fetching and OCSP requests.** This library checks evidence and
   does not build a request for a responder, because that is only useful to
   someone who also fetches.
2. **The operating system's list on macOS** reads `/etc/ssl/cert.pem`, which
   is the system roots as a file, and not the keychain; `TODO(macos)`.
3. **A constant-time gate for `pbes2.c`.** The padding check there has a
   `GCERT_CT_TEST` branch that marks its result defined, and nothing drives it
   under memcheck: `security`'s `tools/ct/clean.c` calls `gsec_equal` and the
   primitives and none of the code that moved. A harness that decrypts a PBES2
   fixture with poisoned plaintext, and a planted leak that it must see, is the
   missing half.
4. **directoryName name constraints.** They are applied to the subject
   only, and wrongly. Found while settling how names are compared (section 2, "How names are compared"),
   and not fixed yet; each refuses or accepts against RFC 5280 section 4.2.1.10
   as said:
   - **The wrong end of the name.** A subtree's RDNs are compared with the
     *last* RDNs of the subject, where RFC 5280 means the first. An excluded
     `C=US, O=Evil` therefore does not exclude `C=US, O=Evil, CN=x`, and does
     exclude `CN=x, C=US, O=Evil`; a permitted subtree refuses and accepts the
     same two the other way round. Measured against OpenSSL 3.5's `verify`,
     which refuses the first and accepts the second. This is the one that
     accepts what it should refuse in ordinary use.
   - **Several permitted subtrees** are all required, where a name within any
     one of them is permitted.
   - **directoryName entries in subjectAltName** are not checked against
     either list.
   - **An empty subject** is refused by a permitted subtree, where the
     constraint does not apply to it; and a self-issued intermediate is
     constrained, where section 6.1.3 (b) exempts it. Both refuse.
   - **Byte equality** (section 2, "How names are compared"): an attribute re-encoded (a
     PrintableString as a UTF8String) or re-cased (`Evil` as `EVIL`) escapes
     an exclusion. The fix is the RFC 4518 comparison, or a canonical form at
     least as strict as OpenSSL's, for PrintableString and UTF8String
     attributes; RFC 4518 needs Unicode normalization and case folding, which
     this library does not have today.

   Nothing tests a directoryName constraint, and the OpenSSL differential's
   population has none, which is how all of this stood.
