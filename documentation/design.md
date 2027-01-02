# Design

`certificate` is the suite's library for the encodings a certificate and its
key travel in. It was the certificate half of `security` until 2026-10-06,
when the code was moved here without a change in behaviour (`security`
commit `7c810c2` is the last state it was in there). The prefix is `GCERT_` /
`gcert_`. The package is `ghoti.io-certificate-0`, the include path
`<ghoti.io/certificate/...>`. It depends on `cutil`, on `security`, and on
`unicode`, whose normalization and case folding the comparison of
distinguished names needs (see "How names are compared").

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
| A file cannot ask for unbounded work | `GCERT_Limits::max_pbe_iterations` caps the password-based derivation a PKCS#8 or PKCS#12 file or a CMS password recipient names, default 10,000,000 (eight to ten seconds of CPU with HMAC-SHA-256 and one block, up to about 25 where the file names a slower digest that needs two). The count is in the file, so it is an attacker's number when the file is. A PKCS#12 archive names one derivation for each encrypted part, so `max_pkcs12_decryptions` caps the parts, default 9 (the eight certificates `GCERT_Pkcs12` holds, each apart, and the key); the MAC, checked first, is one more. `max_policy_nodes` caps the valid-policy tree a path's certificates ask for, default 1,024: each policyMappings entry can double it, so a chain of a few kilobytes can ask for millions of nodes. Passing a cap is `GCERT_ERR_LIMIT`, never a truncated answer. |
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
| `gcert_pem_decode`, `gcert_pem_encode` | The first PEM block in, and one block out at 64 characters to the line. Neither output is NUL-terminated, and the decoded bytes are not a string. A block may be a private key, so what a base64 character stands for never decides a branch or an address, in either direction (`make check-ct` asks memcheck); the layout of the text does. The encoder writes nothing unless the whole block fits. |
| `gcert_pkcs8_parse`, `gcert_pkcs8_decrypt` | An unencrypted PrivateKeyInfo, and an EncryptedPrivateKeyInfo under PBES2 or PBES1. The result is the RSA factors or the elliptic scalar. An Ed25519 seed is an octet string inside `privateKey`, which is what OpenSSL writes and RFC 8410 requires; 32 bytes with nothing around them are refused. An ML-DSA key is RFC 9881's seed, expanded key, or both; see "ML-DSA". An SLH-DSA key is RFC 9909's 4n bytes; see "SLH-DSA". The password bytes are used as given. |
| `gcert_pkcs12_open` | A PFX, RFC 7292, and MacData is required rather than optional: an archive with none is `GCERT_ERR_UNSUPPORTED`, because nothing about it is authenticated and any success would read as approval. The MAC turns the UTF-8 password into the BMP string with the trailing two zero bytes; a PBES2 or PBES1 bag uses the UTF-8 bytes themselves. A wrong password fails the MAC. The MAC is HMAC with SHA-1 or SHA-224 to SHA-512; another hash is `GCERT_ERR_UNSUPPORTED`. The key and the certificates are views of the caller's scratch buffer, or of the input where a bag was not encrypted. |
| `gcert_x509_parse`, `gcert_x509_signed_by` | One certificate, viewed in the caller's buffer, and its signature checked with the primitives. A critical extension this parser does not understand is rejected, and any extension present twice, known or not, critical or not, is `GCERT_ERR_CORRUPT` (RFC 5280 4.2: "MUST NOT include more than one instance of a particular extension"). Each extnID is compared with the ones before it. That is quadratic, so a certificate with more than `GCERT_X509_EXTENSIONS_MAX` (256) extensions is `GCERT_ERR_LIMIT`, refused before any comparison: real certificates carry well under 30, and the cap makes the repeat check at most 32,640 comparisons, where a 64 KiB certificate of minimal extensions would otherwise cost tens of millions on every parse. A signatureValue or subjectPublicKey BIT STRING that declares unused bits is `GCERT_ERR_CORRUPT`, and so is such a signature in `gcert_crl_parse` and `gcert_ocsp_parse`, a recipient certificate's key in an enveloped message, and the publicKey of a private key or of a key-agreement originator. DER allows such a BIT STRING when the unused bits are zero (X.690 11.2.1), but every signature and key algorithm read here puts whole octets in it (RFC 3279 2.3, RFC 5480 2.2, RFC 8410 4), and accepting it would give one object a second encoding. certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy are checked against RFC 5280's profile and kept for the path; see "Certificate policies". authorityInfoAccess, cRLDistributionPoints, freshestCRL, the TLS feature extension and id-pkix-ocsp-nocheck are checked strictly and kept (a malformed one is `GCERT_ERR_CORRUPT`); each one's criticality is recorded and never refuses, because all five are understood and RFC 5280 4.2 refuses only what is not. nocheck's value is exactly a NULL. |
| `gcert_x509_path`, `gcert_x509_purpose`, `gcert_x509_hostname` | A chain the caller arranged, intermediates **anchor's side first**, then the leaf, at a Unix second, with both ends of each validity period inclusive. It refuses what RFC 5280 does not require a validator to refuse, because the caller of this function is making a trust decision: a link signed with MD5 or SHA-1 (or RSASSA-PSS with MGF1 over SHA-1), an RSA key below `GCERT_X509_RSA_MIN_BITS`, and an anchor outside its own dates - section 6.1 treats the anchor as trusted input, and an expired root is a thing that happens. `purpose`, when it is not 0, is one `GCERT_X509_EKU_*` bit the leaf's extendedKeyUsage must permit; `gcert_x509_purpose` is the same test for a caller that would rather apply it itself. A certificate with no extendedKeyUsage permits everything, one naming anyExtendedKeyUsage permits everything, and one naming only purposes this parser has no bit for permits nothing. An anchor with no basicConstraints is trusted as a CA, and one that says it is not a CA is rejected. Name constraints are applied to every form RFC 5280 section 4.2.1.10 defines a comparison for (directoryName, dNSName, rfc822Name with RFC 9598's SmtpUTF8Mailbox, uniformResourceIdentifier, iPAddress), as "Name constraints" below says; a constraint on otherName, x400Address, ediPartyName or registeredID refuses (`GCERT_ERR_UNSUPPORTED`) only a certificate that carries a name of that form. They apply to every certificate below the one that carries them; a self-issued intermediate (subject and issuer the same name) is exempt, as section 6.1.3 (b) says, and the leaf never is. A comparison that cannot be decided refuses the certificate with that result. Certificate policies are processed as section 6.1 says, with the default inputs (see "Certificate policies"), so a certificate's own requireExplicitPolicy is honored. RFC 7633 section 4.2.2 is applied at every link: when an issuer's TLS feature extension lists features, the certificate it issued "MUST contain ... the same set or a superset" of them, so it must have the extension and list each one (order, duplicates and extra features do not matter), or the path is `GCERT_ERR_MISMATCH`; an issuer whose list is empty constrains nothing. The anchor's list is applied too. That is a choice, not a requirement (RFC 5280 6.1 takes only the anchor's name and key as inputs), and it is the one this library makes for the anchor's name constraints. Only the issuer's own list is compared, so the constraint carries down the path link by link, and a self-issued certificate is not exempt (RFC 7633 makes no exception). The check marks the certificate's features in a 65,536-bit set, 8 KiB on the stack of `gcert_ext_tls_feature_covers`, and looks up the issuer's, so it is linear. The path does not check revocation; `gcert_revocation_check_path` checks a validated path's. A wildcard is only the entire leftmost label. |
| `gcert_x509_path_policy`, `gcert_policy_set_next` | The same path check with the four policy inputs of section 6.1.1 (`GCERT_PolicyInputs`), limits and an allocator, and the user-constrained policy set as its answer (`GCERT_PolicySet`): any-policy, or up to `GCERT_X509_POLICY_SET_MAX` OIDs viewed in the caller's certificates or inputs, and whether an explicit policy was required. `set_next` walks the OIDs. See "Certificate policies". |
| `gcert_x509_name_equal` | Whether two distinguished names are the same name, as RFC 5280 section 7.1 says, over RFC 4518's string preparation: see "How names are compared". `GCERT_OK` is equal and `GCERT_ERR_MISMATCH` is not; `GCERT_ERR_CORRUPT`, `GCERT_ERR_UNSUPPORTED` and `GCERT_ERR_LIMIT` mean it could not be decided, and none of them is equality. It is the comparison every other function here uses. |
| `gcert_x509_issue` | A certificate built and signed with P-256, P-384, P-521, a Brainpool curve, Ed25519, Ed448, ML-DSA, SLH-DSA, or RSA (PKCS#1 v1.5 or RSASSA-PSS), for a subject key of any of those kinds or an id-RSASSA-PSS one, with `GCERT_X509_Tbs::extensions` (whole Extension TLVs the caller encoded) appended verbatim after the extensions it writes. The result is parsed with `gcert_x509_parse` before it is returned, and one that does not parse is `GCERT_ERR_INVALID`, so `GCERT_OK` always means it parses. A failure wipes the output. |
| `gcert_crl_parse`, `gcert_crl_signed_by`, `gcert_crl_contains`, `gcert_crl_freshest_next`, `gcert_crl_aia_next`, `gcert_crl_index_build`, `gcert_crl_index_free` | A revocation list, RFC 5280 5. The parse is a view: every CRL extension RFC 5280 defines is read whatever its criticality (authorityKeyIdentifier, cRLNumber, issuingDistributionPoint field by field, deltaCRLIndicator, freshestCRL and authorityInfoAccess, the last two walked as certificates' are), and the entries are left in the caller's buffer, so a list of millions costs nothing to parse; its size is bounded by `GCERT_Limits::max_crl_bytes` (64 MiB), not by a certificate's 64 KiB. The index walks and checks every entry once (reasonCode, invalidityDate, certificateIssuer carried forward as 5.3.3 says; more than `GCERT_CRL_ENTRY_EXTENSIONS_MAX` (32) extensions in one entry is `GCERT_ERR_LIMIT`, as too many CRL extensions is, so the per-entry repeat check stays small across millions of entries) and sorts them by issuer and serial, at most `max_crl_entries` (4,000,000). A lookup is a binary search within each certificateIssuer group, log n, but the groups are compared with the certificate's issuer one after another by RFC 5280 7.1's name comparison, since names have no canonical form to sort by: linear in the number of groups, one on a list that is not indirect. Only the list's signer can add groups, so the check looks entries up only after the signature has verified. A duplicate for the certificate asked about is `GCERT_ERR_CORRUPT` from the index as from the walk; a duplicate for another certificate does not fail the build. Without an index the check walks the list. A serial lookup is a hit `GCERT_OK` or an absent serial `GCERT_ERR_MISMATCH`. See "CRLs". Fetching the list stays with the caller. |
| `gcert_ocsp_parse`, `gcert_ocsp_signed_by`, `gcert_ocsp_status`, `gcert_ocsp_responder_id`, `gcert_ocsp_cert_next`, `gcert_ocsp_nonce` | A basic response, RFC 6960. The caller supplies the issuer-name and issuer-key hashes; a CertID that is not in the response is `GCERT_ERR_MISMATCH`. `GCERT_Ocsp::produced_at` and `GCERT_Ocsp_Single`'s `this_update`, `next_update` and `reason_code` (the CRLReason of a revocation, strictly an ENUMERATED 0 to 10 other than 7) are what make the response's age and meaning visible. The ResponderID is read in both forms (a Name, or the 20-octet SHA-1 of a key), the `certs` field is walked one certificate at a time (at most `GCERT_OCSP_CERTS_DEFAULT`, 4), and the RFC 8954 nonce is read as the OCTET STRING its extnValue holds; one present twice, or not 1 to 32 octets, is malformed. Every SingleResponse is parsed whole and strictly, including one for another certificate. Fetching the response stays with the caller. |
| `gcert_ocsp_request_build`, `gcert_ocsp_nonce_generate`, `gcert_ocsp_request_url` | An OCSPRequest for one certificate, RFC 6960 4.1 under the RFC 5019 profile: unsigned, one Request, the CertID hash the caller names (SHA-1 by default, as RFC 5019 says, or SHA-256, SHA-384 or SHA-512), and no requestExtensions unless the caller gives a nonce, which goes in as RFC 8954 has it (an OCTET STRING of 1 to 32 octets, 32 from the generator, which reads `security`'s random source). The certificate must name the issuer it is built against. The URL for an HTTP GET is the responder's URL, a `/` when it does not end in one, and the request's standard base64 with `+`, `/` and `=` percent-encoded (RFC 6960 A.1); RFC 5019 sends a request by GET only when that is at most 255 octets, which is the caller's choice. The base64 is the PEM encoder's. |
| `gcert_trust_*` | A store of anchors, each a copy of the caller's bytes. `add_der` is strict and de-duplicates; `add_pem` and `add_file` read a bundle and **count** what they could not use (`skipped`) without failing, because an operating system's bundle always has a few; `add_system` reads the first of `SSL_CERT_FILE` (not when setuid), the Debian, Fedora, openSUSE and BSD/macOS bundle paths, or the Windows ROOT store. `find_issuers` returns candidates by subject, key-identifier matches first, then unknown, then mismatches, which are ordered last and not excluded because a mismatch is a sign of a wrong key and not proof. |
| `gcert_chain_build` | A path from a leaf through a pool to a trust anchor. Search depth first, anchors before pool entries; every candidate that reaches an anchor is handed to `gcert_x509_path` and **that answer is the verdict**, so the builder cannot accept what the path check would refuse. Bounded by `GCERT_Limits::max_chain_pool` and `max_chain_attempts`; each name comparison is made once per build, and the first 512 questions of one certificate and one signer key are verified once, the path validation included (the answer kept is the result itself, a refusal too); a question past those, which only a `max_chain_attempts` above 512 reaches, may be verified again, and a copy of the leaf in the pool is a question of its own. Attempts are counted as if nothing were remembered, so no verdict changes; what remains is a pool whose every question differs, one verification an attempt. A certificate that is in the pool twice is read once. A refusal carries the most informative reason found. A root the peer sent is never trusted for being sent. An intermediate may be an anchor. A candidate refused with `GCERT_ERR_LIMIT` does not end the search; if no other path is accepted the build is `GCERT_ERR_LIMIT`, so a caller can tell a bound from a bad chain. `gcert_chain_build_policy` takes the policy inputs and returns the set, and searches on past a path whose policies the inputs refuse. |
| `gcert_x509_verify_dns`, `_ip`, `_uri`, `_email`, `_host`, `gcert_ip_parse` | RFC 9525. A reference of one type is matched against entries of that type only, so `192.0.2.1` never matches a dNSName that spells it. A wildcard is the whole leftmost label, matches exactly one label, and needs `wildcard_min_labels` (default 2) after the star; there is no public-suffix list. The common name is read only if the caller asks. |
| `gcert_revocation_check_path`, `gcert_revocation_result_free` | A validated path's revocation status: every local source for every certificate but the anchor, one outcome each, one verdict, and what to fetch. See "Revocation: the path check and the store". |
| `gcert_revstore_new`, `gcert_revstore_free`, `gcert_revstore_add_crl`, `gcert_revstore_add_ocsp`, `gcert_revstore_add_fetched`, `gcert_revstore_serve`, `gcert_revstore_expire`, `gcert_revstore_stats` | A thread-safe store of CRLs and OCSP responses that the path check reads and adds fetched answers to. See "Revocation: the path check and the store". |
| `gcert_revocation_id`, `gcert_revstore_may_be_revoked` | A certificate's revocation id (its issuer name's canonical digest, its issuer key's hashes and its serial, 105 bytes), and whether the store's evidence might revoke the certificate an id names, without its issuer: a hit means do a full check, and no hit is not a verdict. See "Asking without the issuer" under "Revocation: the path check and the store". |
| `gcert_crl_check`, `gcert_ocsp_check`, `gcert_revocation_verdict` | The checks around crl.h and ocsp.h, which the path check is built from. Each returns good, revoked or unusable-with-a-reason and never an error for evidence it cannot use; the verdict is one function: any revoked refuses, otherwise any good accepts, otherwise the policy (hard fail by default). OCSP is checked as RFC 6960 says: the signer is the one the ResponderID names, looked for among the caller's local responders, then the issuer, then a delegated responder (the caller's, or one in the response's `certs`); a delegated responder must be signed by the issuer, name it, carry id-kp-OCSPSigning itself, allow digitalSignature when it carries keyUsage (RFC 5280 4.2.1.3; the issuer's own key is not held to this, because CA keys commonly lack the bit), and be in force within the clock skew, and its own revocation is read from id-pkix-ocsp-nocheck or from a CRL the caller passes (revoked there is `GCERT_REVOCATION_RESPONDER` with the responder's certificate; good there caps the result's expiry at that CRL's), and otherwise a good answer is reported as `GCERT_REVOCATION_RESPONDER_UNCHECKED` with the responder's certificate, so the caller can fetch and ask again. A revoked answer from such a responder stays revoked: believing it can only refuse, so a soft-fail caller cannot be led to accept a certificate an authorized responder called revoked. Every entry for the certificate is read, under any of the four CertID hashes, and two that disagree are `GCERT_REVOCATION_CONFLICT`, as are agreeing ones whose merged nextUpdate falls before their merged thisUpdate. The policy can require a nextUpdate and a nonce; when the caller sent a nonce, a nonce in the response must match it, and a response without one is refused only under `require_nonce`. The result carries thisUpdate, nextUpdate, when it stops being fresh, the reason a revocation gives, and which signer answered. A delegated responder's own CRLs are judged by one `gcert_crl_check` over all of them. CRLs are checked as RFC 5280 6.3 says, over a set of candidate lists for one certificate: see "CRLs". |
| `gcert_key_from_pkcs8`, `gcert_key_from_pem`, `gcert_key_sign`, `gcert_key_matches`, `gcert_key_public`, `gcert_x509_verify_signature` | A private key and signing by TLS 1.3 scheme (RSA PKCS#1 and PSS, id-RSASSA-PSS keys under the rsa_pss_pss schemes, ECDSA P-256/P-384/P-521, Ed25519, ML-DSA, pure SLH-DSA; no scheme names HashSLH-DSA, so such a key signs under none) with DER ECDSA signatures; the matching verify against a certificate; the key's public half, in the form `gcert_x509_issue` takes. The key is wiped on free and on a failed load. An RSA key with its CRT values is held as a `security` private-key object and signs with them; making that object checks that they, and d, are one key with n and e, and d is then wiped. A key without them signs with d, and is round-tripped at load. The object is never changed, so threads share a key. It is allocated by `security`'s allocator, not the caller's. |
| `gcert_key_scheme_fits_tls12`, `gcert_key_sign_tls12`, `gcert_x509_verify_signature_tls12` | The same, by TLS 1.2 scheme: see "TLS 1.2 signature schemes" below. |
| `gcert_key_scheme_fits_digest`, `gcert_key_sign_digest` | A signature over a digest the caller made, for an RSA or elliptic-curve key: see "Signing a digest". |
| `gcert_key_from_parts`, `gcert_key_from_rsa`, `gcert_key_to_pkcs8`, `gcert_pkcs8_encrypt` | A key from its numbers or from a `security` RSA key object; a key written as PKCS#8; and a PrivateKeyInfo encrypted under a password: see "Writing private keys". |
| `gcert_x509_san_next`, `gcert_x509_name_attr` | Every subjectAltName entry, strictly, including kinds this library does not interpret; and a name's attributes by kind and index, returned only when the string encoding is one it can vouch for. |
| `gcert_x509_aia_next`, `gcert_x509_crl_dp_next`, `gcert_x509_tls_feature_next`, `gcert_general_names_next` | The entries of authorityInfoAccess (accessMethod as `GCERT_AIA_OCSP`, `_CA_ISSUERS` or `_OTHER` with its OID, and the location's GeneralName), of cRLDistributionPoints or freshestCRL (`GCERT_DistPoint`: a full name's GeneralNames, a relative name's RDN as encoded, the reasons as `GCERT_DP_REASON_*` bits numbered as RFC 5280 numbers them, and cRLIssuer), and of the TLS feature extension (each feature a TLS extension number, 0 to 65535); and any GeneralNames, given its contents. Every walk is the one `gcert_x509_eku_next` makes: checked whole when it starts, with the validator the parser uses, so a malformed value yields nothing rather than a prefix, then one entry per call, so a walk is linear. One GeneralName rule holds in all four, stricter than the subjectAltName walk's: a context tag 0 to 8 with the choice's own constructed bit, ASCII mailboxes, host names and URIs, and a well-formed registeredID. A DistributionPoint with neither a name nor a cRLIssuer is malformed (4.2.1.13's "MUST"); so is a reason bit above 8. Nothing is interpreted: a URL of any scheme is reported as its bytes, and choosing what to fetch is the caller's. |
| `gcert_x509_eku_next` | Every purpose extendedKeyUsage names, as the OID's content octets, in encoded order and literally: duplicates are reported twice and anyExtendedKeyUsage is reported as itself. It is what a TLS 1.3 client matches a server's `oid_filters` with (RFC 8446 4.2.5), where a purpose may have no `GCERT_X509_EKU_*` bit. A certificate with no extendedKeyUsage has no entries and permits every purpose, which `eku_set` tells apart from an empty list. The parser and the walk share one check of the extension's shape, run whole when a walk starts, so a malformed value yields no purposes rather than the ones before the defect; later calls read one purpose each, so a walk is linear in the extension's size (checking whole on every call made a maximal one take 7.8 seconds). |
| `gcert_selftest` | A DER header and a PEM round trip. The parsers with no writer are in `check_foundation.py`'s `SELFTEST_EXCLUDED`, with the reason: their known answers are fixtures and vector files. |
| `gcert_cms_parse`, `gcert_cms_signed_data`, `gcert_cms_free` | A CMS SignedData message, RFC 5652 5, in BER or DER, taken apart. Nothing is verified. The message is copied, so the view lives as long as the `GCERT_Cms`. See "CMS SignedData". |
| `gcert_tsp_request_build`, `gcert_tsp_request_parse`, `gcert_tsp_response_parse` | An RFC 3161 TimeStampReq written and read, and a TimeStampResp read. The caller transports. See "RFC 3161 time-stamps". |
| `gcert_cms_envelope_parse`, `gcert_cms_decrypt`, `gcert_cms_encrypt` | A CMS encrypted message read, decrypted for one recipient, or built. See "CMS encrypted messages". |
| `gcert_tsp_token_parse`, `gcert_tsp_token_info`, `gcert_tsp_token_cms`, `gcert_tsp_token_free` | A TimeStampToken read: its TSTInfo and the CMS message around it. Nothing is verified. |
| `gcert_tsp_token_verify`, `gcert_tsp_token_verify_signature` | A token verified against a request, data or a digest, or as the time-stamp over a CMS signature. It does not decide trust. |
| `gcert_allocator_default`, `gcert_limits_default`, `gcert_result_string`, `gcert_version_string`, `gcert_version_number` | As in every library of the suite. |

The public umbrella is `certificate.h`.

### Revocation: the path check and the store

`gcert_revocation_check_path` is where a caller asks whether a validated
path is revoked. It takes the path (leaf first, the anchor last), the OCSP
responses stapled to it, a store, the answers the caller fetched for this
check, its locally trusted OCSP responders, the policy, a scope and a
budget, and the caller's clock. It returns a verdict, an outcome for every
certificate, and the fetch targets for the certificates it could not
decide. It never fetches, opens a socket or reads a clock.

**Every certificate but the anchor is checked**, each against the next as
its issuer. That is what NIST SP 800-52r2 sections 3.5.1 and 4.5.1 require
of a TLS client and server. `GCERT_SCOPE_LEAF` checks the leaf alone, for a
caller whose CAs publish no status for intermediates, and is documented as
not meeting those sections. The anchor is trusted input (RFC 5280 6.1) and
is never checked, even when a list revokes it.

**What a revoked CA can still do.** A list's signer is asked about, and the CAs
above the signer are not (step 7 of the CRL rules). So a revoked CA can certify a
key under the name of another CA of the same anchor, or of a leaf's CRL issuer, and
a list signed with that key calls a revoked leaf good, under hard fail too. The rogue
certificate can reach the check in two ways. One is the pool, in either scope: it is
to hold only certificates that the application chose for this purpose, never
ones a peer sent. The other is the peer's own path, below the revoked CA. With the
whole path in scope that CA is itself checked: known to be revoked, the path is
refused, and with no status it is unchecked, as any other. Under
`GCERT_SCOPE_LEAF` nobody asks about it and the leaf is good. No rule stands
against that, since such a CA could as well issue a new leaf; a caller to whom it
matters uses the whole path.

**Every local source is evaluated, and none stops the others.** The staple,
each response the store holds for the certificate, and each fetched
response are checked by `gcert_ocsp_check`. The store's CRLs are read
together by one `gcert_crl_check`, and then again with the fetched lists.
A CRL issuer that the two together show revoked, or doubted, is that for the
store's lists alone as well, so a list the caller held cannot call a
certificate good through a CRL issuer that a fetched list has just revoked.
A fresh good staple therefore cannot hide a revocation the caller already
loaded. Signature results are remembered, so the extra cost is at most one
verification per piece of evidence. **Any usable revoked answer in force
wins** over every good one, and so does one from stale evidence, which is
permanent (below). Among several revoked answers one in force wins over
one from stale evidence, then a permanent one over one that may be lifted, then
one a complete list states over one on a delta alone, then the
earliest revocation, then the lesser reason code, then the earlier invalidity date. Among
good ones the answer that expires last wins. Among unusable ones the most
actionable reason wins: a responder or CRL issuer whose own status is
unchecked first, since a fetch repairs it. Ties go to the source
(staple, store, fetched, local responder) and then to the content, and
the evidence is evaluated in an order sorted by its bytes. The result
never depends on the order the caller passed it in.

**What a weak signature is worth.** A CRL, an OCSP response and a delegated
responder's certificate are what a revocation check believes, so each is held
to a digest. MD5 is believed about nothing (RFC 6151: it must not be used for
digital signatures). SHA-1, as the message digest or the RSASSA-PSS mask's, is
believed about a revocation only: believing one can only refuse, and a forger
who can make a SHA-1 signature pass can then deny, but not accept.

**The rule weak evidence is held to.** Call evidence signed with neither MD5
nor, unless the policy allows it, SHA-1 *strong*, and the rest *weak*. Whatever
the set of evidence, its order, and whether it is handed over or held in a
store with room for it, adding a weak item to it

- never turns a revoked answer into any other,
- never changes the reason, the date or anything else of a revocation that
  strong evidence states, and
- never turns an answer that is not good into a good one.

A revocation's reason and date are read by callers that judge a signature made
in the past, so a forged "certificateHold, a minute ago" must not replace
"keyCompromise, last week" any more than a forged "not revoked" may. The rule
is kept by how the answer is put together, not by each step of RFC 5280 6.3.3
knowing about weak signatures:

1. Strong evidence is read alone, as if the rest did not exist: the status of a
   CRL issuer and of a delegated responder included. A revocation found so is
   the answer.
2. Otherwise the strong evidence is read with each weak list, one list at a
   time. A revocation any of these readings finds is reported, marked
   `GCERT_Revocation::weak`. A good answer of step 1 stands only if every such
   reading with a list that revokes the certificate, or a certificate of the
   pool (which may sign lists), says good too: a weak list that revokes a CRL
   signer takes its good answers away, and not its revocations.
3. No reading of weak evidence gives a good answer. Where steps 1 and 2 give
   neither, the reason is `GCERT_REVOCATION_WEAK_SIGNATURE` if everything read
   together would have answered, and what it says otherwise (MD5 evidence is
   never more than a reason).

Every reading that can change the answer is fixed by the strong evidence and one
weak list, so another weak list only adds readings. Weak lists are never read
together for that, because doing so is not monotone: a newer weak list that
lists nothing would undo what an older one does with a strong delta on it. The
price is that a revocation which needs two weak lists to be established (a
separate CRL signer's weak list, where only another weak list says that signer
stands) is not found; the answer is then not good. Between two revocations that both
rest on weak evidence, the one reported is chosen by the order revocations are
always chosen in, and adding one may change which. A hold on a delta read
alone counts when the delta is weak, though not when it is strong: it may have
been lifted by a list not seen, and a weak list is read for what it revokes and
nothing else. A weak list that revokes none of those certificates takes no good
answer away, so a newer SHA-1 delta that lists nothing changes nothing.

In a store, a weak entry displaces nothing, marks nothing out of date, and
takes room from no strong one: a strong entry evicts weak ones before any
other, loaded ones included. Weak entries do take room from each other, so the
rule above does not hold among them in a full store: one that states nothing
about a certificate can keep out, or be kept in place of, one that revokes it,
and what a store-only check then finds revoked on weak evidence it may find
unchecked, or good on what else it holds. What strong evidence states is not
touched. So a full store may drop a weak list's
certificateHold without marking older answers out of date, since marking them
would be the weak list changing what they say. What a check takes from weak
evidence is remembered as known, so that a permanent revocation is still read
after its signer's certificate ends, but not as accepted, which is what lets
evidence displace other evidence. A path check counts the verifications weak
evidence costs against an allowance of its own, so that none of it uses up what
strong evidence needs; a weak revocation can still go unread when that
allowance is spent. A certificate that would be good is then unchecked, not
good, and the outcome says that something was unread
(`GCERT_RevocationOutcome::unread`). The cost is one reading more for each
weak list, and one for the reason; a signature is verified once, however many
readings look at it.
A direct `gcert_crl_check` has no allowance of verifications, and one reading
for each weak list is the number of weak lists times the number of the others
in list walking: seconds at a few thousand of each. It therefore reads only
the weak lists that can change the answer (signed by the issuer or a
certificate of the pool, and naming the certificate or one of the pool, or any
of them when a strong list names the certificate), and bounds those
(`GCERT_Limits::max_crl_weak_work`, 65,536 by default). A reading is not one
price: it looks at every list, at every list again for the deltas, and tries
each against every certificate of the pool, so each costs
(n + n*n/256) * (p + 1) + b/4096 for n lists of b signed bytes and a pool of p. Past the bound they are read in a fixed order,
those naming the certificate first and then the latest, so the order the
caller passed them in still chooses nothing. A revocation found by then is
the answer. With none, the check returns `GCERT_ERR_LIMIT` with the reason
`GCERT_REVOCATION_LIMIT`, which `gcert_revocation_verdict` refuses under soft
fail too, because an unread list may revoke; a single-evidence check that runs
out of memory says the same beside `GCERT_ERR_OOM`. So the bound never turns a revoked
answer into a good one or into one that may be passed over. An OCSP response
that itself states the certificate revoked keeps saying so when its
responder's lists pass the bound, no weak list being able to take that away.
`GCERT_RevocationPolicy::allow_sha1`
restores the ordinary reading, for a private deployment that still signs with
SHA-1; the CA/Browser Forum Baseline Requirements (7.1.3.2) allow no SHA-1
signature on a certificate, CRL or OCSP response signed since 2026-09-15. RFC
6960 4.3 says a client SHOULD be able to process SHA-1 responses, which the
flag is how this library does. The flag reaches no certificate of a path, nor
of a CRL issuer's path, which `gcert_x509_path` holds to SHA-2 or better. A
delegated responder that sends a SHA-1 certificate and a SHA-2 one is judged
by the SHA-2 one.

**A delegated responder does not answer for its own key.** A certificate may
both be a server's and carry id-kp-OCSPSigning, and with
id-pkix-ocsp-nocheck nobody would ask how it stands: its holder could answer
good for it after the CA revoked it, and pass hard fail when no list is at
hand. So a good answer in force, from a delegated responder whose key is the
key of the certificate asked about, is `GCERT_REVOCATION_OWN_KEY`, with or
without nocheck, and whichever certificate the key is read from. It counts as
no answer: in the path check such a staple is `GCERT_STAPLE_NONE` and not a
bad one, so the targets still ask for the CRL, and a must-staple caller treats
the leaf as unstapled. RFC 6960 4.2.2.2 allows further acceptance criteria.
A revoked answer so signed counts, since believing it can only refuse; the
issuer's own answers and a configured local responder's are not affected. A
stale one is a bad staple like any stale staple.

**Refusing P-256 CA keys** is off by default and set in two places, because
the chain check and the revocation check are two calls:
`GCERT_PolicyInputs::refuse_p256_ca_keys` for a path and
`GCERT_RevocationPolicy::refuse_p256_ca_keys` for evidence.

*What a CA key is.* A key at the moment it speaks as a CA: the trust anchor's;
every intermediate's, self-issued and cross-certified ones included; a CRL
issuer's that is not the certificate's issuer, with every key on its path; and
the issuer's behind a CRL or an OCSP answer, the answer of a responder it
certified included. Not the leaf's, whatever its basicConstraints says, and not
the key of an OCSP responder itself, delegated or configured locally: neither
issues certificates. RFC 5280 and RFC 6960 have no such rule. It exists because
Chrome has announced that from 2027-03-15 it stops trusting P-256 roots and
intermediates in chains to the roots it ships, while leaving leaf keys and
private PKIs alone; the announcement does not say anything of CRL or OCSP
signatures or of cross-certificates, so those follow from the definition here.
The library cannot tell a public root from a private one, so the setting covers
every anchor it is given.

**The invariant: turning the setting on accepts nothing refused with it off.**
It holds by construction rather than path by path: in both places the work is
done in full as without the setting, and only then is the setting allowed to
turn an acceptance into a refusal. Anything else leaks. A candidate passed
over costs less than one searched under, so a search that refuses as it goes
reaches paths that the plain one runs out of attempts before; a verification
spent on the setting is one a caller's budget gate then counts as spent; and a
CRL issuer the setting found revoked would take its own lists' revocations
with it.

*In a path* it is a refusal like a weak RSA modulus:
`gcert_x509_path_policy` returns `GCERT_ERR_UNSUPPORTED`.
`gcert_chain_build_policy` searches as with it off, returns that search's
failure when it fails, and refuses the path it found when that has such a key
(`GCERT_CHAIN_REJECTED`). It does not go looking for another: that is the
preference below, which a caller sets beside it.

*In the path check* (`gcert_revocation_check_path`) the check is completed
first: outcomes, targets, verdict, the verification count and what goes into
the store. That is the result's `unrefused_outcomes` and `unrefused_verdict`,
and `checks` and `targets` are its own. Then each certificate that came out
good, or rests partly on a good staple, is evaluated again with no refused key
signing anything or standing on a path (`refuse_keys`), and one function
(`gcert_refuse_merge`) makes the outcome the plain one or a worse one: good to
unchecked, a usable staple to a bad one, an earlier expiry, never anything
about a revocation. The second reading is cut off from the store (it is handed
copies of what the store remembers), so it can neither record nor forget, and
it has a signature budget of its own of the same size, counted nowhere. That
is its cost: up to `max_revocation_checks` further verifications on each
check, none remembered. A caller that suspends to fetch decides on the
unrefused view and then applies the refusal, so it fetches what it would have
and no more: an answer the setting takes away is not asked for again.

*In a single check* (`gcert_crl_check`, `gcert_ocsp_check`):

- A CRL result that came out **good** is read a second time (`strictly_good`),
  with no refused key signing a list or standing on a path to the anchor. A
  CRL issuer relied on in that reading has to stand in both readings, since the
  second does not take a refused key's word, and that word may be that the
  issuer is revoked. When the second reading does not say good the result is
  unusable; it is never made revoked.
- An **OCSP** answer of good is refused when the issuer's key is, and a
  delegated responder's own CRL check is made the same two ways.

`GCERT_REVOCATION_KEY_REFUSED` is the reason when the certificate's issuer's
key is what fails, and when the second reading runs out of its budget, which it
can with no P-256 key anywhere (a bound enough for a first reading that had
verifications from the store can be too small for it). A CRL issuer off the
path reports `GCERT_REVOCATION_SIGNER`, as any signer that does not stand. Under soft fail
an unchecked certificate is accepted, this setting's included; a bad staple is
not.

**Preferring other keys** (`GCERT_PolicyInputs::avoid_p256_ca_keys`, off by
default) is for a caller that would rather have a path Chrome keeps but must
not lose one it has. `gcert_chain_build_policy` searches as with it off; when
that finds nothing, that is the answer, and when it finds a path with a P-256
CA key it searches once more, on attempts of its own, for one without. So the
set of accepted leaves is the same as with it off, and the path may be
another. A revocation check is of the path returned: another path has other
certificates to check, and a revocation of one that is only on the first is
not seen. With both settings the preference picks the path and the refusal
judges it, which is how a cross-certified CA is found by its other path.

**The verdict**, from the most severe:

- `GCERT_PATH_REVOKED` when any certificate is shown revoked;
- `GCERT_PATH_BAD_STAPLE` when any staple is unsatisfactory, even beside
  a good answer from elsewhere (RFC 6066 section 8 says a client "MUST"
  abort on one);
- `GCERT_PATH_UNREAD_REVOCATION` when the budget ran out with evidence unread
  that says a certificate is revoked (see "The budget");
- `GCERT_PATH_UNCHECKED_HARD`, or `GCERT_PATH_UNCHECKED_SOFT` under soft
  fail, when any certificate in scope has no usable answer;
- `GCERT_PATH_CHECKED` otherwise.

**A permanent revocation does not expire with the evidence that states it.**
A list or a response past its nextUpdate is no evidence that a certificate is
good: something may have happened since. But nothing that happens later undoes
a permanent revocation. RFC 5280 3.3 says an entry MUST NOT be removed from
the CRL until it appears on one regularly scheduled CRL issued beyond the
revoked certificate's validity period, and 5.3.1 defines one state that is
lifted, certificateHold. Passing a stale list over therefore turns a
certificate its issuer has revoked into one merely unchecked, which a soft-fail
policy accepts, and a list goes stale exactly when an attacker can keep its
successor from arriving. So stale evidence that passes every other check
(signature, the signer's authority and its own path and status, scope,
critical extensions) refuses the certificate it revokes, and does nothing
else. The rules:

- **On a CRL, any entry but certificateHold and removeFromCRL is permanent**,
  one without a reasonCode included: 5.3.1 has an issuer omit the code rather
  than write unspecified. There is one exception. A list with onlySomeReasons
  covers only the reasons it names, and 5.2.5 lets it leave the reason out of an
  entry, so there an absent reason (or unspecified, which says no more) means
  one of those. When certificateHold is among them, alone or with others, the
  entry may be a hold, and is not permanent; when it is not, the entry is.
  `permanent` on the result says which. A stale hold is no evidence, since it may have been lifted. A list that is
  not yet valid stays unusable for everything.
- **Deltas.** A stale delta's permanent revocation counts as a stale list's
  does, unless the issuer's current complete list, itself or with a fresh delta,
  is at least as new. Its removeFromCRL lifts nothing, because leaving
  a hold in place is the safe reading of a delta that may itself have been
  overtaken. A delta with no complete list beside it is read as the next
  section says.
- **An OCSP response must state the reason.** RFC 6960 2.2 lets revoked mean
  either permanently revoked or on hold, 4.2.1 makes revocationReason
  OPTIONAL, and nothing says what its absence means. RFC 6960 2.2 also has
  responders answer revoked, with certificateHold, for certificates that were
  never issued. So a stale response without a reason may be a hold since
  lifted, and stays unusable. So does one that gives unspecified: a responder
  that writes the code says no more than one that leaves it out. One that names
  a permanent reason counts.
- **It never makes anything good.** Stale evidence covers no reason and is
  never the reason a certificate is accepted.
- **An answer's responder may have expired too.** RFC 6960 3.2 (4) accepts an
  answer whose signer is currently authorized, and (6) one that has not
  expired. Stale evidence is what sets (6) aside for a permanent revocation, and
  (4) goes with it: the delegated responder's certificate has to have been in
  force at the answer's thisUpdate, and the answer has to have been known before
  the certificate ended (next point). Responders' certificates
  often live days, so to ask for now would have the revocation lapse with
  them. The rest of 4.2.2.2 holds: issued by the CA, for OCSP signing,
  and not itself revoked. A good answer, a hold, and one without a permanent
  reason still need a responder in force now.
- **Only what was known when the signer's certificate ended.** Whoever signs
  writes thisUpdate, so "in force at thisUpdate" is the word of whoever has the
  key. A key stolen after its certificate ended, or before, could sign a
  revocation of any of the CA's certificates, dated back, and it would never
  lapse. Asking for the signer's own revocation does not help: RFC 5280 3.3 lets
  a CA drop an entry once it has been on one list past the certificate's end, and
  a responder with id-pkix-ocsp-nocheck is trusted for its certificate's lifetime
  (RFC 6960 4.2.2.2.1), which was the bound on a stolen key. The rule is there so
  that a revocation is not forgotten, not to take new ones. So the store
  remembers with an entry that a check accepted it while its signer was in force,
  and what the application loads is the application's word. A staple, a fetched
  answer, an entry nothing accepted in time, and evidence handed to
  `gcert_crl_check` or `gcert_ocsp_check` do not count. What remains: a key
  stolen while its certificate is in force can revoke until its CA revokes the
  certificate, and what was accepted by then counts whenever no list says that
  the signer is revoked, so again once the CA has dropped that entry; and a
  genuine revocation
  first seen after its signer's certificate ended is not counted.
- **Nothing takes it back.** No conforming authority says good of a
  certificate it has revoked for good: RFC 5280 3.3 keeps the entry on every
  list until the certificate has expired, 5.3.1 has removeFromCRL lift only a
  hold, and RFC 6960 2.2 lets no responder call one good. (A responder may say
  good of a certificate that has expired, and a list may drop it; a path with an
  expired certificate is refused before revocation is asked.) So an answer that
  does say good is an authority contradicting itself, and the refusal stands. To
  believe the later word instead would make the verdict depend on dates, on
  which evidence was read first, and on who counts as the same authority. Each
  of those is a place for a forged delta or an old answer to turn a revocation
  into an acceptance, and none of them matters when any verified permanent
  revocation refuses. An authority that revoked by mistake issues another
  certificate.
- **The one thing that stands apart is which list is read.** RFC 5280 6.3.3
  reads the issuer's current list, and a complete list that has verified, that
  is in force (or kept in force by a verified delta) and that could decide takes
  the place of the same issuer's, scope's and key's older ones. That is not an
  answer weighed against another: 3.3 obliges the current list to repeat what the
  older ones say. Likewise a list and the delta in force that updates it are one
  statement (6.3.3 (i) to (k)), whose later part is the delta: its removeFromCRL
  makes the certificate not revoked, whatever reason the list gave, because
  (k) says so without asking. 5.3.1 has an issuer write it for a hold, or for a
  certificate that has expired.
- **A stale staple is still unsatisfactory** (RFC 6066 section 8), whatever
  it says, with `GCERT_REVOCATION_STALE` as its reason. When it states a
  permanent revocation the certificate is also revoked, which is the more
  severe verdict.
- **The same rule reads the lists about a signer.** A CRL issuer or a
  delegated responder revoked for good on a stale list is revoked.
- **It outlives its CRL issuer's certificate too.** A list signed by a
  certificate other than the issuer's (an indirect list, a separate CRL key)
  needs that certificate's path, and 6.3.3 (f) has it validated by section 6.1,
  whose 6.1.3 (a)(2) asks that each validity period include the current time.
  So the end of the CRL issuer's certificate used to take its permanent
  revocations with it. For those alone the path is validated as of the list's
  thisUpdate instead, within the clock skew, when the list was known before the
  certificate ended (above): a signature made while the certificate was good does
  not become untrue when it ends, and 3.3 leaves the entry standing. Everything else (f) and (g) ask is asked: the same trust
  anchor, cRLSign, the signature; and the CRL issuer's own revocation is still
  asked as of now. A hold, an absent reason on a partition that includes holds,
  and a list's silence stay subject to (f) as written. A list still fresh by
  its own dates is read the same way, and reported as `stale`: otherwise a
  revocation would vanish when the CRL issuer's certificate ended and come back
  when the list did.

**A delta alone proves a permanent revocation, and nothing else.** RFC 5280
5.2.4 has a delta combined with a complete list, and a check that held only the
delta used to pass it over, which under soft fail accepted a certificate its
issuer had just revoked. The complete list is needed for one answer only.
6.3.3 (i) looks for the certificate on the delta and takes the reason it finds
as the status; (j) turns to the complete list only when the certificate is not
on the delta. So whatever the missing list holds, it cannot change an entry the
delta has. The delta carries by itself all that makes the entry the issuer's
word: its own signature, by the key that signs the complete list; its own
issuingDistributionPoint, which must be the complete list's; and the entry with
its reason. An absent reason is permanent here too: 5.2.4 (c) has the issuer
omit the code when the reason lies outside the list's scope, and the entry says
revoked all the same. The rules:

- **Every other check applies**: issuer, scope, critical extensions, signer
  and the signer's own path and status. `use_deltas` below 0 turns it off with
  the rest of delta processing.
- **Only a permanent reason counts, fresh or stale.** removeFromCRL says
  nothing without the entry it lifts. A certificateHold is the one state that
  changes both ways, and stepping past the missing list is justified only by
  what cannot change.
- **It is never good, and covers no reason**, whether or not it names the
  certificate: silence on a delta means unchanged since the base, which nobody
  here has read.
- **The issuer's current list takes its place.** A complete list of the same
  issuer, scope and key that could decide and has a cRLNumber no less, itself or
  with the delta that updates it, replaces what the delta says, as it replaces an
  older complete list. A complete list older than the delta does not, even one
  the delta cannot be combined with because its base is later. Another delta
  never does: with no complete list there is no current list for it to be part
  of, and neither its silence nor its removeFromCRL lifts what is permanent.

`delta_only` on the result and on the outcome says that the revocation reported
rests on such a delta; it is 0 when a complete list in force, or a delta beside
one, says the same.

**Which list is later, without numbers.** A later list of the same issuer,
scope and key replaces an earlier one, whatever either says: RFC 5280 6.3.3
reads the current list, and an entry leaves it for three reasons only. The
certificate's validity ended (3.3), and then the path is refused before
revocation is asked; a hold was lifted; or the issuer corrected a mistake, which
is the issuer's to do. 5.2.3 requires a cRLNumber on every list and orders lists
by it. Of two lists that both lack one, the later thisUpdate is the later list:
the date is signed too, and 5.2.4 itself falls back on it between deltas.
So a stale list's entry does not stand beside a fresh complete list issued
after it that lacks the entry, and it does stand beside one issued before it,
however long that one stays fresh. Equal dates order nothing, and the entry
stands. Nor, of two lists of one series, is either later when only one of the two has a number: an issuer
that starts to number its lists has not said where the old ones belong, and
numbers and dates together could order three lists in a circle, each passed over
for the next, with the revocation read from none.

`stale` on the result and on the outcome says that the revocation reported
rests on such evidence, and `expires` is then never after the caller's clock.
(An answer without a nextUpdate that the policy's `require_next_update` refuses
never was in force: it expires at its thisUpdate, and not at the end of an age
limit that did not apply.) When evidence in force revokes too, that is reported
and `stale` is 0. A caller that sees `stale` has let its evidence lapse, and the
fetch targets say what would replace it.

Each outcome carries its status, the reason when it is unusable, the source
of the deciding answer, the revocation time, reason code and invalidity
date, when the answer stops being fresh, and whether a staple was bad and
why. For `GCERT_REVOCATION_RESPONDER_UNCHECKED` and
`GCERT_REVOCATION_SIGNER_UNCHECKED` it also carries the certificate in
question. A staple in one of those two states is not unsatisfactory yet: a
fetch can still make it usable.

**What is compared with what.** A staple and a stored answer are judged by
their times only: neither answers a request of this check's. The policy's
`require_nonce` applies to a fetched OCSP answer only, the one kind that
answers a request this caller sent.

**Two defaults, stated side by side.** A zeroed `GCERT_RevocationPolicy`
is hard fail here: no usable evidence refuses. That is the default for
this library's direct callers, and it stays. A zeroed `tls` context is
soft fail: `tls` carries its own mode, an enum whose zero value is soft
fail, and maps it onto this policy. A caller of one should not assume the
other's default.

**Freed memory is wiped.** The store holds copies of the evidence it was
given and a path check's result copies of certificates, and a server
certificate can travel encrypted, so every block either frees (the store
also on eviction, expiry and supersession) is overwritten first. Blocks
carry their size in a header ahead of the memory handed out, since the
allocator interface has none on free. A CRL's lookup index holds only
positions in the list, and the check's working memory only views of the
caller's buffers; neither is wiped.

**What the staple says alone.** Each outcome carries `staple_status`,
whichever source decided: none offered, usable (read in full, good or
revoked, its signer accepted, a delegated responder's status taken from any
evidence the check holds), bad (`bad_staple`), pending (its signer's
status awaits a fetch), or unjudged (the budget cut it short or stopped
the check first, or the certificate is outside the check). A caller that
requires a satisfactory staple, for a must-staple certificate, reads this
rather than running the staple again alone, which would drop the store's
evidence about the staple's responder.

**Fetch targets.** Each certificate left without a usable answer, whether
unchecked or with nothing but a bad staple, gets a depth-0 target. So does one
revoked by evidence that ought to be replaced, `stale` or `delta_only`: the
verdict stands, and the target names what would replace it: evidence in force
that confirms it, or the issuer's newer complete list, which takes the older
one's place. One that another source decided good, or revoked by evidence in force,
gets none, even beside a bad staple:
nothing fetched could change its outcome, and the bad staple is reported
whatever is fetched (a pending staple's depth-1 target, below, is the one
exception). The target holds an OCSP request about it (SHA-1
CertID, as RFC 5019 profiles), then its authorityInfoAccess OCSP URLs, then
its cRLDistributionPoints URLs, then its freshestCRL URLs: NIST's order,
OCSP first. A request carries a nonce only when the caller asks for one,
when the policy requires one, or when a local responder may answer for that
issuer. RFC 5019 2.1 says a client "SHOULD NOT" send one, and a nonce
defeats HTTP caching. A delegated responder whose own revocation is
unchecked (RFC 6960 4.2.2.2.1), or an indirect CRL issuer whose own
revocation is unchecked (RFC 5280 6.3.3 (f)), adds a depth-1 target: that
certificate's distribution-point URLs and nothing else. There is no OCSP
request about a responder, and nothing deeper. An answer for a depth-1
certificate is judged only as far as the path rules require. A responder
listed revoked on its CA's list makes the response unusable
(`GCERT_REVOCATION_RESPONDER`), and a CRL issuer listed revoked makes its
list unusable, its revocations included (`GCERT_REVOCATION_SIGNER`). Every
URL is reported as written; only `http:` (the scheme compared without
regard to case) is marked fetchable, as RFC 5280 4.2.1.13 and RFC 6960
Appendix A profile. A staple waiting on its responder's or CRL issuer's
status gets that depth-1 target even when another source decided the
certificate, and then no depth 0: a caller that needs the staple itself
(a must-staple certificate) has no other way to learn what to fetch, and
on a rerun with that answer fetched the staple is usable, or bad if the
answer revokes its signer. There are at most three targets per non-anchor
certificate: depth 0, the reported answer's depth 1, and a pending
staple's when that is another certificate.

**The budget.** `max_revocation_checks` (64 by default) bounds the
signature verifications one check spends: OCSP responses, CRLs, delegated
responders' certificates, and the certificates of a CRL issuer's own path
to the anchor. A verification remembered by the store does not count
again, and a certificate's signature by one key is verified once per check
however many answers come back to it.

*What it is spent on first.* There is no end to what is stale: a store that
keeps old lists for the revocations on them can hold any number, and each would
cost a verification. So a check runs in two rounds. The first reads what is in
force, from every source and for every certificate of the path; the second reads
what is stale, latest first, and only for a certificate the first did not find
revoked. In both, what could change nothing is passed over before its signature
is asked about: a stale list that does not name the certificate for a permanent
reason, and one displaced by a
later list that has verified. For that last question the key does not matter to
the answer: a list signed by the same key is displaced, and one signed by any
other does not count.

*Who may spend it.* Evidence that nothing has verified costs whatever its
sender chooses. So the staples, the fetched answers, and what lies in the store
fetched and unverified get at most half of the budget each and three quarters
together, rounded up. Evidence that has verified costs nothing itself, but a
response from a delegated responder may still need the responder's certificate
verified, and an indirect list its issuer's path; the last quarter is always
there for them, and for what the caller loaded. Half for one source is a
judgment: an ordinary path's fetched answers, three verifications for each
certificate, are well within 32.

*What is left unread.* When the budget is spent, evidence whose signature is
remembered is still read. The rest is looked at without being believed, for one
thing: does it say that the certificate is revoked, in force for any reason, or
stale for a permanent one? `unread` on the outcome
says so. If nothing does, reading it could not have refused the certificate: a
good answer stands, and without one the certificate is unchecked with
`GCERT_REVOCATION_LIMIT`. If something does, the certificate is not good, and
the verdict is `GCERT_PATH_UNREAD_REVOCATION`, which refuses under soft fail as
under hard. Soft fail is a caller's choice to go on when evidence cannot be had.
Here it was had, and went unread for the amount of other evidence, which whoever
adds to the store, or staples, can choose. Going on would let them hide a
revocation by volume. Refusing gets nobody accepted: a peer that staples that
much ends its own handshake, and a party that floods the store with lists naming
a certificate holds up its checks, for as long as it takes to read them. The
store remembers what each check verified, bad signatures too, so checks that
follow read on where one stopped.

*What it found.* A revocation found within the budget stands, because its
signature verified, unless it may be lifted (`permanent` is 0) and the
evaluation that found it was cut short: the delta, or the responder's own
status, left unread may lift it. That counts as a revocation left unread.

*What is counted.* Every signature that the check verifies, and no more than
that: `checks` is the number made. Building a CRL issuer's path verifies each
link as it is tried, and validates the whole path at the end; both ask the
check, which verifies a certificate against a key once and answers from memory
after that. (The validation once verified for itself. A peer whose CA had
issued the candidates could then make thousands of verifications out of a
budget of 64, with self-issued certificates whose name constraints refuse every
path at its end.)

What an ordinary path costs: a leaf, one or two intermediates and an
anchor, a staple signed by the leaf's issuer, and the store's lists for the
intermediates, is one verification per non-anchor certificate, two or three
when the staple comes from a delegated responder (the response, the
responder's certificate, its CA's list), and nothing for what the store has
verified before. A list by a CRL issuer that is not on the path costs two for
each certificate tried that has the issuer's name (the certificate, and the list
against its key), and one for the list that says how the signer stands: 3, 9
and 45 for a leaf below one CA when the pool has 1, 4 and 22 of that name and the
right one comes last. The default of 64 is about ten times a four-certificate
path with delegated responders throughout, so it binds only on a path
built to be expensive: many candidate lists or responders, or a pool of
decoys for a CRL issuer's path.

**The store** (`GCERT_RevocationStore`) holds copies of the CRLs and
responses it is given. Each is parsed and bounds-checked on the way in, so
input that is malformed or over a limit is refused with nothing stored.
Insertion does not authenticate. An entry is checked against an issuer the
first time a check uses it, and the result is remembered for that entry and
that issuer key (the SHA-256 of its SubjectPublicKeyInfo), at most eight
keys an entry, so a list used by many checks is verified once. It is not
stored, with no error, when it is already expired and states no permanent
revocation, or when the same bytes
are held (a loaded add of a fetched entry makes it loaded).

**Superseding waits for a check to accept the later list.** Because insertion does not
authenticate, nothing is superseded on insertion: a list of any cRLNumber
is kept beside the others of its issuer and scope, within the bounds. The
scope is the issuer, the issuingDistributionPoint's bytes, the
authorityKeyIdentifier, and for a delta its BaseCRLNumber. When the same issuer
key has verified two lists of one issuer and scope, and a check has accepted the
later, the earlier one, by cRLNumber or, when neither has one, by thisUpdate, leaves the
store, if the later one would be the current list of any check about any
certificate. The check takes a list for the current one when it could decide:
in force, and usable down to its entries. It asks by its own policy, about one
certificate. The store has neither, and what it removes is gone for every check
after, so it asks for what holds under all of them:

- the caller's clock lies between the list's thisUpdate and its nextUpdate,
  which it must have, **with no skew**: a policy may allow less than the
  store's `GCERT_REVOCATION_SKEW_DEFAULT`, and under it a list dated a minute
  ahead cannot decide yet;
- no critical extension the library does not understand, on the list or on any
  entry, and no certificateIssuer unless the list is indirect. One function
  answers this for the store and for the check;
- no certificate entered twice, which makes a list useless about that one. The
  index records it when it is built. Across the certificateIssuer groups of an
  indirect list that takes name comparisons, and past 1,024 of them the list is
  taken to have one, since whoever wrote it chose the cost and nobody has
  authenticated it yet.

Accepted means that a check relied on the list with its signer in force and not
revoked. A CRL issuer's own status is read one level down and no further, so a
list used there, when it is signed by yet another certificate off the path, comes
from a signer nobody asked about: it decides, and it is not accepted. A fetched
one goes into the store as an application would add it. The price is that the
lists of such a chain do not take each other's place, so those with a permanent
revocation accumulate until the bounds are reached.

The signature alone used to be enough. A clean list signed with the key of a
revoked CRL issuer, put into the store by the application, then removed what
that issuer had revoked before, and did not count itself; once the issuer's
certificate had ended and its CA had dropped the entry about it, a revoked
certificate was unchecked. The same condition holds for everything one entry
does to another: replacing it, counting it as room, marking it outdated, and
dropping it as repeated, for responses too. The price is that lists which
verified and were never accepted stay beside the others, within the bounds.

Until then both stay, and each check decides which counts. The question is
asked again when a check meets the list after its time has come. Anything less
would let a list that cannot decide remove one that can. A list that a check
passes over for a later one is not verified for that, so one that never was
verified stays, within the bounds. A fetched list never displaces a loaded one
that has not expired, and a list's origin is never handed to another. A complete
list in force also displaces an expired delta it is at least as new as. A forged
list with a greater cRLNumber, added directly, therefore never verifies and never
displaces the genuine one, which goes on deciding. A list with a cRLNumber and
one without never supersede each other. Nor does a delta with an entry that may
be lifted supersede one that states a permanent revocation, because the check
lets a hold undo none. Responses never supersede: two responses for one certificate are both
kept and both read.

**What the path check stores.** A fetched answer goes into the store only
when its own check made it usable for the path: good or revoked, signed by
a signer that was accepted (with its own path built, for a CRL issuer), in
scope, fresh or the source of a permanent revocation, and, for OCSP, with a nonce that matched. One refused for
any of those is never stored, so a response refused for its nonce cannot be
accepted from the store on the next call, where no nonce is compared.
Answers are stored in an order sorted by their bytes, so the store's
contents, and what eviction leaves, do not depend on the order the caller
passed them in.

Responses are found by (issuer name hash, issuer key hash, serial) for each
SingleResponse, under the CertID hash the entry names. CRLs are found by
issuer, compared as RFC 5280 7.1 compares names, against:

- the certificate's issuer;
- the cRLIssuer names of its distribution points;
- the issuers of the pool certificates named there.

Names have no canonical form to hash, so CRLs are grouped by issuer: each
group is one name as section 7.1 compares names, and every encoding of it
seen so far is a key of a hash table. A lookup by a name encoded as a held
list's issuer (the usual case, since a CA copies its subject into what it
signs) is a hash probe. A name encoded otherwise is compared with one name
of each group, which is linear in the number of distinct CRL issuers held,
never in the number of lists. Adding a list of an issuer name not yet seen
costs the same comparisons once, at insertion. The lookup runs under the
store's mutex.

*Expiry.* Whether evidence is fresh is a check's to say, by its policy. The
store drops for its age only what no check could read: past its nextUpdate plus
the longest clock skew, or without one past its thisUpdate plus the longest age
limit, among the policies it has been told of. Each check tells it its own, under
the store's lock, before it looks anything up, so there is nothing for a caller
to remember; `gcert_revstore_serve` does the same when a policy is configured.
Before the first, the store drops nothing for its age, because what it dropped
could be what that check needs. (It used to go by the default policy. A
certificateHold an hour past its list's nextUpdate then revoked from a list in
hand and not from the same list in the store, under a policy with two days of
skew.) A lookup passes over an expired entry and
`gcert_revstore_expire` drops it, unless it states a permanent revocation: a
list with such an entry, or a response key that says revoked with a permanent
reason. Those stay until a newer list displaces them, or until a later list of
the same scope, or a later response about the same certificate, verified by
the same key, repeats every permanent revocation on them, so that they can
never matter again. It never remembers that an answer was unavailable, so there is
no negative caching: a failed fetch is the caller's to retry.

**Bounds.** The bounds are `GCERT_Limits::max_store_bytes` (256 MiB, the
DER plus each list's index) and `max_store_entries` (65,536). Room is made in
this order, each kind least recently used first (a lookup counts as a use):
expired entries with nothing left to say; fetched ones that nothing has
verified, first those expired and kept for a permanent revocation, then those in
force; loaded ones that have expired, state a permanent revocation and never
verified; fetched ones in force that have verified and state no permanent
revocation. Eviction runs only when it can make enough room, so a refused
add evicts nothing.

*What is never evicted* is a loaded entry in force, and a permanent revocation
that has verified, expired or not and however large its list. Forgetting one turns
a revoked certificate into an unchecked one, which soft fail accepts. Nor does
an entry that has not verified ever push out one that has, so a flood of forged
lists costs only other unverified lists. The price is that a store can fill up:
partitions that change their scope with every issue never displace one another.
Then adding is `GCERT_ERR_LIMIT`, checks still judge what they are handed and
only do not store it, and `lost` in the store's statistics counts what there
was no room for, holds and good answers too; the check that could not store an
answer says so in `not_stored`. A full store that says so was preferred to one
that forgets in silence.

*A list's successor needs no room of its own.* An entry verified on its way in
counts what it takes the place of as room, and the two change places under one
hold of the mutex. (They used to be two steps: a store full with one list
refused the next one, and went on answering from the old.) A successor too large
even so is refused, and then the older evidence is marked. It keeps what it
revokes and loses its good: the store has seen later evidence verify, so
silence on the older is not the issuer's current word. That holds only of one
signer. Another CA under a trusted root can sign a list under this CA's name, or
an answer that also speaks of this CA's certificates, and it verifies. So the
later evidence counts when its key also verified the older; while nothing has
verified the older, up to four such keys are remembered with it and the question
is decided when something does. A fifth marks it at once: refusing under hard
fail is preferred to letting whoever fills the slots hide a revocation. Running out of memory is
the same as running out of room: the mark is made from the caller's bytes and
allocates nothing. The certificate is
unchecked, which hard fail refuses and either mode fetches for again. The mark is on
the entry alone; there is no memory of lists the store never held, so an old
list or delta handed to a check from elsewhere is judged by its own dates. Evicting a
verified list while an older, loaded one of its place stays marks that one
for the same reason.

*What was fetched is verified first.* `gcert_revstore_add_crl` and
`gcert_revstore_add_ocsp` authenticate nothing, and are for what the caller
configured. Lists and responses are fetched over plain HTTP, so a fetched one is
whatever the network says it is. `gcert_revstore_add_fetched` runs the path check
over the certificates it was fetched for, as `gcert_revocation_check_path` does,
and keeps only what that check could use.

*Cost.* A lookup marks each entry it returns, and a path check finds its own
record of one by a hash, so both are linear in what is returned. The store's
mutex is held for the lookup only, never for a verification. A check puts the
lists in order once, by scope, and looks for a later list or a delta only
within a list's own scope.

**Threads.** One mutex from cutil guards everything that changes: the
lists and tables, each entry's reference count, its place in the recency
order, and its remembered verifications. What never changes once an entry
is made (its bytes, parsed views, index and keys) is written before the
entry is published under the mutex. A reader holding a reference then reads
it without the lock. A lookup takes a reference to each entry it returns,
and the path check holds those references until it returns. An entry that
another thread supersedes, expires or evicts in the meantime leaves the store
at once. It is freed when the last reference is dropped. `make test-tsan`
runs threads adding, expiring, evicting and checking against one store,
and threads signing with one RSA key, under ThreadSanitizer.

**Asking without the issuer.** A caller that resumes a TLS session holds
no issuer certificate, only what it kept when the session was made: a
`GCERT_RevocationId` per non-anchor certificate, from
`gcert_revocation_id`. It is 105 bytes of octet strings: SHA-256 of the
issuer name's canonical form, SHA-256 and SHA-1 of the issuer's
subjectPublicKey (as an OCSP CertID's issuerKeyHash), and the serial's
magnitude, at most RFC 5280's 20 octets (a longer serial gets no id, and
such a certificate cannot be asked about this way).
`gcert_revstore_may_be_revoked` answers one question with it: might the
store's evidence revoke this certificate? **A hit means do a full check; no
hit is not a verdict.** The answer must never miss, so nothing is
authenticated and every stored entry not expired counts, as does a
permanent revocation on an expired one, verified by a
check or not: a list or response loaded after the id was made is seen at
once. A CRL hits when it lists the serial with any reason but
removeFromCRL (a certificateHold included; removeFromCRL neither hits nor
lifts another list's entry) and either its issuer name has the id's digest
or the entry is under an indirect list's certificateIssuer, which is not
compared. An OCSP response hits when a SingleResponse for the serial is
revoked and its issuerKeyHash is the id's under SHA-1 or SHA-256; under
another hash the serial alone decides. Neither the list's
authorityKeyIdentifier nor the CertID's issuerNameHash is compared: a
keyIdentifier need not be a hash of the key, and the name hash is of the
name's encoding, which the id does not keep. Each of these choices can
only add a false hit, which costs the caller a full handshake. The work is
one binary search per certificateIssuer group of each stored CRL and the
SingleResponses in one hash bucket, under the store's lock: bounded by the
store's size, never by one list's.

The canonical name digest is built so that two names RFC 5280 7.1
compares equal always share it. A DirectoryString value is its prepared
code points (an ASCII value as the streaming comparison reads it, with no
length cap; any other through the full preparation); any other value, or
one whose preparation fails, is its tag and bytes, since it equals only an
identical encoding; a multi-valued RDN is its attributes' digests sorted;
an RDN of more attributes than are compared is its bytes; a name is its
RDNs in order. Names that are not equal may share a digest where the
comparison cannot decide, which again is only a false hit. A test holds
the digest to the comparison over names that differ in case, spacing,
string type, normalization, attribute order and length.


#### What the tests do not reach

Under `make coverage` (GCC 16.2.0, the whole unit-test run, 2026-12-09), the
revocation code is 99.2% of `src/revocation/path.c`'s 855 lines, 98.6% of
`store.c`'s 735, 97.8% of `revocation.c`'s 978 and of `src/x509/crl.c`'s 628,
99.8% of `ocsp.c`'s 422 and 92.6% of `ocsp_request.c`'s 162; the library as a
whole is 92.7% of 9,790 lines. Each of the 66 lines in those six files that
no test executes is a defensive arm no input can reach, and each was read for
why:

- a hash of in-memory bytes that fails only for a NULL input or a length
  past 2^61 bytes (the CertID and name hashes, the store's digests, the
  revocation id, the request's CertID): 14 lines;
- a second read of bytes the parser or a first walk has already accepted (a
  distribution point, an RDN, a pool certificate, a CRL's extensions, entries
  and serials, a response's entries), or a DER form the reader refuses before
  the check is reached: 13 lines;
- an argument or a state every internal caller guarantees first (a source to
  copy, a staple that is always OCSP, a signer that is not an anchor, a
  positive clock skew, a CRL index that was built, a cursor the walk
  advances), and one release in an error path no allocation reaches: 15 lines;
- a `switch` default or a bound over a value set from a closed list (a hash
  id, a reason, a rank, the target count): 7 lines;
- a size that overflows only past what an address space holds (a table
  doubling past 2^63 entries; a CRL index, whose entries are counted in 32
  bits, past `SIZE_MAX` bytes, which on a 32-bit host needs a list larger
  than the address space), and a time sum that cannot pass `INT64_MAX` for a
  year at most 9999: 8 lines;
- the request writer's arms for a request longer than the 238 bytes the
  largest one is, and the operating system's random source failing: 9 lines.

Every allocation failure in the revocation code is reached by a failing
allocator; the nested check of a delegated responder's own CRLs allocates
from the path check's allocator.

#### A past instant, and the evidence that travels with a document

A long-term signature carries its own revocation evidence: the CMS `crls`
field (CRLs, and OCSP responses as RFC 5940 holds them), Adobe's
revocationInfoArchival attribute, and the DSS of a PDF file (ETSI EN 319
142-1). A verifier asks of it whether each certificate of the path stood at an
instant, usually the time of a verified time-stamp.
`GCERT_RevocationCheck::at` and `evidence` ask that of the path check, rather
than of a second entry point: the judging of a list or a response is the same,
and so are the pool, local responders, weak-signature rule and budget. A
past check reads no staple and no store, and writes to none: the store holds
what was true when it was loaded, and says so of the present.

The specifications read: RFC 5280 3.3 and 6.3, RFC 6960 4.2.2.2 and 4.4.4,
ETSI EN 319 102-1 V1.4.1 5.2.5, 5.2.6 and 5.6.2, and EN 319 142-1 V1.2.1 and
142-2 V1.2.1.

Four rules hold for any set of evidence, in any order, and the tests hold
them over subsets and orders of fixtures.

1. **Adding evidence that states a revocation in effect at or before the
   instant never yields good**, however old that evidence is. A list or a
   response is asked two things, separately. *What does it state revoked?*
   Each list and response is read by itself as of its own thisUpdate: stale,
   superseded or a delta without its complete list makes no difference. Its
   scope, signature, signer and the signer's own status are what they are for
   any list. A response whose entries for the certificate contradict each
   other calls it nothing, and still states a revocation in effect by the
   instant. The one exception is a delta under a negative `use_deltas`: the
   caller has said not to read it, so what only a delta states is not seen.
   *What does it call good?* That needs a list or response in force
   at the instant or issued after it, and everything below. The one revocation
   that ends is a certificateHold, when something issued after it, and no
   later than the instant, calls the certificate good. A hold is said as of
   the latest of the list that states it and the deltas of that list that do
   not lift it (a delta lists only what changed since its base), whichever of
   the two expires first. A release known only
   from after the instant does not say the hold had ended by then, so the hold
   stands. A hold dated 1970-01-01 is how a responder answers for a serial
   number never issued (RFC 6960 2.2), and no release is read for it.
2. **A revocation dated after the instant leads to good only through the
   checks a good answer passes**, because that is how it is read: it is EN
   319 102-1's shell model (5.5.4 step 4a, 5.6.2.2), where a signature proven
   to precede a revocation stands, whatever the reason. The chain model,
   which looks at the reason, is not offered. There is one path through the
   code for both, so a signer that is unchecked, has the certificate's own key
   or a refused one, a partition that leaves reasons uncovered, an ended
   signer without proof, or weak evidence gives no good either way.
3. **Everything a good answer relies on meets the same rules of time**: the
   complete list, its delta, the lists about the signer, the CA that issued
   the certificate, and every certificate on a CRL signer's or responder's
   path below the anchor. Whoever holds an expired key can date what they sign
   as they please, so EN 319 102-1 wants a proof that the data existed before
   the end. `GCERT_RevocationEvidence::proven_at` is that proof, which only
   the caller has (a document time-stamp over the DSS). Without it those
   certificates must be in force by the caller's clock; the anchor and a local
   responder are the caller's trust. Revocations are believed without it.
4. **The CRL and OCSP forms of one statement count the same.** The
   invalidityDate of a revoked entry is read from both (a CRL entry extension,
   which RFC 6960 4.4.5 lets a response carry as a singleExtension), and the
   earlier of it and the revocation date is when the certificate stopped
   standing, since a CA that records one is saying the key was gone by then.
   EN 319 102-1's step does not look at it. An invalidityDate that cannot be
   read is passed over in both: the revocation date stands, and where that is
   after the instant the item gives no good, since the date passed over may
   have been before it.

And the choices the specifications leave:

- **Evidence issued after the instant counts.** It has to: an entry appears on
  a list after the revocation. EN 319 102-1 5.2.6.4 takes the latest
  revocation data there is. To require that good evidence postdates the
  instant is the constraint 5.2.5 leaves to a policy (`evidence_after_at`, a
  freshness of zero); the default accepts evidence in force at the instant.
- **After notAfter a list need not name the certificate.** RFC 5280 3.3 keeps
  an entry only until it has appeared on one regularly scheduled list beyond
  the validity, and a responder may forget likewise. Good from evidence issued
  after notAfter therefore needs expiredCertsOnCRL (X.509, id-ce 60) or the
  OCSP archive cutoff (RFC 6960 4.4.4) reaching back to it, of each list
  relied on that is that late. EN 319 102-1 5.6.2.2 NOTE 3 states the same
  requirement.
- **Weak evidence** may revoke and nothing else, as in a check of the present,
  and it changes nothing that stronger evidence says of a revocation, its date
  included: where a strong answer dates one after the instant, a weak one
  dating it before is passed over. This is the one exception to the first rule.
- **A budget that runs out never gives good.** What a list or response states
  revoked is read first.

What the check cannot decide it names twice: `targets` say what to fetch (the
OCSP request without a nonce, which a stored response could not answer, and
the URLs), and `unused` says why each item did not serve each certificate
left undecided. A library building PAdES B-LT fetches the targets, adds the
answers to the evidence and asks again until nothing is unchecked. For B-LTA
it passes the time of the document time-stamp as `proven_at`.

A response and the list about its responder's certificate must be in force at
one instant to be read together: a list issued after the response expired
does not vouch for it.

Evidence is offered to every certificate, so the cost is bounded as before:
at most 256 items, `max_revocation_checks` signature verifications, and a
bounded number of instants (`GCERT_REVOCATION_INSTANTS_MAX`) at which the
items are read again.

### CRLs

A certificate revocation list is the one form of revocation a publicly
trusted TLS certificate's CA must publish: since 2023 the CA/Browser
Forum's Baseline Requirements make CRLs mandatory and OCSP optional, and at
least one large public CA now serves only CRLs, partitioned into shards.
So a list is not one small file signed by the issuer. A real one is
megabytes; a shard covers part of a CA's certificates and says so in its
issuingDistributionPoint; a list may be partitioned by reason, signed by a
key of the CA's other than the one that signed the certificate, issued by
another CA for this one (an indirect list), or a delta on top of a complete
list. Reading any of those as a complete list of the issuer's own is
fail-open: a serial that is not on a shard reads as good.

`gcert_crl_check(cert, issuer, candidates, count, options, now, out)` is
RFC 5280 6.3.3 over the lists the caller has, because which lists count
is decided by the rules themselves (scope, reasons, deltas) and a caller
could not pre-select without implementing them. For each of the
certificate's distribution points (the issuer is the implicit one when it
has none), every complete list is taken through the steps in order:

1. **Issuer** (b)(1). The list's issuer is the certificate's issuer, by
   name; or, when the distribution point names a cRLIssuer, that name, and
   then the list must say indirectCRL. A delta is read at step 8, beside its
   complete list, and goes through steps 2 to 7 on its own for a permanent
   revocation alone (see "A delta alone" above).
2. **Scope** (b)(2), (c). An issuingDistributionPoint's name must match one
   of the distribution point's (a directoryName by RFC 5280 7.1, any other
   form by its bytes, a relative name made full on the list issuer's name on
   one side and on the CRL issuer's on the other); a list of user
   certificates is not in scope for a CA certificate or the other way round;
   a list of attribute certificates never is. An issuingDistributionPoint
   counts whether or not it is marked critical. The reasons the list can
   answer for are the point's, cut to the list's onlySomeReasons; none is
   out of scope.
3. **Usable as a list.** No critical CRL extension the library does not
   understand; no deltaCRLIndicator without a cRLNumber.
4. **Signer** (e), (f), (g). The certificate's issuer, when its name and key
   identifier fit and it may sign lists; otherwise a certificate from the
   caller's pool, with the list issuer's name, a key that verifies the
   list and the right to sign lists (below), whose path to the
   *same* anchor `gcert_chain_build` validates. A path build that passes
   `max_chain_attempts` refuses that one pool certificate, as
   `gcert_chain_build` refuses an issuer, and the check goes on; a pool
   larger than `max_chain_pool` is refused before anything is read. When
   no signer is found and the issuer was a candidate, the issuer's own
   failure (it may not sign, or its key does not verify) is the reason,
   since it says more than that no stand-in was found.

   **What vouches comes from above.** RFC 5280 6.3.3 (f) asks only that the
   signer's path and the certificate's end at one anchor. But the holder of a
   CA's key can certify any key under any name, that of the CA above it and that
   of its CRL issuer included, and a peer hands over its own path. So for the
   certificate at one place on the path, only the anchor, the path's
   certificates nearer the anchor, and the caller's pool may sign a list that
   calls it good, or be a step of the signer's path, whatever its distribution
   point names. The same goes for the list that calls such a signer good (step 7).
   It is one rule about places, because rules about the shape of a forgery miss
   the next shape. The pool lists the caller's certificates and then the
   path's from the anchor down, so that those that may vouch are its beginning,
   and the search for a signer's path sees nothing else: a peer cannot hide a
   genuine path behind one that it made.

   A list whose signer has only another path is still read when it names the
   certificate, and **may revoke and do nothing else**: it covers no reason,
   displaces no list, and is not remembered as accepted. What it lists is reported
   only where nothing else revokes, so that it changes neither the reason nor the
   date another list gives, and a stale list that states more is still read. To
   drop it would lose a revocation for the sake of a doubt about a good answer. One
   level down that turns round: to believe such a list that a CRL issuer is
   revoked would drop what that issuer's lists revoke, and the holder of a key they
   revoke would have a way to be rid of them. So it leaves the CRL issuer able to
   revoke, and unable to call anything good.

   `gcert_crl_check` on its own knows no places. There the pool is the
   caller's word, except that a path through the certificate under check, or
   another with its key, is none. The same holds in a path check when the caller's pool
   has such a certificate: another path is looked for before the signer is given
   up, so a cross-certificate in the pool does not leave a good CA unchecked.

   The certificate under check never signs a list about itself reached through a
   point without a cRLIssuer: such a list speaks for the certificate's issuer,
   and a key of that name certified as the certificate (PKITS 4.4.19's
   shape, a CRL-signing key named like its CA) would vouch for its own
   status. Through a point that names a cRLIssuer, the issuer said where
   the status is kept, and an indirect CRL issuer may list itself on its
   own list (PKITS 4.14.30). That list can call a CRL issuer good when step 7
   asks about it. (When it names its own signer it is not used, by step 7: the
   certificate is then unchecked.) It never calls the certificate under check
   good: a peer whose certificate has cRLSign and such a point would otherwise
   answer for itself, with its key stolen and its certificate revoked. It makes
   no difference which certificate the key is read from, with one exception:
   through a point without a cRLIssuer, a CA's key in another certificate of the
   issuer's name counts, because a CA that changes keys has two certificates for
   the new key and its own list says how they stand. In a path check that other
   certificate has to be nearer the anchor, or the caller's. RFC 5280 has no such
   rules; a certificate they leave without an answer needs other evidence, and
   is `GCERT_REVOCATION_SIGNER` without it.

   **Who may sign lists.** 6.3.3 (f) asks for a valid path and for cRLSign when
   the certificate has a keyUsage, and 4.2.1.9 has basicConstraints without cA
   forbid the verifying of certificate signatures, not of lists. So with
   cRLSign a certificate signs lists whatever its basicConstraints says: a
   dedicated CRL signer is usually issued with cA false. Without a keyUsage the
   RFC asks for nothing, and any end entity's certificate of the right name could
   sign lists; here a certificate that says it is no CA then may not. That is
   stricter than the RFC, on purpose. An OCSP signer and a certificate that signs
   certificates are judged by their own rules.
   Only the current list counts: a complete list is passed over when
   another complete candidate of the same issuer,
   issuingDistributionPoint and authorityKeyIdentifier has a greater
   cRLNumber (or, when neither has one, a later thisUpdate), is verified by the
   same key, and could decide itself
   (steps 3, 5 and 6: usable, fresh or kept by a delta, entries usable).
   This is asked before the list's own signature is verified, so a list
   passed over costs nothing.
   RFC 5280 checks against the current CRL, and without this a
   certificateHold that a newer list lifted would still revoke from the
   older one whenever both were offered, which with a store is every
   check until the older one is superseded. A newer list under another
   key displaces nothing (a forged number must not hide a genuine
   entry), and nor does a stale or unusable one: it could not decide, so
   displacing the older list would leave a revocation on it unread and
   the certificate merely unchecked, which a soft-fail policy accepts.
   Deltas keep step 8's rules.
5. **Fresh** (a), as for OCSP: thisUpdate within the skew, nextUpdate
   not passed, or the age limit without one. A stale complete list is kept
   (a)(1)(i) when deltas are in use, the certificate or the list carries
   freshestCRL, and a delta qualifies for it by step 8 and is fresh; the
   delta's times then bind, and the stale list's do not. Any other stale
   list is read on for a permanent revocation alone (see "A permanent
   revocation does not expire" above).
6. **Entries usable**, believed only after the signature has verified (what
   an unverified list says decides only whether verifying it is worth it): no critical
   extension on an entry the library does not understand, no
   certificateIssuer on a list that is not indirect, no two entries for the
   certificate, every entry well formed.
7. **The signer's own revocation.** When the signer is not the
   certificate's issuer and not the anchor, its certificate is checked
   against the same candidates by the same steps, one level down and no
   further. Revoked there, the list is not used (`GCERT_REVOCATION_SIGNER`);
   no answer for it is `GCERT_REVOCATION_SIGNER_UNCHECKED`, with
   `out->responder` at the signer's certificate, which is where to look
   for its own distribution point.
8. **Delta** (h). Among the candidates, a delta with the same issuer, the
   same issuingDistributionPoint and authorityKeyIdentifier, a
   BaseCRLNumber no greater than the complete list's cRLNumber and a
   cRLNumber greater than it, fresh, signed by the same signer and usable
   (steps 3 and 6); the greatest number, and of several with one number the
   least signed bytes. The policy's `use_deltas` can turn deltas off. A
   delta the caller offers is read without freshestCRL pointing at it:
   freshestCRL is what tells a caller to fetch one, and this one has.
   OpenSSL reads a delta only with freshestCRL, which the oracle declares.
9. **Status** (i), (j). An entry on the delta decides: removeFromCRL means
   not revoked, any other reason revoked. Otherwise an entry on the
   complete list revokes, certificateHold included. Not revoked, the
   list's reasons are covered (k).

Revoked on any list that counts is revoked: of several revoking entries, one in
force before a stale one, then a permanent one before one that may be lifted,
then one on or beside a complete list in force before one on a delta alone, then the
earliest revocation date, then the lesser reason code, then the earlier
invalidity date. Good needs every reason covered (all-reasons is bits 1 to 8 of
ReasonFlags). Otherwise the reason is the highest-ranked of the lists'
failures, with partial coverage counted as `GCERT_REVOCATION_REASONS`; the
ranking, from the top, is SIGNER_UNCHECKED, SIGNER, BAD_SIGNATURE,
CANNOT_SIGN, STALE, NOT_YET_VALID, MALFORMED, REASONS, SCOPE, WRONG_ISSUER.
Between two failures of one rank the one whose times were read wins, then
the earlier expiry, thisUpdate and nextUpdate, then the lesser certificate
in question. Every list in force and in scope is read, not only until the
reasons are covered; stale ones are read after them, latest first, and only
until one revokes. The candidates are put in an order of their own, by scope,
number, date and bytes, so the answer does not depend on the order they came
in. The result carries the reason code, the
revocation and invalidity dates, and the binding list's thisUpdate and
nextUpdate; it expires at the earliest of the lists it relied on and of
the signer's own answer.

Out of memory ends the check, but a revocation already found is still
reported beside the error. Each candidate's freshness, signature
verification, lookup and signer search is done once per check and kept,
so a list that several distribution points, or the signer's own check,
come back to costs nothing more.

A delegated OCSP responder's own status is one `gcert_crl_check` over all
the CRLs the caller gave for it, so a delta or a partition by reason counts
for a responder as for any certificate.

An entry is about the list's own issuer until a certificateIssuer names
another; entries are matched to the certificate by issuer name and serial
magnitude. A serial written negative is well formed in a list and matches
nothing, since a certificate with one does not parse. Nothing here fetches:
the distribution points and freshestCRL are reported, as written, for a
caller that does.

### How names are compared

Every comparison of two distinguished names here is one function,
`gcert_x509_name_equal`, internally `gcert_dn_equal`: a certificate's issuer
against its issuer's subject in path validation, the trust store's issuer
search and path building; the subject against the issuer to decide that a
certificate is self-issued; a CRL's issuer against the certificate's issuer
and the issuer's subject; a directoryName name constraint against a subject
or a subjectAltName directoryName; and the OCSP CertID, whose issuer-name hash
is tried over both the certificate's issuer field and the issuer's subject
when their bytes differ (RFC 6960 section 4.1.1 hashes "the issuer's
distinguished name", which RFC 5280 says the two fields both are).

Where a message gives one name to be matched against many (a CMS signer's
issuer, a time-stamp token's `tsa`), it is read once, into a digest of the same
canonical form (`gcert_dn_digest`), and each candidate is compared by its own:
reading a long name again for each certificate would cost their product.

It follows RFC 5280 section 7.1. Two names are equal when they have as many
RDNs and the RDNs are equal in order. Two RDNs are equal when they have as
many attributes and the attributes can be paired one to one, each with an
equal one of the other (a perfect matching, found by augmenting paths over a
table of every pair). Two attributes are equal when their types are the same
OID and their values are equal. A value in UTF8String, PrintableString,
TeletexString (ASCII only), IA5String, UniversalString or BMPString is
compared after RFC 4518's preparation:

1. **Transcode** to code points. A value that is not valid in its type (a
   PrintableString with a character outside its set, a TeletexString with a
   byte above 0x7F, a surrogate, an odd BMPString length) is not compared.
2. **Map**: the characters RFC 4518 section 2.2 maps to nothing are removed,
   and those it maps to SPACE become SPACE.
3. **Fold and normalize**: section 2.2 case folds by RFC 3454's table B.2,
   which is case folding made stable under NFKC, and section 2.3 normalizes
   to NFKC. Here that is NFKC, full case folding (not the Turkic variant),
   and NFKC again, using `unicode`'s tables (Unicode 17.0.0).
4. **Prohibit**: unassigned code points, private use, noncharacters, U+FFFD,
   and the RFC's tables C.8 and C.9. A prohibited value is not compared.
5. **Insignificant space**: leading and trailing spaces are dropped and runs
   of spaces become one, so a value of spaces equals an empty value; a space
   before a combining mark is kept, as section 2.6.1 says.

A value of any other type is equal only to the same type with the same
bytes.

Three things keep the work bounded and the answer deterministic:

- **Byte-equal fast paths.** Byte-identical names, RDNs and attributes are
  equal once the names' shape is checked, which is every name in a PKI that
  follows RFC 5280 section 4.1.2.6. Two values that are both ASCII are
  compared by a streaming pass that applies the same mapping, folding and
  space rules and needs no buffer; a test compares it with the full pipeline
  over thousands of random pairs.
- **Bounds.** A value is prepared into fixed buffers of
  `GCERT_X509_NAME_VALUE_MAX` (256) code points, and an RDN may hold
  `GCERT_X509_NAME_RDN_ATTRS_MAX` (16) attributes. Exceeding either is
  `GCERT_ERR_LIMIT`. Comparing two names is linear in their length plus at
  most 256 attribute comparisons per RDN, and nothing allocates. The worst
  RDN, 16 attributes of 256 non-ASCII code points on each side with no pair
  equal, takes 3.3 ms at `-O2` on an x86-64 host; a name at the size limit
  holds about five of them. Path building therefore makes each comparison
  once per build: the search can reach one certificate by hundreds of
  paths, and asking again on every visit let a pool of a few such names
  cost seconds. It remembers whether each pool certificate's subject is
  each reached certificate's issuer, and which anchors each reached
  certificate's issuer names, so the name work is bounded by the pool's
  size squared and not by `max_chain_attempts`; a test builds that pool
  and holds the cost under a bound measured against one comparison.
- **Undecided is never equal.** A malformed name is `GCERT_ERR_CORRUPT`; a
  value that cannot be prepared is `GCERT_ERR_UNSUPPORTED`; a bound is
  `GCERT_ERR_LIMIT`. A definite difference anywhere outweighs all three: an
  RDN with an attribute that certainly pairs with nothing makes the names
  unequal. When several undecided results meet, the most serious (corrupt,
  then unsupported, then a limit) is reported, so the answer is the same
  whichever name is asked first. Path building, the trust store and the
  revocation checks treat an undecided comparison as "not the same name";
  a name constraint that cannot be decided refuses the certificate.

The comparison is an equivalence over the names it decides, which is what
the attribute matching and every caller rely on; the fuzz target for it
checks reflexivity, symmetry and transitivity.

TLS's `certificate_authorities` (RFC 8446 4.2.4, RFC 5246 7.4.4) exists so a
peer can pick a chain the other side will accept. A peer built on this
library should match it with `gcert_x509_name_equal`, since that is how this
library will compare the issuer when it validates; byte equality would miss
a CA whose name was re-encoded and that this library would accept.

### Name constraints

`src/x509/constraints.c`. The whole extension is read and every base checked
before any name is compared with it, so what it refuses does not depend on
the certificate below; a malformed base, or an extension with no subtrees
(which RFC 5280 forbids), is `GCERT_ERR_CORRUPT`. A form is
constrained only when the extension has a subtree of that form (a constraint
applies to a name form that is present), and then a name must be within at
least one permitted subtree of its form, when there are any, and within none
of the excluded ones. Host names, wherever they appear, compare as ASCII
without regard to case (they hold A-labels), and one trailing dot is dropped
from a name and a base first, since it names the same host. A host whose
last label is a number, decimal or "0x" and hex, is an address that URL
parsers would read as one, and never a domain name.

- **directoryName**: the subject (when it has an RDN) and each subjectAltName
  directoryName; a subtree holds a name whose first RDNs equal its RDNs, by
  the comparison above, and an empty subtree holds every name.
- **dNSName**: each subjectAltName dNSName; a base holds itself and every
  name below it at a label boundary, and the empty base (the root) holds
  every name, as "zero or more labels" says.
- **rfc822Name** (section 4.2.1.10, and 7.5 for case): each subjectAltName
  rfc822Name and each emailAddress attribute of the subject. A base is a
  mailbox (local-part byte for byte, host in any case), a host (every
  mailbox at that host, and only there) or ".domain" (every mailbox at a host
  below it). A name is split at its last "@" (a quoted local-part may hold
  one; a domain never does), and a quoted local-part is compared as the
  characters it quotes, since `"root"@example.com` is the mailbox
  `root@example.com`.
- **SmtpUTF8Mailbox** (RFC 9598 section 6): constrained by rfc822Name
  subtrees, which compare its domain.
- **uniformResourceIdentifier**: each subjectAltName URI, by the host of its
  authority (`scheme://[userinfo@]host[:port]`); a base is a host (that host
  only) or ".domain" (the hosts below it), and a fully qualified domain name.
  The userinfo may hold only what RFC 3986 allows there: a URL parser reads a
  backslash as ending the authority, so `http://evil.com\@good.com/` would
  otherwise have one host here and another in a browser.
- **iPAddress**: each subjectAltName iPAddress; a base is an address and a
  contiguous mask (8 octets, or 32 for IPv6; CIDR, as section 4.2.1.10 says)
  and holds the addresses equal to it under the mask.

Where RFC 5280 is silent or leaves a choice, each was settled by the RFC's
text first, OpenSSL's behavior and the CA/Browser Forum's practice next, and
otherwise by the reading that fails closed, the wide one for an exclusion:

- **A leading-dot dNSName base** is not a DNS name, so the RFC gives it no
  meaning, but CAs write one. A permitted ".example.com" holds only the names
  below example.com, as OpenSSL reads it and as the rfc822Name and URI forms
  define it; an excluded ".evil.com" excludes evil.com as well, where OpenSSL
  excludes only the names below it.
- **A wildcard dNSName** "*.D" is a pattern the hostname check expands, and
  the RFC does not mention it. It is permitted only when D is within a
  permitted subtree (every name it stands for is), and it is excluded when
  an excluded base is D or above it, or exactly one label left of D (a name
  it stands for). OpenSSL accepts the last case.
- **A leaf's subject commonName** is not a name form RFC 5280 constrains.
  But when a leaf has no dNSName in subjectAltName, `gcert_x509_hostname`
  matches a host against its commonName, so a CN-only certificate would
  otherwise escape a dNSName constraint and still pass the hostname check.
  For such a leaf each commonName that is a host name, by the very test the
  hostname check holds a reference name to (one predicate, so the two cannot
  drift) and less one trailing dot, is constrained as a dNSName: a dotted one by both lists, as OpenSSL does; a single label, which
  is as likely a user name, by the excluded list only, so a CA permitted a
  domain can still issue client certificates named "jsmith". An
  intermediate's commonName is never read as a host name, and is not
  constrained.
- **The subject's emailAddress** (an IA5String, as PKCS #9 has it, or a
  UTF8String) is constrained whenever there are rfc822Name subtrees. Section 4.2.1.10 requires it when the certificate has no
  subjectAltName; it is a name the certificate asserts either way, and
  OpenSSL checks it always.
- **A mailbox at an address literal or a numeric host** cannot be within a
  domain subtree and cannot be named by an exclusion, so it is refused under
  any rfc822Name constraint, as section 4.2.1.10 refuses a URI whose host is
  an IP address. OpenSSL accepts one under an exclusion.
- **A URI whose host is an IP literal or a numeric host**, or that has no
  authority, is refused under any URI constraint: section 4.2.1.10 says so.
  OpenSSL accepts an IP host under an exclusion.
- **SmtpUTF8Mailbox under a mailbox base**: RFC 9598 compares domains only.
  A permitted mailbox never holds one (its local-part is non-ASCII and the
  base's is ASCII, and OpenSSL agrees); an excluded mailbox excludes its
  domain, which OpenSSL does not do. RFC 9598 requires A-labels in the
  domain; a non-ASCII domain is `GCERT_ERR_UNSUPPORTED`, because comparing it
  would need IDNA2008's conversion, which this library does not have, and an
  ASCII local-part (which belongs in rfc822Name) or ill-formed UTF-8 is
  `GCERT_ERR_CORRUPT`.
- **An IPv4-mapped IPv6 address** is that IPv4 address, so to an exclusion
  the two are one: a mapped address is tested against an excluded IPv4 base,
  and an IPv4 address against an excluded IPv6 base. Neither is permitted by
  a base of the other family.
- **A mailbox base at an address literal** is accepted and holds no name,
  since a name at a literal is refused under any rfc822Name subtree; a
  certificate with no mailbox is not refused for it.
- **otherName, x400Address, ediPartyName and registeredID** are not compared.
  Section 4.2.1.10 says that when a critical constraint applies to a form and
  a name of that form appears, the application must process it or reject
  the certificate; so the certificate is refused only when its
  subjectAltName carries a name of a form so constrained (an SmtpUTF8Mailbox
  under an otherName base included). Until this was settled, any such base
  refused every certificate. Their bases are still checked for shape.
- **Several undecided results** (a name that cannot be prepared beside one
  past a bound, say) are ranked as the name comparison ranks them, corrupt,
  unsupported, then a limit, so the order of the subtrees never changes the
  answer; the fuzz target checks that, and that removing subtrees never
  refuses more.

The OpenSSL differential (`make check-oracle`) declares each of the
differences named above; every other name-constraint case agrees.

### Certificate policies

The four extensions are parsed with RFC 5280's profile (4.2.1.4, 4.2.1.5,
4.2.1.11, 4.2.1.14): certificatePolicies is a non-empty sequence of
PolicyInformation; policyMappings a non-empty sequence of OID pairs, and a
mapping from or to anyPolicy refuses the certificate; policyConstraints has
`requireExplicitPolicy` and `inhibitPolicyMapping` in that order and at least
one of them; a SkipCerts is a minimal non-negative INTEGER, and one above
2^32 - 1 is held there, which is more certificates than any path can have.
None of the four has to be critical, because CAs mark them both ways.
Qualifiers are checked for shape and not interpreted: a CPS pointer is an
IA5String, a user notice is a UserNotice whose texts are one of the four
DisplayText types, and any other qualifier is one well-formed value. A
DisplayText longer than the profile's 200 characters is accepted, because
4.2.1.4 asks a relying party to cope with one. A policy named twice in one
certificate refuses the path with `GCERT_ERR_CORRUPT`; that is found by the
sort the tree already does, so parsing stays linear.

The path check then runs section 6.1's valid_policy_tree over the
intermediates and the leaf, with the caller's user-initial-policy-set and
three initial flags (6.1.1 (c), (e), (f), (g)). The anchor is not in the
tree: 6.1 treats it as input, and 6.2 makes the use of its extensions a
choice the caller would make by writing them into the inputs, so a policy
extension in the anchor is ignored. A self-issued intermediate does not count
down the three counters (6.1.4 (h)), and one that is not the leaf honors
anyPolicy whatever the inhibit count (6.1.3 (d)(2)). A path that ends with
explicit_policy at zero and no tree is `GCERT_ERR_MISMATCH`; so is anything
else the policies refuse. Link, signature, date and name checks come first,
and the purpose check after.

The answer is the user-constrained set, computed as PKITS describes it over
the tree after 6.1.5 (g): any-policy when an anyPolicy node survives at the
leaf's depth, otherwise the valid_policy of every node whose parent is an
anyPolicy node (the policies named in the issuer's domain, after mapping).
The authorities-constrained set is the same call with an any-policy initial
set and the same three flags. An initial set that is empty or names
anyPolicy is any-policy. The default inputs (a null pointer, or all zeros)
are any-policy and three false flags, which is what `gcert_x509_path` and
`gcert_chain_build` run. What their callers see change: a certificate's own
policyConstraints now apply (`GCERT_ERR_MISMATCH`); a path whose tree passes
the node bound is `GCERT_ERR_LIMIT`; a policy named twice in one certificate
is `GCERT_ERR_CORRUPT`; the tree's allocation can fail (`GCERT_ERR_OOM`);
`gcert_x509_parse` is stricter about the policy extensions (it refuses a
qualifier of the wrong shape, a mapping from or to anyPolicy, an empty
policyConstraints), and accepts a critical policyMappings,
policyConstraints or inhibitAnyPolicy it used to refuse as unknown; and
`gcert_chain_build` answers `GCERT_ERR_LIMIT` rather than
`GCERT_ERR_MISMATCH` when a bound (policy tree or name comparison) is why no
path was accepted.

The tree costs time and memory linear in the nodes it creates plus the
extensions' sizes. Every policy OID in the path is interned to a small
integer by one sort; a node's expected_policy_set is not stored, but derived
from its depth and valid policy through that level's sorted mapping pairs.
Every node created counts against `max_policy_nodes`, including ones a later
step prunes, so pruning cannot buy unbounded work, and the node array grows
by doubling only up to that bound. A path with no certificatePolicies at all
allocates nothing. The set returned holds at most
`GCERT_X509_POLICY_SET_MAX` (64) OIDs, and a larger one is `GCERT_ERR_LIMIT`
only when the caller asked for it: the default entry points cannot be refused
for a large valid set. The separate `_policy` entry points keep the existing
functions' signatures, so no caller had to change to keep compiling.

### TLS 1.2 signature schemes

TLS 1.2 and TLS 1.3 name signature algorithms with the same SignatureScheme
code points, and read the ECDSA ones differently. In TLS 1.3, 0x0403 is ECDSA
on P-256 with SHA-256, 0x0503 is P-384 with SHA-384 and 0x0603 is P-521 with
SHA-512. In TLS 1.2
(RFC 5246 section 7.4.1.4.1, as RFC 8446 section 4.2.3 and RFC 8422 section
5.1.3 update it), an ECDSA code point names the hash only, and the key may be
on any curve the peer offered: a P-384 key signs a ServerKeyExchange with
SHA-256 under 0x0403. The `_tls12` functions read it that way. The message is
hashed with the code point's hash (0x04 SHA-256, 0x05 SHA-384, 0x06 SHA-512)
and the digest is signed or verified on the key's own curve, cut to the group
order's length. The signature is the DER ECDSA-Sig-Value with the same
strictness as TLS 1.3, whose functions refuse an ECDSA code point for a key on
any curve but its own.

Both readings come from one table in `src/key/key.c` and share one signing
and one verifying path, so they cannot drift apart. Separate functions,
rather than a version argument, keep the 1.3 calls as they were and leave no
way to pick a reading by passing a variable.

The TLS 1.2 functions accept exactly these code points, and every other one
is `GCERT_ERR_UNSUPPORTED`:

| Code points | Scheme | Key |
| --- | --- | --- |
| 0x0401, 0x0501, 0x0601 | RSASSA-PKCS1-v1_5 with SHA-256, SHA-384, SHA-512 | RSA |
| 0x0403, 0x0503, 0x0603 | ECDSA with SHA-256, SHA-384, SHA-512 | P-256, P-384 or P-521 |
| 0x0804, 0x0805, 0x0806 | RSASSA-PSS (rsae) with SHA-256, SHA-384, SHA-512 | RSA |
| 0x0809, 0x080a, 0x080b | RSASSA-PSS (pss) with SHA-256, SHA-384, SHA-512 | id-RSASSA-PSS |
| 0x0807 | Ed25519 | Ed25519 |
| 0x0904, 0x0905, 0x0906 | ML-DSA-44, -65, -87 with the empty context (TLS 1.3 only) | The same set |

The refused code points fall in three groups:

- **MD5 and SHA-1** in every family (0x0101, 0x0102, 0x0103, 0x0201, 0x0202,
  0x0203), as RFC 9155 requires of TLS 1.2. This is about handshake
  signatures only: what a certificate chain may be signed with is
  `gcert_x509_path`'s decision and is not changed by it.
- **SHA-224** (0x0301, 0x0302, 0x0303) and **DSA** (0x0402, 0x0502, 0x0602),
  because no TLS profile this library serves allows them; RFC 8446 section
  4.2.3 does not define them.
- **Ed448**, because the scheme table has no row for it: an Ed448 certificate
  key verifies and signs certificates and CMS (see "Brainpool and Ed448"), and
  no handshake.

The TLS 1.2 functions also refuse the three ML-DSA code points:
draft-ietf-tls-mldsa defines them for TLS 1.3 alone.

Whether the key's curve is one the peer offered in `supported_groups`
(RFC 8422 section 5.1.3) is the caller's check, made when the handshake
chooses a key. These functions sign or verify on whichever curve the key is
on.

### Signature algorithms of certificates, CRLs and OCSP responses

One table (`src/x509/signed.c`) reads them: RSASSA-PKCS1-v1_5 with MD5,
SHA-1, SHA-224 to SHA-512 (RFC 4055) and SHA3-224 to SHA3-512 (RFC 9688), the
NULL parameters required; ECDSA with SHA-224 to SHA-512, SHA-3, SHAKE128 and
SHAKE256; id-RSASSA-PSS-SHAKE128 and -SHAKE256 (RFC 8692), without
parameters; id-RSASSA-PSS with its parameters (below); Ed25519, Ed448, ML-DSA and
SLH-DSA. The two PSS-SHAKE identifiers are
read as a signature's algorithm only, under an rsaEncryption key: a public or
private key that is itself under id-RSASSA-PSS-SHAKE128 or -SHAKE256 (RFC
8692 4.2) is not read, and a certificate or key file holding one is
`GCERT_ERR_UNSUPPORTED`. ECDSA with SHA-1 is not read in these structures. A
chain refuses MD5 and SHA-1 and no other. What this library itself signs,
issuing and TLS,
is the narrower set of the sections around this one, and an OCSP CertID is
SHA-1, SHA-256, SHA-384 or SHA-512.

### RSASSA-PSS with parameters

id-RSASSA-PSS (RFC 4055, RFC 8017 A.2.3) is read as the signature algorithm
of a certificate, a CRL and an OCSP response, as the algorithm of a subject
public key, and as the algorithm of a PKCS#8 private key, in a PKCS#12 file
too. One reader (`src/core/pss.c`) takes the parameters in all of them and in
CMS.

**The parameters.** A signature's identifier must carry them; a key's may
leave them out, which limits nothing. The four fields default to SHA-1, MGF1
over SHA-1, a salt of 20 octets and trailer field 1. A field written at its
default is accepted, as RFC 4055 3.1 asks of a reader. Fields out of order or
repeated, and anything after them, are `GCERT_ERR_CORRUPT`. The digests are
SHA-1, SHA-224 to SHA-512 and SHA3-224 to SHA3-512, a SHA-1 or SHA-2
identifier with NULL or no parameters and a SHA-3 one with none; the mask
function must be MGF1, the trailer field 1 and the salt at most 512 octets.
Anything else is `GCERT_ERR_UNSUPPORTED`. A SHAKE is not a parameter here: it
has identifiers of its own. The AlgorithmIdentifier inside a signed
certificate or CRL and the one outside it must be the same octets.

**A key under id-RSASSA-PSS** is its own kind, `GCERT_X509_RSA_PSS`
(`GCERT_PKCS8_RSA_PSS` in a key file). It signs and verifies RSASSA-PSS only:
a PKCS#1 v1.5 signature under it is `GCERT_ERR_MISMATCH`, however good the
numbers. With parameters it is limited (RFC 4055 3.3): a signature must name
the same digest and the same mask digest, and a salt no shorter than the
key's. The same holds when this library signs with it, and `gcert_key_matches` does
not match a key to a certificate that limits it further than the key file
does. A keyUsage in a
certificate for such a key must name a signing use: digitalSignature or
nonRepudiation for an end entity, and for a certification authority those,
keyCertSign or cRLSign. Its PSS-SHAKE signatures
do not verify, the key being for the parameters above.

**Signature kinds.** A signature under id-RSASSA-PSS has kind
`GCERT_X509_RSA_PSS` with its parameters in `sig_pss`, whether the key that
made it is under rsaEncryption or under id-RSASSA-PSS. It is not
`GCERT_X509_RSA`, so nothing that maps a signature kind to a PKCS#1 v1.5
scheme takes one for the other.

**SHA-1.** The defaults are SHA-1, so an empty parameter list is a SHA-1
signature. It is read, and `gcert_x509_signed_by` verifies it, as it does
sha1WithRSAEncryption. A chain refuses it, and refuses a signature whose mask
is over SHA-1 whatever digest the message has. CMS reports either as a weak
digest and does not sign with SHA-1. A CRL or OCSP response signed with SHA-1
is treated as one under sha1WithRSAEncryption is (see "What a weak signature is
worth"). `gcert_crl_signed_by` and `gcert_ocsp_signed_by` verify it: they check
a signature and decide nothing.

**Signing.** Keys under id-RSASSA-PSS sign under the schemes rsa_pss_pss_sha256,
_sha384 and _sha512 (RFC 8446 4.2.3) and no other, so a key limited to
another digest or mask, or to a salt longer than the digest, signs under
none. Under `gcert_cms_sign` it signs with any digest its parameters allow,
with the key's salt length where that is longer than the digest.
`gcert_key_to_pkcs8` writes such a key back with its parameters in DER.

**Issuing.** `gcert_x509_issue` certifies a key under id-RSASSA-PSS, with the
limit `subject_pss` states or with no parameters, and signs RSASSA-PSS with a
key of either RSA kind: an rsaEncryption one when `sig_pss` names the
parameters, an id-RSASSA-PSS one always. The signature identifier carries the
parameters in DER, defaults left out (RFC 4055 3.1, RFC 5756 2). The signing
key's limit is the caller's to give, in `key_pss`: the issuer call takes the
key's numbers, which do not carry it. What the limit, the modulus or the
digest rules do not allow is `GCERT_ERR_INVALID`: another digest or mask
digest than the limit's, a shorter salt, a salt longer than RFC 8017 9.1.1
leaves room for, and a signature over MD5, SHA-1 or a SHAKE, or with a mask
over one. A subject key's limit is held to the same digests: RFC 4055 allows
SHA-1 there, but a chain would refuse whatever that key signed. A
certificate over the very key that signs it, limited to RSASSA-PSS, is not
signed outside that limit. RFC 4055 3 says a certification authority SHOULD
have parameters in its own certificate; issuing does not insist, as the RFC
does not require it.

### Signing a digest

`gcert_key_sign_digest` is for a document hashed in pieces, or a format that
hands over the hash. An RSA key takes the three PKCS#1 v1.5 and three PSS
schemes (an id-RSASSA-PSS key the three rsa_pss_pss ones), and an
elliptic-curve key the three ECDSA schemes, each naming the hash only, as under TLS 1.2, so any curve takes any of the three. The digest
must have that hash's length. The signature is the message form's, byte for
byte for PKCS#1 v1.5 and ECDSA. Ed25519, ML-DSA and SLH-DSA sign the message
itself and have no digest form of the same algorithm: Ed25519ph, HashML-DSA
and HashSLH-DSA are different algorithms, whose signatures the pure ones'
verifiers refuse. SHA-1 and MD5 digests are not signed, having no scheme.

### Writing private keys

`gcert_key_to_pkcs8` writes a version 0 PrivateKeyInfo with no attributes and
no publicKey, in the form each algorithm's standard gives:

| Key | privateKey | Standard |
| --- | --- | --- |
| RSA | RSAPrivateKey, two primes | RFC 8017 A.1.2 |
| P-256, P-384, P-521 | ECPrivateKey with parameters and the uncompressed publicKey | RFC 5915 |
| Ed25519 | CurvePrivateKey (the seed in an OCTET STRING) | RFC 8410 |
| ML-DSA | the seed; the expanded key when no seed is known | RFC 9881 |
| SLH-DSA, HashSLH-DSA | the 4n bytes | RFC 9909 |

That is every private key type the library reads. An RSA key held without its
CRT values (from a file, or from numbers, that gave only `d`) is the one key
that cannot be written, RSAPrivateKey having no place for `d` alone. X25519
and ML-KEM keys are not here in either direction: they establish keys, sign
nothing and are used once, so no `GCERT_Key` holds one. An ECDH key on the
three curves has the form of the signing key.

`gcert_key_from_parts` takes the numbers as the view `gcert_pkcs8_parse`
gives and checks them exactly as a file's, so a key made in a program is held
to what a key read from disk is.

`gcert_pkcs8_encrypt` writes PBES2 (RFC 8018 section 6.2) and nothing older:
PBKDF2 with HMAC-SHA-256, -384 or -512 and AES-CBC, with a fresh 16-byte salt
and IV. Reading takes more PRFs: HMAC with SHA-1, SHA-224 to SHA-512 and
SHA3-224 to SHA3-512. A PRF identifier may carry NULL or no
parameters; for SHA-3 that is more lenient than RFC 9688 4, which requires
none, because OpenSSL 3.5 writes NULL. The default is SHA-256 at 600,000
iterations and AES-256. The count is held to what the default limits open. The form has no MAC, so it keeps a key
secret from someone who reads the file and does not show that the file is the
one written.

A call that loads, writes, encrypts, decrypts or PEM-codes a private key ends
by clearing the registers (`gsec_registers_clear`), and the buffers it used on
the stack are wiped. `tests/unit/test_key_residue.cpp` reads both after each
call: the stack by running the call on a thread whose stack the test owns, the
registers the moment the call returns.

### After the private key

A PKCS#8 file (RFC 5958's OneAsymmetricKey) may carry, after `privateKey`,
attributes and then a `publicKey`, the latter only in a version 2 structure.
Anything else there, either one twice, or the two out of order, is
`GCERT_ERR_CORRUPT`, for every kind of key. Attributes must be a DER SET OF
Attribute, each a type and at least one value, DER all the way down; what they
say is not read, and nesting more than 16 deep inside a value is
`GCERT_ERR_LIMIT`. OpenSSL writes one, the key usage, into the key of a PKCS#12
archive made with `-keysig` or `-keyex`. A
`publicKey` that is not the private key's refuses the key, because what comes
with a key is what a caller may publish for it. It is the DER of an
RSAPublicKey with the same modulus and exponent; an elliptic-curve point,
uncompressed or compressed, which must also be the point an ECPrivateKey
carries when there are both (hybrid is `GCERT_ERR_UNSUPPORTED`); or the
public key's octets for Ed25519 (RFC 8410), ML-DSA (RFC 9881) and SLH-DSA
(RFC 9909). `gcert_pkcs8_parse` judges the form of each and compares the RSA
one; loading the key compares the rest with the public key it derives.

The field is implicitly tagged, `[1]` primitive, and a file that wraps the
BIT STRING in an explicit `[1]` is refused, with one deliberate exception that
is more lenient than RFC 5958. ring 0.16 writes its Ed25519 keys with the
explicit tag (`[1] { BIT STRING }`) and requires it on reading, and OpenSSL
reads them, so for Ed25519 alone that form is read and held to the same
comparison. No other algorithm may use it.

### Inside an RSAPrivateKey

A two-prime RSAPrivateKey (RFC 8017 appendix A.1.2) ends at `coefficient`.
Anything after it, or a field after `privateExponent` that is not a
non-negative INTEGER, is `GCERT_ERR_CORRUPT`; more than two primes is
`GCERT_ERR_UNSUPPORTED`. A key that leaves CRT values off the end, or writes
one as zero, is a key without them and signs with `d`.

X25519 and X448 private keys are `GCERT_ERR_UNSUPPORTED` with or without one.

### Elliptic curves

P-256, P-384 and P-521 (secp256r1, secp384r1, secp521r1), everywhere a key or a
signature appears: certificates, CRLs, OCSP responses, PKCS#8, SEC1 and
PKCS#12 keys, issuing and TLS signing. The primitives are `security`'s.

- **Keys** (RFC 5480) are id-ecPublicKey with a named curve and an uncompressed
  point, 65, 97 or 133 bytes. A compressed point is `GCERT_ERR_UNSUPPORTED`,
  and so is any other curve.
- **Signatures** (RFC 5758, RFC 9688, RFC 8692) are ecdsa-with-SHA224 to
  -SHA512, -SHA3-224 to -SHA3-512, or -SHAKE128 or -SHAKE256, with no
  parameters. The identifier names the hash alone, so a certificate, list or
  response signed on any of the three curves may use any of the three hashes;
  RFC 5480 section 4 recommends the SHA-2 pairs, and does not require them.
  `gcert_x509_issue` writes the pairs: SHA-256, SHA-384, SHA-512 for P-256,
  P-384, P-521.
- **Private keys** (RFC 5915) carry the scalar at the curve's full width, 32,
  48 or 66 bytes, and another length is refused. The first byte of a P-521
  scalar is 0 or 1, so an encoder that drops leading zeros writes 65 bytes
  about half the time; such a file is `GCERT_ERR_CORRUPT`, or
  `GCERT_ERR_UNSUPPORTED` for a SEC1 file that names no curve.
- **What follows the scalar.** An ECPrivateKey may give its curve again
  (`parameters`) and its public key, in that order, and nothing else. A curve
  other than the one the key is on (the AlgorithmIdentifier's in PKCS#8, the
  scalar's width in SEC1) is `GCERT_ERR_CORRUPT`; a SEC1 file naming a curve
  this library does not read is `GCERT_ERR_UNSUPPORTED`. A public key,
  uncompressed or compressed, must be the scalar's, or loading the key is
  `GCERT_ERR_CORRUPT`; the hybrid form is `GCERT_ERR_UNSUPPORTED`.
- **No curve or hash is opt-in.** A path, list or response signed with P-521,
  or with any of the three hashes, is accepted as one on P-256 is. A caller
  that wants to hold its peers to fewer checks what signed the certificate
  (`GCERT_X509::sig_key`, `sig_hash` and `key`) itself, as a TLS stack does
  from its signature lists.
- **Sizes.** A parsed ECDSA signature is r then s at 66 bytes each, whichever
  curve made it (`ecdsa_raw`). A DER signature on P-521 is at most 139 bytes,
  past the short form of a length; `gcert_key_signature_max` gives the bound.

### Brainpool and Ed448

brainpoolP256r1, P384r1 and P512r1 (RFC 5639; the named-curve identifiers of
RFC 5480) and Ed448 (RFC 8410, RFC 8032) are verified wherever a signature
is: certificates and paths, CRLs, OCSP responses, CMS SignedData and
time-stamp tokens. Their private keys are read from PKCS#8 (and, for
Brainpool, SEC1) and PKCS#12, written to PKCS#8, and sign CMS messages and
issued certificates. `gcert_key_sign` and its siblings refuse them, since they
name a TLS scheme and none is one of these. Brainpool keys are also CMS
recipients (see "CMS encrypted messages"); Ed448 keys only sign.

- A Brainpool key is an uncompressed point under id-ecPublicKey. Its
  signatures use the same ECDSA identifiers as the NIST curves, and any hash
  those allow. The twisted curves (brainpoolP256t1 and the rest) are not read.
- An Ed448 key is 57 octets and a signature 114, pure Ed448 with the empty
  context, the parameters absent.
- A SEC1 Brainpool key names its curve in `parameters`. Without them the
  scalar's length says a NIST curve, or for 64 octets nothing.
- An issued certificate is signed ecdsa-with-SHA256, -SHA384 or -SHA512 for
  P256r1, P384r1 and P512r1, and CMS takes the same digest unless told
  another.
- In CMS, Ed448 goes with SHAKE256 and a 512-bit output (RFC 8419), named
  id-shake256 or id-shake256-len with 512. RFC 8419 gives the second for a
  signer with signed attributes and the first for one without, which is what
  is written. OpenSSL 3.5 writes the first for both and cannot verify the
  second, so `GCERT_CMS_SIGN_SHAKE256_WITHOUT_LENGTH` writes the first; either
  is read in either place.
- **What changes for a TLS stack.** No signature scheme of this library fits
  these keys, under either TLS reading, so no handshake is signed with one.
  `gcert_chain_build` and `gcert_x509_path` do accept certificates signed with
  them, with no option to turn on, as they do for P-521. A TLS stack that
  checks each certificate's signature against its offered schemes refuses
  what it has no scheme for; one that takes the path verdict alone accepts
  such a chain.

### ML-DSA

FIPS 204's three parameter sets, encoded as RFC 9881 says. The primitives are
`security`'s; one table (`src/pqsig/`) holds each set's object identifier and
lengths, ML-DSA's and SLH-DSA's together, and every place that handles a key kind reads it.

- The AlgorithmIdentifier has no parameters, and any is
  `GCERT_ERR_CORRUPT`. The public key is the standard's byte string in the
  BIT STRING and the signature the standard's in `signatureValue`, each of
  exactly its set's length. Signatures are over the TBS bytes with the empty
  context. HashML-DSA, which section 8.3 forbids here, is not read.
- A certificate with an ML-DSA key whose keyUsage breaks section 5 (none of
  digitalSignature, nonRepudiation, keyCertSign, cRLSign; or any of the
  encipherment and agreement bits) parses, is refused on a path as
  `GCERT_ERR_MISMATCH`, anchors included, cannot be a delegated OCSP
  responder, and is not issued.
- A private key is one of section 6's three forms, told apart by its tag; bytes
  with no tag are none of them. Loading a key expands a seed, requires an
  expanded key that came with it to be the same one, checks an expanded key
  that came alone as far as FIPS 204 allows, and requires a public key in the
  file to be the key's own. Any disagreement is `GCERT_ERR_CORRUPT`.
- Every set is accepted in chain validation; the weakest is FIPS 204's
  security category 2.
- Sizes: a signature is up to 4627 bytes (`GCERT_SIG_MAX`), a certificate
  about 7.5 KiB at the most without large extensions, well inside
  `GCERT_X509_DER_MAX`. A PKCS#12 archive of eight ML-DSA-87 certificates
  passes 64 KiB, so its bound is `GCERT_PKCS12_DER_MAX`.
- Verifying ML-DSA allocates, from cutil's default allocator. Running out of
  memory is `GCERT_ERR_OOM` from every path that verifies, the chain builder
  and the revocation checks included: it is never reported, or remembered by a
  revocation store, as a signature that does not verify.

### SLH-DSA

FIPS 205's twelve parameter sets, encoded as RFC 9909 says, in both of its
forms: pure SLH-DSA (object identifiers `sigAlgs` 20 to 31) and HashSLH-DSA (35
to 46), which signs a digest of the content under the pre-hash its identifier
names. RFC 9909 allows both in certificates and CRLs, so both are read,
verified and issued. The primitives are `security`'s.

- Each form of each set is a key kind and a signature kind of its own
  (`GCERT_X509_SLHDSA_*` and `GCERT_X509_HASH_SLHDSA_*`). The two forms of one
  set have the same key bytes and do not verify each other's signatures (RFC
  9909 section 8).
- The AlgorithmIdentifier has no parameters. The public key is the standard's
  2n bytes in the BIT STRING and the signature its byte string in
  `signatureValue`, each of exactly the set's length, over the TBS bytes with
  the empty context.
- The keyUsage rule of section 6 is the rule RFC 9881 has for ML-DSA, and is
  applied the same way.
- A private key is the 4n bytes SK.seed, SK.prf, PK.seed, PK.root with nothing
  around them (section 7). Loading one computes PK.root again from the seeds
  (FIPS 205 section 3.1), so a key with a damaged seed or root does not load,
  at the cost of one key generation. A damaged SK.prf cannot be told apart: it
  only feeds the randomizer. A public key carried in the file must be the
  key's own.
- `GCERT_SigScheme` names the twelve pure sets with the code points
  draft-reddy-tls-slhdsa registered in the TLS SignatureScheme registry
  (0x0911 to 0x091C), for TLS 1.3 handshake signatures, with the empty context
  and the hedged form. The draft is an individual submission, not an RFC, and
  the registry does not recommend the code points, so it may change; `tls`
  leaves them off unless an application asks for them. HashSLH-DSA has no
  scheme: `gcert_key_sign` and `gcert_x509_verify_signature` answer
  `GCERT_ERR_UNSUPPORTED` for such a key, whose loaded object keeps the
  private bytes only to write them again. To issue with either form, pass the bytes `gcert_pkcs8_parse`
  gives to `gcert_x509_issue`.
- `GCERT_SIG_MAX` stays ML-DSA-87's 4627 bytes, which callers put on the
  stack; a caller that may hold an SLH-DSA key asks
  `gcert_key_signature_max`.
- Every set is accepted in chain validation; the 128-bit sets are FIPS 205's
  security category 1.
- Not read: certificate signing requests. The library has no PKCS#10 parser for
  any algorithm.

Sizes are what SLH-DSA changes. A signature is 7,856 to 49,856 bytes.

| What | Bound | Why it holds |
| --- | --- | --- |
| Certificate | `GCERT_X509_DER_MAX`, 64 KiB | one signature; the largest leaves about 15 KiB for names and extensions, and a certificate that needs more is `GCERT_ERR_LIMIT` |
| OCSP response | `GCERT_OCSP_DER_MAX`, 256 KiB | a signature and the delegated responder's certificate, about 100 KiB with the largest sets |
| PKCS#12 and encrypted keys | `GCERT_PKCS12_DER_MAX`, 512 KiB | eight certificates of about 50 KiB and a key |
| CRL | `GCERT_Limits::max_crl_bytes`, 64 MiB | unchanged |
| Trust file | `GCERT_Limits::max_trust_file_bytes`, 16 MiB | unchanged; a few hundred such roots |

Verification allocates nothing and takes milliseconds. Signing with a small
("s") set takes up to seconds.

### CMS SignedData

`gcert_cms_parse` reads the ContentInfo of a SignedData and everything in it:
digest algorithms, the encapsulated content or its absence, the certificates
and revocation information in each of their choices (an OCSP response as RFC
5940 carries it among them), and every SignerInfo with its signer identifier
and its signed and unsigned attributes. Another content type is
`GCERT_ERR_FORMAT`, and a SignedData version other than 1, 3, 4 or 5 is
`GCERT_ERR_UNSUPPORTED`. A SignerInfo of an unknown version whose layout is not
the known one is listed with `understood` zero, so it does not hide the others.
The version RFC 5652 5.1 would give is reported beside the one stated, and
they are not required to agree.

**BER.** CMS allows it, and signers of documents write indefinite lengths. The
reader behind the parser (internal, X.690) is bounded: `max_cms_bytes`,
`max_cms_depth`, `max_cms_elements` (every header read counts, the ones read
again to find the end of an indefinite length included, so the bound is on
work; the whole message is walked once, what is handed over unread too) and `max_cms_entries`. An indefinite length's end is found with a
counter, not by recursion. `gcert_der_tlv` is not involved and stays strict.

**What a signature covers.** With signed attributes it is their DER encoding
as a SET OF (RFC 5652 5.4), not the `[0]` they are sent under, and that is
`signed_input`: definite lengths, strings whole, sets in DER order. When the
attributes arrived otherwise (BER, or out of order), `signed_attributes_der`
is 0 and `signed_received` is them as they arrived under the SET tag, because
some signers sign what they send (OpenSSL 3.5.7's `cms -verify` accepts
attributes signed out of order). RFC 5652 names the first; which the verifier
takes is below. A string behind a context tag inside an
attribute value cannot be known to be one and is left in the form it has.
Without signed attributes the signature is over the content's octets. RFC
8419 and RFC 9882 allow that form for EdDSA and ML-DSA, and it is read and
written here; OpenSSL 3.5.7's `cms` command neither writes nor verifies it for
a key that takes no digest first, so a message meant for it keeps its
attributes.

**Padding.** A signature in a PDF file is a field of fixed size, filled out
with zero bytes. `GCERT_CMS_ZERO_PADDED` accepts them, and only zeros;
without the flag any byte after the message is `GCERT_ERR_CORRUPT`.
`encoded_len` is the message's own length.

A message cut short and then filled with zeros cannot always be told from a
whole one. The whole message is walked as BER, so zeros standing where a value
should begin are refused; what is left is this. In a DER message only the tail
of the last primitive value can be lost (normally the last signer's signature,
or its last unsigned attribute), and it reads as zeros. Where lengths are
indefinite the zeros are end-of-contents octets and close whatever was open,
so signers, unsigned attributes, certificates and CRLs that had not arrived
are absent, down to a message with no signer; a primitive value cut there may
read with zeros at its end too. No signature covers the set of signers, so an
attacker gains nothing by it, but a verifier must refuse `signer_count` 0 and
`signers_not_understood` other than 0 rather than find nothing to check, and
must not read meaning into an absent unsigned attribute.

**What arrives as BER.** Attribute values are as received. A value of a signed
attribute is to be read from `signed_input`, which is DER; a countersignature
or time-stamp token among the unsigned ones may be BER and needs a BER reader
(`gcert_cms_parse` for a token). Algorithm parameters are rewritten as DER, so
that `gcert_der_tlv` reads them. Rewriting fails, with the whole message, on
contents that DER cannot say (a needlessly long INTEGER, say).

**What is judged, and what is left.** The signed attributes are checked
against RFC 5652 11, RFC 5035 and RFC 6211 and what is wrong is reported in
`faults` (no content type or message digest, a mismatch, a repeat of an
attribute allowed once, a value of the wrong shape, an attribute in the wrong
one of the two sets, a version that does not match the signer identifier) rather than refusing the message,
so that a verifier can say why it refuses one signer and go on to the next.
Certificates and CRLs are handed over as encoded and are not parsed here.
`examples/cms.c` lists a message, takes it apart, verifies it and makes one;
its `verify` exits 0 only when every signature verifies over intact content
with no weakness, and says when trust was not looked at.

### Verifying a signer

`gcert_cms_verify_signer` answers for one signer, and there is no call that
answers for a whole message: whether all signers must be good, or one, is the
caller's policy. It gives two answers and leaves the third to the path check.

- **Integrity** (`intact`, `altered`, `not checkable`): the content against
  the signed message-digest attribute. Without signed attributes there is no
  digest to compare, and the content is intact only when the signature over it
  verifies.
- **Signature** (`verifies`, `fails`, `unsupported`, `not checked`): the
  signature with the certificate the signer names. `fails` includes the rules
  that make a signature invalid; `unsupported` says nothing about it.
- **Trust** is `gcert_chain_build` on the certificate reported, which the
  caller runs with the anchors, time and purpose it chooses, and revocation
  after it.

`verifies` alone never means that the caller's content was signed: with
signed attributes the signature is over them, and verifies whatever the
content is, or with none given. Ask for `intact` too. Content or a content
digest the caller gave that cannot be what is asked about, because the
message carries its own content or the digest is under another algorithm, is
not passed over: the integrity is `not checkable` and the signature
`not checked`, so that a good signature of the message is never read as one
of the caller's file.

Every doubt is a bit in the report, and none is settled in silence.

**Weak is not failed.** MD5, SHA-1 and RSA under 2048 bits verify, so that an
old signature can be told from a forged one, and are reported in
`weaknesses`. The path check still refuses them in a certificate chain. ECDSA
with MD5 is not an algorithm and is `unsupported`.

**The certificate.** RFC 5652 names it by issuer and serial number or by key
identifier, and neither is unique by construction. When different
certificates match, a signingCertificate attribute that names exactly one of
them decides, and otherwise nothing is checked (`ambiguous`): the caller says
which in `signer_certificate`. Trying each until one verifies would let
whoever can add a certificate to a message choose among keys.

**Signing certificate (RFC 5035).** The first certificate identifier of each
attribute present must be the certificate used, by its hash and, when given,
its issuer and serial number. A hash this library does not compute is
`unsupported`: the binding cannot be checked. Further identifiers restrict the
certificates a path may use; they are counted, and the path check does not
apply them.

**CMSAlgorithmProtection (RFC 6211)** must hold the SignerInfo's two
algorithms. Absent and NULL parameters are the same, and so are RSASSA-PSS
defaults whether written or not.

**Algorithms that disagree fail.** A signature algorithm that names a digest
must name digestAlgorithm's (RFC 5754, RFC 9688, RFC 8702), an RSASSA-PSS
hash likewise (RFC 4056), and Ed25519 requires SHA-512 and Ed448 SHAKE256 (RFC 8419). For ML-DSA and SLH-DSA with
signed attributes, a digest shorter than the key's level is reported as a
weakness, not refused: RFC 9882 lets a verifier choose.

**An id-RSASSA-PSS signer.** A certificate with such a key verifies only an
RSASSA-PSS signature within the key's parameters (see "RSASSA-PSS with
parameters"); rsaEncryption as the signature algorithm says PKCS#1 v1.5 and
fails.

**Attributes out of DER order.** RFC 5652 5.3 requires DER and 5.4 computes
the signature over it, so that is tried first. When it fails and the
attributes did not arrive as DER, the received form is tried, and success is
marked `GCERT_CMS_NOTE_SIGNED_AS_SENT`. Both forms hold the same attributes,
so the second accepts nothing a signer did not sign; it is taken because
signatures made that way exist and OpenSSL accepts them.
`GCERT_CMS_VERIFY_STRICT_DER` turns it off.

**What one call costs.** The signed attributes are read once, and each
certificate offered is parsed once, compared by serial number and by a digest
of its issuer's name, and hashed at most twice, so a call is linear in the
message and the certificates given with it, whatever they repeat. A caller
that verifies every signer of a message pays that once per signer, and content
that is not given as a digest is hashed once per signer too: bound
`signer_count` before looping over a message from a stranger.

**Stripped attributes.** A signature over signed attributes can be presented
as a signature without them over content that is the attributes' encoding. A
signer without signed attributes whose content reads as a set of attributes
with content-type and message-digest is failed for it. The content is read as
BER, not only DER: a signer whose attributes are not DER signs the octets it
sends, out of order or with any BER length or string form, and those are what
would be passed off.

**Not supported**, and reported so: DSA,
and RSA over 4096 bits. Countersignatures are listed as unsigned
attributes and not verified. A time-stamp token is found
(`gcert_cms_signature_timestamp_next`) and verified only when asked (see
"RFC 3161 time-stamps"); the Adobe
revocationInfoArchival attribute is read
(`gcert_cms_archived_revocation_next`) and what it holds is left to the path
check. The parse notes where that attribute's value is, and the cursor is an
offset into it, so going through its items is linear in them.

**The hashes** are SHA-224 to SHA-512 (RFC 5754), SHA3-224 to SHA3-512 (RFC
9688), and SHAKE128 and SHAKE256 with 32 and 64 octets of output (RFC 8702);
MD5 and SHA-1 are read. As a digestAlgorithm, a SHA-2 identifier may carry
NULL or no parameters and a SHA-3 or SHAKE one carries none. A SHAKE has no
RSASSA-PKCS1-v1_5 form and no place in RSASSA-PSS-params, being a mask
function of its own: under RSA it is id-RSASSA-PSS-SHAKE128 or -SHAKE256,
which fix the mask function and a salt of the digest's length, and either of
those anywhere else is `unsupported`; keys under them are not read either.
The RSASSA-PKCS1-v1_5 identifiers with SHA-3 take NULL parameters and nothing
else (RFC 9688 3.1); rsaEncryption and the SHA-2 ones take NULL or none. ML-DSA and SLH-DSA sign the attributes
themselves, so any of the hashes can be their digestAlgorithm.

The default digest is the one of the key's own strength: SHA-256 for RSA and
P-256, SHA-384 for P-384, SHA-512 for P-521, Ed25519 and ML-DSA (RFC 9882
3.3 requires every verifier to have it), and for SLH-DSA the hash its trees
are built with, as RFC 9814 4 recommends: SHA-256 or SHA-512 for the SHA-2
sets, SHAKE128 or SHAKE256 for the SHAKE sets. The signingCertificateV2 hash
is the signer's digest where that is SHA-256, -384 or -512. Otherwise it is
SHA-256 for a digest of up to 32 octets (SHA-224, SHA3-224, SHA3-256,
SHAKE128) and SHA-512 for a longer one (SHA3-384, SHA3-512, SHAKE256), never
weaker than the signer's, so that a reader needs no more for it than every
reader has.

### Building

`gcert_cms_sign` writes DER: detached or attached, any number of signers,
with a key, a caller's function that signs a digest, or a signature made
earlier over what `gcert_cms_signed_attributes` returned. The second phase
keeps no state: the attributes are a function of the content and the signer,
so they are made again. The attributes are those of CAdES baseline B-B (EN
319 122-1): content-type, message-digest, signingCertificateV2 without
issuerSerial, a signing time when the caller gives one (PAdES forbids it), and
CMSAlgorithmProtection (RFC 8933), which can be left out. MD5 and SHA-1 are
not signed with, an RSA key signs with a SHAKE only under
`GCERT_CMS_SIGN_PSS`, and ML-DSA without signed attributes names SHA-512 (RFC 9882
3.3). Certificates, CRLs and OCSP responses to be carried have to be DER and
have to be read as what they are given as, by the parsers the path check
uses. The finished message is read back and every signer verified
before it is returned, so a signature that does not match, from a callback or
a second phase, is an error and not a file.

`gcert_cms_add_unsigned_attribute` adds a time-stamp, say, to a message
already made. It rewrites the four encodings that enclose the change and
copies the rest, so the signed attributes keep their octets. Attributes that
may only be signed are refused, and the value is carried as given, BER
included.

### RFC 3161 time-stamps

`tsp.h` is the side that asks for a time-stamp and checks it. The request is
built, the caller carries it to the authority, the response is read, and the
token is verified. A token that travels alone, as a PDF document time-stamp
(ETSI.RFC3161) or a signature-time-stamp attribute, is verified the same way.

**There is no authority's side.** Issuing tokens needs a clock that can be
relied on, serial numbers that are never used twice and a policy to answer
for, none of which a library without a clock or storage has. A program that
has them can sign a TSTInfo with `gcert_cms_sign`, naming id-ct-TSTInfo as
the content type; this library does not encode the TSTInfo.

**What "verifies" covers.** One signer; its signature and the message digest
over the TSTInfo; a signingCertificate or signingCertificateV2 attribute
naming the certificate (RFC 3161 2.4.2, RFC 5816); an extendedKeyUsage that
is critical and names id-kp-timeStamping alone (RFC 3161 2.3); a keyUsage,
when there is one, that permits signing; genTime within the certificate's
validity; a tsa field that names one of the certificate's subject names; no
critical extension, none being understood; and the imprint, and from a request
the nonce, the policy and certReq. Each failure is its own bit
(`GCERT_TSP_PROBLEM_*`), and all are reported.

A token checked against neither a request, data nor a digest does not verify
(`GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED`): a signature over some imprint says
nothing about the document in hand.

**What it does not cover: trust.** As with a CMS signature, the caller builds
a path from the reported certificate with `gcert_chain_build`, at genTime if
the question is whether the certificate was good when it signed, with the
certificates of `gcert_tsp_token_cms`, and checks revocation. Which anchors
may certify a time-stamping authority is the caller's choice, and so is what
the accuracy and the policy are worth.

**Weak algorithms fail a token** (`GCERT_TSP_PROBLEM_WEAK_ALGORITHM`), unlike
a CMS signature, where they are reported and left to the caller: a time-stamp's
whole claim is that one document existed at a time, and a colliding pair moves
that claim to the other. MD5, in the imprint or the signature, fails whatever is
asked (RFC 6151). SHA-1 fails unless `GCERT_TspVerifyInput::allow_sha1` is set,
which is there for the time-stamps in old PDF files. The signing certificate
attribute's own hash is not held to this: RFC 3161's original ESSCertID is
SHA-1 by definition, and it names a certificate the signature has to verify
under.

**Reading is strict where the bytes are signed.** TSTInfo must be DER; genTime
may carry a fraction, with no trailing zero, and is reported in seconds and
nanoseconds. The response and the token's CMS structure may be BER, as for any
CMS message, and `GCERT_CMS_ZERO_PADDED` allows a PDF file's padding.
certReq is checked one way only as a failure: a token that omits a
certificate that was asked for does not verify, and one that carries
certificates that were not asked for gets a note.

### CMS encrypted messages

`gcert_cms_envelope_parse`, `gcert_cms_decrypt` and `gcert_cms_encrypt`
(`envelope.h`) read, decrypt and build EnvelopedData and AuthEnvelopedData with
AES-GCM, AES-CCM or ChaCha20-Poly1305. It is what mail encryption uses and what the
public-key security handler of a PDF file stores. The reader and its bounds are
the signed message's.

| Part | Decrypted | Encrypted |
| --- | --- | --- |
| RSA key transport | PKCS #1 v1.5; OAEP with any SHA-1 or SHA-2 digest, mask digest and label | OAEP (SHA-256 by default) or v1.5 |
| Key agreement | ECDH P-256, P-384, P-521 and brainpoolP256r1, P384r1, P512r1 with the X9.63 derivations, standard and cofactor (RFC 5753); X25519 and X448 with those or HKDF (RFC 8418) | ECDH, X25519 and X448, ephemeral-static, X9.63 with SHA-256 (256-bit curves and X25519), SHA-384 (384-bit) or SHA-512 (P-521, brainpoolP512r1, X448) |
| Shared key | AES key wrap; Triple DES key wrap | AES key wrap |
| Password (RFC 3211) | PBKDF2 with HMAC-SHA-1, SHA-2 or SHA-3; id-alg-PWRI-KEK with AES-CBC or Triple DES | PBKDF2 with HMAC-SHA-256 (or another SHA-2), id-alg-PWRI-KEK with AES-256-CBC |
| KEM (RFC 9629) | ML-KEM-512, -768, -1024 with HKDF-SHA256, -384, -512 and AES wrap (RFC 9936) | HKDF-SHA256 and AES-256 wrap |
| Content | AES-CBC, AES-GCM, AES-CCM (RFC 5084), ChaCha20-Poly1305 (RFC 8103), Triple DES, DES, RC2, RC4 | AES-CBC, AES-GCM, AES-CCM, ChaCha20-Poly1305 |

**One answer for every failure that depends on a secret.** From the first use
of a private or shared key on, a failure is `GCERT_ERR_MISMATCH` with no
output: a wrong key, an altered encrypted key, a key that does not unwrap, a
tag that does not match and a bad content padding cannot be told apart. RSA
PKCS #1 v1.5 has no padding failure to report at all: it is decrypted with
security's implicit rejection for a known length
(`gsec_rsa_pkcs1_v15_decrypt_implicit`), which gives the message when the
padding is good and the length is the content key's, and otherwise a substitute
made from d, the ciphertext and the length, the same every time and computable
only by the key's holder. The sender chooses the content algorithm, and with it
the length, so the length being part of the substitute matters: substitutes for
one ciphertext at two lengths are unrelated, and comparing what two messages
decrypt to says nothing about the padding. The CBC padding check
is the constant-time one the PKCS #8 reader uses. The recipient is chosen from
public values only, and at most one private-key operation is done for a call.
`tests/unit/test_envelope.cpp` alters each of these and requires the same
result.

**What that cannot do.** Nothing authenticates the content of EnvelopedData, so
success or failure is itself an answer about it: a party who may send altered
CBC messages and see which fail can read one (the padding oracle). The format
allows no defense short of refusing it, which
`GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY` does. A program reading PDF files, where
the message is EnvelopedData by the standard, must not report to a remote
party whether a chosen file decrypted.

Nothing in the format binds a content key to its cipher (RFC 9709 is not
done), so without that flag an AuthEnvelopedData can be rewritten as a CBC
EnvelopedData around the same wrapped key.

**Passwords.** The iteration count is the sender's, so it is held to
`GCERT_Limits::max_pbe_iterations` as given to the parse, before anything is
derived; one call derives once, for one recipient, because a message whose
password recipients cannot be told apart needs the caller to say which. The
default ceiling is the one PKCS #8 and PKCS #12 use, up to about 25 seconds of
CPU for one call; trying a password on every recipient in turn pays it for each,
so a program that opens what others send wants it much lower. A
PasswordRecipientInfo's own check is three octets of the content key's
complement and its length: not authentication, so a changed wrapped key or a
wrong password is caught there or, rarely, at the content, and either is
`GCERT_ERR_MISMATCH`. Nor does the wrap protect its IV, which travels beside
it: changing the IV changes the content key that comes out, octet for octet, and
can be done so that the check still passes (RFC 3211 as it is). Only the
content's authentication then stands, which AES-CBC content has none of. A KEK
cipher other than AES-CBC and Triple DES, a key
derivation other than PBKDF2, a salt taken from elsewhere and a recipient that
names no derivation are `GCERT_ERR_UNSUPPORTED`. Writing takes 16 random
octets of salt, 600,000 iterations unless told otherwise and no more than the
default ceiling. A password is the caller's octets, with no conversion.

**AES-CCM.** What is written has a 7-octet nonce, which RFC 5084 3.1
recommends for a key that encrypts one content (a 15 - 7 = 8-octet length
field, so no content is too long), and a 16-octet tag, stated in the
parameters, as for AES-GCM; RFC 5084 recommends 12, and a longer tag is only
harder to forge. Every nonce length from 7 to 13 and every tag length the RFC
names, 4 to 16 in steps of two, is read, and 12 when the parameters name none.
Parameters of any other shape, a content too long for its nonce's length field,
and a tag of another length than the parameters say are `GCERT_ERR_CORRUPT`,
before any key is used. An explicit 12, which DER would leave out, is taken, as
for AES-GCM: the message may be BER.

**The content algorithm is not authenticated**, and this matters for every
AuthEnvelopedData, not only those sent with AES-CCM. The tag covers the
content and the authenticated attributes; the content encryption algorithm and
its parameters are outside it. An altered AES-GCM or ChaCha20-Poly1305 message
can therefore name AES-CCM of the same key length and a 4-octet tag, the
recipient's key unwraps as before, and each random pair of ciphertext and tag
is accepted with probability 2^-32, even under
`GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY`. The content is garbage to its forger,
but it is reported as authenticated. So `gcert_cms_decrypt` refuses a tag
shorter than `GCERT_Limits::min_cms_tag_len`, 8 octets by default, with
`GCERT_ERR_LIMIT` and before any key is used, as it refuses an iteration count
above `max_pbe_iterations`. At the default a forger needs 2^64 tries; that is
still less than a GCM sender's 96 or 128 bits, and a caller that will not lose
them sets 12 or 16. RFC 5084's 4- and 6-octet tags are opened only by lowering
the limit. A tag under 8 octets sets `GCERT_CMS_ENVELOPE_WEAK_TAG` either way.
A tag cut short does not verify as it stands, because CCM authenticates its own
length.

**Old algorithms** are decrypted because old files hold them, reported in the
`weaknesses` bits, and never written.

**The recipient's certificate is read, not validated**, both when encrypting to
it and when it only picks a recipient. The reader takes the issuer, serial,
subject key identifier and public key, so it reads certificates with X25519,
X448 and ML-KEM keys, which `gcert_x509_parse` refuses; a path to such a
certificate cannot be checked by this library.

**The originator key.** An ECDH message names the recipient's curve in the
`originatorKey`'s algorithm. RFC 5753 section 3.1.1 permits that or no
parameters, and some readers open only the first; a message of either form is
opened. For X25519 and X448 there are none (RFC 8418 section 3.2).

**Private keys.** RSA and elliptic-curve keys are `GCERT_Key`. X25519, X448 and
ML-KEM keys are given as unencrypted PKCS #8 in DER (RFC 8410, RFC 9935). An
ML-KEM key must hold the expanded decapsulation key: the seed-only form needs
ML-KEM key generation from a seed, which security does not offer, and is
`GCERT_ERR_UNSUPPORTED`. A key holding both forms is used in the
expanded one; only the half of the seed that the expanded key repeats is
compared.

**The originator's curve.** The parameters of an elliptic-curve originator key
are absent, NULL as older senders wrote them, or the named curve, which must be
the recipient's (RFC 5753 7.1.2); another curve is `GCERT_ERR_MISMATCH`, and
anything that is neither NULL nor a name is `GCERT_ERR_CORRUPT`.

**Not done.** An originator
named by certificate (static-static ECDH) is not opened, and writing a
detached message is not done. No outside judge reads ChaCha20-Poly1305:
OpenSSL 3.5's `cms` does not do it and RFC 8103 gives no example, so a test
takes what is written apart with security's own primitives.
OpenSSL 3.5's `cms` neither encrypts nor decrypts for X25519, X448 or ML-KEM
recipients. X25519 and X448 are compared with messages composed and taken apart
with OpenSSL's `pkeyutl`, `kdf` and `enc` commands
(`tools/oracle/montgomery_cms.py`), which judges the key agreement, the
derivation and the shared information but not another implementation's reading
of the structure. With AES-CCM content Bouncy Castle judges ML-KEM, structure
included (`oracles.md`), though not X25519 or X448, which it does not do; for
other content ML-KEM has no outside judge here beyond the ML-KEM-512 example
of RFC 9936 appendix C.

## 3. The stack an embedder has to have

Everything but the certificate-policy tree, which comes from the caller's
allocator, works in automatic storage. Measured with `-fstack-usage` at `-O2`
under GCC 16.2 (2026-12-07): `gcert_x509_path` is a frame of 80 bytes around
`gcert_x509_path_policy`, which takes 8,848 bytes in its own (a parsed view
of every certificate on the longest path). The deepest chain under it is a
name comparison inside a name constraint: `check_link` 80, `gcert_nc_apply`
480, `within_any` 160, `rdns_equal` 1,328, `gcert_dn_values` 3,184 (its
three buffers of `GCERT_X509_NAME_VALUE_MAX` code points), the preparation
112 and `unicode`'s normalization about 350, for about 15 KB in all. The
policy processing beside it (`gcert_policy_process` 1,456) is shallower. The
signature check under the path is `security`'s, and the deepest chain through
a private-key operation is recorded in `security`'s design document; issuance
signs, so it is on that chain. A thread with a small stack that validates or
issues certificates needs to read those numbers.

## 4. The corpus and the oracle

Known-answer files under `tests/data/vectors/` are scored by the unit tests
with no container, and `MANIFEST` is their SHA-256. The container is OpenSSL
3.5.7, built here and pinned by the base digest and the apt version.
`make check-oracle` requires the image; what it compares is
[oracles.md](oracles.md). A difference fails the target.

The oracle is a differential as well as a set of known answers: for names,
chains, certificate policies, signatures and revocation it builds a
population with OpenSSL, runs both, and requires the answers to agree except
where the difference is declared in `tools/oracle/openssl_kat.py` and happens (see
[oracles.md](oracles.md)).

The fuzz targets under `tests/fuzz/` are libFuzzer with ASan and UBSan, one for
each parser and one each for names, identities, distinguished-name equality,
name constraints, the trust store, path building and key loading, and one for
CMS and the BER reader under it. Several
check properties: what CMS accepts is accepted again from exactly the bytes it
was measured to take, and the DER written of a BER value is its own DER form; a built path is accepted by the path check, under
certificate-policy inputs the input chooses, with the same policy set and
explicit-policy indicator; name equality is reflexive on well-formed names,
symmetric and transitive; a name-constraint verdict is the same when asked
twice and in any order of the subtrees, does not refuse more when a list is
taken away, and treats a leaf and an intermediate as section 4.2.1.10 says;
a loaded key signs with every scheme that fits it, under both the TLS 1.3 and the TLS 1.2 reading, and is
refused every scheme that does not; each signature verifies, under the
reading it was made for, against a certificate issued for the key's public
half (`gcert_key_public`), and does not verify over another message). The
seeds of the first seven moved with them.

`fuzz_revocation_signed` takes the TBS bytes of a CRL or an OCSP response
(a mode byte chooses, or `GCERT_FUZZ_MODE=crl` or `=ocsp` fixes it), wraps
them, and signs them with a fixed Ed25519 issuer, so every mutation passes
the signature and reaches the checks after it. In OCSP mode a second bit
has the response signed by a delegated responder it carries, so the
responder's checks and its own revocation are reached too. For each input,
the path check's verdict and outcomes are the same in every order of the
evidence, on a two-certificate path and on a three-certificate one. Adding
a revoked answer never turns a refused path into an accepted one, under
hard or soft fail. Every value in the result is a documented one. A check
through the store agrees with one through a fetch on whether the leaf is
revoked. And what a check stores from its fetched answers (fetched with a
nonce the response does not echo, in OCSP mode) never decides a later,
store-only check differently. A check that runs out of memory ends that
input's comparisons rather than failing them. `make fuzz-run-<name>` hands that
directory to libFuzzer as its corpus, so a campaign writes its own units there
too.

The NIST Public Key Interoperability Test Suite is a third population:
`tools/pkits/fetch.sh` downloads it and checks it against a SHA-256 pin, and
`tests/unit/test_pkits.cpp` runs the paths of its sections 4.3 (name
chaining), 4.8 to 4.12 (certificate policies, each sub-test with its initial
inputs and the user-constrained set PKITS gives) and 4.13 (name constraints),
and its CRL sections 4.4 (CRLs), 4.14 (distribution points, indirect and
partitioned lists) and 4.15 (delta CRLs), each row the path, the lists and
how it ends, failing
rather than skipping when the data is missing. Every path PKITS calls invalid
is refused as a constraint or chaining failure, and every one it calls
valid is accepted; no row is refused for a reason of this library's own.

Under SHA-224, SHA-3 and SHAKE the verdicts are compared as above, except
where OpenSSL has no command to compare with: its `cms` neither signs nor
verifies RSA or ECDSA with a SHAKE, and cannot sign RSASSA-PSS with a SHA-3.
What this library signs under a SHAKE is checked against the signed attributes
with `openssl pkeyutl` for ECDSA and by an RSASSA-PSS verification written
from RFC 8017 in the oracle script, and `openssl` is required to go on
refusing, so that the difference is dropped when it takes them.
`tools/make-hash-fixtures.py` assembles the certificates signed with a SHAKE,
which OpenSSL does not make.

For RSASSA-PSS with parameters, one RSA key is put under rsaEncryption and
under id-RSASSA-PSS with and without parameters. Certificates OpenSSL signs
with the key, over each digest, mask digest and a range of salt lengths, must
be accepted here under each of the four as OpenSSL accepts them, except where
SHA-1 is involved. Signatures under the rsa_pss_pss schemes and CMS messages
go both ways, and the keys are written as OpenSSL writes them. OpenSSL signs
data with RSASSA-PSS over a SHA-3 but cannot write a certificate so signed, so
for each SHA-3 the oracle script assembles one, has `openssl dgst` sign it and
requires both to verify it alike. `tools/make-pss-fixtures.py` makes the
files those tests read.

## 5. Departures from the suite conventions

The suite's libraries share a set of conventions. This one departs from them
in these ways:

- No `GCERT_Stream`. A caller already holds the buffer.
- No `_dump` of a secret.
- `GCERT_ERR_MISMATCH` is added to the result vocabulary, for the same reason `security` added it: a signature that does not match is the answer a verifier exists to give.
- No constant-time gate yet. See section 7.

## 6. What this library does not hold

A handshake, a socket, a clock, a fetch of a CRL or an OCSP response (the
request, its GET URL and what to fetch for a path are built here; sending it
is the caller's, as is sending a time-stamp request), a time-stamping
authority, and an algorithm.
The algorithms are `security`'s, and a new one needs a named caller in writing
there.

## 7. What is next

Done since the move: the trust store, path building, names, identity
extraction, the revocation checks, key loading, every extendedKeyUsage
purpose reported by its OID (`gcert_x509_eku_next`; only the purposes with a
`GCERT_X509_EKU_*` bit could be asked about), ECDSA certificate signatures
with SHA-256, SHA-384 or SHA-512 on any of the three curves (a P-384 root signed with
SHA-256 used to be reported as unsupported), signing and verifying by the
TLS 1.2 reading of the signature schemes, names compared as RFC 5280 section
7.1 and RFC 4518 say (they were compared byte for byte), directoryName name
constraints applied as section 4.2.1.10 says (they were matched against the
last RDNs instead of the first, required every permitted subtree, skipped
subjectAltName directoryNames, and applied to an empty subject and to a
self-issued intermediate), name constraints on rfc822Name (with the
subject's emailAddress and SmtpUTF8Mailbox), URI and iPAddress applied (a
certificate under any of them was refused as unsupported), the dNSName
questions RFC 5280 leaves open settled (a leading-dot base excluded nothing,
a wildcard could stand for an excluded host, and a CN-only leaf escaped
dNSName constraints that `gcert_x509_hostname` then matched it under), the
other forms refused only where a certificate carries one, certificate
policies processed as section 6.1 says (certificatePolicies was read and not enforced, and a critical
policyMappings, policyConstraints or inhibitAnyPolicy was refused as unknown
while a non-critical requireExplicitPolicy was ignored), a subjectAltName walk linear in the extension
(each call used to re-check the whole extension), a path of the most
intermediates `GCERT_X509_CHAIN_MAX` allows kept in bounds (the leaf was
stored one element past the end of the path's arrays, which UBSan found once
the ASan build compiled under GCC 16), the two audit items (`host_ok` was shadowed and is gone, with its comment; the
`sig_key` check is tested by what it does read, under ASan), and the five
extensions revocation needs parsed and walked, with RFC 7633's constraint in
the path (authorityInfoAccess, cRLDistributionPoints, freshestCRL, the TLS
feature extension and id-pkix-ocsp-nocheck were shape-checked and dropped
when not critical, and refused when critical, so there was no URL to fetch
from and must-staple could not be enforced), and OCSP to RFC 6960 with a
request to send (the ResponderID was not read, so a response signed by the
issuer's key under another responder's name was believed; a delegated
responder had to be passed by the caller even when the response carried it,
and its own revocation was never asked about; only the first matching entry
was read, so a second entry saying revoked was ignored, and only a SHA-1 or
SHA-256 CertID was looked for; and there was no request, nonce or GET URL),
and CRLs to RFC 5280 6.3 (a list was refused past 64 KiB; entry extensions
were never read, so a critical certificateIssuer or unknown entry extension
did not stop a list from being used; a non-critical issuingDistributionPoint
or deltaCRLIndicator was skipped, so a shard or a delta read as a complete
list and a serial missing from it read as good; scope, reasons, indirect
lists, deltas and a CRL issuer with its own path were not built; and no
reason or date was reported), and the path check with its store
(`gcert_revocation_check_path`: the caller wrote the loop over the path
and the sources itself, nothing checked the intermediates, a bad staple
read as an absent one, and nothing named what to fetch for a responder or a
CRL issuer whose own status was unchecked), and revocation fetching by the
caller: this library names what to fetch for a path
(`GCERT_RevocationTarget`: an OCSP request and the URLs, and a depth-1
target for a responder or a CRL issuer) and takes the answers back as the
check's fetched evidence, and `tls` suspends a handshake for them, so
nothing here sends a request or fetches a list, by design (section 6). The
revocation id and `gcert_revstore_may_be_revoked` are what a resumed TLS
session is checked with.

Open:

1. **The operating system's list on macOS** reads `/etc/ssl/cert.pem`, which
   is the system roots as a file, and not the keychain; `TODO(macos)`.
2. **A constant-time gate for `pbes2.c`.** The padding check there has a
   `GCERT_CT_TEST` branch that marks its result defined, and nothing drives it
   under memcheck: `security`'s `tools/ct/clean.c` calls `gsec_equal` and the
   primitives and none of the code that moved. A harness that decrypts a PBES2
   fixture with poisoned plaintext, and a planted leak that it must see, is the
   missing half.
