# Oracles

The encodings this library implements are judged by something that is not
this library. `make check-oracle` first checks that the image still produces
the published SHA-256 of `abc`, which judges the oracle. It then has OpenSSL
write a certificate (for RSA, P-256, P-384, P-521, Ed25519, the three
ML-DSA sets and the twelve pure SLH-DSA sets), its PEM, an unencrypted
PKCS#8 key, a PBES2 key, a PBES1 key, a PKCS#12 archive, a CRL, and an OCSP
response (the keys, archive, CRL and response on P-256 and again on P-521),
and this library reads them. A difference fails the
target. A comparison the probe skips is a failure, and an encoding with an
outside judge that the probe never asks about is a failure. It also has
OpenSSL read and verify certificates this library issues, for every key kind
and each of ML-DSA's three private-key forms, for id-RSASSA-PSS keys unlimited and
limited (SHA-256, SHA-384, SHA3-256, and a mask digest and salt unlike the
message digest's), and RSASSA-PSS from an rsaEncryption key. OpenSSL has no HashSLH-DSA
object identifiers, but it signs and verifies a message exactly as given, so
`tools/slhdsa_prehash.py` builds the message FIPS 205 algorithm 23 signs, and
OpenSSL checks this library's twelve HashSLH-DSA certificates against it (the
reverse direction is in the unit tests' fixtures).

Past the encodings, `make check-oracle` runs differentials on populations it
makes, and each has a short list of *declared* differences: a disagreement
that is not on the list fails, and a declared difference that no longer
happens fails too, because a list that describes nothing is how a rule gets
dropped without anyone deciding to.

| Comparison | Population | Declared differences |
| --- | --- | --- |
| Private keys written here (`openssl pkey`, `pkeyutl -verify`) | RSA-2048 and -4096, P-256, P-384, P-521, Ed25519, ML-DSA-44, -65 and -87 from each of the three private key forms, and SLH-DSA's twelve sets: OpenSSL makes the key; this library reads it and writes it, plain and encrypted over every cipher and PRF it writes, and OpenSSL reads each with the same public key; OpenSSL encrypts it and this library opens it. An RSA key generated through `security` is checked with `pkey -check`. Signatures over a digest, under every RSA and ECDSA scheme and across curves, verify | None. The pinned release has no HashSLH-DSA, whose written form is the pure one's |
| Names (`-checkhost`, `-checkip`, `-checkemail`) | A DNS name, wildcard, common-name and address certificate against about forty references each | A partial wildcard (`f*.example`), which OpenSSL matches and RFC 9525 does not; an absolute name (trailing dot), which this library treats as the same name and OpenSSL refuses |
| IP literals (Python's `ipaddress`) | Fifty valid and invalid IPv4 and IPv6 texts, parsed bytes compared. OpenSSL's command line cannot judge this: it prints "does match" for text it cannot parse | A zone id (`fe80::1%eth0`), which Python reads and a certificate has no use for |
| CMS SignedData (`openssl cms -sign`, `openssl dgst -verify`, `pkeyutl -verify`) | Messages signed with RSA, P-256, P-521 and Ed25519 keys: detached, attached, streamed with indefinite lengths, by subject key identifier, without attributes, CAdES, and by two signers. The content and certificates taken out must be the ones put in, and OpenSSL must verify each signature over exactly the octets this library reports for it, and the message digest must be the content's. A message whose attributes are signed out of DER order is also made: the received form must verify and the DER form must not A second comparison judges verification and construction. Over RSA (PKCS #1 v1.5, PSS, by key identifier, without attributes), P-256, P-384, P-521, Ed25519, ML-DSA-44 and -87 and SLH-DSA with SHA-2 and with SHAKE, attached and detached: what this library signs `openssl cms -verify` accepts, and what OpenSSL signs this library finds intact, verifying and without problems; a changed content, signature or signed attribute is refused; signed attributes exchanged between two messages do not verify; an added unsigned attribute leaves the signature good in both; a SHA-1 or MD5 signature verifies here and is marked weak; and a certificate with the signer's name and another key, put beside the signer's, is not picked without a signingCertificate hash | What `openssl cms -verify` itself does with that message is printed, not judged. A message without signed attributes under Ed25519 or ML-DSA: `openssl cms -verify` refuses it, having no way to verify such a key over content, so the signature is judged with `openssl pkeyutl -verify -rawin`; the comparison fails once OpenSSL accepts the message |
| CMS EnvelopedData and AuthEnvelopedData (`openssl cms -encrypt`, `-decrypt`) | Each side decrypts what the other encrypted, for RSA (v1.5, OAEP with SHA-1 and SHA-256, by issuer and by key identifier), ECDH on P-256, P-384, P-521 and brainpoolP256r1, P384r1 and P512r1, and a shared key, with AES-CBC and AES-GCM at each key size; OpenSSL's Triple DES, DES, RC2 and RC4 messages; password recipients (OpenSSL reads every content cipher written here that its `cms` implements, which is all but AES-CCM and ChaCha20-Poly1305; this library reads its AES-CBC and Triple DES ones, which is what it writes); and one message to several recipients opened by OpenSSL as each | OpenSSL 3.5.7's `cms` does not do ChaCha20-Poly1305 content, which therefore has no comparison, and neither encrypts nor decrypts for X25519, X448 or ML-KEM recipients. X25519 and X448 messages are composed and taken apart with its `pkeyutl`, `kdf` and `enc` commands instead (X9.63 and HKDF, with and without ukm), the DER and RFC 3394 around them being `montgomery_cms.py`'s own; ML-KEM has no comparison with AES-CBC or AES-GCM content (AES-CCM is the next row) |
| CMS AuthEnvelopedData with AES-CCM (Bouncy Castle 1.80) | Each side opens what the other made, at each key size, for RSA (v1.5 and OAEP by issuer and serial number; by key identifier, this library's with OAEP and Bouncy Castle's with v1.5), ECDH on P-256, P-384, P-521 and brainpoolP256r1, P384r1 and P512r1, a shared key, a password and ML-KEM-512, -768 and -1024; Bouncy Castle's messages with every nonce length from 7 to 13 and every tag length RFC 5084 names, with and without an authenticated content type, under AES-128 with a shared key only, those with 4- and 6-octet tags refused here until the caller lowers the minimum; and an altered tag, which both refuse | X25519 and X448 recipients have no comparison with AES-CCM content: Bouncy Castle 1.80 refuses this library's messages and cannot make one. Their key management, which does not depend on the content cipher, is judged with AES-CBC content in the row above. What this library writes with an authenticated attribute is judged only in the other direction: the example program builds none. Keys and certificates are OpenSSL's. One implementation judges, and no published AES-CCM CMS message is used |
| RFC 3161 time-stamps (`openssl ts`) | This library's requests, with and without certReq, and OpenSSL's with SHA-256, SHA-384 and SHA-512 are answered by `openssl ts -reply`. Each answer, and the token alone, is verified here and by `openssl ts -verify`, and both must accept it; a request with another nonce or another imprint, other data and a damaged signature both must refuse. A refused MD5 request is read as a refusal with its failure bit | A certificate that breaks RFC 3161 2.3: `openssl ts -reply` will not sign with one, so those rules are tested against tokens the unit tests sign |
| Chains (`openssl verify`) | A root, two intermediates and a leaf, with reorderings, extras, a missing link, an unknown root, expired and not-yet-valid certificates, a re-issue, a pathLen violation, a dNSName name constraint, directoryName name constraints (inside and outside a subtree, a subtree matched only by the last RDNs, other case, two permitted subtrees, an excluded subtree inside a permitted one, subjectAltName directoryNames), rfc822Name constraints (host, domain and mailbox bases, case on each side of the "@", the subject's emailAddress beside a subjectAltName, a name that is not a mailbox, SmtpUTF8Mailbox in and out of a host and under mailbox bases), URI constraints (userinfo and port, the domain itself, no authority), iPAddress constraints (inside, outside, the other family), dNSName leading-dot bases, a wildcard, a host-like commonName with no dNSName (outside a permitted domain, a single label, beside only an IP address), a registeredID constraint with and without a registeredID name, an issuer named in another case, spacing and string type than its CA's subject, extended key usage, a non-CA signer, an impostor, an expired anchor | 1024-bit RSA and SHA-1 links, which this library refuses and OpenSSL's default level does not; a cross-signed intermediate where the usable one comes after the unusable one, which this library finds and OpenSSL does not go back for. Name constraints, where this library refuses and OpenSSL accepts, each the reading that fails closed (`design.md`, "Name constraints"): a mailbox at an address literal under an rfc822Name exclusion; an SmtpUTF8Mailbox at an excluded mailbox's domain; a URI with an IP host under a URI exclusion (RFC 5280 requires the rejection); a trailing dot on a dNSName or a URI host under an exclusion of that host; an IPv4-mapped address under an excluded IPv4 range; an excluded leading-dot dNSName's own domain; a wildcard dNSName that stands for an excluded host; a wildcard commonName under a dNSName exclusion |
| Certificate policies (`openssl verify -policy -explicit_policy -inhibit_map -inhibit_any -policy_print`) | Every PKITS 4.8 to 4.12 path, and fourteen generated paths (an anchor carrying policy extensions of its own, requireExplicitPolicy counted down past a self-issued CA, one-to-two and chained mappings, inhibitPolicyMapping and inhibitAnyPolicy in and out of reach, a tree that grows by three per level), each under ten combinations of the initial inputs: verdict, user-constrained set and explicit-policy indicator compared. OpenSSL reads no `-policy` as an empty initial set, so the default is passed as `-policy 2.5.29.32.0`. When both refuse, the two reasons must be a listed pair: no policy surviving where one is required; a CA that maps from or to anyPolicy, refused at parse here and at verification by OpenSSL; or each side's own bound on the tree | An intermediate that asserts only anyPolicy and maps a policy, under initial-any-policy-inhibit: RFC 5280 6.1.3 (d)(2) ignores the anyPolicy, so the tree ends there; OpenSSL counts the mapped policy as asserted |
| Signatures | Every scheme `key.h` has, on a fresh key of each kind, under the TLS 1.3 reading, and ECDSA under the TLS 1.2 reading with SHA-256, SHA-384 and SHA-512 on each of P-256, P-384 and P-521: this library signs and OpenSSL verifies, OpenSSL signs and this library verifies, and a damaged signature is refused by both | None |
| Revocation (`openssl verify -crl_check`, `-crl_check_all -use_deltas -extended_crl`, `openssl ocsp`) | NIST PKITS 4.4, 4.14 and 4.15, each path with its lists, where this library must also give PKITS's answer; lists `openssl ca` writes over a root, a sub-CA and a leaf for every reason it knows (certificateHold among them), the reason code compared with what `openssl crl` reads, and issuingDistributionPoint lists of only user and only CA certificates checked against the leaf and the sub-CA; lists the unit tests' builder writes (`testCrl`'s `CrlOracle.WriteThePopulations`, run by the oracle into its scratch directory), each with the answer RFC 5280 6.3 gives, which this library must also give: deltas that revoke, that lift a hold with removeFromCRL, that are empty, that stand alone (revoking, empty, and removing the certificate), and that keep a stale complete list (or, stale themselves, do not); an expired list that names the certificate for keyCompromise or with no reason, where OpenSSL must report both that the list has expired and that the certificate is revoked and this library revokes and says that the list is stale, and one that names another certificate, no evidence to either; two complete lists with no cRLNumber of which one names the certificate, in force and expired, issued before and after the other; indirect lists with and without their CRL issuer in the pool, a list partitioned by onlySomeReasons, whole and with one part missing, a list of 20,000 entries, lists signed by a key of the certificate's own CA or of an indirect CRL's issuer whose certificate has cRLSign and is no CA, or has no keyUsage and is no CA, or is a CA without cRLSign, and a list that the certificate it is about signed; and `revoke path` refusing a list it cannot read or past `max_crl_bytes`, and too many pool certificates, and leaving out a list that does not parse; a CA with a good and a revoked leaf; a CRL and a CRL with a damaged signature; OCSP good, revoked, unknown, delegated (its own status read from the CA's CRL), a responder with id-pkix-ocsp-nocheck found in the response's certs, a responder with no OCSP signing, another CA of the same name, another CA's responder, a byKey ResponderID (`-resp_key_id`), a SHA-384 CertID for the good and the revoked leaf. Requests built here: read back by `openssl ocsp -req_text` (SHA-1 with no nonce by default, SHA-256 with a nonce); the nonce echoed by OpenSSL and accepted by both, and refused by both against another request's nonce (OpenSSL by its own nonce verdict, not any failure); the GET URL decoded back to the request; and a round trip, the request sent over HTTP to `openssl ocsp -port` on 127.0.0.1 inside the container and its answer checked here with the nonce required | A delegated responder with no id-pkix-ocsp-nocheck and no CRL that covers it: OpenSSL calls the answer good, and this library reports `GCERT_REVOCATION_RESPONDER_UNCHECKED` with the responder's certificate, because RFC 6960 4.2.2.2.1 leaves the responder's own revocation to the client and nothing here has checked it; PKITS 4.4.21, a list whose signer is revoked: both refuse, OpenSSL calling the certificate revoked and this library the list unusable (`GCERT_REVOCATION_SIGNER`); PKITS 4.14.30, valid by PKITS: OpenSSL does not build the indirect CRL issuer's path and refuses it; PKITS 4.4.15, a negative serial: this library refuses the certificate (RFC 5280 4.1.2.2), OpenSSL finds it on the list; a delta offered with no freshestCRL on the certificate or the complete list: this library reads it (freshestCRL is the reason to fetch a delta, and the caller has), OpenSSL ignores it; a delta that revokes the certificate with no complete list: this library revokes, because RFC 5280 6.3.3 (i) looks on the delta first, and OpenSSL finds no CRL; an expired list that revokes the certificate, issued after a list that is still in force and does not name it: this library revokes, by the later of the two, and OpenSSL reads only the one in force and accepts the certificate; an expired list with the certificate on hold: OpenSSL reports the expiry and "certificate revoked", as for every other reason, and this library calls the list no evidence, because a hold may have been lifted since (RFC 5280 5.3.1); a list whose signer has no keyUsage and a basicConstraints that says it is no CA: OpenSSL takes it, as RFC 5280 6.3.3 (f) allows ("If a key usage extension is present in the CRL issuer's certificate, verify that the cRLSign bit is set"), and this library refuses it on purpose, because any end entity's certificate could sign lists otherwise; a list that revokes the certificate, whose signer has a keyUsage without cRLSign: both refuse the signer, and `openssl verify`, which goes on after an error, also calls the certificate revoked. `openssl verify` has no soft fail and refuses for any expired list, so when the expired list is all it has, only the reported reason differs |

The primitives under these encodings are judged in `security`, against
OpenSSL and Wycheproof there. This library does not carry Wycheproof: none of
its data is a signature or a cipher test vector.

`make test` does not run a container. A checkout with no container runtime
still builds and tests. The differential is a separate target, and that
target fails closed.

## The images

`localhost/ghoti-certificate-oracle-openssl:3.5.7`, built from
`tools/oracle/containers/openssl/Containerfile`, and
`localhost/ghoti-certificate-oracle-bc:1.80`, built from
`tools/oracle/containers/bouncycastle/Containerfile`: Bouncy Castle 1.80, which
is asked about CMS with AES-CCM, because OpenSSL 3.5.7's `cms` refuses it
("unsupported cipher"). `tools/oracle/BcCms.java` is the program over it; the
java launcher compiles it from the mounted tree. It rests on the same base and
snapshot as the table below, with `openjdk-21-jdk-headless=21.0.12.1+1-1~deb13u1`
and `libbcprov-java`, `libbcpkix-java` and `libbcutil-java` at `1.80-3`.

```
make oracle-build
make check-oracle
```

The gate runs under a rootful engine or a rootless one. The reference writes
keys into a scratch directory that the gate then reads, and OpenSSL makes a
private key readable by its owner only, so `oracle_env.py` first has the
container write one file and looks at its owner: when it is not the caller,
every later run is given `--user` with the caller's ids.

`oracle-build` uses `docker build`. The tag is local. `oracle_env.py` does
not pull an image whose name starts with `localhost/`; a missing image is
an error that names `make oracle-build`.

The finished image has no digest to pin. Two builds of one Containerfile
are not two copies of one image. What is pinned is everything the build
reads, and the run-time check runs whether the probe is inside the
container or on the host (`GHOTI_ORACLE_MODE=host`).

| What | Pin |
| --- | --- |
| Base | `docker.io/library/debian:13-slim` at `sha256:7792b1f7702a86946cd518db72b6a407302c3e9bc1635634368b878189e8221c` |
| Archive | `snapshot.debian.org` at `20260918T000000Z`: `trixie`, `trixie-updates` and `trixie-security`. A snapshot does not move, so the package pin goes on resolving. |
| Package | `openssl=3.5.7-1~deb13u2`, a `trixie-security` revision. Main may still be on an older openssl, and an unpinned install would take it. |
| Reported version | `OpenSSL 3.5.7` followed by a space. `OpenSSL 3.5.70` does not match. |

This is the same OpenSSL as `security`'s image, on purpose: two libraries that
each judge a parser by it should be asking one reference. Raising the pin is
deliberate, and moves the snapshot with it: an oracle that moved on its own
would change the meaning of a difference.

The container engine, not the gate, owns a running reference, so a gate that is
killed would leave it running. Each container therefore runs with `--init`,
its command under `timeout --signal=KILL`, and `tools/oracle/lifetime.py`
removes by name the ones a gate registered when it exits or gets SIGTERM or
SIGINT. `make test` checks without an engine that the two safeguards' plants
still apply; `make check-container-lifetime` kills a harness holding a
container, requires the container to go, and removes each safeguard in turn to
see that control fail.

## What `check-oracle` runs

`GHOTI_ORACLE_REQUIRED=1`, so a missing runtime, a missing image, or a probe
that exits non-zero is a failure. The probe is `tools/oracle/openssl_kat.py`,
and the helpers are the `examples/` programs `make check-oracle` builds and
passes in `GCERT_*_BIN`.

## The committed corpus

`tests/data/vectors/` holds known-answer files the unit tests score, with no
container: `der`, `pem`, `pkcs8`, `x509`, `crl`, `ocsp` and `pkcs12`.
`tests/data/vectors/MANIFEST` is the SHA-256 of each file. `check-foundation`
recomputes those hashes. A vector file that is edited without updating the
manifest fails the build, which is the property a hand-edited expected digest
would not have.

`tools/make-cms-fixtures.sh` makes the CMS messages in `tests/data/cms`, in
the pinned image; `tests/unit/test_cms.cpp` and
`tests/unit/test_cms_verify.cpp` read them.

`tools/make-tsp-fixtures.py` makes the time-stamp queries, responses and
certificates in `tests/data/tsp` with `openssl ts`, for
`tests/unit/test_tsp.cpp`. `tools/make-weak-fixtures.py` makes the MD5 and
SHA-1 revocation evidence in `tests/data/weak`.

`tools/make-brainpool-ed448-fixtures.sh` makes the Brainpool and Ed448
chains, lists, responses, signed messages and time-stamps in
`tests/data/brainpool`, for `tests/unit/test_brainpool_ed448.cpp`: each is
signed by OpenSSL and verified here. `tools/make-brainpool-key-fixtures.sh`
makes private keys in `tests/data/brainpool-keys`, for
`tests/unit/test_brainpool_ed448_keys.cpp`, which writes what it signs to
`GCERT_TEST_OUT` when that is set, for OpenSSL to verify. OpenSSL 3.5 signs no message without
signed attributes under Ed448 and no Ed448 time-stamp, so neither is
compared.

`tests/data/certs/` holds the certificates, keys and archives the tests read.
The older fixtures have no generator and were made by hand with OpenSSL;
`tools/make-p521-fixtures.sh` makes the P-521 lists, responses, archive
and cross-curve chains in `tests/data/p521`. `tools/make-fixtures.sh`
makes the policy fixtures, and `tools/make-ocsp-ext.py` the OCSP one
with a critical extension.
