# Ghoti.io Certificate

Certificates and keys in C: strict DER, PEM, PKCS#8, PKCS#12, X.509 with
path validation and issuance, a certificate revocation list, and a basic
OCSP response and the request for one; and what a verifier builds on them: a trust store, path
building from whatever a peer sent, name verification as RFC 9525 has it,
the revocation checks a verifier applies, private keys that sign by scheme,
and what a certificate says about who holds it. The cryptography under them
is [security](https://github.com/Ghoti-io/security)'s. Fetching a list or a
response, and a handshake, are not here.

This library began as the certificate half of `security`: the code was moved
out of it on 2026-10-06 without a change in behaviour, tests and fixtures with
it. `security` is the primitives layer and this is what is built on it. What
this library has added since is in [Status](#status).

## What it reads and writes

This is what the library implements. A scheme that should not be used for
new work says so here and names the alternative. The headers say the same thing
next to the function.

| Format | |
| --- | --- |
| DER | One strict value. The reader does not allocate. An indefinite length, a non-minimal length or tag, and a truncated value are refused. |
| PEM | The first block in, and one block out. |
| PKCS#8 | An unencrypted key, or PBES2. PBES1 is opened so an old key can be read. A new encrypted key is PBES2 with AES. |
| PKCS#12 | A PFX, and it must carry a MacData: an archive with none is unauthenticated and is refused. A new encrypted bag is PBES2 with AES. The older schemes are opened so an old archive can be read. |
| X.509 | One certificate, a signature check, and a path the caller has already arranged, at a time the caller supplies. The path refuses MD5 and SHA-1, an RSA key below 2048 bits, and an expired anchor, checks the leaf's extendedKeyUsage against a purpose the caller names (and reports every purpose it lists by OID, for a caller matching a purpose that has no named bit), and applies name constraints on every form RFC 5280 defines a comparison for (directoryName, dNSName, rfc822Name and RFC 9598 mailboxes, URI, iPAddress), refusing a certificate that carries a name of a form it does not compare only when that form is constrained. The extensions revocation and stapling need are read strictly and reported entry by entry: authorityInfoAccess (where to ask OCSP and where the issuer's certificate is), cRLDistributionPoints and freshestCRL (where the lists are, with a relative name, reasons and an indirect issuer reported as written), the TLS feature extension (must-staple), and id-pkix-ocsp-nocheck. A CA's TLS feature list binds the certificates it issues, as RFC 7633 section 4.2.2 says. Distinguished names are compared as RFC 5280 section 7.1 and RFC 4518 say, everywhere one is compared, by one function that is also public. |
| Issuance | A certificate signed with P-256, P-384, Ed25519, or RSA, carrying a basicConstraints, a subjectAltName with a name, an address, a URI and a mailbox, the key identifiers, and any further extensions the caller encodes. What is issued is parsed before it is returned, so an extension that does not parse is refused. |
| Trust store | A set of anchors, from DER, a PEM bundle, a file, or the operating system's list (a file on Unix, the ROOT store on Windows), found by subject with the key identifiers breaking ties. A bundle load counts what it could not read and carries on. |
| Path building | From a peer's chain in any order, with extras and gaps: the trust anchors first, then the pool, every candidate that reaches an anchor handed to the path check, whose verdict is the answer. The pool and the search are bounded. A refusal says why. |
| Certificate policies | RFC 5280 section 6.1's valid-policy tree over a path, with the caller's initial policy set and its three inhibit and explicit flags; the answer is the set of policies the path is valid for. certificatePolicies, policyMappings, policyConstraints and inhibitAnyPolicy are checked against RFC 5280's profile. The tree is bounded. |
| Names | RFC 9525: a DNS name, an IP address, a URI, a mailbox. A wildcard is the whole leftmost label and matches one, and needs two labels after the star. The common name is not read unless asked. |
| CRL | Parse a list of any size up to a bound (64 MiB by default) as a view, with every CRL and entry extension RFC 5280 defines; index it for lookup (log n within each certificateIssuer group, the groups compared one by one: one group unless the list is indirect); and check a certificate against the lists the caller has, as RFC 5280 6.3 says: distribution-point scope, reasons, indirect lists, delta CRLs, holds and removeFromCRL, a CRL issuer found in a pool with its own path to the same anchor and its own revocation checked, and the reason code, revocation and invalidity dates reported. |
| OCSP | A basic response, with `producedAt`, `thisUpdate` and `nextUpdate`, its ResponderID, the certificates it carries, its nonce and a revocation reason. Checked for a certificate as RFC 6960 says: the signer chosen by the ResponderID among the caller's local responders, the issuer and a delegated responder (signed by the issuer, OCSP signing, digitalSignature when it has keyUsage, in force), and a delegated responder's own revocation read from id-pkix-ocsp-nocheck or the CRLs the caller supplies, read together; every entry for the certificate read under any of the four CertID hashes, and entries that disagree refused; fresh, and a status that is not unknown; a nonce in the response matched against the caller's request, and its absence refused only when the policy requires a nonce. A request built with the CertID hash and nonce the caller chooses, and the URL for an HTTP GET. |
| Revocation of a path | Every certificate of a validated path but the anchor, against every local source at once: the staples, a store of CRLs and OCSP responses, and the answers the caller fetched. A revocation from any source wins over every good answer, and an unsatisfactory staple is reported even when another source decides. The result is one verdict (checked, unchecked under soft or hard fail, revoked, or a bad staple), an outcome for each certificate, and what to fetch for each it could not decide: an OCSP request with a nonce only when asked for, then the OCSP, CRL and delta URLs, `http:` marked fetchable, and the distribution points of a delegated responder or CRL issuer whose own status is unchecked. A budget of signature verifications bounds a hostile path. The store is thread-safe, keeps loaded evidence and evicts fetched evidence least recently used, supersedes a CRL by cRLNumber, never returns an expired entry, and verifies each entry once per issuer key. Hard fail by default; soft fail is the caller's choice. |
| Keys | A private key from PKCS#8, or PEM (PKCS#8, encrypted, PKCS#1, SEC1), that signs with a named scheme and is wiped when freed; and the check of a signature against a certificate's key. Schemes are read as TLS 1.3 reads them, or, through the `_tls12` functions, as TLS 1.2 does, where an ECDSA scheme names only its hash and the key may be on either curve. |
| Identity | Every subjectAltName entry, and the attributes of a subject or issuer name. Reports; the policy is the caller's. |

A critical extension the parser does not understand is rejected. The
pointers in a parsed result address the caller's buffer.

## Before you call it

- Results are `GCERT_Result`. The primitives under this library return `GSEC_Result`, and nothing here hands one to the caller: a signature that does not verify is `GCERT_ERR_MISMATCH`, and `GCERT_OK` is the only success. The two enums have the same members, and `src/core/sec_result.h` is the one place one becomes the other.
- `gcert_x509_path` is where a trust policy lives: MD5 and SHA-1 links, RSA keys below `GCERT_X509_RSA_MIN_BITS`, and an anchor outside its own validity period are `GCERT_ERR_UNSUPPORTED` or `GCERT_ERR_MISMATCH` there, while `gcert_x509_signed_by` still verifies a weak signature so an old certificate can be identified before it is refused. Pass a `GCERT_X509_EKU_*` purpose, or check it yourself with `gcert_x509_purpose`: without one, a certificate issued for e-mail is a valid TLS certificate as far as the path is concerned.
- `gcert_x509_path` and `gcert_chain_build` process certificate policies with RFC 5280's default inputs, so a certificate's own requireExplicitPolicy can refuse a path. To ask which policies a path is valid for, or to require some, call `gcert_x509_path_policy` or `gcert_chain_build_policy`. A path whose policy tree passes `GCERT_Limits::max_policy_nodes` is `GCERT_ERR_LIMIT`.
- `gcert_x509_path` takes exactly one anchor and an ordered path, **anchor's side first**. A verifier has a store and a peer's chain in any order: that is `gcert_chain_build`, and its answer is `gcert_x509_path`'s.
- A path says the chain is good. It does not say the certificate is for the host you meant: `gcert_x509_verify_host` does, and a client needs both. It does not say the certificate is not revoked: `gcert_revocation_check_path` does, from the evidence the caller has and the store, and says what to fetch when that is not enough. "No usable evidence" **refuses** unless the policy says otherwise.
- Names compare ASCII, and a name that is not ASCII is `GCERT_ERR_INVALID`. Turning an internationalised name into its A-label is the caller's. `*.co.uk` is a wildcard that matches `a.co.uk`: there is no public-suffix list here.
- Loading the operating system's roots only enumerates them. A bundle is read leniently (the entries this library cannot parse are counted and skipped), and what the platform keeps beside its list is not carried over.
- A zero in a `GCERT_Limits` field added since the first release means the default, so a struct filled field by field by older code stays valid.
- `NULL` for an allocator is cutil's default. `NULL` for limits is `gcert_limits_default`, which caps a password-based derivation at `GCERT_PBE_ITERATIONS_DEFAULT` iterations. That is the cap to lower when the files come from outside: the iteration count is in the file, and the default ceiling is about nine seconds of CPU.
- A successful `gcert_pkcs8_decrypt` is not an integrity check. PBES2 with a CBC cipher, and every PBES1 scheme, has no MAC.
- A zero length is success and does not read the pointers. A null pointer with a positive length is `GCERT_ERR_INVALID`.
- `gcert_result_string` returns one of a fixed set of static strings. There is no function that prints a key.
- `gcert_selftest` runs a known answer for DER, a PEM round trip, an IPv6 literal, and the revocation decision. The parsers with no writer have their known answers in the vector files.
- A `GCERT_Key` holds secret bytes in one allocation and wipes them when freed or when a load fails; the PEM loader wipes what it decoded. An RSA key is checked at load by signing and verifying, because a damaged PKCS#8 file can still parse.

## Examples

```c
#include <ghoti.io/certificate/certificate.h>
#include <stdio.h>

int main(void) {
  GCERT_Result result = gcert_selftest();

  if (result != GCERT_OK) {
    fprintf(stderr, "selftest: %s\n", gcert_result_string(result));
    return 1;
  }
  return 0;
}
```

It prints nothing. A zero exit status is the self-test succeeding. The
programs under `examples/` each read one format and print what they found;
`make check-oracle` runs them against OpenSSL.

What a client does with a server's certificate, in order. Nothing here
fetches, and nothing here decides what the time is. `examples/verify.c` is the
first half of this as a program (`verify chain.pem www.example.com`), and
builds with `make examples`:

```c
GCERT_TrustStore * store;
GCERT_Chain chain;

gcert_trust_new(NULL, NULL, &store);
gcert_trust_add_system(store, NULL, NULL);

/* leaf and pool are the DER the peer sent; now is the caller's clock. */
if (gcert_chain_build(store, leaf, leaf_len, pool, pool_lens, pool_count, now,
        GCERT_X509_EKU_SERVER_AUTH, NULL, &chain) != GCERT_OK) {
  /* chain.failure says why: unknown issuer, bad signature, expired, ... */
}
GCERT_X509 cert;
gcert_x509_parse(leaf, leaf_len, &cert);
if (gcert_x509_verify_host(&cert, "www.example.com", 15, NULL) != GCERT_OK) {
  /* the certificate is good and is for someone else */
}
/* The path's revocation status, from a store and what was stapled: */
GCERT_RevocationCheck in = {0};
GCERT_RevocationResult * rev = NULL;
/* The chain's certificates, parsed, leaf first and the anchor last: the
 * reverse of gcert_x509_path, which takes the anchor's side first. */
in.path = path;
in.path_len = path_len;
in.store = revstore;       /* from gcert_revstore_new, shared across checks */
if (gcert_revocation_check_path(&in, now, &rev) != GCERT_OK) {
  /* a malformed call, a bound passed, or out of memory: rev is NULL, and
   * nothing was decided, so refuse */
} else if (rev->verdict != GCERT_PATH_CHECKED) {
  /* revoked, a bad staple, or no usable answer and the policy is hard fail
   * (the default); rev->targets says what to fetch and ask again with */
}
gcert_revocation_result_free(rev);
```

## Compile and link

Once the library is installed, pkg-config carries the include path, the
library, and its dependencies:

```bash
cc -o show show.c $(pkg-config --cflags --libs ghoti.io-certificate-0)
```

The module name ends in the major version, `-0` for this release, so two
majors can be installed side by side. A build made with `make BRANCH=-dev`
installs `ghoti.io-certificate-dev` instead.

## Building the library

[cutil](https://github.com/Ghoti-io/cutil),
[security](https://github.com/Ghoti-io/security) and
[unicode](https://github.com/Ghoti-io/unicode) must already be installed
where pkg-config can see them. A dependency it cannot find is a hard error
naming the fix.

```bash
make
make test
sudo make install
```

From the parent of a suite checkout, which installs the dependencies first:

```bash
./suite/install.sh
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/certificate test PREFIX="$PWD/.local"
```

`make test` is the suite: the unit tests, and the symbol, aliasing, stamp,
secret, hardening, depfile, static-analysis, foundation and fuzz-flag gates.
Each of those is written so that it fails when the thing it guards stops being
true - most of them by planting a violation and requiring it to be reported.
`make help` lists the rest.

| Target | What it does |
| --- | --- |
| `make test-asan` | Rebuild with ASan and UBSan and run the suite |
| `make test-valgrind` | Run the suite under Valgrind |
| `make analyze` | GCC's `-fanalyzer` over `src/`, slower than the gate |
| `make check-oracle` | Differentials against pinned OpenSSL, in a container |
| `make oracle-build` | Build that container |
| `make fuzz` | Build and run the libFuzzer harnesses |
| `make docs` | The Doxygen manual, into `./docs` |

`make test` does not run a container. `make check-oracle` fails if the
image is missing. `make test` needs the NIST PKITS data, which
`tools/pkits/fetch.sh` downloads once and checks against a pinned hash;
without it the PKITS test fails and says to run the script.

## The API

Everything is prefixed `gcert_` / `GCERT_`, under
`<ghoti.io/certificate/...>`. `<ghoti.io/certificate/certificate.h>` is the
umbrella.

- **`der.h`**, **`pem.h`** — the two encodings everything else sits on. `gcert_pem_next` walks a bundle.
- **`pkcs8.h`**, **`pkcs12.h`** — a private key, and an archive holding one.
- **`x509.h`**, **`crl.h`**, **`ocsp.h`** — a certificate and its path (name constraints, certificate policies, the comparison of names, extendedKeyUsage by purpose or by OID), a revocation list, and a response.
- **`trust.h`**, **`chain.h`** — a set of anchors, and a path from a peer's certificates to one.
- **`names.h`**, **`identity.h`** — whether a certificate names what you were given, and who it names.
- **`revocation.h`** — a path's revocation status and the evidence store, and under them the checks that make a CRL or an OCSP response count.
- **`key.h`** — a private key that signs by scheme, and the matching check for a certificate, under the TLS 1.3 or the TLS 1.2 reading of the scheme.
- **`selftest.h`** — `gcert_selftest`.
- **`allocator.h`** — `GCERT_Allocator`, which is cutil's `GCU_Allocator`.
- **`core.h`** — the result codes and `GCERT_Limits`.

## Dependencies

Found through pkg-config, and the installed `.pc` file names them, so a
program that links `ghoti.io-certificate-0` links these too.

- [ghoti.io-security](https://github.com/Ghoti-io/security) — the hashes,
  HMAC, PBKDF2, the ciphers the old schemes name, and the signature
  algorithms a certificate is checked and issued with.
- [ghoti.io-unicode](https://github.com/Ghoti-io/unicode) — the
  normalization, case folding and character properties RFC 4518's
  comparison of distinguished names needs.
- [ghoti.io-cutil](https://github.com/Ghoti-io/cutil) — the allocator.

## Documentation

| Page | What it settles |
| --- | --- |
| [documentation/design.md](documentation/design.md) | What each call guarantees, what moved from `security` and what did not, and what is planned |
| [documentation/oracles.md](documentation/oracles.md) | The pinned OpenSSL image, and what `make check-oracle` asks of it |

`make docs` builds the manual from the headers.

## Status

On 2026-10-06 the code was `security`'s certificate code as it stood at
`security` commit `7c810c2`, moved without a change in behaviour. The same day
it gained the pieces a TLS verifier needs: a trust store, path building, names
as RFC 9525 has them, identity extraction, the revocation checks and their
decision, and keys that sign by scheme. Since then, ECDSA certificate
signatures are verified with SHA-256, SHA-384 or SHA-512 on either curve, and
keys sign and verify by the TLS 1.2 reading of a scheme as well as the
TLS 1.3 one; every extendedKeyUsage purpose can be read by its OID; and
distinguished names are compared by RFC 4518's preparation rather than byte
for byte, with directoryName name constraints applied as RFC 5280 says (they
were matched against the wrong end of the name), rfc822Name, URI and
iPAddress name constraints applied (a certificate under one was refused as
unsupported), and certificate policies processed as RFC 5280 section 6.1
says (certificatePolicies was read and not enforced). The NIST PKITS
name-chaining, name-constraint and certificate-policy paths are part of
`make test`, the policy paths with each sub-test's initial inputs.

What is measured, on 2026-12-07 under GCC 16.2.0 (clang 19.1.7 for the
fuzzers): `make test` is 280 tests in 23 binaries and nine gates;
`make test-asan` and `make test-valgrind` are clean, and each was seen to
fail on a planted heap overflow, a planted leak and, for UBSan, a planted
oversized shift; `make check-oracle` agrees with OpenSSL 3.5.7 except where
a difference is declared (see [oracles.md](documentation/oracles.md));
fourteen fuzz harnesses replay their seeds and then ran 60 seconds each
(226 million inputs in all, the fewest 352 thousand for key loading) without
a trap, and the fuzz build was seen to fail on the same planted overflow and
shift; `make coverage` is 87.5% of 6,124 lines, and 94.4% to 95.8% for the
name comparison, the name constraints and the policy processing; the library
exported 65 functions then, 69 after the four walks of the revocation
extensions, 75 after the OCSP request and the response's ResponderID,
certificates and nonce, and exports 79 since the CRL index and the
freshestCRL and authorityInfoAccess walks of a list (2026-12-08), and 87
since the path check and the evidence store. With the CRL check, `make test`
was 352 tests in 24 binaries under GCC 16.2.0 and `make check-oracle` agreed
with OpenSSL 3.5.7 except where declared; with the path check it is
405 tests in 26 binaries, `make test-tsan` is clean, and the signing
harness `fuzz_revocation_signed` ran 60 seconds in each of its two modes
without a trap. The other sanitizer, fuzz and coverage figures above were
not measured again.

The revocation code under the heavy gates, once over the final code
(2026-12-09, GCC 16.2.0, clang 19.1.7 for the fuzzers): `make test` is
461 tests in 26 binaries (one skipped: the writer of the CRL oracle's
inputs, which runs under `make check-oracle`);
`make test-asan` and `make test-valgrind` (all 26 binaries, no error and
no leak) are clean, and `make test-tsan` was clean before the three fixes
below, none of which touches the store's locking; every fuzz harness replayed its seeds
and then ran 300 seconds, `fuzz_revocation_signed` 300 seconds in each mode
as well (277 million inputs in all, the fewest 7,709 for signed OCSP
responses), without a trap; and `make coverage` is 92.7% of 9,790 lines,
97.8% to 99.8% for the revocation checks, the store, the CRL and the OCSP
response, where every line left never executed is a defensive arm whose
reason is in [documentation/design.md](documentation/design.md).
The cross-architecture check described below gave the host's answers on all
seven targets at this code, and caught each of its four plants.
Under wine, 460 tests ran (the two that read a Unix bundle directory are
not built there, and one for the Windows store is) and all passed but the
same one skipped.
The gates found three defects, each fixed with a test: a DER read that
failed left the caller's view partly unwritten, which a caller testing a
field beside the result read; a block allocated to be wiped carried what
the stack held into its header; and a delegated responder's own CRL check
allocated from the default allocator rather than the path check's.

Across architectures, on the same day: the library and its dependencies
compile under `-Werror` with GCC 16.2.0 for x86-64, i686, aarch64, s390x,
powerpc64, powerpc and sparc64 (32-bit, big-endian and strict-alignment
targets, run under qemu-user, which is not hardware), and what the library
answers about every NIST PKITS certificate (parsing, extendedKeyUsage by
OID, every pair of names compared, and every end-entity certificate's path
built under four sets of policy inputs, with name constraints applied) is
identical on all seven, while a planted case-folding, policy-mapping,
excluded-subtree or extendedKeyUsage defect changes it.

The heavy gates found two defects, both fixed with a test: the ASan build
did not compile under GCC 16 (a test helper's `snprintf` was a
`-Wformat-truncation` error at `-O1`), so the sanitizer gate could not run
at all; and once it compiled, UBSan showed that a path with the most
intermediates `GCERT_X509_CHAIN_MAX` allows stored its leaf one element past
the end of the path's arrays, since certificate policies were added.

What building the new pieces found in code that was already here, all fixed:
the documented order of `gcert_x509_path`'s intermediates was backwards (a
caller who followed it got a refusal); the signature algorithm and the ECDSA
unwrapping were parsed twice and now once; three of the 150 roots in Debian's
bundle (a P-384 key with an ECDSA-SHA-256 signature) were reported as corrupt
when they are well-formed and unsupported; a CERTIFICATE block with no body
ended a whole bundle load, found by the fuzzer in under a second; an RSA key
with a damaged private exponent parsed and then signed garbage; and
`host_ok` on the pattern and the `sig_key` check, the two items the
`security` audit left open, turned out to be unobservable by answer, and are
respectively removed with the reason in the code and tested by what they
read.

What differs from `security`: the result type is `GCERT_Result`, with its own
conversion from `GSEC_Result` and a test that the two enums stay in step, and
`security`'s constant-time gate is not carried over, because it drives
`gsec_equal` and the primitives and none of the code that moved. `pbes2.c`
has a `GCERT_CT_TEST` branch around its padding check that nothing drives under
memcheck, which was true in `security` too.

Not here, and recorded as open in
[documentation/design.md](documentation/design.md) section 7: the macOS keychain
and the constant-time gate.

The Windows branches ran on 2026-10-06 and again on 2026-12-07: a
cross-build with mingw-w64 builds this library's DLL and archive with its own
Makefile and runs every test under wine (279 of 279 on 2026-12-07),
including the root-store enumeration, and a planted defect must fail the same
run. That is not a Windows machine. It has not run `GCERT_API`'s dllimport
arm, `make install` into `/mingw64`, or real MSYS2; the Makefile's
`TODO(windows)` marker says which.

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

To report a vulnerability, see [SECURITY.md](SECURITY.md), which also lists
the behaviour that is deliberate.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
