# Ghoti.io Certificate

Read certificates and private keys, and decide whether a certificate can be
trusted: does it lead to a root you trust, is it for the host you meant, and has
it been revoked? It also opens PEM, PKCS#8 and PKCS#12 files, signs with a
private key, and issues certificates.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite). The cryptography underneath
is [Ghoti.io Security](https://github.com/Ghoti-io/security). For a secure
connection, use [Ghoti.io TLS](https://github.com/Ghoti-io/tls), which makes
these checks for you.

> Trusting a certificate takes three separate checks: the chain, the name and
> revocation. Passing one says nothing about the others. The code has had no
> outside security audit, and it comes with no warranty.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [More examples](#more-examples) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on Certificate](#working-on-certificate)

## A first look

This program, `show.c`, reads a certificate and lists the host names in it. It
only reads: it does not check that the certificate is genuine.

```c
#include <ghoti.io/certificate/certificate.h>
#include <stdio.h>

int main(void) {
  static char text[65536];
  static unsigned char der[GCERT_X509_DER_MAX];
  size_t der_length = 0;

  FILE * file = fopen("cert.pem", "rb");
  if (!file) {
    fprintf(stderr, "cannot open cert.pem\n");
    return 1;
  }
  size_t length = fread(text, 1, sizeof text, file);
  fclose(file);

  // PEM is the "-----BEGIN CERTIFICATE-----" text form. DER is the bytes in it.
  GCERT_X509 cert;
  GCERT_Result result = gcert_pem_decode(text, length, der, sizeof der,
      &der_length, NULL, 0);
  if (result == GCERT_OK) {
    result = gcert_x509_parse(der, der_length, &cert);
  }
  if (result != GCERT_OK) {
    fprintf(stderr, "cert.pem: %s\n", gcert_result_string(result));
    return 1;
  }

  size_t cursor = 0;
  unsigned kind;
  const unsigned char * value;
  size_t value_length;
  while (gcert_x509_san_next(&cert, &cursor, &kind, &value, &value_length)
      == GCERT_OK) {
    if (kind == GCERT_SAN_DNS) {
      printf("%.*s\n", (int)value_length, (const char *)value);
    }
  }
  return 0;
}
```

For a certificate made for `example.com` and `www.example.com`, it prints:

```
example.com
www.example.com
```

## Get it

Certificate comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o show show.c $(pkg-config --cflags --libs ghoti.io-certificate-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

All headers live under `<ghoti.io/certificate/...>`, and `certificate.h`
includes every one of them.

### Decide whether to trust a certificate

| I want to... | Header | Start with |
| --- | --- | --- |
| Load the roots I trust, from a file or the operating system | [`trust.h`](include/ghoti.io/certificate/trust.h) | `gcert_trust_new()`, `gcert_trust_add_system()` |
| Check that a certificate leads to one of them | [`chain.h`](include/ghoti.io/certificate/chain.h) | `gcert_chain_build()` |
| Check that it is for this host, address, mailbox or URI | [`names.h`](include/ghoti.io/certificate/names.h) | `gcert_x509_verify_host()` |
| Check that it has not been revoked | [`revocation.h`](include/ghoti.io/certificate/revocation.h) | `gcert_revocation_check_path()` |
| Ask whether it was revoked at a past moment, from the lists and responses a signed document carries | [`revocation.h`](include/ghoti.io/certificate/revocation.h) | `gcert_revocation_check_path()` with `at` set |
| Ask who a certificate belongs to | [`identity.h`](include/ghoti.io/certificate/identity.h) | `gcert_x509_san_next()`, `gcert_x509_name_attr()` |

### Read and write

| I want to... | Header | Start with |
| --- | --- | --- |
| Load a private key and sign with it | [`key.h`](include/ghoti.io/certificate/key.h) | `gcert_key_from_pem()`, `gcert_key_sign()` |
| Sign a digest made elsewhere (RSA, ECDSA) | [`key.h`](include/ghoti.io/certificate/key.h) | `gcert_key_sign_digest()` |
| Store a private key, with or without a password | [`key.h`](include/ghoti.io/certificate/key.h), [`pkcs8.h`](include/ghoti.io/certificate/pkcs8.h) | `gcert_key_to_pkcs8()`, `gcert_pkcs8_encrypt()` |
| Make a key from its numbers, or from a generated RSA key | [`key.h`](include/ghoti.io/certificate/key.h) | `gcert_key_from_parts()`, `gcert_key_from_rsa()` |
| Check a signature with a certificate's key | [`key.h`](include/ghoti.io/certificate/key.h) | `gcert_x509_verify_signature()` |
| Read one certificate | [`x509.h`](include/ghoti.io/certificate/x509.h) | `gcert_x509_parse()` |
| Issue a certificate | [`x509.h`](include/ghoti.io/certificate/x509.h) | `gcert_x509_issue()` |
| Read or write PEM text | [`pem.h`](include/ghoti.io/certificate/pem.h) | `gcert_pem_next()`, `gcert_pem_encode()` |
| Open a `.p12` or `.pfx` file (PKCS#12) | [`pkcs12.h`](include/ghoti.io/certificate/pkcs12.h) | `gcert_pkcs12_open()` |
| Read or decrypt a PKCS#8 key without the wrapper | [`pkcs8.h`](include/ghoti.io/certificate/pkcs8.h) | `gcert_pkcs8_parse()`, `gcert_pkcs8_decrypt()` |
| Read a revocation list (CRL) | [`crl.h`](include/ghoti.io/certificate/crl.h) | `gcert_crl_parse()` |
| Read an OCSP response, or build the request for one | [`ocsp.h`](include/ghoti.io/certificate/ocsp.h) | `gcert_ocsp_parse()`, `gcert_ocsp_request_build()` |
| Take apart a CMS (PKCS#7) signed message, as in signed mail and signed PDF files | [`cms.h`](include/ghoti.io/certificate/cms.h) | `gcert_cms_parse()` |
| Verify a CMS signature, detached or attached | [`cms.h`](include/ghoti.io/certificate/cms.h) | `gcert_cms_verify_signer()`, then `gcert_chain_build()` for trust |
| Make a CMS or CAdES signature, also with a key held elsewhere | [`cms.h`](include/ghoti.io/certificate/cms.h) | `gcert_cms_sign()`, `gcert_cms_signed_attributes()` |
| Encrypt to certificates, shared keys or passwords and decrypt, as in encrypted mail and PDF files | [`envelope.h`](include/ghoti.io/certificate/envelope.h) | `gcert_cms_encrypt()`, `gcert_cms_decrypt()` |
| Ask for an RFC 3161 time-stamp and read the answer | [`tsp.h`](include/ghoti.io/certificate/tsp.h) | `gcert_tsp_request_build()`, `gcert_tsp_response_parse()` |
| Verify a time-stamp token, alone or over a signature | [`tsp.h`](include/ghoti.io/certificate/tsp.h) | `gcert_tsp_token_verify()`, `gcert_tsp_token_verify_signature()` |
| Walk raw DER | [`der.h`](include/ghoti.io/certificate/der.h) | `gcert_der_tlv()` |

Keys can be RSA (up to 4096 bits, under rsaEncryption or id-RSASSA-PSS with its
parameter restrictions), P-256, P-384, P-521, Ed25519, ML-DSA-44, -65 or
-87 (FIPS 204, encoded as RFC 9881 says), or any of SLH-DSA's twelve sets
(FIPS 205, as RFC 9909 says), pure or HashSLH-DSA, in certificates, CRLs, OCSP
responses and private-key files alike. A pure SLH-DSA key also signs a TLS 1.3
handshake, under the code points of an Internet-Draft that is not yet an RFC
(draft-reddy-tls-slhdsa); a HashSLH-DSA key signs no handshake.

Ed448 and brainpoolP256r1, P384r1 and P512r1 keys (RFC 5639) verify
certificates and paths, CRLs, OCSP responses, CMS and time-stamps, and their
private keys are loaded, written, sign CMS messages and issue certificates. No
TLS signature scheme fits them. The Brainpool keys are also CMS recipients, as
X448 keys are. A path built here may hold certificates signed with them,
so a program that checks a peer's chain through this library accepts one.

## More examples

### Check a server's certificate

This reads `chain.pem`, with the server's certificate first and any others it
sent after it. It checks the chain and the name, but **not revocation**.

```c
#include <ghoti.io/certificate/certificate.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define MAX_CERTS 8

int main(void) {
  static char text[262144];
  static unsigned char der[MAX_CERTS][GCERT_X509_DER_MAX];
  const void * certs[MAX_CERTS];
  size_t lengths[MAX_CERTS];
  size_t count = 0;
  const char * host = "www.example.com";

  FILE * file = fopen("chain.pem", "rb");
  if (!file) {
    fprintf(stderr, "cannot open chain.pem\n");
    return 1;
  }
  size_t length = fread(text, 1, sizeof text, file);
  fclose(file);

  size_t position = 0;
  while (count < MAX_CERTS
      && gcert_pem_next(text, length, &position, der[count], sizeof der[count],
             &lengths[count], NULL, 0) == GCERT_OK) {
    certs[count] = der[count];
    count++;
  }
  if (count == 0) {
    fprintf(stderr, "no certificate in chain.pem\n");
    return 1;
  }

  GCERT_TrustStore * roots = NULL;
  if (gcert_trust_new(NULL, NULL, &roots) != GCERT_OK
      || gcert_trust_add_system(roots, NULL, NULL) != GCERT_OK) {
    fprintf(stderr, "cannot load the system's roots\n");
    gcert_trust_free(roots);
    return 1;
  }

  // 1. Does it lead to a root we trust, and is it meant for a server?
  GCERT_Chain chain;
  GCERT_Result result = gcert_chain_build(roots, certs[0], lengths[0],
      certs + 1, lengths + 1, count - 1, (int64_t)time(NULL),
      GCERT_X509_EKU_SERVER_AUTH, NULL, &chain);
  gcert_trust_free(roots);
  if (result != GCERT_OK) {
    printf("not trusted: %s\n", chain.failure == GCERT_CHAIN_EXPIRED
        ? "expired" : gcert_result_string(result));
    return 1;
  }

  // 2. Is it for the host we meant?
  GCERT_X509 leaf;
  if (gcert_x509_parse(certs[0], lengths[0], &leaf) != GCERT_OK
      || gcert_x509_verify_host(&leaf, host, strlen(host), NULL) != GCERT_OK) {
    printf("this certificate is not for %s\n", host);
    return 1;
  }

  printf("chain and name are good; revocation was not checked\n");
  return 0;
}
```

The third step is `gcert_revocation_check_path()`. Give it the certificates on
the path, the server's first and the root last, and the revocation lists and
OCSP responses you have. It answers with a verdict, and with what to download if
that was not enough. Refuse the server unless the call returns `GCERT_OK` and
the verdict is `GCERT_PATH_CHECKED`.

There is a small program for each format in [`examples/`](examples).

## Good to know

- **Compare with `GCERT_OK`, never with true.** `GCERT_OK` is zero and is the
  only success. The one trap is `gcert_revocation_check_path()`, where it only
  means the check ran: the answer is in `verdict`.
- **Nothing here uses the network or the clock.** You pass in the time, and you
  download revocation lists and OCSP responses. A revocation check with no
  usable answer refuses the certificate unless you set `soft_fail`. Even with it
  set, a revoked certificate is refused, and so is one that an expired list says
  was revoked for good, whatever else says that it is good.
- **Put what you download into a store with `gcert_revstore_add_fetched()`.** It
  checks the signature first. `gcert_revstore_add_crl()` and
  `gcert_revstore_add_ocsp()` believe you, and are for lists you already trust.
- **Say what the certificate is for.** Pass a purpose such as
  `GCERT_X509_EKU_SERVER_AUTH`. With 0, a certificate issued for e-mail passes
  as a server's.
- **Chain checks refuse some certificates on purpose:** MD5 and SHA-1
  signatures, RSA keys under 2048 bits, and roots that have expired.
  `gcert_x509_signed_by()` checks a single signature and does not refuse those.
- **P-256 CA keys are accepted unless you say otherwise.** To refuse them, as
  Chrome will for the public roots from 2027-03-15, set `refuse_p256_ca_keys`
  in `GCERT_PolicyInputs` for chains and in `GCERT_RevocationPolicy` for CRL
  and OCSP answers. To prefer a chain without one and still take what there is,
  set `avoid_p256_ca_keys` in `GCERT_PolicyInputs`; set it beside the refusal
  too if a cross-certified CA should be found by its other path, since refusing
  alone judges the first path found. When the preference picks another path,
  that path is the one you check for revocation, so a revocation of a
  certificate that is only on the first is not seen.
- **Host names must be ASCII,** so convert an international name to its `xn--`
  form first. A wildcard matches exactly one label. There is no list of public
  suffixes, so a certificate for `*.co.uk` matches `a.co.uk`.
- **Parsed results point into your buffer.** Keep the DER bytes for as long as
  you use a `GCERT_X509`. A trust store and a `GCERT_Key` make their own copies.
- **The system's root list is only a list.** Extra rules the operating system
  keeps beside it, such as distrust dates, are not applied. Certificates that
  cannot be read are skipped, and you can ask how many.
- **Be careful with key files from strangers.** The file itself says how much
  work decrypting it takes. Lower `max_pbe_iterations` in `GCERT_Limits`; the
  default allows several seconds of work for each thing decrypted, and a
  PKCS#12 file may hold up to `max_pkcs12_decryptions` of them (nine). Also, a successful
  `gcert_pkcs8_decrypt()` does not prove that nobody altered the file. PKCS#12
  files do carry such a check, and one without it is refused.

A finished trust store can be read by several threads at once, one key can sign
from several threads, and a `GCERT_RevocationStore` can be shared freely. Don't
free any of them while another thread is using it.

## Learn more

- [Design](documentation/design.md): what each function promises, how names,
  policies and revocation are handled, and what is missing
- [Oracles](documentation/oracles.md): what is compared with OpenSSL and Bouncy Castle, and every
  known difference in the answers
- [Security policy](SECURITY.md): behavior that is deliberate, and how to report
  a problem

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

Certificate has not had its first release, so its API can still change.
Everything in the tables above is implemented. These are not:

- Downloading revocation lists or OCSP responses. That is left to your program.
- Reading the macOS keychain. On macOS the roots come from `/etc/ssl/cert.pem`.
- An automated timing test like the one Security has. The check of the padding
  after decrypting a private key has not been tested for timing leaks.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built and tested under Wine, including reading the system's roots; not tested on a real Windows machine |
| macOS | Has build support, but no confirmed test results |

## Working on Certificate

Certificate needs [CUtil](https://github.com/Ghoti-io/cutil) (memory
allocation), [Security](https://github.com/Ghoti-io/security) (the cryptography)
and [Unicode](https://github.com/Ghoti-io/unicode) (comparing names in
certificates). The suite installs them for you. The tests also need
[GoogleTest](https://github.com/google/googletest), Python 3, and a set of test
certificates from NIST, which you download once.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
libs/certificate/tools/pkits/fetch.sh
make -C libs/certificate test PREFIX="$PWD/.local"
```

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests |
| `make test-asan` | Runs them with memory and undefined-behavior checks |
| `make test-valgrind` | Runs them under Valgrind |
| `make test-tsan` | Runs the threading tests with a data-race checker |
| `make check-oracle` | Compares results with OpenSSL and, for AES-CCM messages, Bouncy Castle (needs a container; run `make oracle-build` first) |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make help` | Lists everything else |

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
