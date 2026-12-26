/**
 * @file
 *
 * libFuzzer harness for key loading and signing.
 *
 * The input is loaded as a PEM file and as a PKCS#8 DER. A key that loads is
 * asked to sign with every scheme, under both the TLS 1.3 and the TLS 1.2
 * reading: a scheme that fits it must sign, and one that does not must be
 * refused with nothing written. A key that does not load leaves nothing
 * behind: the output pointer is null.
 *
 * Each signature must also verify. A certificate for the key's public half
 * is issued by a fixed Ed25519 key and parsed; the key must match it, every
 * signature must verify against it under the reading it was made for, and
 * the same signature over a different message must not. A signer that used
 * the wrong digest or hash still writes a well-formed signature, so the
 * status and length alone would not catch it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/x509.h>

/* A certificate for @p k's public half, issued by a fixed Ed25519 key. */
static void certify(const GCERT_Key * k, unsigned char * der, size_t cap, GCERT_X509 * cert) {
  static const unsigned char name[] = {0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03,
      0x55, 0x04, 0x03, 0x0c, 0x01, 0x6b};
  static const unsigned char serial[] = {0x01};
  static const unsigned char seed[32] = {0x5a};
  GCERT_KeyPublic pub;
  if (gcert_key_public(k, &pub) != GCERT_OK || pub.kind != gcert_key_kind(k)) {
    __builtin_trap();
  }
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = name;
  tbs.issuer_len = sizeof name;
  tbs.subject = name;
  tbs.subject_len = sizeof name;
  tbs.not_before = 1700000000;
  tbs.not_after = 1700086400;
  tbs.serial = serial;
  tbs.serial_len = sizeof serial;
  tbs.subject_key = pub.kind;
  tbs.n = pub.n;
  tbs.n_len = pub.n_len;
  tbs.e = pub.e;
  tbs.e_len = pub.e_len;
  tbs.point = pub.point;
  tbs.point_len = pub.point_len;
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_ED25519;
  signer.d = seed;
  signer.d_len = sizeof seed;
  size_t n = 0;
  /* Every key that loads has a certificate, and that certificate parses: the
   * key and certificate limits are the same. */
  if (gcert_x509_issue(&tbs, &signer, der, cap, &n) != GCERT_OK ||
      gcert_x509_parse(der, n, cert) != GCERT_OK ||
      gcert_key_matches(k, cert) != GCERT_OK) {
    __builtin_trap();
  }
}

/* @p sig over "fuzz" verifies against @p cert, and over "fuzZ" it does not. */
static void verifies(const GCERT_X509 * cert, GCERT_SigScheme s, int tls12,
    const unsigned char * sig, size_t n) {
  GCERT_Result (*verify)(const GCERT_X509 *, GCERT_SigScheme, const void *, size_t,
      const void *, size_t) = tls12 ? gcert_x509_verify_signature_tls12
                                    : gcert_x509_verify_signature;
  if (verify(cert, s, "fuzz", 4, sig, n) != GCERT_OK ||
      verify(cert, s, "fuzZ", 4, sig, n) != GCERT_ERR_MISMATCH) {
    __builtin_trap();
  }
}

static void exercise(GCERT_Key * k) {
  static const GCERT_SigScheme all[] = {
    GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_ECDSA_P256_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
    GCERT_SIG_ECDSA_P384_SHA384, GCERT_SIG_RSA_PKCS1_SHA512, GCERT_SIG_RSA_PSS_SHA256,
    GCERT_SIG_RSA_PSS_SHA384, GCERT_SIG_RSA_PSS_SHA512, GCERT_SIG_ED25519,
    GCERT_SIG_ECDSA_P521_SHA512,
    /* Refused by both readings: SHA-1 and MD5 (RFC 9155), SHA-224, rsa_pss_pss,
     * Ed448, and an unassigned code. */
    static_cast<GCERT_SigScheme>(0x0201), static_cast<GCERT_SigScheme>(0x0203),
    static_cast<GCERT_SigScheme>(0x0101), static_cast<GCERT_SigScheme>(0x0301),
    static_cast<GCERT_SigScheme>(0x0302), static_cast<GCERT_SigScheme>(0x0303),
    static_cast<GCERT_SigScheme>(0x0809), static_cast<GCERT_SigScheme>(0x080a),
    static_cast<GCERT_SigScheme>(0x080b), static_cast<GCERT_SigScheme>(0x0808),
    GCERT_SIG_MLDSA44, GCERT_SIG_MLDSA65, GCERT_SIG_MLDSA87,
    /* 0x0fff and not 0xffff: a C++ enum's values stop at the smallest bit
     * width that holds its enumerators, and loading one past that is undefined. */
    static_cast<GCERT_SigScheme>(0x0fff)};
  const uint32_t kind = gcert_key_kind(k);
  if ((kind < GCERT_X509_RSA || kind > GCERT_X509_ED25519) &&
      (kind < GCERT_X509_MLDSA44 || kind > GCERT_X509_HASH_SLHDSA_SHAKE_256F)) {
    __builtin_trap();
  }
  unsigned char der[16384];
  GCERT_X509 cert;
  certify(k, der, sizeof der, &cert);
  for (GCERT_SigScheme s : all) {
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    GCERT_Result r = gcert_key_sign(k, s, "fuzz", 4, sig, sizeof sig, &n);
    if (gcert_key_scheme_fits(s, kind)) {
      if (r != GCERT_OK || n == 0 || n > GCERT_SIG_MAX) {
        __builtin_trap();
      }
      verifies(&cert, s, 0, sig, n);
    } else if (r != GCERT_ERR_UNSUPPORTED || n != 0) {
      __builtin_trap();
    }
    n = 0;
    r = gcert_key_sign_tls12(k, s, "fuzz", 4, sig, sizeof sig, &n);
    if (gcert_key_scheme_fits_tls12(s, kind)) {
      if (r != GCERT_OK || n == 0 || n > GCERT_SIG_MAX) {
        __builtin_trap();
      }
      verifies(&cert, s, 1, sig, n);
    } else if (r != GCERT_ERR_UNSUPPORTED || n != 0) {
      __builtin_trap();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_Key * k = nullptr;
  GCERT_Result r = gcert_key_from_pem(nullptr, data, size, "pw", 2, nullptr, &k);
  if (r == GCERT_OK) {
    if (k == nullptr) {
      __builtin_trap();
    }
    exercise(k);
    gcert_key_free(k);
  } else if (k != nullptr) {
    __builtin_trap();
  }
  k = nullptr;
  r = gcert_key_from_pkcs8(nullptr, data, size, &k);
  if (r == GCERT_OK) {
    if (k == nullptr) {
      __builtin_trap();
    }
    exercise(k);
    gcert_key_free(k);
  } else if (k != nullptr) {
    __builtin_trap();
  }
  return 0;
}
