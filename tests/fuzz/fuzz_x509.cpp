/**
 * @file
 *
 * libFuzzer harness for X.509 parse and hostname matching.
 *
 * Path validation is not run here. It signs nothing and it allocates
 * nothing beyond the result struct.
 *
 * A certificate that parses has its extendedKeyUsage walked with
 * gcert_x509_eku_next, and the walk has to agree with what the parser
 * recorded: the same purposes, the same "unknown purpose" flag, and an
 * ending the parser's acceptance implies. Its authorityInfoAccess,
 * distribution points, freshestCRL and TLS features are walked the same way:
 * a certificate that parsed never makes any of those walks report CORRUPT,
 * every walk ends in FORMAT, and every view lies inside the input.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>

#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/x509.h>


/* A view a parser returned has to point into the bytes it was given. NULL with
 * a zero length is how an absent field is spelled. */
static void inside(const uint8_t * data, size_t size, const void * view,
    size_t view_len) {
  const uint8_t * p = (const uint8_t *)view;

  if (p == nullptr) {
    if (view_len != 0) {
      __builtin_trap();
    }
    return;
  }
  if (p < data || p > data + size || view_len > (size_t)(data + size - p)) {
    __builtin_trap();
  }
}


/* The bit a known purpose's OID content stands for, or 0. Spelled here
 * rather than taken from the parser, so the two are compared and not
 * shared. */
static unsigned eku_bit(const unsigned char * oid, size_t len) {
  static const unsigned char kp[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03};
  static const unsigned char any[] = {0x55, 0x1d, 0x25, 0x00};
  if (len == sizeof any && std::memcmp(oid, any, len) == 0) {
    return GCERT_X509_EKU_ANY;
  }
  if (len != sizeof kp + 1 || std::memcmp(oid, kp, sizeof kp) != 0) {
    return 0;
  }
  switch (oid[sizeof kp]) {
    case 1: return GCERT_X509_EKU_SERVER_AUTH;
    case 2: return GCERT_X509_EKU_CLIENT_AUTH;
    case 3: return GCERT_X509_EKU_CODE_SIGNING;
    case 4: return GCERT_X509_EKU_EMAIL_PROTECTION;
    case 8: return GCERT_X509_EKU_TIME_STAMPING;
    case 9: return GCERT_X509_EKU_OCSP_SIGNING;
    default: return 0;
  }
}

static void eku_agrees(const uint8_t * data, size_t size, const GCERT_X509 * cert) {
  size_t cursor = 0;
  size_t count = 0;
  unsigned bits = 0;
  int unknown = 0;
  GCERT_Result r;

  inside(data, size, cert->eku_value, cert->eku_value_len);
  if ((cert->eku_value != nullptr) != (cert->eku_set != 0)) {
    __builtin_trap();
  }
  for (;;) {
    const unsigned char * oid = nullptr;
    size_t len = 0;
    if (count > size) {
      __builtin_trap();   /* a purpose costs at least three bytes; the walk must end */
    }
    r = gcert_x509_eku_next(cert, &cursor, &oid, &len);
    if (r != GCERT_OK) {
      break;
    }
    if (len == 0) {
      __builtin_trap();
    }
    inside(data, size, oid, len);
    unsigned bit = eku_bit(oid, len);
    bits |= bit;
    unknown |= bit == 0;
    count++;
  }
  /* The parser accepted the extension, so the walk cannot call it corrupt. */
  if (r != GCERT_ERR_FORMAT || bits != cert->eku || unknown != cert->eku_unknown ||
      (count != 0) != (cert->eku_set != 0)) {
    __builtin_trap();
  }
}

static void names_agree(const uint8_t * data, size_t size, const unsigned char * names,
    size_t len) {
  size_t cursor = 0;
  GCERT_Result r;
  for (size_t steps = 0;; steps++) {
    unsigned choice;
    const unsigned char * v = nullptr;
    size_t n = 0;
    if (steps > size) {
      __builtin_trap();
    }
    r = gcert_general_names_next(names, len, &cursor, &choice, &v, &n);
    if (r != GCERT_OK) {
      break;
    }
    inside(data, size, v, n);
  }
  if (r != GCERT_ERR_FORMAT) {
    __builtin_trap();
  }
}

/* The parser accepted these extensions, so no walk may call one corrupt. */
static void revocation_agrees(const uint8_t * data, size_t size, const GCERT_X509 * cert) {
  GCERT_Result r;
  size_t cursor;

  inside(data, size, cert->aia, cert->aia_len);
  inside(data, size, cert->crl_dp, cert->crl_dp_len);
  inside(data, size, cert->freshest_crl, cert->freshest_crl_len);
  inside(data, size, cert->tls_feature, cert->tls_feature_len);
  if ((cert->tls_feature != nullptr) != (cert->tls_feature_set != 0)) {
    __builtin_trap();
  }
  cursor = 0;
  for (size_t steps = 0;; steps++) {
    GCERT_AccessDescription ad;
    if (steps > size) {
      __builtin_trap();
    }
    r = gcert_x509_aia_next(cert, &cursor, &ad);
    if (r != GCERT_OK) {
      break;
    }
    inside(data, size, ad.method_oid, ad.method_oid_len);
    inside(data, size, ad.location, ad.location_len);
  }
  if (r != GCERT_ERR_FORMAT) {
    __builtin_trap();
  }
  for (unsigned which : {GCERT_X509_CDP, GCERT_X509_FRESHEST_CRL}) {
    cursor = 0;
    for (size_t steps = 0;; steps++) {
      GCERT_DistPoint dp;
      if (steps > size) {
        __builtin_trap();
      }
      r = gcert_x509_crl_dp_next(cert, which, &cursor, &dp);
      if (r != GCERT_OK) {
        break;
      }
      inside(data, size, dp.name, dp.name_len);
      inside(data, size, dp.crl_issuer, dp.crl_issuer_len);
      if (dp.name_kind == GCERT_DP_NAME_FULL) {
        names_agree(data, size, dp.name, dp.name_len);
      }
      if (dp.crl_issuer != nullptr) {
        names_agree(data, size, dp.crl_issuer, dp.crl_issuer_len);
      }
    }
    if (r != GCERT_ERR_FORMAT) {
      __builtin_trap();
    }
  }
  cursor = 0;
  for (size_t steps = 0;; steps++) {
    uint16_t f;
    if (steps > size) {
      __builtin_trap();
    }
    r = gcert_x509_tls_feature_next(cert, &cursor, &f);
    if (r != GCERT_OK) {
      break;
    }
  }
  if (r != GCERT_ERR_FORMAT) {
    __builtin_trap();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_X509 cert;
  GCERT_Result result;

  if (size > GCERT_X509_DER_MAX) {
    size = GCERT_X509_DER_MAX;
  }
  result = gcert_x509_parse(data, size, &cert);
  if (result != GCERT_OK && result != GCERT_ERR_CORRUPT &&
      result != GCERT_ERR_UNSUPPORTED && result != GCERT_ERR_LIMIT &&
      result != GCERT_ERR_INVALID) {
    __builtin_trap();
  }
  if (result == GCERT_OK && size > 0) {
    GCERT_Result again = gcert_x509_hostname(&cert, (const char *)data,
        size > 64 ? 64 : size);
    if (again != GCERT_OK && again != GCERT_ERR_MISMATCH &&
        again != GCERT_ERR_INVALID) {
      __builtin_trap();
    }
  }
  /* Two invariants, because "it did not crash" is a weak thing to learn from
   * millions of inputs. The status is a function of the bytes, and every view
   * a successful parse returns lies inside the buffer it was given - which is
   * what the header promises and what a stale pointer would quietly break. */
  {
    GCERT_X509 twice;
    if (gcert_x509_parse(data, size, &twice) != result) {
      __builtin_trap();
    }
  }
  if (result == GCERT_OK) {
    inside(data, size, cert.tbs, cert.tbs_len);
    inside(data, size, cert.issuer, cert.issuer_len);
    inside(data, size, cert.subject, cert.subject_len);
    inside(data, size, cert.san, cert.san_len);
    inside(data, size, cert.name_constraints, cert.name_constraints_len);
    inside(data, size, cert.n, cert.n_len);
    inside(data, size, cert.e, cert.e_len);
    inside(data, size, cert.point, cert.point_len);
    eku_agrees(data, size, &cert);
    revocation_agrees(data, size, &cert);
    /* sig is the exception the header names: an ECDSA signature is copied
     * into the result, so it points at cert, not at data. */
    if (cert.sig_key == GCERT_X509_RSA || cert.sig_key == GCERT_X509_ED25519) {
      inside(data, size, cert.sig, cert.sig_len);
    }
  }
  return 0;
}
