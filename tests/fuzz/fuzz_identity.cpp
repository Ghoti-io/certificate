/**
 * @file
 *
 * libFuzzer harness for identity.h.
 *
 * The first byte picks what the rest is: a subjectAltName's content (wrapped
 * here) when it is odd, an extendedKeyUsage's content (wrapped the same way)
 * when it is exactly 2, a GeneralNames' contents for gcert_general_names_next
 * when it is 4, the content of an authorityInfoAccess (6), a
 * cRLDistributionPoints (8) or a TLS feature extension (10), each wrapped
 * and put in a view as a caller would, and otherwise a Name read for each
 * attribute kind and index. Every value a call returns has to lie inside the bytes it was given,
 * the walk has to end, and the entries it reports have to be the same on a
 * second walk. An extendedKeyUsage walk, and each of the four new walks,
 * that ends in an error has to end there at once: it never reports the
 * entries before a defect.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/x509.h>

static void inside(const uint8_t * lo, size_t n, const unsigned char * p, size_t len) {
  if (len != 0 && (p < lo || p > lo + n || len > static_cast<size_t>(lo + n - p))) {
    __builtin_trap();
  }
}

/* The content wrapped in a SEQUENCE header, as an extension value holds it. */
static std::vector<unsigned char> wrap(const uint8_t * rest, size_t n) {
  std::vector<unsigned char> seq;
  seq.push_back(0x30);
  if (n < 128) {
    seq.push_back(static_cast<unsigned char>(n));
  } else {
    seq.push_back(0x82);
    seq.push_back(static_cast<unsigned char>(n >> 8));
    seq.push_back(static_cast<unsigned char>(n));
  }
  seq.insert(seq.end(), rest, rest + n);
  return seq;
}

static void eku_walk(const uint8_t * rest, size_t n) {
  std::vector<unsigned char> value = wrap(rest, n);
  GCERT_X509 cert;
  std::memset(&cert, 0, sizeof cert);
  cert.eku_value = value.data();
  cert.eku_value_len = value.size();
  cert.eku_set = 1;

  std::vector<std::pair<const unsigned char *, size_t>> first;
  GCERT_Result last = GCERT_OK;
  size_t cursor = 0;
  for (size_t steps = 0;; steps++) {
    const unsigned char * v = nullptr;
    size_t len = 0;
    if (steps > value.size()) {
      __builtin_trap();
    }
    last = gcert_x509_eku_next(&cert, &cursor, &v, &len);
    if (last != GCERT_OK) {
      break;
    }
    if (len == 0) {
      __builtin_trap();
    }
    inside(value.data(), value.size(), v, len);
    first.push_back({v, len});
  }
  if (last != GCERT_ERR_FORMAT && last != GCERT_ERR_CORRUPT) {
    __builtin_trap();
  }
  if (last == GCERT_ERR_CORRUPT && !first.empty()) {
    __builtin_trap();   /* a prefix of a malformed extension was reported */
  }
  cursor = 0;
  for (size_t i = 0;; i++) {
    const unsigned char * v = nullptr;
    size_t len = 0;
    GCERT_Result r = gcert_x509_eku_next(&cert, &cursor, &v, &len);
    if (r != GCERT_OK) {
      if (r != last || i != first.size()) {
        __builtin_trap();
      }
      break;
    }
    if (i >= first.size() || first[i].first != v || first[i].second != len) {
      __builtin_trap();
    }
  }
}

/* One walk of any of the four, by a step function that reports the entry's
 * pointer and length (or a null pointer and the value, for a feature).
 * Run twice: the entries and the ending must repeat, the ending must be
 * FORMAT or CORRUPT, and CORRUPT must come before any entry. */
template <typename Step>
static void walk(const unsigned char * lo, size_t n, Step step) {
  std::vector<std::pair<const unsigned char *, size_t>> first;
  GCERT_Result last = GCERT_OK;
  size_t cursor = 0;
  for (size_t steps = 0;; steps++) {
    const unsigned char * v = nullptr;
    size_t len = 0;
    if (steps > n + 1) {
      __builtin_trap();   /* an entry costs at least two bytes; the walk must end */
    }
    last = step(&cursor, &v, &len);
    if (last != GCERT_OK) {
      break;
    }
    if (v != nullptr) {
      inside(lo, n, v, len);
    }
    first.push_back({v, len});
  }
  if (last != GCERT_ERR_FORMAT && last != GCERT_ERR_CORRUPT) {
    __builtin_trap();
  }
  if (last == GCERT_ERR_CORRUPT && !first.empty()) {
    __builtin_trap();   /* a prefix of a malformed value was reported */
  }
  cursor = 0;
  for (size_t i = 0;; i++) {
    const unsigned char * v = nullptr;
    size_t len = 0;
    GCERT_Result r = step(&cursor, &v, &len);
    if (r != GCERT_OK) {
      if (r != last || i != first.size()) {
        __builtin_trap();
      }
      break;
    }
    if (i >= first.size() || first[i].first != v || first[i].second != len) {
      __builtin_trap();
    }
  }
}

static void revocation_walks(uint8_t mode, const uint8_t * rest, size_t n) {
  if (mode == 4) {
    walk(rest, n, [&](size_t * cursor, const unsigned char ** v, size_t * len) {
      unsigned choice = 99;
      GCERT_Result r = gcert_general_names_next(rest, n, cursor, &choice, v, len);
      if (r == GCERT_OK && choice > GCERT_SAN_REGISTERED_ID) {
        __builtin_trap();
      }
      return r;
    });
    return;
  }
  std::vector<unsigned char> value = wrap(rest, n);
  GCERT_X509 cert;
  std::memset(&cert, 0, sizeof cert);
  if (mode == 6) {
    cert.aia = value.data();
    cert.aia_len = value.size();
    walk(value.data(), value.size(), [&](size_t * cursor, const unsigned char ** v, size_t * len) {
      GCERT_AccessDescription ad;
      GCERT_Result r = gcert_x509_aia_next(&cert, cursor, &ad);
      if (r == GCERT_OK) {
        inside(value.data(), value.size(), ad.method_oid, ad.method_oid_len);
        if (ad.method_oid_len == 0 || ad.location_choice > GCERT_SAN_REGISTERED_ID ||
            ad.method < GCERT_AIA_OCSP || ad.method > GCERT_AIA_OTHER) {
          __builtin_trap();
        }
        *v = ad.location;
        *len = ad.location_len;
      }
      return r;
    });
  } else if (mode == 8) {
    cert.crl_dp = value.data();
    cert.crl_dp_len = value.size();
    walk(value.data(), value.size(), [&](size_t * cursor, const unsigned char ** v, size_t * len) {
      GCERT_DistPoint dp;
      GCERT_Result r = gcert_x509_crl_dp_next(&cert, GCERT_X509_CDP, cursor, &dp);
      if (r == GCERT_OK) {
        inside(value.data(), value.size(), dp.name, dp.name_len);
        inside(value.data(), value.size(), dp.crl_issuer, dp.crl_issuer_len);
        if ((dp.name_kind == GCERT_DP_NAME_NONE) != (dp.name == nullptr) ||
            dp.name_kind > GCERT_DP_NAME_RELATIVE ||
            (dp.name == nullptr && dp.crl_issuer == nullptr) || dp.reasons > 0x1ffu ||
            (!dp.reasons_set && dp.reasons != 0)) {
          __builtin_trap();
        }
        /* What the walk hands out, the generic walk accepts whole. */
        if (dp.name_kind == GCERT_DP_NAME_FULL) {
          size_t c = 0;
          unsigned choice;
          const unsigned char * gv;
          size_t gl;
          if (gcert_general_names_next(dp.name, dp.name_len, &c, &choice, &gv, &gl) != GCERT_OK) {
            __builtin_trap();
          }
        }
        if (dp.crl_issuer != nullptr) {
          size_t c = 0;
          unsigned choice;
          const unsigned char * gv;
          size_t gl;
          if (gcert_general_names_next(dp.crl_issuer, dp.crl_issuer_len, &c, &choice, &gv,
              &gl) != GCERT_OK) {
            __builtin_trap();
          }
        }
        *v = dp.name != nullptr ? dp.name : dp.crl_issuer;
        *len = dp.name != nullptr ? dp.name_len : dp.crl_issuer_len;
      }
      return r;
    });
  } else {
    cert.tls_feature_set = 1;
    cert.tls_feature = value.data();
    cert.tls_feature_len = value.size();
    walk(value.data(), value.size(), [&](size_t * cursor, const unsigned char ** v, size_t * len) {
      uint16_t f = 0;
      GCERT_Result r = gcert_x509_tls_feature_next(&cert, cursor, &f);
      if (r == GCERT_OK) {
        *v = nullptr;
        *len = f;
      }
      return r;
    });
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size == 0) {
    return 0;
  }
  const bool san_mode = (data[0] & 1) != 0;
  const uint8_t * rest = data + 1;
  size_t n = size - 1;

  if (data[0] == 2) {
    eku_walk(rest, n);
    return 0;
  }
  if (data[0] == 4 || data[0] == 6 || data[0] == 8 || data[0] == 10) {
    revocation_walks(data[0], rest, n);
    return 0;
  }
  if (!san_mode) {
    for (int a = 1; a <= GCERT_ATTR_DOMAIN_COMPONENT; a++) {
      for (size_t i = 0; i < 3; i++) {
        const unsigned char * v = nullptr;
        size_t len = 0;
        GCERT_Result r = gcert_x509_name_attr(rest, n, static_cast<GCERT_NameAttr>(a), i, &v, &len);
        if (r != GCERT_OK && r != GCERT_ERR_FORMAT && r != GCERT_ERR_UNSUPPORTED &&
            r != GCERT_ERR_CORRUPT) {
          __builtin_trap();
        }
        if (r == GCERT_OK) {
          inside(rest, n, v, len);
        }
      }
    }
    return 0;
  }

  std::vector<unsigned char> san = wrap(rest, n);
  GCERT_X509 cert;
  std::memset(&cert, 0, sizeof cert);
  cert.san = san.data();
  cert.san_len = san.size();

  std::vector<std::pair<unsigned, size_t>> first;
  GCERT_Result last = GCERT_OK;
  size_t cursor = 0;
  for (size_t steps = 0;; steps++) {
    unsigned choice = 99;
    const unsigned char * v = nullptr;
    size_t len = 0;
    if (steps > san.size()) {
      __builtin_trap();   /* an entry costs at least two bytes; the walk must end */
    }
    last = gcert_x509_san_next(&cert, &cursor, &choice, &v, &len);
    if (last != GCERT_OK) {
      break;
    }
    if (choice > GCERT_SAN_REGISTERED_ID) {
      __builtin_trap();
    }
    inside(san.data(), san.size(), v, len);
    first.push_back({choice, len});
  }
  if (last != GCERT_ERR_FORMAT && last != GCERT_ERR_CORRUPT) {
    __builtin_trap();
  }
  /* Again, from the start, and the same entries and the same ending. */
  cursor = 0;
  for (size_t i = 0;; i++) {
    unsigned choice = 99;
    const unsigned char * v = nullptr;
    size_t len = 0;
    GCERT_Result r = gcert_x509_san_next(&cert, &cursor, &choice, &v, &len);
    if (r != GCERT_OK) {
      if (r != last || i != first.size()) {
        __builtin_trap();
      }
      break;
    }
    if (i >= first.size() || first[i].first != choice || first[i].second != len) {
      __builtin_trap();
    }
  }
  return 0;
}
