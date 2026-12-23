/**
 * @file
 *
 * libFuzzer harness for CRL parsing, the entry walk and the index.
 *
 * A lookup through an index and one by walking the entries must give the
 * same answer for every serial the list carries, under every issuer an entry
 * names; and gcert_crl_check must give the same result with an index as
 * without one, and only the values its documentation allows.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/x509.h>

extern "C" {
#include "../../src/der/der_int.h"
}
#include "../../src/x509/crl_int.h"

/* A CA named CN=ca (Ed25519 key 2 of the unit tests, subjectKeyIdentifier
 * ca:ca:ca:ca) and its leaf, serial 5: the issuer and certificate every
 * input is checked against. tests/fuzz/corpus/crl/ca-ed25519-entries.seed
 * is a list from that key. */
static const unsigned char kIssuer[] = {
    0x30, 0x81, 0xec, 0x30, 0x81, 0x9f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
    0x01, 0x02, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31,
    0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x72, 0x6f,
    0x6f, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x33, 0x31, 0x30, 0x31, 0x35,
    0x32, 0x32, 0x31, 0x33, 0x32, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x33, 0x31,
    0x32, 0x31, 0x34, 0x32, 0x32, 0x31, 0x33, 0x32, 0x30, 0x5a, 0x30, 0x0d,
    0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, 0x63,
    0x61, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21,
    0x00, 0x81, 0x39, 0x77, 0x0e, 0xa8, 0x7d, 0x17, 0x5f, 0x56, 0xa3, 0x54,
    0x66, 0xc3, 0x4c, 0x7e, 0xcc, 0xcb, 0x8d, 0x8a, 0x91, 0xb4, 0xee, 0x37,
    0xa2, 0x5d, 0xf6, 0x0f, 0x5b, 0x8f, 0xc9, 0xb3, 0x94, 0xa3, 0x22, 0x30,
    0x20, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
    0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x1d,
    0x0e, 0x04, 0x06, 0x04, 0x04, 0xca, 0xca, 0xca, 0xca, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0xf1, 0x46, 0x54, 0xca, 0xb5,
    0xc0, 0x1a, 0x6c, 0x0c, 0x0b, 0xcd, 0x97, 0xc2, 0x7b, 0xa6, 0xa4, 0x4b,
    0xb2, 0x2a, 0x79, 0xab, 0xe1, 0xe7, 0x34, 0x9a, 0x0a, 0xe7, 0x1b, 0xb0,
    0xe0, 0x1c, 0x85, 0xea, 0x5b, 0x0a, 0xd0, 0x52, 0x8a, 0x2e, 0xa1, 0xe0,
    0xf1, 0x74, 0xe6, 0xa3, 0x80, 0x28, 0x01, 0x4d, 0x7e, 0x76, 0xcc, 0x39,
    0x41, 0x2a, 0xbb, 0x1f, 0xc3, 0xa4, 0x32, 0x13, 0xa6, 0xcf, 0x0f,
};
static const unsigned char kLeaf[] = {
    0x30, 0x81, 0xc7, 0x30, 0x7b, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
    0x05, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0d, 0x31, 0x0b,
    0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, 0x63, 0x61, 0x30,
    0x1e, 0x17, 0x0d, 0x32, 0x33, 0x31, 0x30, 0x31, 0x35, 0x32, 0x32, 0x31,
    0x33, 0x32, 0x30, 0x5a, 0x17, 0x0d, 0x32, 0x33, 0x31, 0x32, 0x31, 0x34,
    0x32, 0x32, 0x31, 0x33, 0x32, 0x30, 0x5a, 0x30, 0x0f, 0x31, 0x0d, 0x30,
    0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x6c, 0x65, 0x61, 0x66,
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    0x8a, 0x88, 0xe3, 0xdd, 0x74, 0x09, 0xf1, 0x95, 0xfd, 0x52, 0xdb, 0x2d,
    0x3c, 0xba, 0x5d, 0x72, 0xca, 0x67, 0x09, 0xbf, 0x1d, 0x94, 0x12, 0x1b,
    0xf3, 0x74, 0x88, 0x01, 0xb4, 0x0f, 0x6f, 0x5c, 0x30, 0x05, 0x06, 0x03,
    0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0xcd, 0x8b, 0xa6, 0x9f, 0xc1, 0x9c,
    0x75, 0x65, 0x44, 0x49, 0x4f, 0xde, 0x95, 0xa8, 0x18, 0x19, 0xd4, 0x0d,
    0x50, 0x64, 0x6c, 0x15, 0x31, 0xe7, 0x0b, 0xa5, 0x99, 0x8e, 0xf7, 0x00,
    0x8a, 0x62, 0x08, 0xf0, 0x97, 0x95, 0xf7, 0x15, 0x9b, 0x05, 0xc5, 0x19,
    0xec, 0x3f, 0x2c, 0x29, 0x25, 0x6c, 0x6b, 0xc9, 0x01, 0x11, 0x92, 0x7d,
    0x23, 0x5a, 0xe0, 0x04, 0x9a, 0xec, 0xf5, 0xf3, 0x66, 0x0a,
};

/* 2026-01-01, inside the seed's window. */
static const int64_t kWhen = 1767225600;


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

static void same_entry(const GCERT_CrlEntry & a, const GCERT_CrlEntry & b) {
  if (a.revoked_at != b.revoked_at || a.reason_code != b.reason_code ||
      a.permanent != b.permanent ||
      a.invalidity_date != b.invalidity_date ||
      gcert_crl_bytes_cmp(a.serial, a.serial_len, b.serial, b.serial_len) != 0) {
    __builtin_trap();
  }
}

/* One serial under one issuer: the index and the walk agree. */
static void agree(const GCERT_Crl * crl, const GCERT_CrlIndex * index, const unsigned char * name,
    size_t name_len, const unsigned char * serial, size_t serial_len) {
  GCERT_CrlLookup walked = {};
  GCERT_CrlLookup indexed = {};
  GCERT_Result w = gcert_crl_lookup(crl, nullptr, name, name_len, serial, serial_len, &walked);
  GCERT_Result x = gcert_crl_lookup(crl, index, name, name_len, serial, serial_len, &indexed);
  if (w != x) {
    __builtin_trap();
  }
  /* A list the store lets take another's place could decide about anyone. */
  if (gcert_crl_index_could_decide(crl, index) &&
      (w != GCERT_OK ||
          !gcert_crl_entries_usable(crl, walked.critical_unknown, walked.cert_issuer_seen))) {
    __builtin_trap();
  }
  if (w == GCERT_OK) {
    if (walked.found != indexed.found || walked.critical_unknown != indexed.critical_unknown ||
        walked.cert_issuer_seen != indexed.cert_issuer_seen) {
      __builtin_trap();
    }
    if (walked.found) {
      same_entry(walked.entry, indexed.entry);
    }
  }
}

/* Every serial the list carries, under the list's issuer and under each
 * directoryName the certificateIssuer in effect names. */
static void every_serial(const GCERT_Crl * crl, const GCERT_CrlIndex * index) {
  size_t cursor = 0;
  const unsigned char * carry = nullptr;
  size_t carry_len = 0;
  GCERT_CrlEntry e;
  unsigned n = 0;
  while (n++ < 4096 && gcert_crl_entry_next(crl, &cursor, &carry, &carry_len, &e) == GCERT_OK) {
    if (e.negative) {
      continue;
    }
    agree(crl, index, crl->issuer, crl->issuer_len, e.serial, e.serial_len);
    if (e.issuer != nullptr) {
      const unsigned char * p = e.issuer;
      size_t left = e.issuer_len;
      GCERT_Der gn;
      while (left != 0 && gcert_der_next(&p, &left, &gn) == GCERT_OK) {
        if (gcert_der_is(&gn, GCERT_DER_CONTEXT, 1, 4)) {
          agree(crl, index, gn.value, gn.value_len, e.serial, e.serial_len);
        }
      }
    }
  }
}

static int unusable_reason_ok(GCERT_RevocationReason r) {
  switch (r) {
  case GCERT_REVOCATION_WRONG_ISSUER:
  case GCERT_REVOCATION_SCOPE:
  case GCERT_REVOCATION_REASONS:
  case GCERT_REVOCATION_MALFORMED:
  case GCERT_REVOCATION_NOT_YET_VALID:
  case GCERT_REVOCATION_STALE:
  case GCERT_REVOCATION_CANNOT_SIGN:
  case GCERT_REVOCATION_BAD_SIGNATURE:
  case GCERT_REVOCATION_SIGNER:
  case GCERT_REVOCATION_SIGNER_UNCHECKED:
    return 1;
  default:
    return 0;
  }
}

/* gcert_crl_check over @p crl as the one candidate, with @p index or none. */
static GCERT_Result check(const GCERT_Crl * crl, GCERT_CrlIndex * index, GCERT_Revocation * out) {
  static GCERT_X509 issuer;
  static GCERT_X509 leaf;
  static int ready = 0;
  GCERT_CrlCandidate cand;
  GCERT_Result r;
  if (!ready) {
    if (gcert_x509_parse(kIssuer, sizeof kIssuer, &issuer) != GCERT_OK ||
        gcert_x509_parse(kLeaf, sizeof kLeaf, &leaf) != GCERT_OK) {
      __builtin_trap();
    }
    ready = 1;
  }
  cand.crl = crl;
  cand.index = index;
  r = gcert_crl_check(&leaf, &issuer, &cand, 1, nullptr, kWhen, out);
  if (r != GCERT_OK && r != GCERT_ERR_OOM) {
    __builtin_trap();
  }
  if (out->status == GCERT_REVOCATION_REVOKED) {
    if (out->reason != GCERT_REVOCATION_NONE || out->reason_code < -1 || out->reason_code > 10 ||
        out->reason_code == 7) {
      __builtin_trap();
    }
  } else if (out->status == GCERT_REVOCATION_GOOD) {
    if (r != GCERT_OK || out->reason != GCERT_REVOCATION_NONE) {
      __builtin_trap();
    }
  } else if (out->status != GCERT_REVOCATION_UNUSABLE || !unusable_reason_ok(out->reason)) {
    __builtin_trap();
  }
  return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_Crl crl;
  GCERT_Result result;
  GCERT_Result parsed;
  GCERT_Result contains = GCERT_ERR_INVALID;
  unsigned char serial[1] = {0x01};
  GCERT_Limits limits;

  /* A small bound keeps a campaign fast; the parse is a view either way, and
   * the bound itself is exercised by the unit tests. */
  gcert_limits_default(&limits);
  limits.max_crl_bytes = 1u << 20;
  limits.max_crl_entries = 1u << 16;
  if (size > limits.max_crl_bytes) {
    size = limits.max_crl_bytes;
  }
  result = gcert_crl_parse(data, size, &limits, &crl);
  if (result != GCERT_OK && result != GCERT_ERR_CORRUPT &&
      result != GCERT_ERR_UNSUPPORTED && result != GCERT_ERR_LIMIT &&
      result != GCERT_ERR_INVALID) {
    __builtin_trap();
  }
  parsed = result;
  if (parsed == GCERT_OK) {
    contains = gcert_crl_contains(&crl, serial, 1);
    if (contains != GCERT_OK && contains != GCERT_ERR_MISMATCH &&
        contains != GCERT_ERR_CORRUPT && contains != GCERT_ERR_UNSUPPORTED) {
      __builtin_trap();
    }
  }
  {
    /* `parsed`, not `result`: the lookup above overwrites `result`, and
     * comparing the second parse against a lookup's answer is how this
     * invariant reported a non-deterministic parser that was nothing of the
     * kind. */
    GCERT_Crl twice;
    if (gcert_crl_parse(data, size, &limits, &twice) != parsed) {
      __builtin_trap();
    }
  }
  if (parsed == GCERT_OK) {
    GCERT_CrlIndex * index = nullptr;
    GCERT_CrlIndex * again = nullptr;
    GCERT_Result built;
    GCERT_Result rebuilt;
    size_t cursor = 0;
    GCERT_DistPoint dp;
    GCERT_AccessDescription ad;
    inside(data, size, crl.tbs, crl.tbs_len);
    inside(data, size, crl.issuer, crl.issuer_len);
    inside(data, size, crl.revoked, crl.revoked_len);
    inside(data, size, crl.aki, crl.aki_len);
    inside(data, size, crl.crl_number, crl.crl_number_len);
    inside(data, size, crl.base_crl_number, crl.base_crl_number_len);
    inside(data, size, crl.idp_value, crl.idp_value_len);
    inside(data, size, crl.idp.name, crl.idp.name_len);
    built = gcert_crl_index_build(&crl, &limits, nullptr, &index);
    if (built != GCERT_OK && built != GCERT_ERR_CORRUPT && built != GCERT_ERR_LIMIT &&
        built != GCERT_ERR_OOM) {
      __builtin_trap();
    }
    if ((built == GCERT_OK) != (index != nullptr)) {
      __builtin_trap();
    }
    if (built == GCERT_OK) {
      GCERT_Revocation plain;
      GCERT_Revocation fast;
      GCERT_Result a;
      GCERT_Result b;
      every_serial(&crl, index);
      /* The serial gcert_crl_contains was asked about, too. */
      agree(&crl, index, crl.issuer, crl.issuer_len, serial, 1);
      a = check(&crl, nullptr, &plain);
      b = check(&crl, index, &fast);
      if (a != b || plain.status != fast.status || plain.reason != fast.reason ||
          plain.revoked_at != fast.revoked_at || plain.reason_code != fast.reason_code ||
          plain.invalidity_date != fast.invalidity_date ||
          plain.this_update != fast.this_update || plain.next_update != fast.next_update ||
          plain.expires != fast.expires || plain.stale != fast.stale ||
          plain.delta_only != fast.delta_only || plain.permanent != fast.permanent ||
          plain.as_of != fast.as_of) {
        __builtin_trap();
      }
    } else {
      GCERT_Revocation plain;
      (void)check(&crl, nullptr, &plain);
    }
    rebuilt = gcert_crl_index_build(&crl, &limits, nullptr, &again);
    if (rebuilt != built) {
      __builtin_trap();
    }
    gcert_crl_index_free(index);
    gcert_crl_index_free(again);
    while (gcert_crl_freshest_next(&crl, &cursor, &dp) == GCERT_OK) {
      inside(data, size, dp.name, dp.name_len);
      inside(data, size, dp.crl_issuer, dp.crl_issuer_len);
    }
    cursor = 0;
    while (gcert_crl_aia_next(&crl, &cursor, &ad) == GCERT_OK) {
      inside(data, size, ad.location, ad.location_len);
    }
  }
  return 0;
}
