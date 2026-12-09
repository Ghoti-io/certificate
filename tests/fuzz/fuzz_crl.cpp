/**
 * @file
 *
 * libFuzzer harness for CRL parsing, the entry walk and the index.
 *
 * The index and gcert_crl_contains walk the entries by one routine, so they
 * must agree on whether the entries are well formed: an index that builds
 * is a list whose lookup cannot be refused as corrupt.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/certificate/crl.h>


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
    /* One walk, one opinion of the entries. */
    if (built == GCERT_OK && contains == GCERT_ERR_CORRUPT) {
      __builtin_trap();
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
