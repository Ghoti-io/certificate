/**
 * @file
 *
 * libFuzzer harness for RSASSA-PSS-params: what is read is written again in
 * DER, and reads back as the same.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../../src/core/pss_int.h"

static bool same(const GCERT_PssParams & a, const GCERT_PssParams & b) {
  return a.hash == b.hash && a.mgf_hash == b.mgf_hash &&
      a.salt_len == b.salt_len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_PssParams read;
  GCERT_Result result = gcert_pss_params_read(data, size, &read);
  if (result != GCERT_OK) {
    if ((result != GCERT_ERR_CORRUPT && result != GCERT_ERR_UNSUPPORTED) ||
        read.hash != 0 || read.mgf_hash != 0 || read.salt_len != 0) {
      __builtin_trap();
    }
    return 0;
  }
  if (!gcert_pss_params_ok(&read) || !gcert_pss_allows(&read, &read)) {
    __builtin_trap();
  }
  unsigned char written[GCERT_PSS_ALGORITHM_MAX];
  size_t len = gcert_pss_algorithm_write(&read, written);
  /* SEQUENCE, then the identifier, then the parameters read back. */
  const size_t head = 2 + 2 + sizeof gcert_oid_rsa_pss;
  GCERT_PssParams again;
  if (len <= head || len > sizeof written || written[1] != len - 2 ||
      gcert_pss_params_read(written + head, len - head, &again) != GCERT_OK ||
      !same(read, again)) {
    __builtin_trap();
  }
  return 0;
}
