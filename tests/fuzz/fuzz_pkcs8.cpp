/**
 * @file
 *
 * libFuzzer harness for unencrypted PKCS#8.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/certificate/pkcs8.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_Pkcs8 key;
  GCERT_Result result = gcert_pkcs8_parse(data, size, &key);
  if (result != GCERT_OK && result != GCERT_ERR_CORRUPT &&
      result != GCERT_ERR_UNSUPPORTED && result != GCERT_ERR_INVALID) {
    __builtin_trap();
  }
  if (result == GCERT_OK) {
    /* Every view is inside the input. */
    const unsigned char * views[] = {key.n, key.e, key.d, key.scalar, key.expanded, key.pub};
    const size_t lengths[] = {key.n_len, key.e_len, key.d_len, key.scalar_len,
        key.expanded_len, key.pub_len};
    for (size_t i = 0; i < sizeof views / sizeof views[0]; i++) {
      if (views[i] != nullptr && (views[i] < data || lengths[i] > size ||
          static_cast<size_t>(views[i] - data) > size - lengths[i])) {
        __builtin_trap();
      }
    }
  }
  {
    GCERT_Pkcs8 twice;
    if (gcert_pkcs8_parse(data, size, &twice) != result) {
      __builtin_trap();
    }
  }
  return 0;
}
