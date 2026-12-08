/**
 * @file
 *
 * libFuzzer harness for OCSP parsing, and the views it keeps: the
 * ResponderID, the nonce, the `certs` walk and every SingleResponse status.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/security/hmac.h>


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
  GCERT_Ocsp ocsp;
  GCERT_Result result;

  if (size > GCERT_X509_DER_MAX) {
    size = GCERT_X509_DER_MAX;
  }
  result = gcert_ocsp_parse(data, size, &ocsp);
  if (result != GCERT_OK && result != GCERT_ERR_CORRUPT &&
      result != GCERT_ERR_UNSUPPORTED && result != GCERT_ERR_LIMIT &&
      result != GCERT_ERR_INVALID) {
    __builtin_trap();
  }
  {
    GCERT_Ocsp twice;
    if (gcert_ocsp_parse(data, size, &twice) != result) {
      __builtin_trap();
    }
  }
  if (result == GCERT_OK) {
    inside(data, size, ocsp.tbs, ocsp.tbs_len);
    inside(data, size, ocsp.responses, ocsp.responses_len);
    inside(data, size, ocsp.certs, ocsp.certs_len);
    inside(data, size, ocsp.nonce_value, ocsp.nonce_value_len);
    {
      uint32_t kind = 0;
      const unsigned char * id = nullptr;
      size_t id_len = 0;
      if (gcert_ocsp_responder_id(&ocsp, &kind, &id, &id_len) != GCERT_OK ||
          (kind != GCERT_OCSP_BY_NAME && kind != GCERT_OCSP_BY_KEY) ||
          (kind == GCERT_OCSP_BY_KEY && id_len != 20)) {
        __builtin_trap();
      }
      inside(data, size, id, id_len);
    }
    {
      const unsigned char * n = nullptr;
      size_t n_len = 0;
      GCERT_Result r = gcert_ocsp_nonce(&ocsp, &n, &n_len);
      if (r == GCERT_OK) {
        if (n_len == 0 || n_len > GCERT_OCSP_NONCE_MAX) {
          __builtin_trap();
        }
        inside(data, size, n, n_len);
      } else if (r != GCERT_ERR_FORMAT && r != GCERT_ERR_CORRUPT) {
        __builtin_trap();
      }
    }
    {
      /* A walk ends, every entry is inside, and there are never more than
       * the default allows. */
      size_t cursor = 0;
      size_t count = 0;
      const unsigned char * der = nullptr;
      size_t len = 0;
      GCERT_Result r;
      while ((r = gcert_ocsp_cert_next(&ocsp, &cursor, &der, &len)) == GCERT_OK) {
        inside(data, size, der, len);
        if (++count > GCERT_OCSP_CERTS_DEFAULT) {
          __builtin_trap();
        }
      }
      if (r != GCERT_ERR_FORMAT && r != GCERT_ERR_CORRUPT && r != GCERT_ERR_LIMIT) {
        __builtin_trap();
      }
    }
    {
      /* Ask about an arbitrary CertID: whatever the answer, it is one of the
       * documented results, and a revocation reason is a CRLReason. */
      unsigned char zero[20] = {0};
      GCERT_Ocsp_Single single;
      GCERT_Result r = gcert_ocsp_status(&ocsp, GSEC_HMAC_SHA1, zero, 20, zero, 20,
          zero, 1, &single);
      if (r == GCERT_OK) {
        if (single.status == GCERT_OCSP_REVOKED &&
            (single.reason_code < -1 || single.reason_code > 10 || single.reason_code == 7)) {
          __builtin_trap();
        }
      } else if (r != GCERT_ERR_MISMATCH && r != GCERT_ERR_CORRUPT &&
          r != GCERT_ERR_UNSUPPORTED) {
        __builtin_trap();
      }
    }
  }
  return 0;
}
