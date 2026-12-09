/**
 * @file
 *
 * libFuzzer harness for OCSP parsing, and the views it keeps: the
 * ResponderID, the nonce, the `certs` walk and every SingleResponse status;
 * the whole check of a parsed response against a fixed issuer and leaf,
 * whose answer must be one of the documented values; a request built for
 * that leaf with a hash and nonce the input chooses; and the GET URL of the
 * input's bytes, whose length must be what the encoding rule predicts.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/ed25519.h>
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

namespace {

/* A CA and a leaf it issued, Ed25519, made once. */
struct Pair {
  unsigned char ca_der[1024];
  unsigned char leaf_der[1024];
  GCERT_X509 ca;
  GCERT_X509 leaf;
  bool ok = false;
};

bool issue(const char * subject, const char * issuer, const unsigned char * subject_seed,
    const unsigned char * signer_seed, bool ca, unsigned char serial, unsigned char * out,
    size_t cap, GCERT_X509 * parsed) {
  unsigned char pub[32];
  unsigned char subj[64];
  unsigned char iss[64];
  size_t subj_len;
  size_t iss_len;
  auto name = [](const char * cn, unsigned char * buf) {
    size_t n = std::strlen(cn);
    /* SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String cn } } } */
    unsigned char * p = buf;
    *p++ = 0x30; *p++ = (unsigned char)(n + 11);
    *p++ = 0x31; *p++ = (unsigned char)(n + 9);
    *p++ = 0x30; *p++ = (unsigned char)(n + 7);
    *p++ = 0x06; *p++ = 0x03; *p++ = 0x55; *p++ = 0x04; *p++ = 0x03;
    *p++ = 0x0c; *p++ = (unsigned char)n;
    std::memcpy(p, cn, n);
    return n + 13;
  };
  if (gsec_ed25519_public(subject_seed, pub) != GSEC_OK) {
    return false;
  }
  subj_len = name(subject, subj);
  iss_len = name(issuer, iss);
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = iss;
  tbs.issuer_len = iss_len;
  tbs.subject = subj;
  tbs.subject_len = subj_len;
  tbs.not_before = 1600000000;
  tbs.not_after = 1900000000;
  tbs.serial = &serial;
  tbs.serial_len = 1;
  tbs.subject_key = GCERT_X509_ED25519;
  tbs.point = pub;
  tbs.point_len = 32;
  tbs.ca = ca;
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_ED25519;
  signer.d = signer_seed;
  signer.d_len = 32;
  size_t n = 0;
  return gcert_x509_issue(&tbs, &signer, out, cap, &n) == GCERT_OK &&
      gcert_x509_parse(out, n, parsed) == GCERT_OK;
}

const Pair & pair() {
  static Pair p;
  static bool made = false;
  if (!made) {
    unsigned char ca_seed[32];
    unsigned char leaf_seed[32];
    std::memset(ca_seed, 0x41, sizeof ca_seed);
    std::memset(leaf_seed, 0x42, sizeof leaf_seed);
    p.ok = issue("fuzz-ca", "fuzz-ca", ca_seed, ca_seed, true, 1, p.ca_der,
               sizeof p.ca_der, &p.ca) &&
        issue("fuzz-leaf", "fuzz-ca", leaf_seed, ca_seed, false, 2, p.leaf_der,
            sizeof p.leaf_der, &p.leaf);
    made = true;
  }
  if (!p.ok) {
    __builtin_trap();
  }
  return p;
}

/* What gcert_ocsp_request_url's length must be: the URL, a '/' when it does
 * not end in one, and standard base64 with '+', '/' and '=' as three
 * characters each. Written here from the rule, not from the library. */
size_t url_length(size_t url_len, bool slash, const uint8_t * req, size_t n) {
  static const char b64[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t len = url_len + (slash ? 1 : 0);
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = (uint32_t)req[i] << 16;
    size_t k = n - i < 3 ? n - i : 3;
    if (k > 1) {
      v |= (uint32_t)req[i + 1] << 8;
    }
    if (k > 2) {
      v |= req[i + 2];
    }
    for (size_t j = 0; j < 4; j++) {
      char c = j <= k ? b64[(v >> (18 - 6 * j)) & 63] : '=';
      len += (c == '+' || c == '/' || c == '=') ? 3 : 1;
    }
  }
  return len;
}

bool documented(const GCERT_Revocation & r) {
  if (r.status == GCERT_REVOCATION_GOOD || r.status == GCERT_REVOCATION_REVOKED) {
    return r.reason == GCERT_REVOCATION_NONE;
  }
  return r.status == GCERT_REVOCATION_UNUSABLE && r.reason >= GCERT_REVOCATION_WRONG_ISSUER &&
      r.reason <= GCERT_REVOCATION_NONCE;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_Ocsp ocsp;
  GCERT_Result result;
  const Pair & keys = pair();

  if (size > GCERT_X509_DER_MAX) {
    size = GCERT_X509_DER_MAX;
  }
  {
    /* The GET URL of the input's bytes, under two bases. */
    static char url[4 * GCERT_X509_DER_MAX];
    size_t n = size < 1024 ? size : 1024;
    for (const char * base : {"http://o.example", "http://o.example/"}) {
      size_t base_len = std::strlen(base);
      size_t len = 0;
      GCERT_Result r = gcert_ocsp_request_url(base, base_len, data, n, url, sizeof url, &len);
      if (n == 0) {
        if (r != GCERT_ERR_INVALID) {
          __builtin_trap();
        }
        continue;
      }
      if (r != GCERT_OK ||
          len != url_length(base_len, base[base_len - 1] != '/', data, n) ||
          std::memcmp(url, base, base_len) != 0) {
        __builtin_trap();
      }
    }
  }
  if (size >= 1) {
    /* A request for the leaf, with the hash and nonce the input chooses. */
    static const uint32_t hashes[5] = {0, GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,
        GSEC_HMAC_SHA512};
    unsigned char req[GCERT_OCSP_REQUEST_MAX];
    size_t len = 0;
    bool nonce = (data[0] & 0x80) != 0 && size >= 1 + GCERT_OCSP_NONCE_LEN;
    GCERT_Result r = gcert_ocsp_request_build(&keys.leaf, &keys.ca, hashes[data[0] % 5],
        nonce ? data + 1 : nullptr, nonce ? GCERT_OCSP_NONCE_LEN : 0, req, sizeof req, &len);
    if (r != GCERT_OK || len == 0 || len > sizeof req) {
      __builtin_trap();
    }
  }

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
    {
      /* The whole check, against the fixed pair, without options and with
       * a nonce and every policy flag: a result is one of the documented
       * values, and an error is one the check documents. */
      for (int round = 0; round < 2; round++) {
        GCERT_RevocationPolicy policy;
        GCERT_OcspOptions opt;
        GCERT_Revocation out;
        unsigned char nonce[GCERT_OCSP_NONCE_LEN];
        gcert_revocation_policy_default(&policy);
        std::memset(&opt, 0, sizeof opt);
        std::memset(nonce, 0x5a, sizeof nonce);
        policy.require_nonce = 1;
        policy.require_next_update = 1;
        opt.policy = &policy;
        opt.nonce = nonce;
        opt.nonce_len = sizeof nonce;
        GCERT_Result r = gcert_ocsp_check(&ocsp, &keys.ca, &keys.leaf, 1700000000,
            round == 0 ? nullptr : &opt, &out);
        if (r != GCERT_OK && r != GCERT_ERR_LIMIT && r != GCERT_ERR_INTERNAL) {
          __builtin_trap();
        }
        if (!documented(out)) {
          __builtin_trap();
        }
        inside(data, size, out.responder, out.responder_len);
      }
    }
  }
  return 0;
}
