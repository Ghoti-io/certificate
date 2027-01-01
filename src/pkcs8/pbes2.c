/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate.
 *
 * Ghoti.io Certificate is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * PBES2 with PBKDF2 and AES-CBC or three-key Triple DES. The padding
 * check walks the whole last block and only then branches. Encryption writes
 * AES only.
 */

#include <ghoti.io/certificate/macros.h>
#include "../core/out_of_line.h"
#include "../core/sec_result.h"

#include <ghoti.io/certificate/pkcs12.h>
#include <ghoti.io/certificate/pkcs8.h>

#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/des.h>
#include <ghoti.io/security/pbkdf2.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>

#include "../der/der_int.h"
#include "pbes2.h"

#include <string.h>

#if defined(GCERT_CT_TEST)
#include <valgrind/memcheck.h>
#endif

static const unsigned char OID_PBES2[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d
};
static const unsigned char OID_PBKDF2[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c
};
static const unsigned char OID_HMAC_SHA1[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07
};
static const unsigned char OID_HMAC_SHA224[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08
};
/* id-hmacWithSHA3-* (RFC 9688 4). */
static const unsigned char OID_HMAC_SHA3[][9] = {
  {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0d},
  {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0e},
  {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0f},
  {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x10}
};
static const unsigned char OID_HMAC_SHA256[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09
};
static const unsigned char OID_HMAC_SHA384[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a
};
static const unsigned char OID_HMAC_SHA512[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b
};
static const unsigned char OID_AES128[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02
};
static const unsigned char OID_AES192[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16
};
static const unsigned char OID_AES256[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a
};
static const unsigned char OID_DES_EDE3[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07
};

static uint32_t bit_of(uint32_t x) {
  x |= x >> 16;
  x |= x >> 8;
  x |= x >> 4;
  x |= x >> 2;
  x |= x >> 1;
  return x & 1u;
}

static uint32_t eq_byte(unsigned char a, uint32_t b) {
  return bit_of((uint32_t)a ^ b) ^ 1u;
}

static GCERT_Result u32_of(const GCERT_Der * v, uint32_t * out) {
  const unsigned char * be;
  size_t n;
  size_t i;
  uint32_t value;
  GCERT_Result result;

  result = gcert_der_unsigned(v, &be, &n);
  if (result != GCERT_OK) {
    return result;
  }
  if (n == 0 || n > 4) {
    return GCERT_ERR_LIMIT;
  }
  value = 0;
  for (i = 0; i < n; i++) {
    value = (value << 8) | be[i];
  }
  *out = value;
  return GCERT_OK;
}

static GCERT_Result prf_of(const GCERT_Der * alg, uint32_t * hash) {
  const unsigned char * p;
  size_t left;
  GCERT_Der oid;
  GCERT_Result result;

  if (alg == NULL) {
    *hash = GSEC_PBKDF2_SHA1;
    return GCERT_OK;
  }
  if (!gcert_der_is(alg, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = alg->value;
  left = alg->value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_oid_is(&oid, OID_HMAC_SHA1, sizeof OID_HMAC_SHA1)) {
    *hash = GSEC_PBKDF2_SHA1;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA224, sizeof OID_HMAC_SHA224)) {
    *hash = GSEC_PBKDF2_SHA224;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA256, sizeof OID_HMAC_SHA256)) {
    *hash = GSEC_PBKDF2_SHA256;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA384, sizeof OID_HMAC_SHA384)) {
    *hash = GSEC_PBKDF2_SHA384;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA512, sizeof OID_HMAC_SHA512)) {
    *hash = GSEC_PBKDF2_SHA512;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA3[0], 9)) {
    *hash = GSEC_PBKDF2_SHA3_224;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA3[1], 9)) {
    *hash = GSEC_PBKDF2_SHA3_256;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA3[2], 9)) {
    *hash = GSEC_PBKDF2_SHA3_384;
  } else if (gcert_der_oid_is(&oid, OID_HMAC_SHA3[3], 9)) {
    *hash = GSEC_PBKDF2_SHA3_512;
  } else {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (left != 0) {
    GCERT_Der param;
    result = gcert_der_next(&p, &left, &param);
    if (result != GCERT_OK || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    if (!gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) || param.value_len != 0) {
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_pbkdf2_params_read(uint32_t iter_max,
    const GCERT_Der * params, GCERT_Pbkdf2Params * out) {
  const unsigned char * p;
  size_t left;
  GCERT_Der field;
  GCERT_Result result;

  memset(out, 0, sizeof *out);
  out->hash = GSEC_PBKDF2_SHA1;
  if (!gcert_der_is(params, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = params->value;
  left = params->value_len;
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  out->salt = field.value;
  out->salt_len = field.value_len;
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = u32_of(&field, &out->iterations);
  if (result != GCERT_OK) {
    return result;
  }
  if (out->iterations == 0 || out->iterations > iter_max) {
    return out->iterations == 0 ? GCERT_ERR_INVALID : GCERT_ERR_LIMIT;
  }
  if (left == 0) {
    return GCERT_OK;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 2)) {
    return prf_of(&field, &out->hash);
  }
  result = u32_of(&field, &out->key_len);
  if (result != GCERT_OK) {
    return result;
  }
  out->key_len_set = 1;
  if (left != 0) {
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = prf_of(&field, &out->hash);
  }
  return result;
}

const unsigned char * gcert_pbkdf2_prf_oid(uint32_t hash, size_t * len) {
  *len = sizeof OID_HMAC_SHA256;
  switch (hash) {
    case GSEC_PBKDF2_SHA224:
      return OID_HMAC_SHA224;
    case GSEC_PBKDF2_SHA256:
      return OID_HMAC_SHA256;
    case GSEC_PBKDF2_SHA384:
      return OID_HMAC_SHA384;
    case GSEC_PBKDF2_SHA512:
      return OID_HMAC_SHA512;
    default:
      *len = 0;
      return NULL;
  }
}

GCERT_Result gcert_pbkdf2(uint32_t hash, const void * password,
    size_t password_len, const unsigned char * salt, size_t salt_len,
    uint32_t iterations, unsigned char * out, size_t out_len) {
  GSEC_Limits limits;

  /* The count was checked against this library's own limit, which is the one
   * the caller set, so it is not checked against another. */
  gsec_limits_default(&limits);
  limits.max_pbkdf2_iterations = UINT32_MAX;
  return gcert_from_gsec(gsec_pbkdf2(hash, password, password_len, salt,
      salt_len, iterations, out, out_len, &limits));
}

GCERT_Result gcert_pkcs7_unpad(unsigned char * buf, size_t n, size_t block,
    size_t * out_len) {
  const volatile unsigned char * secret;
  uint32_t pad;
  uint32_t ok;
  size_t i;

  if (n == 0 || block == 0 || (n % block) != 0) {
    return GCERT_ERR_CORRUPT;
  }
  secret = buf;
  pad = secret[n - 1u];
  ok = ((pad - 1u) >> 31) ^ 1u;
  ok &= (((uint32_t)block - pad) >> 31) ^ 1u;
  for (i = 0; i < n; i++) {
    uint32_t from = (uint32_t)n - pad;
    uint32_t in_pad = (((uint32_t)i - from) >> 31) ^ 1u;
    uint32_t same = eq_byte(secret[i], pad);

    ok &= (in_pad ^ 1u) | same;
  }
#if defined(GCERT_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof ok);
  VALGRIND_MAKE_MEM_DEFINED(&pad, sizeof pad);
  VALGRIND_MAKE_MEM_DEFINED(buf, n);
#endif
  if (ok == 0) {
    gsec_wipe(buf, n);
    return GCERT_ERR_MISMATCH;
  }
  *out_len = n - pad;
  gsec_wipe(buf + *out_len, pad);
  return GCERT_OK;
}

GCERT_Result gcert_pbes2_decrypt(uint32_t iter_max, const GCERT_Der * alg,
    const void * ct,
    size_t ct_len, const void * password, size_t password_len, void * out,
    size_t out_cap, size_t * out_len) {
  const unsigned char * p;
  size_t left;
  GCERT_Der oid;
  GCERT_Der params;
  GCERT_Der kdf;
  GCERT_Der enc;
  GCERT_Der field;
  GCERT_Result result;
  GCERT_Pbkdf2Params derivation;
  const unsigned char * iv = NULL;
  size_t iv_len = 0;
  uint32_t key_len = 0;
  int key_len_set = 0;
  size_t block = 0;
  unsigned char key[32];
  int triple = 0;

  if (alg == NULL || out_len == NULL || (ct == NULL && ct_len != 0) ||
      (password == NULL && password_len != 0) || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (!gcert_der_is(alg, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = alg->value;
  left = alg->value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
  }
  if (!gcert_der_oid_is(&oid, OID_PBES2, sizeof OID_PBES2)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &params);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&params, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = params.value;
  left = params.value_len;
  result = gcert_der_next(&p, &left, &kdf);
  if (result != GCERT_OK || !gcert_der_is(&kdf, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(&p, &left, &enc);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&enc, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = kdf.value;
  left = kdf.value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || !gcert_der_oid_is(&oid, OID_PBKDF2, sizeof OID_PBKDF2)) {
    return result != GCERT_OK ? result : GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &params);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&params, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_pbkdf2_params_read(iter_max, &params, &derivation);
  if (result != GCERT_OK) {
    return result;
  }
  key_len = derivation.key_len;
  key_len_set = derivation.key_len_set;
  p = enc.value;
  left = enc.value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
  }
  if (gcert_der_oid_is(&oid, OID_AES128, sizeof OID_AES128)) {
    key_len = key_len_set ? key_len : 16u;
    block = GSEC_AES_BLOCK_LEN;
  } else if (gcert_der_oid_is(&oid, OID_AES192, sizeof OID_AES192)) {
    key_len = key_len_set ? key_len : 24u;
    block = GSEC_AES_BLOCK_LEN;
  } else if (gcert_der_oid_is(&oid, OID_AES256, sizeof OID_AES256)) {
    key_len = key_len_set ? key_len : 32u;
    block = GSEC_AES_BLOCK_LEN;
  } else if (gcert_der_oid_is(&oid, OID_DES_EDE3, sizeof OID_DES_EDE3)) {
    key_len = key_len_set ? key_len : 24u;
    block = GSEC_DES_BLOCK_LEN;
    triple = 1;
  } else {
    return GCERT_ERR_UNSUPPORTED;
  }
  if ((triple && key_len != 24u) ||
      (!triple && key_len != 16u && key_len != 24u && key_len != 32u)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4) ||
      field.value_len != block) {
    return GCERT_ERR_CORRUPT;
  }
  iv = field.value;
  iv_len = field.value_len;
  if (ct_len == 0 || (ct_len % block) != 0 || ct_len > out_cap ||
      ct_len > GCERT_PKCS12_DER_MAX) {
    return ct_len > out_cap || ct_len > GCERT_PKCS12_DER_MAX ? GCERT_ERR_LIMIT
        : GCERT_ERR_CORRUPT;
  }
  result = gcert_pbkdf2(derivation.hash, password, password_len,
      derivation.salt, derivation.salt_len, derivation.iterations, key,
      key_len);
  if (result != GCERT_OK) {
    gsec_wipe(key, sizeof key);
    return result;
  }
  if (triple) {
    result = gcert_from_gsec(gsec_des_ede3_cbc_decrypt(key, iv, ct, ct_len, out));
  } else {
    result = gcert_from_gsec(gsec_aes_cbc_decrypt(key, key_len, iv, ct, ct_len, out));
  }
  gsec_wipe(key, sizeof key);
  (void)iv_len;
  if (result != GCERT_OK) {
    gsec_wipe(out, ct_len);
    return result;
  }
  return gcert_pkcs7_unpad(out, ct_len, block, out_len);
}

/* ---- writing ----------------------------------------------------------- */

#define ENCRYPT_SALT_LEN 16u
/* The AlgorithmIdentifier below is under 120 bytes; this is room for it. */
#define ENCRYPT_ALG_MAX 128u

static size_t put_value(unsigned char * out, unsigned char tag, const void * value,
    size_t n) {
  memcpy(out, value, n);
  return gcert_der_wrap(out, n, tag);
}

/* The encryptionAlgorithm: PBES2 with its two parts (RFC 8018 appendix A.4).
 * keyLength is left out, AES's identifiers fixing it; prf is written, its
 * default being HMAC-SHA-1, which is never chosen here. */
static size_t put_algorithm(unsigned char * out, const unsigned char * salt,
    uint32_t iterations, const unsigned char * prf, size_t prf_len,
    const unsigned char * cipher, size_t cipher_len, const unsigned char * iv) {
  unsigned char count[4];
  unsigned char * pbes2;
  unsigned char * part;
  unsigned char * inner;
  size_t n = 0;
  size_t m;
  size_t k;
  size_t first = 0;
  size_t i;

  n += put_value(out, 0x06, OID_PBES2, sizeof OID_PBES2);
  pbes2 = out + n;

  /* keyDerivationFunc: PBKDF2 { salt, iterationCount, prf }. */
  part = pbes2;
  m = put_value(part, 0x06, OID_PBKDF2, sizeof OID_PBKDF2);
  inner = part + m;
  k = put_value(inner, 0x04, salt, ENCRYPT_SALT_LEN);
  for (i = 0; i < 4; i++) {
    count[i] = (unsigned char)(iterations >> (24u - 8u * i));
  }
  while (first < 3 && count[first] == 0) {
    first++;
  }
  {
    unsigned char * integer = inner + k;
    size_t zero = (count[first] & 0x80u) != 0 ? 1u : 0u;
    integer[0] = 0;
    memcpy(integer + zero, count + first, 4u - first);
    k += gcert_der_wrap(integer, zero + 4u - first, 0x02);
  }
  {
    unsigned char * alg = inner + k;
    size_t a = put_value(alg, 0x06, prf, prf_len);
    alg[a++] = 0x05; /* NULL parameters (RFC 8018 appendix B.1.2) */
    alg[a++] = 0x00;
    k += gcert_der_wrap(alg, a, 0x30);
  }
  m += gcert_der_wrap(inner, k, 0x30);
  k = gcert_der_wrap(part, m, 0x30);

  /* encryptionScheme: the cipher with its IV. */
  part = pbes2 + k;
  m = put_value(part, 0x06, cipher, cipher_len);
  m += put_value(part + m, 0x04, iv, GSEC_AES_BLOCK_LEN);
  k += gcert_der_wrap(part, m, 0x30);

  n += gcert_der_wrap(pbes2, k, 0x30);
  return gcert_der_wrap(out, n, 0x30);
}

/* The number of bytes a DER identifier and length take for @p n bytes. */
static size_t head_len(size_t n) {
  size_t head = 2;

  if (n > 127u) {
    while (n != 0) {
      head++;
      n >>= 8;
    }
  }
  return head;
}

/* The identifier and length themselves. */
static size_t put_head(unsigned char * out, unsigned char tag, size_t n) {
  size_t head = head_len(n);
  size_t i;

  out[0] = tag;
  if (head == 2) {
    out[1] = (unsigned char)n;
  } else {
    out[1] = (unsigned char)(0x80u | (head - 2u));
    for (i = 0; i < head - 2u; i++) {
      out[2u + i] = (unsigned char)(n >> (8u * (head - 3u - i)));
    }
  }
  return head;
}

GCERT_OUT_OF_LINE
static GCERT_Result pkcs8_encrypt_body(const void * der, size_t len,
    const void * password, size_t password_len,
    const GCERT_Pkcs8Encryption * options, void * out, size_t cap,
    size_t * out_len) {
  uint32_t cipher_id = options != NULL ? options->cipher : 0;
  uint32_t prf_id = options != NULL ? options->prf : 0;
  uint32_t iterations = options != NULL ? options->iterations : 0;
  const unsigned char * cipher = OID_AES256;
  const unsigned char * prf = OID_HMAC_SHA256;
  uint32_t hash = GSEC_PBKDF2_SHA256;
  size_t key_len = 32;
  unsigned char random[ENCRYPT_SALT_LEN + GSEC_AES_BLOCK_LEN];
  unsigned char alg[ENCRYPT_ALG_MAX];
  unsigned char key[32];
  unsigned char * p = out;
  GCERT_Pkcs8 parsed;
  GCERT_Result result;
  size_t alg_len;
  size_t ct_len;
  size_t body;
  size_t total;
  size_t n;

  if (out != NULL) {
    gsec_wipe(out, cap);
  }
  if (out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out_len = 0;
  if (der == NULL || (password == NULL && password_len != 0) ||
      (out == NULL && cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  switch (cipher_id) {
    case 0:
    case GCERT_PKCS8_AES256_CBC:
      break;
    case GCERT_PKCS8_AES192_CBC:
      cipher = OID_AES192;
      key_len = 24;
      break;
    case GCERT_PKCS8_AES128_CBC:
      cipher = OID_AES128;
      key_len = 16;
      break;
    default:
      return GCERT_ERR_UNSUPPORTED;
  }
  switch (prf_id) {
    case 0:
    case GCERT_PKCS8_PBKDF2_SHA256:
      break;
    case GCERT_PKCS8_PBKDF2_SHA384:
      prf = OID_HMAC_SHA384;
      hash = GSEC_PBKDF2_SHA384;
      break;
    case GCERT_PKCS8_PBKDF2_SHA512:
      prf = OID_HMAC_SHA512;
      hash = GSEC_PBKDF2_SHA512;
      break;
    default:
      return GCERT_ERR_UNSUPPORTED;
  }
  if (iterations == 0) {
    iterations = GCERT_PKCS8_ITERATIONS_DEFAULT;
  }
  /* The ciphertext is a whole block longer than a length that is a multiple
   * of one, and gcert_pkcs8_decrypt takes no more than this. */
  if (iterations > GCERT_PBE_ITERATIONS_DEFAULT ||
      len >= GCERT_PKCS12_DER_MAX - GSEC_AES_BLOCK_LEN) {
    return GCERT_ERR_LIMIT;
  }
  /* Only what gcert_pkcs8_decrypt would give back: it reports a plaintext it
   * cannot parse as a wrong password. */
  result = gcert_pkcs8_parse(der, len, &parsed);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_from_gsec(gsec_random_bytes(random, sizeof random, NULL));
  if (result != GCERT_OK) {
    return result;
  }
  /* The three OIDs of one family are one length each. */
  alg_len = put_algorithm(alg, random, iterations, prf, sizeof OID_HMAC_SHA256,
      cipher, sizeof OID_AES256, random + ENCRYPT_SALT_LEN);
  ct_len = len - len % GSEC_AES_BLOCK_LEN + GSEC_AES_BLOCK_LEN;
  body = alg_len + head_len(ct_len) + ct_len;
  total = head_len(body) + body;
  if (total > cap) {
    return GCERT_ERR_LIMIT;
  }
  n = put_head(p, 0x30, body);
  memcpy(p + n, alg, alg_len);
  n += alg_len;
  n += put_head(p + n, 0x04, ct_len);
  /* Padded where the ciphertext goes, and encrypted there. */
  memcpy(p + n, der, len);
  memset(p + n + len, (int)(ct_len - len), ct_len - len);

  result = gcert_pbkdf2(hash, password, password_len, random,
      ENCRYPT_SALT_LEN, iterations, key, key_len);
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_aes_cbc_encrypt(key, key_len,
        random + ENCRYPT_SALT_LEN, p + n, ct_len, p + n));
  }
  gsec_wipe(key, sizeof key);
  if (result != GCERT_OK) {
    gsec_wipe(out, cap);
    return result;
  }
  *out_len = total;
  return GCERT_OK;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_pkcs8_encrypt(const void * der, size_t len,
    const void * password, size_t password_len,
    const GCERT_Pkcs8Encryption * options, void * out, size_t cap,
    size_t * out_len) {
  GCERT_Result result = pkcs8_encrypt_body(
      der, len, password, password_len, options, out, cap, out_len);

  (void)gsec_registers_clear();
  return result;
}
