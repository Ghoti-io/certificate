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
 * The content ciphers, the key wraps and the key derivations of encrypted CMS
 * messages, and the reading of a recipient's certificate.
 */

#include <ghoti.io/certificate/macros.h>

#include "../core/allocator_int.h"
#include "../core/digest_int.h"
#include "../core/sec_result.h"
#include "../der/der_int.h"
#include "buf.h"
#include "envelope_int.h"

#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/aes_ccm.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/des.h>
#include <ghoti.io/security/ecdh_brainpoolp256r1.h>
#include <ghoti.io/security/ecdh_brainpoolp384r1.h>
#include <ghoti.io/security/ecdh_brainpoolp512r1.h>
#include <ghoti.io/security/ecdh_p256.h>
#include <ghoti.io/security/ecdh_p384.h>
#include <ghoti.io/security/ecdh_p521.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/mlkem1024.h>
#include <ghoti.io/security/mlkem512.h>
#include <ghoti.io/security/mlkem768.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/x25519.h>
#include <ghoti.io/security/x448.h>

#include <string.h>

static const unsigned char kAes128Cbc[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02};
static const unsigned char kAes192Cbc[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16};
static const unsigned char kAes256Cbc[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a};
static const unsigned char kAes128Gcm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06};
static const unsigned char kAes192Gcm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x1a};
static const unsigned char kAes256Gcm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e};
/* id-aes*-CCM (RFC 5084). */
static const unsigned char kAes128Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x07};
static const unsigned char kAes192Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x1b};
static const unsigned char kAes256Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2f};
/* id-alg-AEADChaCha20Poly1305 (RFC 8103). */
static const unsigned char kChaCha20Poly1305[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x12};
/* des-EDE3-CBC, rc2CBC and rc4 (RFC 3370), desCBC (OIW). */
static const unsigned char kDes3Cbc[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07};
static const unsigned char kRc2Cbc[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02};
static const unsigned char kRc4[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x04};
static const unsigned char kDesCbc[] = {0x2b, 0x0e, 0x03, 0x02, 0x07};
/* id-aes*-wrap (RFC 3565) and id-alg-CMS3DESwrap (RFC 3370). */
static const unsigned char kAes128Wrap[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05};
static const unsigned char kAes192Wrap[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x19};
static const unsigned char kAes256Wrap[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d};
static const unsigned char kDes3Wrap[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x06};
/* id-ce-subjectKeyIdentifier. */
static const unsigned char kSubjectKeyId[] = {0x55, 0x1d, 0x0e};

#define ENTRY(name) name, sizeof name

static const GCERT_CmsCipherInfo kCiphers[] = {
    {ENTRY(kAes128Cbc), GCERT_CMS_MODE_AES_CBC, 16},
    {ENTRY(kAes192Cbc), GCERT_CMS_MODE_AES_CBC, 24},
    {ENTRY(kAes256Cbc), GCERT_CMS_MODE_AES_CBC, 32},
    {ENTRY(kAes128Gcm), GCERT_CMS_MODE_AES_GCM, 16},
    {ENTRY(kAes192Gcm), GCERT_CMS_MODE_AES_GCM, 24},
    {ENTRY(kAes256Gcm), GCERT_CMS_MODE_AES_GCM, 32},
    {ENTRY(kDes3Cbc), GCERT_CMS_MODE_DES3, 24},
    {ENTRY(kDesCbc), GCERT_CMS_MODE_DES, 8},
    {ENTRY(kRc2Cbc), GCERT_CMS_MODE_RC2, 16},
    {ENTRY(kRc4), GCERT_CMS_MODE_RC4, 16},
    {ENTRY(kChaCha20Poly1305), GCERT_CMS_MODE_CHACHA20_POLY1305,
        GSEC_CHACHA20_KEY_LEN},
    {ENTRY(kAes128Ccm), GCERT_CMS_MODE_AES_CCM, 16},
    {ENTRY(kAes192Ccm), GCERT_CMS_MODE_AES_CCM, 24},
    {ENTRY(kAes256Ccm), GCERT_CMS_MODE_AES_CCM, 32},
};

static const GCERT_CmsWrapInfo kWraps[] = {
    {ENTRY(kAes128Wrap), 16, 0},
    {ENTRY(kAes192Wrap), 24, 0},
    {ENTRY(kAes256Wrap), 32, 0},
    {ENTRY(kDes3Wrap), 24, 1},
};

const GCERT_CmsCipherInfo * gcert_cms_env_cipher(const unsigned char * oid,
    size_t len) {
  size_t i;

  for (i = 0; i < sizeof kCiphers / sizeof kCiphers[0]; i++) {
    if (gcert_der_eq(oid, len, kCiphers[i].oid, kCiphers[i].oid_len)) {
      return &kCiphers[i];
    }
  }
  return NULL;
}

GCERT_Result gcert_cms_env_ccm_parameters(const GCERT_CmsAlgorithm * algorithm,
    const unsigned char ** nonce, size_t * nonce_len, size_t * tag_len) {
  GCERT_Der v;
  GCERT_Der item;
  const unsigned char * p;
  const unsigned char * be = NULL;
  size_t left;
  size_t n = 0;

  if (algorithm->parameters == NULL ||
      gcert_der_tlv(algorithm->parameters, algorithm->parameters_len, &v) !=
          GCERT_OK ||
      !gcert_der_is(&v, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = v.value;
  left = v.value_len;
  if (gcert_der_next(&p, &left, &item) != GCERT_OK ||
      !gcert_der_is(&item, GCERT_DER_UNIVERSAL, 0, 4) ||
      item.value_len < GSEC_AES_CCM_NONCE_MIN ||
      item.value_len > GSEC_AES_CCM_NONCE_MAX) {
    return GCERT_ERR_CORRUPT;
  }
  *nonce = item.value;
  *nonce_len = item.value_len;
  *tag_len = 12;
  if (left == 0) {
    return GCERT_OK;
  }
  /* gcert_der_unsigned refuses another type, a negative value and one that is
   * not in its shortest form. */
  if (gcert_der_next(&p, &left, &item) != GCERT_OK || left != 0 ||
      gcert_der_unsigned(&item, &be, &n) != GCERT_OK || n != 1 ||
      be[0] < GSEC_AES_CCM_TAG_MIN || be[0] > GSEC_AES_CCM_TAG_MAX ||
      be[0] % 2u != 0) {
    return GCERT_ERR_CORRUPT;
  }
  *tag_len = be[0];
  return GCERT_OK;
}

const GCERT_CmsWrapInfo * gcert_cms_env_wrap(const unsigned char * oid,
    size_t len) {
  size_t i;

  for (i = 0; i < sizeof kWraps / sizeof kWraps[0]; i++) {
    if (gcert_der_eq(oid, len, kWraps[i].oid, kWraps[i].oid_len)) {
      return &kWraps[i];
    }
  }
  return NULL;
}

static const unsigned char kRsa[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const unsigned char kRsaOaep[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07};
static const unsigned char kMgf1[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08};
static const unsigned char kEcPublicKey[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
/* id-X25519 and id-X448 (RFC 8410). */
static const unsigned char kX25519[] = {0x2b, 0x65, 0x6e};
static const unsigned char kX448[] = {0x2b, 0x65, 0x6f};
static const unsigned char kHkdfSha256[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x1c};
/* id-alg-ml-kem-512, -768 and -1024 (RFC 9935). */
static const unsigned char kMlkem512[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01};
static const unsigned char kMlkem768[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02};
static const unsigned char kMlkem1024[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03};
static const unsigned char kP256[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
static const unsigned char kP384[] = {0x2b, 0x81, 0x04, 0x00, 0x22};
static const unsigned char kP521[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
/* brainpoolP256r1, P384r1 and P512r1 (RFC 5639). */
static const unsigned char kBrainpool256[] = {
    0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
static const unsigned char kBrainpool384[] = {
    0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b};
static const unsigned char kBrainpool512[] = {
    0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d};

const GCERT_CmsOid gcert_cms_oid_rsa = {ENTRY(kRsa)};
const GCERT_CmsOid gcert_cms_oid_rsa_oaep = {ENTRY(kRsaOaep)};
const GCERT_CmsOid gcert_cms_oid_mgf1 = {ENTRY(kMgf1)};
const GCERT_CmsOid gcert_cms_oid_ec_public_key = {ENTRY(kEcPublicKey)};
const GCERT_CmsOid gcert_cms_oid_hkdf_sha256 = {ENTRY(kHkdfSha256)};

const GCERT_CmsKem * gcert_cms_env_mlkem(const unsigned char * oid, size_t len) {
  static const GCERT_CmsKem kKems[] = {
      {{ENTRY(kMlkem512)}, GSEC_MLKEM512_EK_LEN, GSEC_MLKEM512_DK_LEN,
          GSEC_MLKEM512_CT_LEN, gsec_mlkem512_encaps, gsec_mlkem512_decaps},
      {{ENTRY(kMlkem768)}, GSEC_MLKEM768_EK_LEN, GSEC_MLKEM768_DK_LEN,
          GSEC_MLKEM768_CT_LEN, gsec_mlkem768_encaps, gsec_mlkem768_decaps},
      {{ENTRY(kMlkem1024)}, GSEC_MLKEM1024_EK_LEN, GSEC_MLKEM1024_DK_LEN,
          GSEC_MLKEM1024_CT_LEN, gsec_mlkem1024_encaps,
          gsec_mlkem1024_decaps},
  };
  size_t i;

  for (i = 0; i < sizeof kKems / sizeof kKems[0]; i++) {
    if (gcert_der_eq(oid, len, kKems[i].oid.p, kKems[i].oid.len)) {
      return &kKems[i];
    }
  }
  return NULL;
}

static const GCERT_CmsCurve kCurves[] = {
    {{ENTRY(kP256)}, GCERT_X509_P256, 32, gsec_ecdh_p256_keygen,
        gsec_ecdh_p256},
    {{ENTRY(kP384)}, GCERT_X509_P384, 48, gsec_ecdh_p384_keygen,
        gsec_ecdh_p384},
    {{ENTRY(kP521)}, GCERT_X509_P521, 66, gsec_ecdh_p521_keygen,
        gsec_ecdh_p521},
    {{ENTRY(kBrainpool256)}, GCERT_X509_BRAINPOOLP256R1, 32,
        gsec_ecdh_brainpoolp256r1_keygen, gsec_ecdh_brainpoolp256r1},
    {{ENTRY(kBrainpool384)}, GCERT_X509_BRAINPOOLP384R1, 48,
        gsec_ecdh_brainpoolp384r1_keygen, gsec_ecdh_brainpoolp384r1},
    {{ENTRY(kBrainpool512)}, GCERT_X509_BRAINPOOLP512R1, 64,
        gsec_ecdh_brainpoolp512r1_keygen, gsec_ecdh_brainpoolp512r1},
};

static const GCERT_CmsCurve kMontgomery[] = {
    {{ENTRY(kX25519)}, 0, GSEC_X25519_LEN, gsec_x25519_keygen, gsec_x25519},
    {{ENTRY(kX448)}, 0, GSEC_X448_LEN, gsec_x448_keygen, gsec_x448},
};

static const GCERT_CmsCurve * curve_named(const GCERT_CmsCurve * table,
    size_t count, const unsigned char * oid, size_t len) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (gcert_der_eq(oid, len, table[i].oid.p, table[i].oid.len)) {
      return &table[i];
    }
  }
  return NULL;
}

const GCERT_CmsCurve * gcert_cms_env_curve(const unsigned char * oid,
    size_t len) {
  return curve_named(kCurves, sizeof kCurves / sizeof kCurves[0], oid, len);
}

const GCERT_CmsCurve * gcert_cms_env_montgomery(const unsigned char * oid,
    size_t len) {
  return curve_named(kMontgomery,
      sizeof kMontgomery / sizeof kMontgomery[0], oid, len);
}

uint32_t gcert_cms_env_hmac(uint32_t hash) {
  switch (hash) {
    case GSEC_RSA_SHA1:
      return GSEC_HMAC_SHA1;
    case GSEC_RSA_SHA224:
      return GSEC_HMAC_SHA224;
    case GSEC_RSA_SHA256:
      return GSEC_HMAC_SHA256;
    case GSEC_RSA_SHA384:
      return GSEC_HMAC_SHA384;
    case GSEC_RSA_SHA512:
      return GSEC_HMAC_SHA512;
    default:
      return 0;
  }
}

/* ---- key wrap ------------------------------------------------------------ */

static const unsigned char kWrapCheck[8] = {
    0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6};

GCERT_Result gcert_cms_wrap_aes(const unsigned char * kek, size_t kek_len,
    const unsigned char * in, size_t len, unsigned char * out) {
  GSEC_Aes aes;
  unsigned char block[16];
  size_t n = len / 8u;
  size_t i;
  unsigned j;
  GSEC_Result made;

  if (len < 16u || len % 8u != 0) {
    return GCERT_ERR_INVALID;
  }
  made = gsec_aes_encrypt_init(&aes, kek, kek_len);
  if (made != GSEC_OK) {
    return gcert_from_gsec(made);
  }
  memcpy(out, kWrapCheck, 8);
  memcpy(out + 8, in, len);
  for (j = 0; j < 6u && made == GSEC_OK; j++) {
    for (i = 1; i <= n && made == GSEC_OK; i++) {
      uint64_t t = (uint64_t)n * j + i;
      unsigned k;
      memcpy(block, out, 8);
      memcpy(block + 8, out + 8u * i, 8);
      made = gsec_aes_encrypt_block(&aes, block, block);
      for (k = 0; k < 8u; k++) {
        block[7u - k] ^= (unsigned char)(t >> (8u * k));
      }
      memcpy(out, block, 8);
      memcpy(out + 8u * i, block + 8, 8);
    }
  }
  (void)gsec_wipe(block, sizeof block);
  (void)gsec_aes_encrypt_wipe(&aes);
  return gcert_from_gsec(made);
}

GCERT_Result gcert_cms_unwrap_aes(const unsigned char * kek, size_t kek_len,
    const unsigned char * in, size_t len, unsigned char * out) {
  GSEC_Aes aes;
  unsigned char block[16];
  unsigned char a[8];
  size_t n;
  size_t i;
  unsigned j;
  GSEC_Result made;

  if (len < 24u || len % 8u != 0) {
    return GCERT_ERR_MISMATCH;
  }
  n = len / 8u - 1u;
  made = gsec_aes_encrypt_init(&aes, kek, kek_len);
  if (made != GSEC_OK) {
    return gcert_from_gsec(made);
  }
  memcpy(a, in, 8);
  memcpy(out, in + 8, len - 8u);
  for (j = 6u; j-- > 0 && made == GSEC_OK;) {
    for (i = n; i >= 1u && made == GSEC_OK; i--) {
      uint64_t t = (uint64_t)n * j + i;
      unsigned k;
      memcpy(block, a, 8);
      for (k = 0; k < 8u; k++) {
        block[7u - k] ^= (unsigned char)(t >> (8u * k));
      }
      memcpy(block + 8, out + 8u * (i - 1u), 8);
      made = gsec_aes_decrypt_block(&aes, block, block);
      memcpy(a, block, 8);
      memcpy(out + 8u * (i - 1u), block + 8, 8);
    }
  }
  if (made == GSEC_OK) {
    made = gsec_equal(a, kWrapCheck, 8);
  }
  if (made != GSEC_OK) {
    (void)gsec_wipe(out, len - 8u);
  }
  (void)gsec_wipe(block, sizeof block);
  (void)gsec_wipe(a, sizeof a);
  (void)gsec_aes_encrypt_wipe(&aes);
  return gcert_from_gsec(made);
}

GCERT_Result gcert_cms_unwrap_des3(const unsigned char * kek,
    const unsigned char * in, size_t len, unsigned char * out) {
  /* RFC 3217 section 3.2. */
  static const unsigned char kIv[8] = {
      0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05};
  unsigned char temp[40];
  unsigned char body[32];
  unsigned char digest[GCERT_DIGEST_MAX];
  GCERT_Result result;
  size_t i;

  if (len != sizeof temp) {
    return GCERT_ERR_MISMATCH;
  }
  result = gcert_from_gsec(gsec_des_ede3_cbc_decrypt(kek, kIv, in, len, temp));
  if (result == GCERT_OK) {
    for (i = 0; i < sizeof temp / 2u; i++) {
      unsigned char swap = temp[i];
      temp[i] = temp[sizeof temp - 1u - i];
      temp[sizeof temp - 1u - i] = swap;
    }
    result = gcert_from_gsec(gsec_des_ede3_cbc_decrypt(kek, temp, temp + 8,
        sizeof body, body));
  }
  if (result == GCERT_OK) {
    result = gcert_digest(GSEC_RSA_SHA1, body, 24, digest);
  }
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_equal(digest, body + 24, 8));
  }
  if (result == GCERT_OK) {
    memcpy(out, body, 24);
  }
  (void)gsec_wipe(temp, sizeof temp);
  (void)gsec_wipe(body, sizeof body);
  (void)gsec_wipe(digest, sizeof digest);
  return result;
}

/* ---- password key wrap --------------------------------------------------- */

/* One CBC pass; @p out may be @p in. */
static GCERT_Result cbc(const unsigned char * kek, size_t kek_len, int des3,
    int decrypt, const unsigned char * iv, const unsigned char * in,
    size_t len, unsigned char * out) {
  if (des3) {
    return gcert_from_gsec(decrypt
        ? gsec_des_ede3_cbc_decrypt(kek, iv, in, len, out)
        : gsec_des_ede3_cbc_encrypt(kek, iv, in, len, out));
  }
  return gcert_from_gsec(decrypt
      ? gsec_aes_cbc_decrypt(kek, kek_len, iv, in, len, out)
      : gsec_aes_cbc_encrypt(kek, kek_len, iv, in, len, out));
}

/* RFC 3211 2.3.1, with AES, which is what is written. */
GCERT_Result gcert_cms_pwri_wrap(const unsigned char * kek, size_t kek_len,
    const unsigned char * iv, const unsigned char * cek, size_t cek_len,
    unsigned char * out, size_t * out_len) {
  unsigned char formatted[GCERT_CMS_PWRI_MAX];
  unsigned char first[GCERT_CMS_PWRI_MAX];
  size_t n = (4u + cek_len + 15u) / 16u * 16u;
  GCERT_Result result;
  size_t i;

  if (cek_len < 3u || cek_len > GCERT_CMS_CEK_MAX) {
    return GCERT_ERR_INVALID;
  }
  if (n < 32u) {
    n = 32u; /* two blocks at the least */
  }
  formatted[0] = (unsigned char)cek_len;
  for (i = 0; i < 3u; i++) {
    formatted[1u + i] = (unsigned char)(cek[i] ^ 0xffu);
  }
  memcpy(formatted + 4, cek, cek_len);
  result = n == 4u + cek_len ? GCERT_OK
      : gcert_from_gsec(gsec_random_bytes(formatted + 4u + cek_len,
            n - 4u - cek_len, NULL));
  if (result == GCERT_OK) {
    result = cbc(kek, kek_len, 0, 0, iv, formatted, n, first);
  }
  /* Again, going on from the last block of the first pass. */
  if (result == GCERT_OK) {
    result = cbc(kek, kek_len, 0, 0, first + n - 16u, first, n, out);
  }
  if (result == GCERT_OK) {
    *out_len = n;
  }
  (void)gsec_wipe(formatted, sizeof formatted);
  (void)gsec_wipe(first, sizeof first);
  return result;
}

GCERT_Result gcert_cms_pwri_unwrap(const unsigned char * kek, size_t kek_len,
    int des3, const unsigned char * iv, const unsigned char * in, size_t len,
    unsigned char * out, size_t * out_len) {
  unsigned char first[GCERT_CMS_PWRI_MAX];
  unsigned char formatted[GCERT_CMS_PWRI_MAX];
  size_t block = des3 ? 8u : 16u;
  uint32_t count;
  uint32_t bad;
  GCERT_Result result;
  size_t i;

  if (len < 2u * block || len % block != 0 || len > sizeof first) {
    return GCERT_ERR_MISMATCH;
  }
  /* The last block of the first pass, which the block before it chains. */
  result = cbc(kek, kek_len, des3, 1, in + len - 2u * block, in + len - block,
      block, first + len - block);
  /* With it as the IV, the rest of the first pass. */
  if (result == GCERT_OK) {
    result = cbc(kek, kek_len, des3, 1, first + len - block, in, len - block,
        first);
  }
  if (result == GCERT_OK) {
    result = cbc(kek, kek_len, des3, 1, iv, first, len, formatted);
  }
  if (result == GCERT_OK) {
    /* The check octets and the count, without a branch on any of them until
     * all are looked at. */
    count = formatted[0];
    bad = 0;
    for (i = 0; i < 3u; i++) {
      bad |= (uint32_t)(formatted[1u + i] ^ formatted[4u + i] ^ 0xffu);
    }
    bad |= (count - 3u) >> 31;                             /* under 3 */
    bad |= ((uint32_t)GCERT_CMS_CEK_MAX - count) >> 31;    /* over the most */
    bad |= ((uint32_t)len - 4u - count) >> 31;             /* past the end */
    if (bad != 0) {
      result = GCERT_ERR_MISMATCH;
    } else {
      memcpy(out, formatted + 4, count);
      *out_len = count;
    }
  }
  (void)gsec_wipe(first, sizeof first);
  (void)gsec_wipe(formatted, sizeof formatted);
  return result;
}

/* ---- key derivation ------------------------------------------------------ */

GCERT_Result gcert_cms_env_kdf_x963(uint32_t hash, const unsigned char * z,
    size_t z_len, const unsigned char * info, size_t info_len,
    unsigned char * out, size_t out_len) {
  unsigned char input[66u + 4u + 2048u];
  unsigned char digest[GCERT_DIGEST_MAX];
  size_t h = gcert_digest_len(hash);
  size_t done = 0;
  uint32_t counter = 1;
  GCERT_Result result = GCERT_OK;

  if (h == 0 || z_len > 66u) {
    return GCERT_ERR_INVALID;
  }
  /* The shared information holds the sender's keying material, of any length;
   * RFC 5753 has no use for more than a key's. */
  if (info_len > sizeof input - 70u) {
    return GCERT_ERR_LIMIT;
  }
  memcpy(input, z, z_len);
  if (info_len != 0) {
    memcpy(input + z_len + 4u, info, info_len);
  }
  while (done < out_len && result == GCERT_OK) {
    size_t take = out_len - done < h ? out_len - done : h;
    input[z_len] = (unsigned char)(counter >> 24);
    input[z_len + 1u] = (unsigned char)(counter >> 16);
    input[z_len + 2u] = (unsigned char)(counter >> 8);
    input[z_len + 3u] = (unsigned char)counter;
    result = gcert_digest(hash, input, z_len + 4u + info_len, digest);
    if (result == GCERT_OK) {
      memcpy(out + done, digest, take);
      done += take;
      counter++;
    }
  }
  (void)gsec_wipe(input, sizeof input);
  (void)gsec_wipe(digest, sizeof digest);
  return result;
}

static void put_algorithm(Buf * b, const GCERT_CmsAlgorithm * algorithm) {
  size_t from = b->len;
  GCERT_CmsOid oid = {algorithm->oid, algorithm->oid_len};

  put_oid(b, oid);
  put(b, algorithm->parameters, algorithm->parameters_len);
  wrap(b, from, TAG_SEQUENCE);
}

/* [tag] EXPLICIT OCTET STRING. */
static void put_tagged(Buf * b, unsigned char tag, const void * p, size_t n) {
  size_t from = b->len;

  put_value(b, TAG_OCTET_STRING, p, n);
  wrap(b, from, tag);
}

static void put_be32(unsigned char * out, size_t value) {
  out[0] = (unsigned char)(value >> 24);
  out[1] = (unsigned char)(value >> 16);
  out[2] = (unsigned char)(value >> 8);
  out[3] = (unsigned char)value;
}

static GCERT_Result take(Buf * b, unsigned char ** out, size_t * out_len) {
  GCERT_Result result = b->result;

  if (result != GCERT_OK) {
    buf_free(b);
    return result;
  }
  *out = b->p;
  *out_len = b->len;
  return GCERT_OK;
}

GCERT_Result gcert_cms_env_shared_info(const GCERT_Allocator * allocator,
    const GCERT_CmsAlgorithm * wrap_algorithm, const unsigned char * ukm,
    size_t ukm_len, int has_ukm, size_t kek_len, unsigned char ** out,
    size_t * out_len) {
  unsigned char bits[4];
  Buf b;

  buf_init(&b, allocator);
  put_algorithm(&b, wrap_algorithm);
  if (has_ukm) {
    put_tagged(&b, 0xa0, ukm, ukm_len);
  }
  put_be32(bits, kek_len * 8u);
  put_tagged(&b, 0xa2, bits, sizeof bits);
  wrap(&b, 0, TAG_SEQUENCE);
  return take(&b, out, out_len);
}

GCERT_Result gcert_cms_env_kem_info(const GCERT_Allocator * allocator,
    const GCERT_CmsAlgorithm * wrap_algorithm, size_t kek_len,
    const unsigned char * ukm, size_t ukm_len, int has_ukm,
    unsigned char ** out, size_t * out_len) {
  unsigned char length = (unsigned char)kek_len; /* 16, 24 or 32 */
  Buf b;

  buf_init(&b, allocator);
  put_algorithm(&b, wrap_algorithm);
  put_value(&b, TAG_INTEGER, &length, 1);
  if (has_ukm) {
    put_tagged(&b, 0xa0, ukm, ukm_len);
  }
  wrap(&b, 0, TAG_SEQUENCE);
  return take(&b, out, out_len);
}

/* ---- the recipient's certificate ----------------------------------------- */

static int der_is(const GCERT_Der * v, unsigned number, unsigned constructed) {
  return gcert_der_is(v, GCERT_DER_UNIVERSAL, constructed, number);
}

/* The subjectKeyIdentifier among the extensions; absent is not an error. */
static GCERT_Result key_id_of(const GCERT_Der * list, GCERT_CmsCert * out) {
  const unsigned char * p = list->value;
  size_t left = list->value_len;

  while (left != 0) {
    GCERT_Der extension;
    GCERT_Der oid;
    GCERT_Der v;
    const unsigned char * q;
    size_t n;

    if (gcert_der_next(&p, &left, &extension) != GCERT_OK ||
        !der_is(&extension, 16, 1)) {
      return GCERT_ERR_CORRUPT;
    }
    q = extension.value;
    n = extension.value_len;
    if (gcert_der_next(&q, &n, &oid) != GCERT_OK || !der_is(&oid, 6, 0) ||
        gcert_der_next(&q, &n, &v) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (der_is(&v, 1, 0) && gcert_der_next(&q, &n, &v) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_oid_is(&oid, kSubjectKeyId, sizeof kSubjectKeyId)) {
      GCERT_Der id;
      if (!der_is(&v, 4, 0) ||
          gcert_der_tlv(v.value, v.value_len, &id) != GCERT_OK ||
          !der_is(&id, 4, 0) || id.value_len == 0) {
        return GCERT_ERR_CORRUPT;
      }
      out->key_id = id.value;
      out->key_id_len = id.value_len;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_cms_env_cert(const void * der, size_t len,
    GCERT_CmsCert * out) {
  GCERT_Der certificate;
  GCERT_Der tbs;
  GCERT_Der v;
  const unsigned char * p;
  size_t left;
  const unsigned char * q;
  size_t n;
  GCERT_Der algorithm;
  GCERT_Der item;

  memset(out, 0, sizeof *out);
  if (gcert_der_tlv(der, len, &certificate) != GCERT_OK ||
      !der_is(&certificate, 16, 1)) {
    return GCERT_ERR_CORRUPT;
  }
  p = certificate.value;
  left = certificate.value_len;
  if (gcert_der_next(&p, &left, &tbs) != GCERT_OK || !der_is(&tbs, 16, 1)) {
    return GCERT_ERR_CORRUPT;
  }
  p = tbs.value;
  left = tbs.value_len;
  if (gcert_der_next(&p, &left, &v) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_is(&v, GCERT_DER_CONTEXT, 1, 0) &&
      gcert_der_next(&p, &left, &v) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (!der_is(&v, 2, 0) || v.value_len == 0) { /* serialNumber */
    return GCERT_ERR_CORRUPT;
  }
  out->serial = v.value;
  out->serial_len = v.value_len;
  if (out->serial_len > 1 && out->serial[0] == 0) {
    out->serial++;
    out->serial_len--;
  }
  if (gcert_der_next(&p, &left, &v) != GCERT_OK) { /* signature */
    return GCERT_ERR_CORRUPT;
  }
  q = p;
  if (gcert_der_next(&p, &left, &v) != GCERT_OK || !der_is(&v, 16, 1)) {
    return GCERT_ERR_CORRUPT;
  }
  out->issuer = q;
  out->issuer_len = (size_t)(p - q);
  if (gcert_der_next(&p, &left, &v) != GCERT_OK || /* validity */
      gcert_der_next(&p, &left, &v) != GCERT_OK || /* subject */
      gcert_der_next(&p, &left, &v) != GCERT_OK || !der_is(&v, 16, 1)) {
    return GCERT_ERR_CORRUPT;
  }
  q = v.value;
  n = v.value_len;
  if (gcert_der_next(&q, &n, &algorithm) != GCERT_OK ||
      !der_is(&algorithm, 16, 1) || gcert_der_next(&q, &n, &item) != GCERT_OK ||
      gcert_der_octet_payload(&item, &out->key, &out->key_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  q = algorithm.value;
  n = algorithm.value_len;
  if (gcert_der_next(&q, &n, &item) != GCERT_OK || !der_is(&item, 6, 0)) {
    return GCERT_ERR_CORRUPT;
  }
  out->key_oid = item.value;
  out->key_oid_len = item.value_len;
  if (n != 0) {
    if (gcert_der_next(&q, &n, &item) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (der_is(&item, 6, 0)) {
      out->key_parameter = item.value;
      out->key_parameter_len = item.value_len;
    }
  }
  while (left != 0) {
    if (gcert_der_next(&p, &left, &v) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_is(&v, GCERT_DER_CONTEXT, 1, 3)) {
      GCERT_Der list;
      if (gcert_der_tlv(v.value, v.value_len, &list) != GCERT_OK ||
          !der_is(&list, 16, 1)) {
        return GCERT_ERR_CORRUPT;
      }
      return key_id_of(&list, out);
    }
  }
  return GCERT_OK;
}
