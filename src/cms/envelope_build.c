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
 * Building an encrypted CMS message, in DER. See envelope.h.
 */

#include <ghoti.io/certificate/macros.h>

#include "../core/allocator_int.h"
#include "../core/sec_result.h"
#include "../der/der_int.h"
#include "../pkcs8/pbes2.h"
#include "buf.h"
#include "envelope_int.h"

#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/aes_ccm.h>
#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

/* The most content encrypted in one call. */
#define CONTENT_MAX ((size_t)0x7fff0000u)
#define RECIPIENT_MAX GCERT_CMS_ENTRIES_DEFAULT
#define RSA_MODULUS_MAX 512u

static const unsigned char kEnvelopedData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03};
static const unsigned char kAuthEnvelopedData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17};
static const unsigned char kOriKem[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x0d, 0x03};
/* dhSinglePass-stdDH-sha256kdf, -sha384kdf and -sha512kdf (RFC 5753). */
static const unsigned char kEcdhSha256[] = {0x2b, 0x81, 0x04, 0x01, 0x0b, 0x01};
static const unsigned char kEcdhSha384[] = {0x2b, 0x81, 0x04, 0x01, 0x0b, 0x02};
static const unsigned char kEcdhSha512[] = {0x2b, 0x81, 0x04, 0x01, 0x0b, 0x03};
static const unsigned char kWrap128[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x05};
static const unsigned char kWrap192[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x19};
static const unsigned char kWrap256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d};

/* id-PBKDF2 (RFC 8018), id-alg-PWRI-KEK (RFC 3211) and aes256-CBC. */
static const unsigned char kPbkdf2[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c};
static const unsigned char kPwriKek[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x09};

/* id-alg-AEADChaCha20Poly1305 (RFC 8103). */
static const unsigned char kChaCha20Poly1305[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x12};
/* The content ciphers of AES: CBC, GCM and CCM at each key size. */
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

static const unsigned char kAes128Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x07};
static const unsigned char kAes192Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x1b};
static const unsigned char kAes256Ccm[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2f};

/* The nonce written with AES-CCM: 15 - L octets at L = 8, which RFC 5084 3.1
 * recommends for a key that encrypts one content, and under which no content
 * is too long. */
#define CCM_NONCE_LEN 7u

/* The content cipher of a GCERT_CmsCipher. */
typedef struct {
  const unsigned char * oid;
  size_t oid_len;
  size_t key_len;
  GCERT_CmsMode mode;
} Cipher;

#define CIPHER(name, key, mode) {name, sizeof name, key, mode}
#define OID_OF(array) ((GCERT_CmsOid){array, sizeof array})

static const Cipher kCiphers[] = {
    [GCERT_CMS_AES_128_CBC] = CIPHER(kAes128Cbc, 16, GCERT_CMS_MODE_AES_CBC),
    [GCERT_CMS_AES_192_CBC] = CIPHER(kAes192Cbc, 24, GCERT_CMS_MODE_AES_CBC),
    [GCERT_CMS_AES_256_CBC] = CIPHER(kAes256Cbc, 32, GCERT_CMS_MODE_AES_CBC),
    [GCERT_CMS_AES_128_GCM] = CIPHER(kAes128Gcm, 16, GCERT_CMS_MODE_AES_GCM),
    [GCERT_CMS_AES_192_GCM] = CIPHER(kAes192Gcm, 24, GCERT_CMS_MODE_AES_GCM),
    [GCERT_CMS_AES_256_GCM] = CIPHER(kAes256Gcm, 32, GCERT_CMS_MODE_AES_GCM),
    [GCERT_CMS_CHACHA20_POLY1305] = CIPHER(kChaCha20Poly1305,
        GSEC_CHACHA20_KEY_LEN, GCERT_CMS_MODE_CHACHA20_POLY1305),
    [GCERT_CMS_AES_128_CCM] = CIPHER(kAes128Ccm, 16, GCERT_CMS_MODE_AES_CCM),
    [GCERT_CMS_AES_192_CCM] = CIPHER(kAes192Ccm, 24, GCERT_CMS_MODE_AES_CCM),
    [GCERT_CMS_AES_256_CCM] = CIPHER(kAes256Ccm, 32, GCERT_CMS_MODE_AES_CCM),
};

static GCERT_CmsOid wrap_oid(size_t key_len) {
  if (key_len == 16) {
    return OID_OF(kWrap128);
  }
  return key_len == 24 ? OID_OF(kWrap192) : OID_OF(kWrap256);
}

/* An AlgorithmIdentifier without parameters. */
static void put_algorithm_oid(Buf * b, GCERT_CmsOid oid) {
  size_t from = b->len;

  put_oid(b, oid);
  wrap(b, from, TAG_SEQUENCE);
}

/* RecipientIdentifier, or with @p agreement KeyAgreeRecipientIdentifier. */
static void put_identifier(Buf * b, const GCERT_CmsCert * cert, int by_key_id,
    int agreement) {
  size_t from = b->len;

  if (by_key_id) {
    if (agreement) {
      put_value(b, TAG_OCTET_STRING, cert->key_id, cert->key_id_len);
      wrap(b, from, 0xa0);
    } else {
      put_value(b, 0x80, cert->key_id, cert->key_id_len);
    }
    return;
  }
  put(b, cert->issuer, cert->issuer_len);
  {
    size_t serial = b->len;
    static const unsigned char zero = 0;
    if (cert->serial_len != 0 && (cert->serial[0] & 0x80u) != 0) {
      put(b, &zero, 1);
    }
    put(b, cert->serial, cert->serial_len);
    wrap(b, serial, TAG_INTEGER);
  }
  wrap(b, from, TAG_SEQUENCE);
}

/* A hash's AlgorithmIdentifier, parameters absent. */
static void put_hash(Buf * b, uint32_t hash) {
  put_algorithm_oid(b, gcert_cms_hash_oid(hash));
}

static GCERT_Result rsa_recipient(Buf * b, const GCERT_CmsNewRecipient * r,
    const GCERT_CmsCert * cert, const unsigned char * cek, size_t cek_len) {
  unsigned char cipher[RSA_MODULUS_MAX];
  int by_key_id = (r->flags & GCERT_CMS_ENCRYPT_BY_KEY_ID) != 0;
  int v15 = (r->flags & GCERT_CMS_ENCRYPT_PKCS1_V15) != 0;
  uint32_t hash = r->hash != 0 ? r->hash : GSEC_RSA_SHA256;
  GCERT_Der key;
  GCERT_Der n_value;
  GCERT_Der e_value;
  const unsigned char * p;
  const unsigned char * n = NULL;
  const unsigned char * e = NULL;
  size_t left;
  size_t n_len = 0;
  size_t e_len = 0;
  size_t from = b->len;
  unsigned bits;
  unsigned char top;
  GCERT_Result result;

  if (gcert_der_tlv(cert->key, cert->key_len, &key) != GCERT_OK ||
      !gcert_der_is(&key, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = key.value;
  left = key.value_len;
  if (gcert_der_next(&p, &left, &n_value) != GCERT_OK ||
      gcert_der_unsigned(&n_value, &n, &n_len) != GCERT_OK ||
      gcert_der_next(&p, &left, &e_value) != GCERT_OK ||
      gcert_der_unsigned(&e_value, &e, &e_len) != GCERT_OK || left != 0 ||
      n_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (n_len > RSA_MODULUS_MAX) {
    return GCERT_ERR_UNSUPPORTED;
  }
  bits = (unsigned)(n_len * 8u);
  for (top = n[0]; (top & 0x80u) == 0 && bits != 0; top = (unsigned char)(top << 1)) {
    bits--;
  }
  if (bits < GCERT_X509_RSA_MIN_BITS &&
      (r->flags & GCERT_CMS_ENCRYPT_WEAK_RSA) == 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (v15) {
    if (r->hash != 0) {
      return GCERT_ERR_INVALID;
    }
    result = gcert_from_gsec(gsec_rsa_pkcs1_v15_encrypt(n, n_len, e, e_len,
        cek, cek_len, cipher, n_len));
  } else {
    if (gcert_cms_env_hmac(hash) == 0) {
      return GCERT_ERR_UNSUPPORTED;
    }
    result = gcert_from_gsec(gsec_rsa_oaep_encrypt(hash, n, n_len, e, e_len,
        NULL, 0, cek, cek_len, cipher, n_len));
  }
  if (result != GCERT_OK) {
    return result;
  }
  put_version(b, by_key_id ? 2 : 0);
  put_identifier(b, cert, by_key_id, 0);
  if (v15) {
    size_t algorithm = b->len;
    put_oid(b, gcert_cms_oid_rsa);
    put_null(b);
    wrap(b, algorithm, TAG_SEQUENCE);
  } else {
    size_t algorithm = b->len;
    size_t parameters;
    put_oid(b, gcert_cms_oid_rsa_oaep);
    parameters = b->len;
    if (hash != GSEC_RSA_SHA1) { /* DER leaves a DEFAULT out */
      size_t tagged = b->len;
      size_t mask;
      put_hash(b, hash);
      wrap(b, tagged, 0xa0);
      tagged = b->len;
      mask = b->len;
      put_oid(b, gcert_cms_oid_mgf1);
      put_hash(b, hash);
      wrap(b, mask, TAG_SEQUENCE);
      wrap(b, tagged, 0xa1);
    }
    wrap(b, parameters, TAG_SEQUENCE);
    wrap(b, algorithm, TAG_SEQUENCE);
  }
  put_value(b, TAG_OCTET_STRING, cipher, n_len);
  wrap(b, from, TAG_SEQUENCE);
  return b->result;
}

/* A fresh key pair and the shared secret with the recipient's public key.
 * @p public_out is what goes in the message: a point in the uncompressed form,
 * or a u-coordinate. */
static GCERT_Result agree(const GCERT_CmsCert * cert,
    const GCERT_CmsCurve * curve, unsigned char * public_out,
    size_t * public_len, unsigned char * z) {
  unsigned char scalar[GCERT_CMS_CURVE_MAX];
  int point = curve->kind != 0;
  GSEC_Result made;

  if (!point) {
    if (cert->key_len != curve->width) {
      return GCERT_ERR_CORRUPT;
    }
  } else if (cert->key_len != 2u * curve->width + 1u || cert->key[0] != 0x04) {
    return cert->key_len != 0 &&
        (cert->key[0] == 0x02 || cert->key[0] == 0x03)
        ? GCERT_ERR_UNSUPPORTED : GCERT_ERR_CORRUPT;
  }
  made = curve->keygen(scalar, public_out + point);
  if (made == GSEC_OK) {
    made = curve->derive(scalar, cert->key + point, z);
  }
  if (point) {
    public_out[0] = 0x04;
  }
  *public_len = point ? 2u * curve->width + 1u : curve->width;
  (void)gsec_wipe(scalar, sizeof scalar);
  /* A public key that is no point, or of small order, is a bad certificate. */
  return made == GSEC_ERR_INVALID || made == GSEC_ERR_CORRUPT ||
          made == GSEC_ERR_MISMATCH
      ? GCERT_ERR_CORRUPT : gcert_from_gsec(made);
}

static GCERT_Result agreement_recipient(const GCERT_Allocator * a, Buf * b,
    const GCERT_CmsNewRecipient * r, const GCERT_CmsCert * cert,
    const GCERT_CmsCurve * curve, const unsigned char * cek, size_t cek_len) {
  int by_key_id = (r->flags & GCERT_CMS_ENCRYPT_BY_KEY_ID) != 0;
  unsigned char public_key[1u + 2u * GCERT_CMS_CURVE_MAX];
  unsigned char z[GCERT_CMS_CURVE_MAX];
  unsigned char kek[32];
  unsigned char wrapped[GCERT_CMS_CEK_MAX + 8u];
  unsigned char * info = NULL;
  size_t info_len = 0;
  size_t public_len = 0;
  /* The digest and the wrap are matched to the curve's strength (RFC 5753
   * section 7.1, RFC 8418 section 2): SHA-512 for X448, SHA-256 for X25519. */
  size_t width = curve->width;
  size_t kek_len = width > 32 ? 32 : cek_len;
  uint32_t hash = width > 48 ? GSEC_RSA_SHA512
      : width == 48 ? GSEC_RSA_SHA384 : GSEC_RSA_SHA256;
  GCERT_CmsOid scheme = width > 48 ? OID_OF(kEcdhSha512)
      : width == 48 ? OID_OF(kEcdhSha384) : OID_OF(kEcdhSha256);
  GCERT_CmsOid w = wrap_oid(kek_len);
  GCERT_CmsAlgorithm wrap_algorithm = {w.p, w.len, NULL, 0};
  size_t from = b->len;
  size_t mark;
  size_t inner;
  GCERT_Result result;

  result = agree(cert, curve, public_key, &public_len, z);
  if (result == GCERT_OK) {
    result = gcert_cms_env_shared_info(a, &wrap_algorithm, NULL, 0, 0,
        kek_len, &info, &info_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_env_kdf_x963(hash, z, width, info, info_len, kek,
        kek_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_wrap_aes(kek, kek_len, cek, cek_len, wrapped);
  }
  gcert_wiped_free(a, info);
  (void)gsec_wipe(z, sizeof z);
  (void)gsec_wipe(kek, sizeof kek);
  if (result != GCERT_OK) {
    return result;
  }
  put_version(b, 3);
  /* originator [0] EXPLICIT { originatorKey [1] IMPLICIT }. */
  mark = b->len;
  inner = b->len;
  if (curve->kind == 0) {
    /* RFC 8418 section 3.2: no parameters. */
    put_algorithm_oid(b, curve->oid);
  } else {
    /* RFC 5753 section 3.1.1 lets the parameters be absent or the named
     * curve, which must then be the recipient's (7.1.2). It is written,
     * since there are readers that do not open a message without it. */
    size_t algorithm = b->len;
    put_oid(b, gcert_cms_oid_ec_public_key);
    put_value(b, TAG_OID, cert->key_parameter, cert->key_parameter_len);
    wrap(b, algorithm, TAG_SEQUENCE);
  }
  {
    size_t bits = b->len;
    static const unsigned char unused = 0;
    put(b, &unused, 1);
    put(b, public_key, public_len);
    wrap(b, bits, 0x03);
  }
  wrap(b, inner, 0xa1);
  wrap(b, mark, 0xa0);
  mark = b->len;
  put_oid(b, scheme);
  put_algorithm_oid(b, w);
  wrap(b, mark, TAG_SEQUENCE);
  mark = b->len;
  inner = b->len;
  put_identifier(b, cert, by_key_id, 1);
  put_value(b, TAG_OCTET_STRING, wrapped, cek_len + 8u);
  wrap(b, inner, TAG_SEQUENCE);
  wrap(b, mark, TAG_SEQUENCE);
  wrap(b, from, 0xa1);
  return b->result;
}

static GCERT_Result kem_recipient(const GCERT_Allocator * a, Buf * b,
    const GCERT_CmsNewRecipient * r, const GCERT_CmsCert * cert,
    const GCERT_CmsKem * kem, const unsigned char * cek, size_t cek_len) {
  int by_key_id = (r->flags & GCERT_CMS_ENCRYPT_BY_KEY_ID) != 0;
  unsigned char ss[32];
  unsigned char kek[32];
  unsigned char wrapped[GCERT_CMS_CEK_MAX + 8u];
  unsigned char * ct;
  unsigned char * info = NULL;
  size_t info_len = 0;
  size_t kek_len = 32;
  GCERT_CmsOid w = wrap_oid(kek_len);
  GCERT_CmsAlgorithm wrap_algorithm = {w.p, w.len, NULL, 0};
  unsigned char length = (unsigned char)kek_len;
  size_t from = b->len;
  size_t body;
  GCERT_Result result;

  if (cert->key_len != kem->ek_len) {
    return GCERT_ERR_CORRUPT;
  }
  ct = (unsigned char *)gcert_wiped_calloc(a, kem->ct_len, 1);
  if (ct == NULL) {
    return GCERT_ERR_OOM;
  }
  result = gcert_from_gsec(kem->encaps(cert->key, cert->key_len, ct, ss));
  if (result == GCERT_ERR_INVALID) {
    result = GCERT_ERR_CORRUPT; /* the encapsulation key's own check */
  }
  if (result == GCERT_OK) {
    result = gcert_cms_env_kem_info(a, &wrap_algorithm, kek_len, NULL, 0, 0,
        &info, &info_len);
  }
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_hkdf(GSEC_HMAC_SHA256, NULL, 0, ss,
        sizeof ss, info, info_len, kek, kek_len));
  }
  if (result == GCERT_OK) {
    result = gcert_cms_wrap_aes(kek, kek_len, cek, cek_len, wrapped);
  }
  if (result == GCERT_OK) {
    put_oid(b, OID_OF(kOriKem));
    body = b->len;
    put_version(b, 0);
    put_identifier(b, cert, by_key_id, 0);
    put_algorithm_oid(b, kem->oid);
    put_value(b, TAG_OCTET_STRING, ct, kem->ct_len);
    put_algorithm_oid(b, gcert_cms_oid_hkdf_sha256);
    put_value(b, TAG_INTEGER, &length, 1);
    put_algorithm_oid(b, w);
    put_value(b, TAG_OCTET_STRING, wrapped, cek_len + 8u);
    wrap(b, body, TAG_SEQUENCE);
    wrap(b, from, 0xa4);
    result = b->result;
  }
  gcert_wiped_free(a, info);
  gcert_wiped_free(a, ct);
  (void)gsec_wipe(ss, sizeof ss);
  (void)gsec_wipe(kek, sizeof kek);
  return result;
}

static GCERT_Result kek_recipient(Buf * b, const GCERT_CmsNewRecipient * r,
    const unsigned char * cek, size_t cek_len) {
  unsigned char wrapped[GCERT_CMS_CEK_MAX + 8u];
  size_t from = b->len;
  size_t id;
  GCERT_Result result;

  if (r->kek_id == NULL || r->kek_id_len == 0 || r->hash != 0 ||
      r->flags != 0 ||
      (r->kek_len != 16 && r->kek_len != 24 && r->kek_len != 32)) {
    return GCERT_ERR_INVALID;
  }
  result = gcert_cms_wrap_aes((const unsigned char *)r->kek, r->kek_len, cek,
      cek_len, wrapped);
  if (result != GCERT_OK) {
    return result;
  }
  put_version(b, 4);
  id = b->len;
  put_value(b, TAG_OCTET_STRING, r->kek_id, r->kek_id_len);
  wrap(b, id, TAG_SEQUENCE);
  put_algorithm_oid(b, wrap_oid(r->kek_len));
  put_value(b, TAG_OCTET_STRING, wrapped, cek_len + 8u);
  wrap(b, from, 0xa2);
  return b->result;
}

static void put_be32(unsigned char * out, uint32_t value) {
  out[0] = (unsigned char)(value >> 24);
  out[1] = (unsigned char)(value >> 16);
  out[2] = (unsigned char)(value >> 8);
  out[3] = (unsigned char)value;
}

/* PasswordRecipientInfo: PBKDF2 and id-alg-PWRI-KEK with AES-256-CBC. */
static GCERT_Result password_recipient(Buf * b,
    const GCERT_CmsNewRecipient * r, const unsigned char * cek,
    size_t cek_len) {
  unsigned char salt[16];
  unsigned char iv[16];
  unsigned char kek[32];
  unsigned char wrapped[GCERT_CMS_PWRI_MAX];
  unsigned char count[5];
  const unsigned char * prf;
  uint32_t hash = r->hash != 0 ? r->hash : GSEC_RSA_SHA256;
  uint32_t iterations = r->iterations != 0 ? r->iterations
      : GCERT_PKCS8_ITERATIONS_DEFAULT;
  size_t prf_len = 0;
  size_t wrapped_len = 0;
  size_t from = b->len;
  size_t first = 0;
  size_t mark;
  size_t inner;
  GCERT_Result result;

  if (r->kek_id != NULL || r->flags != 0) {
    return GCERT_ERR_INVALID;
  }
  prf = gcert_pbkdf2_prf_oid(gcert_cms_env_hmac(hash), &prf_len);
  if (prf == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (iterations > GCERT_PBE_ITERATIONS_DEFAULT) {
    return GCERT_ERR_LIMIT; /* what the default limits would not open */
  }
  result = gcert_from_gsec(gsec_random_bytes(salt, sizeof salt, NULL));
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_random_bytes(iv, sizeof iv, NULL));
  }
  if (result == GCERT_OK) {
    result = gcert_pbkdf2(gcert_cms_env_hmac(hash), r->password,
        r->password_len, salt, sizeof salt, iterations, kek, sizeof kek);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_pwri_wrap(kek, sizeof kek, iv, cek, cek_len, wrapped,
        &wrapped_len);
  }
  (void)gsec_wipe(kek, sizeof kek);
  if (result != GCERT_OK) {
    return result;
  }
  put_version(b, 0);
  /* keyDerivationAlgorithm [0] IMPLICIT. */
  mark = b->len;
  put_oid(b, OID_OF(kPbkdf2));
  inner = b->len;
  put_value(b, TAG_OCTET_STRING, salt, sizeof salt);
  count[0] = 0;
  put_be32(count + 1, iterations);
  while (first < 4u && count[first] == 0 && (count[first + 1u] & 0x80u) == 0) {
    first++;
  }
  put_value(b, TAG_INTEGER, count + first, sizeof count - first);
  {
    size_t algorithm = b->len;
    GCERT_CmsOid oid = {prf, prf_len};
    put_oid(b, oid);
    put_null(b); /* RFC 8018 appendix B.1.2 */
    wrap(b, algorithm, TAG_SEQUENCE);
  }
  wrap(b, inner, TAG_SEQUENCE);
  wrap(b, mark, 0xa0);
  mark = b->len;
  put_oid(b, OID_OF(kPwriKek));
  inner = b->len;
  put_oid(b, OID_OF(kAes256Cbc));
  put_value(b, TAG_OCTET_STRING, iv, sizeof iv);
  wrap(b, inner, TAG_SEQUENCE);
  wrap(b, mark, TAG_SEQUENCE);
  put_value(b, TAG_OCTET_STRING, wrapped, wrapped_len);
  wrap(b, from, 0xa3);
  return b->result;
}

/* One RecipientInfo; @p version is raised to what EnvelopedData needs for it
 * (RFC 5652 6.1). */
static GCERT_Result recipient(const GCERT_Allocator * a, Buf * b,
    const GCERT_CmsNewRecipient * r, const unsigned char * cek, size_t cek_len,
    unsigned * version) {
  GCERT_CmsCert cert;
  const GCERT_CmsKem * kem;
  const GCERT_CmsCurve * curve;
  unsigned need = 2;
  GCERT_Result result;

  if ((r->certificate != NULL) + (r->kek != NULL) + (r->password != NULL) !=
          1 ||
      (r->password == NULL && (r->password_len != 0 || r->iterations != 0))) {
    return GCERT_ERR_INVALID;
  }
  if (r->password != NULL) {
    need = 3;
    result = password_recipient(b, r, cek, cek_len);
  } else if (r->kek != NULL) {
    result = kek_recipient(b, r, cek, cek_len);
  } else {
    if ((r->flags & ~(GCERT_CMS_ENCRYPT_PKCS1_V15 |
            GCERT_CMS_ENCRYPT_BY_KEY_ID | GCERT_CMS_ENCRYPT_WEAK_RSA)) != 0) {
      return GCERT_ERR_INVALID;
    }
    result = gcert_cms_env_cert(r->certificate, r->certificate_len, &cert);
    if (result != GCERT_OK) {
      return result;
    }
    if ((r->flags & GCERT_CMS_ENCRYPT_BY_KEY_ID) != 0 && cert.key_id == NULL) {
      return GCERT_ERR_INVALID;
    }
    if (gcert_der_eq(cert.key_oid, cert.key_oid_len, gcert_cms_oid_rsa.p,
            gcert_cms_oid_rsa.len)) {
      if ((r->flags & GCERT_CMS_ENCRYPT_BY_KEY_ID) == 0) {
        need = 0;
      }
      result = rsa_recipient(b, r, &cert, cek, cek_len);
    } else {
      if ((r->flags & ~GCERT_CMS_ENCRYPT_BY_KEY_ID) != 0 || r->hash != 0) {
        return GCERT_ERR_INVALID; /* RSA's choices */
      }
      kem = gcert_cms_env_mlkem(cert.key_oid, cert.key_oid_len);
      if (kem != NULL) {
        need = 3;
        result = kem_recipient(a, b, r, &cert, kem, cek, cek_len);
      } else {
        if (gcert_der_eq(cert.key_oid, cert.key_oid_len,
                gcert_cms_oid_ec_public_key.p,
                gcert_cms_oid_ec_public_key.len)) {
          curve = cert.key_parameter == NULL ? NULL
              : gcert_cms_env_curve(cert.key_parameter,
                    cert.key_parameter_len);
        } else {
          curve = gcert_cms_env_montgomery(cert.key_oid, cert.key_oid_len);
        }
        if (curve == NULL) {
          return GCERT_ERR_UNSUPPORTED;
        }
        result = agreement_recipient(a, b, r, &cert, curve, cek, cek_len);
      }
    }
  }
  if (need > *version) {
    *version = need;
  }
  return result;
}

GCERT_Result gcert_cms_encrypt(const GCERT_Allocator * allocator,
    const GCERT_CmsNewEnvelope * envelope, unsigned char ** out,
    size_t * out_len) {
  const Cipher * cipher;
  int aead;
  int chacha;
  int ccm;
  unsigned char cek[32];
  unsigned char iv[16];
  unsigned char tag[16];
  unsigned char * sealed = NULL;
  unsigned char * padded = NULL;
  GCERT_CmsOid type;
  Buf recipients;
  Buf attributes;
  Buf b;
  size_t iv_len;
  size_t len;
  size_t sealed_len;
  size_t i;
  unsigned version = 0;
  GCERT_Result result;

  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (envelope == NULL || out == NULL || out_len == NULL ||
      envelope->recipients == NULL || envelope->recipient_count == 0 ||
      (envelope->content == NULL && envelope->content_len != 0) ||
      (envelope->content_type != NULL && envelope->content_type_len == 0) ||
      (unsigned)envelope->cipher < GCERT_CMS_AES_128_CBC ||
      (unsigned)envelope->cipher > GCERT_CMS_AES_256_CCM) {
    return GCERT_ERR_INVALID;
  }
  if (envelope->content_len > CONTENT_MAX ||
      envelope->recipient_count > RECIPIENT_MAX) {
    return GCERT_ERR_LIMIT;
  }
  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  cipher = &kCiphers[envelope->cipher];
  chacha = cipher->mode == GCERT_CMS_MODE_CHACHA20_POLY1305;
  ccm = cipher->mode == GCERT_CMS_MODE_AES_CCM;
  aead = chacha || ccm || cipher->mode == GCERT_CMS_MODE_AES_GCM;
  type = gcert_cms_oid_data;
  if (envelope->content_type != NULL) {
    GCERT_Der v;
    memset(&v, 0, sizeof v);
    v.number = 6;
    v.value = (const unsigned char *)envelope->content_type;
    v.value_len = envelope->content_type_len;
    if (gcert_der_oid_ok(&v) != GCERT_OK) {
      return GCERT_ERR_INVALID;
    }
    type.p = v.value;
    type.len = v.value_len;
  }
  iv_len = ccm ? CCM_NONCE_LEN : aead ? 12 : 16;
  len = envelope->content_len;
  sealed_len = aead ? len : (len / 16u + 1u) * 16u;

  buf_init(&recipients, allocator);
  buf_init(&attributes, allocator);
  buf_init(&b, allocator);
  result = gcert_from_gsec(gsec_random_bytes(cek, cipher->key_len, NULL));
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_random_bytes(iv, iv_len, NULL));
  }
  for (i = 0; result == GCERT_OK && i < envelope->recipient_count; i++) {
    result = recipient(allocator, &recipients, &envelope->recipients[i], cek,
        cipher->key_len, &version);
  }
  if (result == GCERT_OK) {
    sort_from(&recipients, 0);
    result = recipients.result;
  }
  /* RFC 5083 2.1: content that is not id-data names itself in an
   * authenticated attribute. The SET OF tag is what is authenticated. */
  if (result == GCERT_OK && aead && envelope->content_type != NULL &&
      !gcert_der_eq(type.p, type.len, gcert_cms_oid_data.p,
          gcert_cms_oid_data.len)) {
    size_t set;
    put_oid(&attributes, gcert_cms_oid_content_type);
    set = attributes.len;
    put_oid(&attributes, type);
    wrap(&attributes, set, TAG_SET);
    wrap(&attributes, 0, TAG_SEQUENCE);
    wrap(&attributes, 0, TAG_SET);
    result = attributes.result;
  }
  if (result == GCERT_OK) {
    sealed = (unsigned char *)gcert_wiped_calloc(allocator,
        sealed_len != 0 ? sealed_len : 1, 1);
    padded = (unsigned char *)gcert_wiped_calloc(allocator,
        sealed_len != 0 ? sealed_len : 1, 1);
    if (sealed == NULL || padded == NULL) {
      result = GCERT_ERR_OOM;
    }
  }
  if (result == GCERT_OK) {
    if (len != 0) {
      memcpy(padded, envelope->content, len);
    }
    if (chacha) {
      result = gcert_from_gsec(gsec_chacha20_poly1305_encrypt(cek, iv,
          attributes.p, attributes.len, padded, len, sealed, tag));
    } else if (ccm) {
      result = gcert_from_gsec(gsec_aes_ccm_encrypt(cek, cipher->key_len, iv,
          iv_len, attributes.p, attributes.len, padded, len, sealed, tag,
          sizeof tag));
    } else if (aead) {
      result = gcert_from_gsec(gsec_aes_gcm_encrypt(cek, cipher->key_len, iv,
          iv_len, attributes.p, attributes.len, padded, len, sealed, tag,
          sizeof tag));
    } else {
      memset(padded + len, (int)(sealed_len - len), sealed_len - len);
      result = gcert_from_gsec(gsec_aes_cbc_encrypt(cek, cipher->key_len, iv,
          padded, sealed_len, sealed));
    }
  }
  if (result == GCERT_OK) {
    size_t body;
    size_t set;
    size_t content;
    size_t algorithm;
    put_oid(&b, aead ? OID_OF(kAuthEnvelopedData) : OID_OF(kEnvelopedData));
    body = b.len;
    put_version(&b, aead ? 0 : (unsigned char)version);
    set = b.len;
    put_buf(&b, &recipients);
    wrap(&b, set, TAG_SET);
    content = b.len;
    put_oid(&b, type);
    algorithm = b.len;
    put_oid(&b, (GCERT_CmsOid){cipher->oid, cipher->oid_len});
    if (cipher->mode == GCERT_CMS_MODE_AES_GCM || ccm) {
      /* GCMParameters and CCMParameters are written alike. */
      size_t parameters = b.len;
      unsigned char icv = sizeof tag;
      put_value(&b, TAG_OCTET_STRING, iv, iv_len);
      put_value(&b, TAG_INTEGER, &icv, 1);
      wrap(&b, parameters, TAG_SEQUENCE);
    } else {
      put_value(&b, TAG_OCTET_STRING, iv, iv_len);
    }
    wrap(&b, algorithm, TAG_SEQUENCE);
    put_value(&b, 0x80, sealed, sealed_len);
    wrap(&b, content, TAG_SEQUENCE);
    if (aead) {
      if (attributes.len != 0) {
        size_t at = b.len;
        put(&b, attributes.p, attributes.len);
        if (b.result == GCERT_OK) {
          b.p[at] = 0xa1; /* [1] IMPLICIT in the message */
        }
      }
      put_value(&b, TAG_OCTET_STRING, tag, sizeof tag);
    }
    wrap(&b, body, TAG_SEQUENCE);
    wrap(&b, body, 0xa0);
    wrap(&b, 0, TAG_SEQUENCE);
    result = b.result;
  }
  (void)gsec_wipe(cek, sizeof cek);
  gcert_wiped_free(allocator, sealed);
  gcert_wiped_free(allocator, padded);
  buf_free(&recipients);
  buf_free(&attributes);
  if (result != GCERT_OK) {
    buf_free(&b);
    return result;
  }
  *out = b.p;
  *out_len = b.len;
  return GCERT_OK;
}
