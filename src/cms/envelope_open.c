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
 * Decrypting an encrypted CMS message for one recipient. See envelope.h.
 *
 * What is public is checked and reported as what it is: the algorithms, the
 * lengths, the recipient picked. From the first use of a private or shared key
 * on, every failure is ::GCERT_ERR_MISMATCH.
 */

#include <ghoti.io/certificate/macros.h>

#include "../core/allocator_int.h"
#include "../core/sec_result.h"
#include "../der/der_int.h"
#include "../key/key_int.h"
#include "../pkcs8/pbes2.h"
#include "envelope_int.h"

#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/aes_ccm.h>
#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/des.h>
#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/rc2.h>
#include <ghoti.io/security/rc4.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

#define RSA_CIPHER_MAX 512u

/* The universal tag of NULL. */
#define DER_NULL 5u

/* What the content cipher and its parameters come to. */
typedef struct {
  const GCERT_CmsCipherInfo * info;
  const unsigned char * iv;
  size_t iv_len;
  uint32_t effective_bits; /* RC2 */
  size_t tag_len;          /* GCM, CCM and ChaCha20-Poly1305 */
  size_t key_len;          /* what the algorithm implies */
} Content;

/* A key derivation of key agreement or of a KEM. */
typedef struct {
  unsigned char oid[11];
  size_t len;
  uint32_t hash;
  int hkdf;
} Kdf;

#define X963_SHA1(n) {{0x2b, 0x81, 0x05, 0x10, 0x86, 0x48, 0x3f, 0x00, n}, 9, \
    GSEC_RSA_SHA1, 0}
#define SECG(a, n, h) {{0x2b, 0x81, 0x04, 0x01, a, n}, 6, h, 0}
#define SMIME(n, h) {{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, \
    0x03, n}, 11, h, 1}

/* RFC 5753 7.1.4 (standard and cofactor Diffie-Hellman, the same thing on
 * these curves) and RFC 8418 2. */
static const Kdf kAgreement[] = {
    X963_SHA1(0x02), X963_SHA1(0x03),
    SECG(0x0b, 0x00, GSEC_RSA_SHA224), SECG(0x0b, 0x01, GSEC_RSA_SHA256),
    SECG(0x0b, 0x02, GSEC_RSA_SHA384), SECG(0x0b, 0x03, GSEC_RSA_SHA512),
    SECG(0x0e, 0x00, GSEC_RSA_SHA224), SECG(0x0e, 0x01, GSEC_RSA_SHA256),
    SECG(0x0e, 0x02, GSEC_RSA_SHA384), SECG(0x0e, 0x03, GSEC_RSA_SHA512),
    SMIME(0x13, GSEC_RSA_SHA256), SMIME(0x14, GSEC_RSA_SHA384),
    SMIME(0x15, GSEC_RSA_SHA512),
};

/* id-alg-hkdf-with-sha256, -sha384 and -sha512 (RFC 8619). */
static const Kdf kKemKdf[] = {
    SMIME(0x1c, GSEC_RSA_SHA256), SMIME(0x1d, GSEC_RSA_SHA384),
    SMIME(0x1e, GSEC_RSA_SHA512),
};

static const Kdf * kdf_of(const Kdf * table, size_t count,
    const GCERT_CmsAlgorithm * algorithm) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (gcert_der_eq(algorithm->oid, algorithm->oid_len, table[i].oid,
            table[i].len)) {
      return &table[i];
    }
  }
  return NULL;
}

static int names(const GCERT_CmsAlgorithm * algorithm, GCERT_CmsOid oid) {
  return algorithm->oid != NULL &&
      gcert_der_eq(algorithm->oid, algorithm->oid_len, oid.p, oid.len);
}

/* The parameters as one DER value of a universal type. */
static int parameter(const GCERT_CmsAlgorithm * algorithm, unsigned number,
    unsigned constructed, GCERT_Der * out) {
  return algorithm->parameters != NULL &&
      gcert_der_tlv(algorithm->parameters, algorithm->parameters_len, out) ==
          GCERT_OK &&
      gcert_der_is(out, GCERT_DER_UNIVERSAL, constructed, number);
}

/* A small INTEGER, or -1. */
static long small_integer(const GCERT_Der * v) {
  const unsigned char * be = NULL;
  size_t n = 0;
  long value = 0;
  size_t i;

  if (!gcert_der_is(v, GCERT_DER_UNIVERSAL, 0, INTEGER) ||
      gcert_der_unsigned(v, &be, &n) != GCERT_OK || n > 2) {
    return -1;
  }
  for (i = 0; i < n; i++) {
    value = value * 256 + be[i];
  }
  return value;
}

/* RFC 2268 section 6 and RFC 3370 5.2: rc2ParameterVersion encodes the
 * effective key bits. */
static long rc2_bits(long version) {
  switch (version) {
    case 160:
      return 40;
    case 120:
      return 64;
    case 58:
      return 128;
    default:
      return version >= 256 && version <= 1024 ? version : -1;
  }
}

/* Whether a content cipher carries a tag, as AuthEnvelopedData needs. */
static int authenticating(GCERT_CmsMode mode) {
  return mode == GCERT_CMS_MODE_AES_GCM || mode == GCERT_CMS_MODE_AES_CCM ||
      mode == GCERT_CMS_MODE_CHACHA20_POLY1305;
}

static GCERT_Result content_parameters(const GCERT_CmsEnvelopedData * data,
    Content * c) {
  const GCERT_CmsAlgorithm * a = &data->content_algorithm;
  GCERT_Der v;
  GCERT_Der item;
  const unsigned char * p;
  size_t left;
  long n;

  memset(c, 0, sizeof *c);
  c->info = gcert_cms_env_cipher(a->oid, a->oid_len);
  if (c->info == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  c->key_len = c->info->key_len;
  if (authenticating(c->info->mode) != (data->authenticated != 0)) {
    return GCERT_ERR_CORRUPT;
  }
  switch (c->info->mode) {
    case GCERT_CMS_MODE_AES_CBC:
    case GCERT_CMS_MODE_DES3:
    case GCERT_CMS_MODE_DES:
      if (!parameter(a, OCTET_STRING, 0, &v) ||
          v.value_len != (c->info->mode == GCERT_CMS_MODE_AES_CBC ? 16u : 8u)) {
        return GCERT_ERR_CORRUPT;
      }
      c->iv = v.value;
      c->iv_len = v.value_len;
      return GCERT_OK;
    case GCERT_CMS_MODE_AES_GCM:
      /* GCMParameters (RFC 5084 3.2): a nonce, and aes-ICVlen DEFAULT 12. */
      if (!parameter(a, SEQUENCE, 1, &v)) {
        return GCERT_ERR_CORRUPT;
      }
      p = v.value;
      left = v.value_len;
      if (gcert_der_next(&p, &left, &item) != GCERT_OK ||
          !gcert_der_is(&item, GCERT_DER_UNIVERSAL, 0, OCTET_STRING) ||
          item.value_len == 0) {
        return GCERT_ERR_CORRUPT;
      }
      c->iv = item.value;
      c->iv_len = item.value_len;
      c->tag_len = 12;
      if (left != 0) {
        if (gcert_der_next(&p, &left, &item) != GCERT_OK || left != 0) {
          return GCERT_ERR_CORRUPT;
        }
        n = small_integer(&item);
        if (n < 12 || n > 16) {
          return n < 0 || n > 16 ? GCERT_ERR_CORRUPT : GCERT_ERR_UNSUPPORTED;
        }
        c->tag_len = (size_t)n;
      }
      return GCERT_OK;
    case GCERT_CMS_MODE_AES_CCM:
      return gcert_cms_env_ccm_parameters(a, &c->iv, &c->iv_len, &c->tag_len);
    case GCERT_CMS_MODE_RC2:
      if (!parameter(a, SEQUENCE, 1, &v)) {
        return GCERT_ERR_CORRUPT;
      }
      p = v.value;
      left = v.value_len;
      if (gcert_der_next(&p, &left, &item) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      c->effective_bits = 32;
      if (gcert_der_is(&item, GCERT_DER_UNIVERSAL, 0, INTEGER)) {
        n = rc2_bits(small_integer(&item));
        if (n < 0 || gcert_der_next(&p, &left, &item) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        c->effective_bits = (uint32_t)n;
      }
      if (!gcert_der_is(&item, GCERT_DER_UNIVERSAL, 0, OCTET_STRING) ||
          item.value_len != 8 || left != 0) {
        return GCERT_ERR_CORRUPT;
      }
      c->iv = item.value;
      c->iv_len = 8;
      c->key_len = (c->effective_bits + 7u) / 8u;
      return GCERT_OK;
    case GCERT_CMS_MODE_RC4:
      return GCERT_OK;
    case GCERT_CMS_MODE_CHACHA20_POLY1305:
      /* AEADChaCha20Poly1305Nonce (RFC 8103 section 3). */
      if (!parameter(a, OCTET_STRING, 0, &v) ||
          v.value_len != GSEC_CHACHA20_NONCE_LEN) {
        return GCERT_ERR_CORRUPT;
      }
      c->iv = v.value;
      c->iv_len = v.value_len;
      c->tag_len = GSEC_POLY1305_TAG_LEN;
      return GCERT_OK;
  }
  return GCERT_ERR_INTERNAL;
}

/* CCM states the content's length in the octets of a block the nonce leaves,
 * 15 less the nonce's: a longer content cannot have been encrypted. */
static int ccm_length_fits(const Content * c, size_t len) {
  const size_t q = 15u - c->iv_len;

  return q >= 8u || (uint64_t)len >> (8u * q) == 0;
}

/* Whether a content key of this length can be the content's. */
static int key_length_fits(const Content * c, size_t n) {
  switch (c->info->mode) {
    case GCERT_CMS_MODE_RC2:
      return n >= 1 && n <= GCERT_CMS_CEK_MAX;
    case GCERT_CMS_MODE_RC4:
      return n >= 5 && n <= GCERT_CMS_CEK_MAX;
    default:
      return n == c->key_len;
  }
}

/* ---- picking the recipient ----------------------------------------------- */

/* The private key of RFC 8410 and RFC 9935 inside a PKCS #8 structure. */
typedef struct {
  const unsigned char * key; /* the raw X25519 or X448 scalar, or ML-KEM dk */
  size_t key_len;
  const GCERT_CmsCurve * curve; /* X25519 or X448, or NULL */
  const GCERT_CmsKem * kem;     /* ML-KEM, or NULL */
} Private;

static int der_octets(const unsigned char * p, size_t n, GCERT_Der * out) {
  return gcert_der_tlv(p, n, out) == GCERT_OK &&
      gcert_der_is(out, GCERT_DER_UNIVERSAL, 0, OCTET_STRING);
}

static GCERT_Result private_read(const void * der, size_t len, Private * out) {
  GCERT_Der outer;
  GCERT_Der v;
  GCERT_Der algorithm;
  GCERT_Der oid;
  GCERT_Der key;
  const unsigned char * p;
  size_t left;
  const unsigned char * q;
  size_t n;

  memset(out, 0, sizeof *out);
  if (gcert_der_tlv(der, len, &outer) != GCERT_OK ||
      !gcert_der_is(&outer, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  p = outer.value;
  left = outer.value_len;
  if (gcert_der_next(&p, &left, &v) != GCERT_OK ||
      (small_integer(&v) != 0 && small_integer(&v) != 1) ||
      gcert_der_next(&p, &left, &algorithm) != GCERT_OK ||
      !gcert_der_is(&algorithm, GCERT_DER_UNIVERSAL, 1, SEQUENCE) ||
      gcert_der_next(&p, &left, &key) != GCERT_OK ||
      !gcert_der_is(&key, GCERT_DER_UNIVERSAL, 0, OCTET_STRING)) {
    return GCERT_ERR_CORRUPT;
  }
  q = algorithm.value;
  n = algorithm.value_len;
  if (gcert_der_next(&q, &n, &oid) != GCERT_OK ||
      !gcert_der_is(&oid, GCERT_DER_UNIVERSAL, 0, OID) || n != 0) {
    return GCERT_ERR_UNSUPPORTED; /* parameters: not a key of these kinds */
  }
  out->curve = gcert_cms_env_montgomery(oid.value, oid.value_len);
  if (out->curve != NULL) {
    if (!der_octets(key.value, key.value_len, &v) ||
        v.value_len != out->curve->width) {
      return GCERT_ERR_CORRUPT;
    }
    out->key = v.value;
    out->key_len = v.value_len;
    return GCERT_OK;
  }
  out->kem = gcert_cms_env_mlkem(oid.value, oid.value_len);
  if (out->kem == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* ML-KEM-PrivateKey: seed [0], expandedKey, or both. */
  if (gcert_der_tlv(key.value, key.value_len, &v) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_is(&v, GCERT_DER_CONTEXT, 0, 0)) {
    return GCERT_ERR_UNSUPPORTED; /* a seed alone */
  }
  if (gcert_der_is(&v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    GCERT_Der seed;
    q = v.value;
    n = v.value_len;
    if (gcert_der_next(&q, &n, &seed) != GCERT_OK ||
        !gcert_der_is(&seed, GCERT_DER_UNIVERSAL, 0, OCTET_STRING) ||
        seed.value_len != 64 || gcert_der_next(&q, &n, &v) != GCERT_OK ||
        n != 0) {
      return GCERT_ERR_CORRUPT;
    }
    /* The seed's second half is the expanded key's last 32 octets (FIPS 203).
     * Its first half can be checked only by expanding it, which security does
     * not offer: the expanded key is what is used. */
    if (v.value_len != out->kem->dk_len ||
        gsec_equal(seed.value + 32, v.value + v.value_len - 32u, 32) !=
            GSEC_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  if (!gcert_der_is(&v, GCERT_DER_UNIVERSAL, 0, OCTET_STRING) ||
      v.value_len != out->kem->dk_len) {
    return GCERT_ERR_CORRUPT;
  }
  out->key = v.value;
  out->key_len = v.value_len;
  return GCERT_OK;
}

/* Whether this kind of recipient is one the given key could open. */
static int fits(const GCERT_CmsRecipient * r,
    const GCERT_CmsDecryptInput * input, const Private * private_key) {
  if (input->kek != NULL) {
    return r->kind == GCERT_CMS_RECIPIENT_KEK;
  }
  if (input->password != NULL) {
    return r->kind == GCERT_CMS_RECIPIENT_PASSWORD;
  }
  if (input->private_key != NULL) {
    return private_key->kem != NULL
        ? r->kind == GCERT_CMS_RECIPIENT_KEM
        : r->kind == GCERT_CMS_RECIPIENT_KEY_AGREEMENT &&
            names(&r->originator_algorithm, private_key->curve->oid);
  }
  if (gcert_key_kind(input->key) == GCERT_X509_RSA) {
    return r->kind == GCERT_CMS_RECIPIENT_KEY_TRANSPORT;
  }
  return r->kind == GCERT_CMS_RECIPIENT_KEY_AGREEMENT &&
      names(&r->originator_algorithm, gcert_cms_oid_ec_public_key);
}

static int identified(const GCERT_CmsRecipient * r,
    const GCERT_CmsDecryptInput * input, const GCERT_CmsCert * cert) {
  if (input->kek != NULL) {
    return input->kek_id == NULL ||
        gcert_der_eq(r->key_id, r->key_id_len, input->kek_id,
            input->kek_id_len);
  }
  if (input->password != NULL || input->certificate == NULL) {
    return 1; /* a password recipient is not named */
  }
  if (r->id_kind == GCERT_CMS_SIGNER_SUBJECT_KEY_ID) {
    return cert->key_id != NULL &&
        gcert_der_eq(r->key_id, r->key_id_len, cert->key_id, cert->key_id_len);
  }
  return !r->serial_negative &&
      gcert_der_eq(r->serial, r->serial_len, cert->serial, cert->serial_len) &&
      gcert_x509_name_equal(r->issuer, r->issuer_len, cert->issuer,
          cert->issuer_len) == GCERT_OK;
}

static GCERT_Result pick(const GCERT_CmsEnvelopedData * data, size_t wanted,
    const GCERT_CmsDecryptInput * input, const Private * private_key,
    const GCERT_CmsRecipient ** out) {
  GCERT_CmsCert cert;
  size_t found = 0;
  size_t i;

  memset(&cert, 0, sizeof cert);
  if (input->certificate != NULL) {
    GCERT_Result result = gcert_cms_env_cert(input->certificate,
        input->certificate_len, &cert);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (wanted != GCERT_CMS_ANY_RECIPIENT) {
    if (wanted >= data->recipient_count) {
      return GCERT_ERR_INVALID;
    }
    *out = &data->recipients[wanted];
    return fits(*out, input, private_key) ? GCERT_OK : GCERT_ERR_FORMAT;
  }
  for (i = 0; i < data->recipient_count; i++) {
    const GCERT_CmsRecipient * r = &data->recipients[i];
    if (fits(r, input, private_key) && identified(r, input, &cert)) {
      if (found == 0) {
        *out = r;
      }
      found++;
    }
  }
  if (found == 0) {
    return GCERT_ERR_FORMAT;
  }
  /* Named twice by the same identifier is one recipient sent twice; with
   * nothing to tell several apart, none is guessed. */
  if (found > 1 && (input->password != NULL ||
          (input->certificate == NULL &&
              (input->kek == NULL || input->kek_id == NULL)))) {
    return GCERT_ERR_INVALID;
  }
  return GCERT_OK;
}

/* ---- the content key ----------------------------------------------------- */

static GCERT_Result unwrap(const GCERT_CmsWrapInfo * w,
    const unsigned char * kek, const GCERT_CmsRecipient * r,
    unsigned char * cek, size_t * cek_len) {
  size_t n = r->encrypted_key_len;

  if (w->des3) {
    *cek_len = 24;
    return gcert_cms_unwrap_des3(kek, r->encrypted_key, n, cek);
  }
  if (n < 24u || n % 8u != 0 || n - 8u > GCERT_CMS_CEK_MAX) {
    return GCERT_ERR_MISMATCH;
  }
  *cek_len = n - 8u;
  return gcert_cms_unwrap_aes(kek, w->key_len, r->encrypted_key, n, cek);
}

/* The RSA-OAEP parameters (RFC 4055 4.1), every one of which defaults. */
static GCERT_Result oaep_parameters(const GCERT_CmsAlgorithm * a,
    uint32_t * hash, uint32_t * mgf_hash, const unsigned char ** label,
    size_t * label_len) {
  static const unsigned char kPSpecified[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x09};
  GCERT_Der v;
  const unsigned char * p;
  size_t left;
  int last = -1;

  *hash = GSEC_RSA_SHA1;
  *mgf_hash = GSEC_RSA_SHA1;
  *label = NULL;
  *label_len = 0;
  if (a->parameters == NULL) {
    return GCERT_OK;
  }
  if (!parameter(a, SEQUENCE, 1, &v)) {
    return GCERT_ERR_CORRUPT;
  }
  p = v.value;
  left = v.value_len;
  while (left != 0) {
    GCERT_Der tagged;
    GCERT_Der sequence;
    GCERT_Der oid;
    const unsigned char * q;
    size_t n;
    GCERT_CmsAlgorithm inner;

    if (gcert_der_next(&p, &left, &tagged) != GCERT_OK ||
        tagged.tag_class != GCERT_DER_CONTEXT || !tagged.constructed ||
        (int)tagged.number <= last || tagged.number > 2 ||
        gcert_der_tlv(tagged.value, tagged.value_len, &sequence) != GCERT_OK ||
        !gcert_der_is(&sequence, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      return GCERT_ERR_CORRUPT;
    }
    last = (int)tagged.number;
    q = sequence.value;
    n = sequence.value_len;
    if (gcert_der_next(&q, &n, &oid) != GCERT_OK ||
        !gcert_der_is(&oid, GCERT_DER_UNIVERSAL, 0, OID)) {
      return GCERT_ERR_CORRUPT;
    }
    memset(&inner, 0, sizeof inner);
    inner.oid = oid.value;
    inner.oid_len = oid.value_len;
    if (n != 0) {
      inner.parameters = q;
      inner.parameters_len = n;
    }
    if (tagged.number == 0) {
      *hash = gcert_cms_hash_of(&inner);
    } else if (tagged.number == 1) {
      GCERT_CmsAlgorithm mask;
      GCERT_Der digest;
      GCERT_Der name;
      if (!names(&inner, gcert_cms_oid_mgf1) ||
          !parameter(&inner, SEQUENCE, 1, &digest)) {
        return GCERT_ERR_UNSUPPORTED;
      }
      q = digest.value;
      n = digest.value_len;
      if (gcert_der_next(&q, &n, &name) != GCERT_OK ||
          !gcert_der_is(&name, GCERT_DER_UNIVERSAL, 0, OID)) {
        return GCERT_ERR_CORRUPT;
      }
      memset(&mask, 0, sizeof mask);
      mask.oid = name.value;
      mask.oid_len = name.value_len;
      if (n != 0) {
        mask.parameters = q;
        mask.parameters_len = n;
      }
      *mgf_hash = gcert_cms_hash_of(&mask);
    } else {
      GCERT_Der source;
      if (!gcert_der_eq(inner.oid, inner.oid_len, kPSpecified,
              sizeof kPSpecified) ||
          !parameter(&inner, OCTET_STRING, 0, &source)) {
        return GCERT_ERR_UNSUPPORTED;
      }
      *label = source.value_len != 0 ? source.value : NULL;
      *label_len = source.value_len;
    }
  }
  return gcert_cms_env_hmac(*hash) != 0 && gcert_cms_env_hmac(*mgf_hash) != 0
      ? GCERT_OK : GCERT_ERR_UNSUPPORTED;
}

/* @p cek_len is the length expected on entry and the length found on return. */
static GCERT_Result key_transport(const GCERT_Key * key,
    const GCERT_CmsRecipient * r, unsigned char * cek, size_t * cek_len) {
  unsigned char message[RSA_CIPHER_MAX];
  uint32_t hash;
  uint32_t mgf_hash;
  const unsigned char * label;
  size_t label_len;
  size_t n = 0;
  GCERT_Result result;

  if (names(&r->algorithm, gcert_cms_oid_rsa)) {
    return gcert_key_rsa_decrypt_v15(key, r->encrypted_key,
        r->encrypted_key_len, cek, *cek_len);
  }
  if (!names(&r->algorithm, gcert_cms_oid_rsa_oaep)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = oaep_parameters(&r->algorithm, &hash, &mgf_hash, &label,
      &label_len);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_key_rsa_decrypt_oaep(key, hash, mgf_hash, label, label_len,
      r->encrypted_key, r->encrypted_key_len, message, sizeof message, &n);
  if (result == GCERT_OK) {
    if (n == 0 || n > GCERT_CMS_CEK_MAX) {
      result = GCERT_ERR_MISMATCH;
    } else {
      memcpy(cek, message, n);
      *cek_len = n;
    }
  }
  (void)gsec_wipe(message, sizeof message);
  return result;
}

/* RFC 5753 7.1.2: the parameters of the originator's id-ecPublicKey are
 * absent, or name the recipient's curve; NULL is the older form (3.1.1).
 * Another curve is a message that is not this key's; anything else is not a
 * message at all. */
static GCERT_Result originator_curve(const GCERT_CmsAlgorithm * algorithm,
    const GCERT_Key * key) {
  const GCERT_CmsCurve * curve;
  GCERT_Der v;

  if (algorithm->parameters == NULL) {
    return GCERT_OK;
  }
  if (gcert_der_tlv(algorithm->parameters, algorithm->parameters_len, &v) !=
      GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_is(&v, GCERT_DER_UNIVERSAL, 0, DER_NULL)) {
    return v.value_len == 0 ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
  if (!gcert_der_is(&v, GCERT_DER_UNIVERSAL, 0, OID)) {
    return GCERT_ERR_CORRUPT; /* a curve spelled out rather than named */
  }
  curve = gcert_cms_env_curve(v.value, v.value_len);
  return curve != NULL && curve->kind == gcert_key_kind(key)
      ? GCERT_OK : GCERT_ERR_MISMATCH;
}

static GCERT_Result key_agreement(const GCERT_Allocator * a,
    const GCERT_CmsDecryptInput * input, const Private * private_key,
    const GCERT_CmsRecipient * r, unsigned char * cek, size_t * cek_len) {
  const GCERT_CmsWrapInfo * w;
  const Kdf * kdf;
  unsigned char z[GCERT_CMS_CURVE_MAX];
  unsigned char kek[32];
  unsigned char * info = NULL;
  size_t info_len = 0;
  size_t z_len = 0;
  GCERT_Result result;

  kdf = kdf_of(kAgreement, sizeof kAgreement / sizeof kAgreement[0],
      &r->algorithm);
  w = r->wrap.oid != NULL
      ? gcert_cms_env_wrap(r->wrap.oid, r->wrap.oid_len) : NULL;
  if (kdf == NULL || w == NULL || r->originator_key == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (input->private_key != NULL) {
    GSEC_Result made;
    if (r->originator_key_len != private_key->curve->width) {
      return GCERT_ERR_CORRUPT;
    }
    made = private_key->curve->derive(private_key->key, r->originator_key, z);
    z_len = private_key->curve->width;
    result = made == GSEC_OK ? GCERT_OK : GCERT_ERR_MISMATCH;
  } else {
    result = originator_curve(&r->originator_algorithm, input->key);
    if (result != GCERT_OK) {
      return result;
    }
    if (r->originator_key_len == 0) {
      return GCERT_ERR_CORRUPT;
    }
    if (r->originator_key[0] == 0x02 || r->originator_key[0] == 0x03) {
      return GCERT_ERR_UNSUPPORTED; /* a compressed point */
    }
    if (r->originator_key[0] != 0x04) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_key_ecdh(input->key, r->originator_key + 1,
        r->originator_key_len - 1u, z, &z_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_env_shared_info(a, &r->wrap, r->ukm, r->ukm_len,
        r->ukm != NULL, w->key_len, &info, &info_len);
  }
  if (result == GCERT_OK) {
    result = kdf->hkdf
        ? gcert_from_gsec(gsec_hkdf(gcert_cms_env_hmac(kdf->hash), r->ukm,
              r->ukm_len, z, z_len, info, info_len, kek, w->key_len))
        : gcert_cms_env_kdf_x963(kdf->hash, z, z_len, info, info_len, kek,
              w->key_len);
  }
  if (result == GCERT_OK) {
    result = unwrap(w, kek, r, cek, cek_len);
  }
  gcert_wiped_free(a, info);
  (void)gsec_wipe(z, sizeof z);
  (void)gsec_wipe(kek, sizeof kek);
  return result;
}

static GCERT_Result encapsulated(const GCERT_Allocator * a,
    const Private * private_key, const GCERT_CmsRecipient * r,
    unsigned char * cek, size_t * cek_len) {
  const GCERT_CmsKem * kem = private_key->kem;
  const GCERT_CmsWrapInfo * w;
  const Kdf * kdf;
  unsigned char ss[32];
  unsigned char kek[32];
  unsigned char * info = NULL;
  size_t info_len = 0;
  GCERT_Result result;

  kdf = kdf_of(kKemKdf, sizeof kKemKdf / sizeof kKemKdf[0], &r->kdf);
  w = gcert_cms_env_wrap(r->wrap.oid, r->wrap.oid_len);
  if (kdf == NULL || w == NULL || w->des3) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (!gcert_der_eq(r->algorithm.oid, r->algorithm.oid_len, kem->oid.p,
          kem->oid.len)) {
    return GCERT_ERR_MISMATCH; /* a key of another parameter set */
  }
  if (r->kem_ciphertext_len != kem->ct_len || r->kek_length != w->key_len) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_from_gsec(kem->decaps(private_key->key, private_key->key_len,
      r->kem_ciphertext, r->kem_ciphertext_len, ss));
  if (result == GCERT_ERR_INVALID || result == GCERT_ERR_CORRUPT) {
    result = GCERT_ERR_MISMATCH; /* the key's own hash check */
  }
  if (result == GCERT_OK) {
    result = gcert_cms_env_kem_info(a, &r->wrap, w->key_len, r->ukm,
        r->ukm_len, r->ukm != NULL, &info, &info_len);
  }
  if (result == GCERT_OK) {
    result = gcert_from_gsec(gsec_hkdf(gcert_cms_env_hmac(kdf->hash), NULL, 0,
        ss, sizeof ss, info, info_len, kek, w->key_len));
  }
  if (result == GCERT_OK) {
    result = unwrap(w, kek, r, cek, cek_len);
  }
  gcert_wiped_free(a, info);
  (void)gsec_wipe(ss, sizeof ss);
  (void)gsec_wipe(kek, sizeof kek);
  return result;
}

static GCERT_Result shared_key(const GCERT_CmsDecryptInput * input,
    const GCERT_CmsRecipient * r, unsigned char * cek, size_t * cek_len) {
  const GCERT_CmsWrapInfo * w = r->wrap.oid != NULL
      ? gcert_cms_env_wrap(r->wrap.oid, r->wrap.oid_len) : NULL;

  if (w == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (input->kek_len != w->key_len) {
    return GCERT_ERR_MISMATCH;
  }
  return unwrap(w, (const unsigned char *)input->kek, r, cek, cek_len);
}

/* Everything public is looked at before the derivation, which is the one
 * costly step and happens once a call. */
static GCERT_Result password_key(uint32_t max_iterations,
    const GCERT_CmsDecryptInput * input, const GCERT_CmsRecipient * r,
    unsigned char * cek, size_t * cek_len) {
  static const unsigned char kPbkdf2[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c};
  static const unsigned char kPwriKek[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x09};
  const GCERT_CmsCipherInfo * cipher = r->wrap.oid != NULL
      ? gcert_cms_env_cipher(r->wrap.oid, r->wrap.oid_len) : NULL;
  GCERT_Pbkdf2Params derivation;
  GCERT_Der params;
  GCERT_Der iv;
  unsigned char kek[32];
  size_t block;
  int des3;
  GCERT_Result result;

  if (r->kdf.oid == NULL || !gcert_der_eq(r->kdf.oid, r->kdf.oid_len,
          kPbkdf2, sizeof kPbkdf2) ||
      !gcert_der_eq(r->algorithm.oid, r->algorithm.oid_len, kPwriKek,
          sizeof kPwriKek) ||
      cipher == NULL || (cipher->mode != GCERT_CMS_MODE_AES_CBC &&
          cipher->mode != GCERT_CMS_MODE_DES3)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  des3 = cipher->mode == GCERT_CMS_MODE_DES3;
  block = des3 ? 8u : 16u;
  if (!parameter(&r->wrap, OCTET_STRING, 0, &iv) || iv.value_len != block ||
      r->encrypted_key_len < 2u * block ||
      r->encrypted_key_len % block != 0 ||
      r->encrypted_key_len > GCERT_CMS_PWRI_MAX || r->kdf.parameters == NULL ||
      gcert_der_tlv(r->kdf.parameters, r->kdf.parameters_len, &params) !=
          GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_pbkdf2_params_read(max_iterations, &params, &derivation);
  if (result == GCERT_ERR_INVALID ||
      (result == GCERT_OK && derivation.key_len_set &&
          derivation.key_len != cipher->key_len)) {
    return GCERT_ERR_CORRUPT; /* no iterations, or another cipher's length */
  }
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_pbkdf2(derivation.hash, input->password, input->password_len,
      derivation.salt, derivation.salt_len, derivation.iterations, kek,
      cipher->key_len);
  if (result == GCERT_OK) {
    result = gcert_cms_pwri_unwrap(kek, cipher->key_len, des3, iv.value,
        r->encrypted_key, r->encrypted_key_len, cek, cek_len);
  }
  (void)gsec_wipe(kek, sizeof kek);
  return result;
}

/* ---- the content --------------------------------------------------------- */

/* @p out has room for @p len octets. */
static GCERT_Result content_open(const Content * c,
    const GCERT_CmsEnvelopedData * data, const unsigned char * key,
    size_t key_len, const unsigned char * in, size_t len, unsigned char * out,
    size_t * out_len) {
  GSEC_Result made = GSEC_ERR_INTERNAL;
  size_t block = 8;

  switch (c->info->mode) {
    case GCERT_CMS_MODE_AES_GCM:
      made = gsec_aes_gcm_decrypt(key, key_len, c->iv, c->iv_len,
          data->auth_attributes, data->auth_attributes_len, in, len, out,
          data->mac, c->tag_len);
      *out_len = len;
      return gcert_from_gsec(made);
    case GCERT_CMS_MODE_AES_CCM:
      made = gsec_aes_ccm_decrypt(key, key_len, c->iv, c->iv_len,
          data->auth_attributes, data->auth_attributes_len, in, len, out,
          data->mac, c->tag_len);
      *out_len = len;
      return gcert_from_gsec(made);
    case GCERT_CMS_MODE_CHACHA20_POLY1305:
      made = gsec_chacha20_poly1305_decrypt(key, c->iv, data->auth_attributes,
          data->auth_attributes_len, in, len, out, data->mac);
      *out_len = len;
      return gcert_from_gsec(made);
    case GCERT_CMS_MODE_RC4:
      made = len != 0 ? gsec_rc4(key, key_len, in, len, out) : GSEC_OK;
      *out_len = len;
      return gcert_from_gsec(made);
    case GCERT_CMS_MODE_AES_CBC:
      block = 16;
      made = gsec_aes_cbc_decrypt(key, key_len, c->iv, in, len, out);
      break;
    case GCERT_CMS_MODE_DES3:
      made = gsec_des_ede3_cbc_decrypt(key, c->iv, in, len, out);
      break;
    case GCERT_CMS_MODE_DES:
      made = gsec_des_cbc_decrypt(key, c->iv, in, len, out);
      break;
    case GCERT_CMS_MODE_RC2:
      made = gsec_rc2_cbc_decrypt(key, key_len, c->effective_bits, c->iv, in,
          len, out);
      break;
  }
  if (made != GSEC_OK) {
    return gcert_from_gsec(made);
  }
  return gcert_pkcs7_unpad(out, len, block, out_len);
}

GCERT_Result gcert_cms_decrypt(const GCERT_Allocator * allocator,
    const GCERT_CmsEnvelope * envelope, size_t recipient,
    const GCERT_CmsDecryptInput * input, unsigned char ** out,
    size_t * out_len) {
  static const unsigned char nothing[1] = {0};
  const GCERT_CmsEnvelopedData * data;
  const GCERT_CmsRecipient * r = NULL;
  Private private_key;
  Content c;
  unsigned char cek[GCERT_CMS_CEK_MAX];
  unsigned char * plain = NULL;
  const unsigned char * in;
  size_t len;
  size_t cek_len;
  size_t wanted;
  size_t n = 0;
  int block;
  GCERT_Result result;

  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (envelope == NULL || input == NULL || out == NULL || out_len == NULL ||
      (input->key != NULL) + (input->private_key != NULL) +
              (input->kek != NULL) + (input->password != NULL) != 1 ||
      (input->flags & ~GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY) != 0) {
    return GCERT_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  data = &envelope->data;
  if ((input->flags & GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY) != 0 &&
      !data->authenticated) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = content_parameters(data, &c);
  if (result != GCERT_OK) {
    return result;
  }
  if (data->detached != (input->content != NULL)) {
    return GCERT_ERR_INVALID;
  }
  in = data->detached ? (const unsigned char *)input->content
      : data->encrypted_content;
  len = data->detached ? input->content_len : data->encrypted_content_len;
  if (in == NULL) {
    in = nothing;
  }
  block = c.info->mode == GCERT_CMS_MODE_AES_CBC ? 16
      : (authenticating(c.info->mode) ||
            c.info->mode == GCERT_CMS_MODE_RC4) ? 0 : 8;
  if (block != 0 && (len == 0 || len % (size_t)block != 0)) {
    return GCERT_ERR_CORRUPT;
  }
  if (c.info->mode == GCERT_CMS_MODE_AES_CCM && !ccm_length_fits(&c, len)) {
    return GCERT_ERR_CORRUPT;
  }
  if (data->authenticated && data->mac_len != c.tag_len) {
    return GCERT_ERR_CORRUPT;
  }
  /* The content algorithm, and with it the tag's length, is not authenticated,
   * so this holds for every AuthEnvelopedData, whatever its sender used. */
  if (data->authenticated && c.tag_len < envelope->min_tag_len) {
    return GCERT_ERR_LIMIT;
  }
  cek_len = input->content_key_len != 0 ? input->content_key_len : c.key_len;
  if (!key_length_fits(&c, cek_len)) {
    return GCERT_ERR_INVALID;
  }
  wanted = cek_len;
  memset(&private_key, 0, sizeof private_key);
  if (input->private_key != NULL) {
    result = private_read(input->private_key, input->private_key_len,
        &private_key);
    if (result != GCERT_OK) {
      return result;
    }
  } else if (input->key != NULL) {
    uint32_t kind = gcert_key_kind(input->key);
    if (kind != GCERT_X509_RSA && kind != GCERT_X509_P256 &&
        kind != GCERT_X509_P384 && kind != GCERT_X509_P521 &&
        kind != GCERT_X509_BRAINPOOLP256R1 &&
        kind != GCERT_X509_BRAINPOOLP384R1 &&
        kind != GCERT_X509_BRAINPOOLP512R1) {
      return GCERT_ERR_INVALID;
    }
  }
  result = pick(data, recipient, input, &private_key, &r);
  if (result != GCERT_OK) {
    return result;
  }
  plain = (unsigned char *)gcert_wiped_calloc(allocator, len != 0 ? len : 1, 1);
  if (plain == NULL) {
    return GCERT_ERR_OOM;
  }
  switch (r->kind) {
    case GCERT_CMS_RECIPIENT_KEY_TRANSPORT:
      result = key_transport(input->key, r, cek, &cek_len);
      break;
    case GCERT_CMS_RECIPIENT_KEY_AGREEMENT:
      result = key_agreement(allocator, input, &private_key, r, cek, &cek_len);
      break;
    case GCERT_CMS_RECIPIENT_KEK:
      result = shared_key(input, r, cek, &cek_len);
      break;
    case GCERT_CMS_RECIPIENT_KEM:
      result = encapsulated(allocator, &private_key, r, cek, &cek_len);
      break;
    case GCERT_CMS_RECIPIENT_PASSWORD:
      result = password_key(envelope->max_iterations, input, r, cek, &cek_len);
      break;
    case GCERT_CMS_RECIPIENT_OTHER:
      result = GCERT_ERR_UNSUPPORTED;
      break;
  }
  /* A key that unwrapped says its own length; it has to be the one the
   * content algorithm implies, or the one the caller gave. */
  if (result == GCERT_OK && cek_len != wanted) {
    result = GCERT_ERR_MISMATCH;
  }
  if (result == GCERT_OK) {
    result = content_open(&c, data, cek, cek_len, in, len, plain, &n);
    if (result != GCERT_OK && result != GCERT_ERR_OOM &&
        result != GCERT_ERR_IO) {
      result = GCERT_ERR_MISMATCH;
    }
  }
  (void)gsec_wipe(cek, sizeof cek);
  if (result != GCERT_OK) {
    gcert_wiped_free(allocator, plain);
    return result;
  }
  *out = plain;
  *out_len = n;
  return GCERT_OK;
}
