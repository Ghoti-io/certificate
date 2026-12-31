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
 * The algorithms CMS names. See cms_int.h.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>

#include "../core/digest_int.h"
#include "../ber/ber_int.h"
#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "cms_int.h"
#include "../core/pss_int.h"

#define SEQUENCE 16u
#define SET 17u
#define INTEGER 2u
#define NULL_TAG 5u
#define OID 6u

#define DEFINE_OID(name, ...) \
  static const unsigned char name##_bytes[] = {__VA_ARGS__}; \
  const GCERT_CmsOid name = {name##_bytes, sizeof name##_bytes}

DEFINE_OID(gcert_cms_oid_data,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01);
DEFINE_OID(gcert_cms_oid_signed_data,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02);
DEFINE_OID(gcert_cms_oid_content_type,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03);
DEFINE_OID(gcert_cms_oid_message_digest,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04);
DEFINE_OID(gcert_cms_oid_signing_time,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05);
DEFINE_OID(gcert_cms_oid_countersignature,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06);
DEFINE_OID(gcert_cms_oid_signing_certificate,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c);
DEFINE_OID(gcert_cms_oid_signing_certificate_v2,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f);
DEFINE_OID(gcert_cms_oid_algorithm_protection,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34);
DEFINE_OID(gcert_cms_oid_signature_timestamp,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e);
/* 1.2.840.113583.1.1.8 */
DEFINE_OID(gcert_cms_oid_revocation_archival,
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x2f, 0x01, 0x01, 0x08);
/* id-ri-ocsp-response, 1.3.6.1.5.5.7.16.2 (RFC 5940). */
DEFINE_OID(gcert_cms_oid_ocsp_response,
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02);

int gcert_cms_oid_is(const unsigned char * p, size_t len, GCERT_CmsOid oid) {
  return p != NULL && gcert_der_eq(p, len, oid.p, oid.len);
}

/* ---- digests ------------------------------------------------------------- */

/* id-shake256-len, 2.16.840.1.101.3.4.2.18, and its one parameter here,
 * INTEGER 512 (RFC 8419 section 2.3). */
static const unsigned char kShake256Len[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x12};
static const unsigned char kBits512[] = {0x02, 0x02, 0x02, 0x00};

/* Parameters that are absent, or the one value NULL. */
static int no_parameters(const GCERT_CmsAlgorithm * a) {
  return a->parameters_len == 0 || (a->parameters_len == 2 &&
      a->parameters[0] == NULL_TAG && a->parameters[1] == 0);
}

uint32_t gcert_cms_hash_of(const GCERT_CmsAlgorithm * a) {
  /* SHAKE256 with its output length said, which with 512 bits is the
   * id-shake256 digest (RFC 8419 sections 2.3 and 3.1). */
  if (a->oid != NULL &&
      gcert_der_eq(a->oid, a->oid_len, kShake256Len, sizeof kShake256Len)) {
    return a->parameters != NULL &&
        gcert_der_eq(a->parameters, a->parameters_len, kBits512,
            sizeof kBits512) ? GSEC_RSA_SHAKE256 : 0u;
  }
  return gcert_digest_of_algorithm(a->oid, a->oid_len, a->parameters,
      a->parameters_len);
}

GCERT_CmsOid gcert_cms_hash_oid(uint32_t id) {
  GCERT_CmsOid oid = {NULL, 0};

  (void)gcert_digest_oid(id, &oid.p, &oid.len);
  return oid;
}

size_t gcert_cms_hash_len(uint32_t id) {
  return gcert_digest_len(id);
}

GCERT_Result gcert_cms_hash(uint32_t id, const void * data, size_t len,
    unsigned char out[GCERT_CMS_DIGEST_MAX]) {
  return gcert_digest(id, data, len, out);
}

/* ---- signature algorithms ------------------------------------------------ */

static const unsigned char kRsa[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const unsigned char kRsaMd5[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04};
static const unsigned char kRsaSha1[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05};
static const unsigned char kRsaSha256[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
static const unsigned char kRsaSha384[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c};
static const unsigned char kRsaSha512[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d};
static const unsigned char kEcdsaSha1[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01};
static const unsigned char kEcdsaSha256[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
static const unsigned char kEcdsaSha384[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03};
static const unsigned char kEcdsaSha512[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04};
static const unsigned char kRsaSha224[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e};
static const unsigned char kEcdsaSha224[] = {
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01};
/* id-ecdsa-with-sha3-* and id-rsassa-pkcs1-v1-5-with-sha3-* (RFC 9688 3). */
static const unsigned char kEcdsaSha3_224[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x09};
static const unsigned char kEcdsaSha3_256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0a};
static const unsigned char kEcdsaSha3_384[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0b};
static const unsigned char kEcdsaSha3_512[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0c};
static const unsigned char kRsaSha3_224[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0d};
static const unsigned char kRsaSha3_256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e};
static const unsigned char kRsaSha3_384[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0f};
static const unsigned char kRsaSha3_512[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x10};
/* id-RSASSA-PSS-SHAKE* and id-ecdsa-with-shake* (RFC 8702 2). */
static const unsigned char kPssShake128[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1e};
static const unsigned char kPssShake256[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1f};
static const unsigned char kEcdsaShake128[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x20};
static const unsigned char kEcdsaShake256[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x21};
static const unsigned char kEd25519[] = {0x2b, 0x65, 0x70};
static const unsigned char kEd448[] = {0x2b, 0x65, 0x71};

static int is_sha3(uint32_t hash) {
  return hash == GSEC_RSA_SHA3_224 || hash == GSEC_RSA_SHA3_256 ||
      hash == GSEC_RSA_SHA3_384 || hash == GSEC_RSA_SHA3_512;
}

/* The identifiers that are a whole algorithm. rsaEncryption and the RSA ones
 * with MD5, SHA-1 and SHA-2 take NULL or absent parameters (RFC 5754 3.2), the
 * RSA ones with SHA-3 only NULL (RFC 9688 3.1), and the others only absent
 * (RFC 5754 3.3,
 * RFC 8702 2, RFC 8419 3, RFC 9688 3, RFC 9882 3.3, RFC 9814 4). The two
 * RSASSA-PSS ones with a SHAKE fix everything: that SHAKE as the hash and the
 * mask function, and a salt of the digest's length (RFC 8702 3.2.1). */
static const struct {
  const unsigned char * oid;
  size_t oid_len;
  uint32_t key;
  uint32_t hash;
} SIGNATURES[] = {
  {kRsa, sizeof kRsa, GCERT_X509_RSA, 0},
  {kRsaMd5, sizeof kRsaMd5, GCERT_X509_RSA, GSEC_RSA_MD5},
  {kRsaSha1, sizeof kRsaSha1, GCERT_X509_RSA, GSEC_RSA_SHA1},
  {kRsaSha256, sizeof kRsaSha256, GCERT_X509_RSA, GSEC_RSA_SHA256},
  {kRsaSha384, sizeof kRsaSha384, GCERT_X509_RSA, GSEC_RSA_SHA384},
  {kRsaSha512, sizeof kRsaSha512, GCERT_X509_RSA, GSEC_RSA_SHA512},
  {kEcdsaSha1, sizeof kEcdsaSha1, GCERT_X509_ECDSA, GSEC_RSA_SHA1},
  {kEcdsaSha256, sizeof kEcdsaSha256, GCERT_X509_ECDSA, GSEC_RSA_SHA256},
  {kEcdsaSha384, sizeof kEcdsaSha384, GCERT_X509_ECDSA, GSEC_RSA_SHA384},
  {kEcdsaSha512, sizeof kEcdsaSha512, GCERT_X509_ECDSA, GSEC_RSA_SHA512},
  {kEd25519, sizeof kEd25519, GCERT_X509_ED25519, 0},
  {kEd448, sizeof kEd448, GCERT_X509_ED448, 0},
  {kRsaSha224, sizeof kRsaSha224, GCERT_X509_RSA, GSEC_RSA_SHA224},
  {kEcdsaSha224, sizeof kEcdsaSha224, GCERT_X509_ECDSA, GSEC_RSA_SHA224},
  {kEcdsaSha3_224, sizeof kEcdsaSha3_224, GCERT_X509_ECDSA,
      GSEC_RSA_SHA3_224},
  {kEcdsaSha3_256, sizeof kEcdsaSha3_256, GCERT_X509_ECDSA,
      GSEC_RSA_SHA3_256},
  {kEcdsaSha3_384, sizeof kEcdsaSha3_384, GCERT_X509_ECDSA,
      GSEC_RSA_SHA3_384},
  {kEcdsaSha3_512, sizeof kEcdsaSha3_512, GCERT_X509_ECDSA,
      GSEC_RSA_SHA3_512},
  {kRsaSha3_224, sizeof kRsaSha3_224, GCERT_X509_RSA, GSEC_RSA_SHA3_224},
  {kRsaSha3_256, sizeof kRsaSha3_256, GCERT_X509_RSA, GSEC_RSA_SHA3_256},
  {kRsaSha3_384, sizeof kRsaSha3_384, GCERT_X509_RSA, GSEC_RSA_SHA3_384},
  {kRsaSha3_512, sizeof kRsaSha3_512, GCERT_X509_RSA, GSEC_RSA_SHA3_512},
  {kPssShake128, sizeof kPssShake128, GCERT_X509_RSA, GSEC_RSA_SHAKE128},
  {kPssShake256, sizeof kPssShake256, GCERT_X509_RSA, GSEC_RSA_SHAKE256},
  {kEcdsaShake128, sizeof kEcdsaShake128, GCERT_X509_ECDSA,
      GSEC_RSA_SHAKE128},
  {kEcdsaShake256, sizeof kEcdsaShake256, GCERT_X509_ECDSA,
      GSEC_RSA_SHAKE256},
};

/* RSASSA-PSS-params (RFC 4055 3.1), which RFC 4056 3 requires in a signature's
 * identifier. */
static GCERT_Result pss_params(const GCERT_CmsAlgorithm * a,
    GCERT_CmsSigAlg * out) {
  GCERT_PssParams params;

  if (a->parameters_len == 0 ||
      gcert_pss_params_read(a->parameters, a->parameters_len, &params) !=
          GCERT_OK) {
    return GCERT_ERR_UNSUPPORTED;
  }
  out->key = GCERT_X509_RSA;
  out->pss = 1;
  out->hash = params.hash;
  out->mgf_hash = params.mgf_hash;
  out->salt_len = params.salt_len;
  return GCERT_OK;
}

GCERT_Result gcert_cms_sig_alg(const GCERT_CmsAlgorithm * a,
    GCERT_CmsSigAlg * out) {
  const GCERT_PqSig * pq;
  GCERT_Der oid;
  size_t i;

  out->key = 0;
  out->hash = 0;
  out->pss = 0;
  out->mgf_hash = 0;
  out->salt_len = 0;
  if (a->oid == NULL) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (gcert_der_eq(a->oid, a->oid_len, gcert_oid_rsa_pss,
          sizeof gcert_oid_rsa_pss)) {
    return pss_params(a, out);
  }
  for (i = 0; i < sizeof SIGNATURES / sizeof SIGNATURES[0]; i++) {
    if (!gcert_der_eq(a->oid, a->oid_len, SIGNATURES[i].oid,
            SIGNATURES[i].oid_len)) {
      continue;
    }
    /* A SHAKE under RSA is one of the PSS identifiers. */
    out->pss = SIGNATURES[i].key == GCERT_X509_RSA &&
        gcert_digest_is_shake(SIGNATURES[i].hash);
    if (SIGNATURES[i].key == GCERT_X509_RSA && !out->pss
            ? !no_parameters(a) ||
                (is_sha3(SIGNATURES[i].hash) && a->parameters_len == 0)
            : a->parameters_len != 0) {
      return GCERT_ERR_UNSUPPORTED;
    }
    out->key = SIGNATURES[i].key;
    out->hash = SIGNATURES[i].hash;
    if (out->pss) {
      out->mgf_hash = out->hash;
      out->salt_len = gcert_digest_len(out->hash);
    }
    return GCERT_OK;
  }
  oid.tag_class = GCERT_DER_UNIVERSAL;
  oid.constructed = 0;
  oid.number = OID;
  oid.value = a->oid;
  oid.value_len = a->oid_len;
  oid.total_len = 0;
  pq = gcert_pqsig_by_oid(&oid);
  /* CMS has no form for the pre-hashed ones. */
  if (pq == NULL || pq->prehash != 0 || a->parameters_len != 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  out->key = pq->kind;
  return GCERT_OK;
}

GCERT_CmsOid gcert_cms_ecdsa_oid(uint32_t hash) {
  GCERT_CmsOid oid = {NULL, 0};
  size_t i;

  for (i = 0; i < sizeof SIGNATURES / sizeof SIGNATURES[0]; i++) {
    /* MD5 has no row, and SHA-1's is read and never written. */
    if (SIGNATURES[i].key == GCERT_X509_ECDSA && SIGNATURES[i].hash == hash) {
      oid.p = SIGNATURES[i].oid;
      oid.len = SIGNATURES[i].oid_len;
    }
  }
  return oid;
}

int gcert_cms_same_algorithm(const GCERT_CmsAlgorithm * a,
    const GCERT_CmsAlgorithm * b) {
  if (!gcert_der_eq(a->oid, a->oid_len, b->oid, b->oid_len)) {
    return 0;
  }
  if (no_parameters(a) || no_parameters(b)) {
    return no_parameters(a) && no_parameters(b);
  }
  if (gcert_der_eq(a->oid, a->oid_len, gcert_oid_rsa_pss,
          sizeof gcert_oid_rsa_pss)) {
    GCERT_CmsSigAlg x;
    GCERT_CmsSigAlg y;
    if (gcert_cms_sig_alg(a, &x) == GCERT_OK &&
        gcert_cms_sig_alg(b, &y) == GCERT_OK) {
      return x.hash == y.hash && x.mgf_hash == y.mgf_hash &&
          x.salt_len == y.salt_len;
    }
  }
  return gcert_der_eq(a->parameters, a->parameters_len, b->parameters,
      b->parameters_len);
}

/* ---- attributes ---------------------------------------------------------- */

/* The next Attribute of a SET OF: its type, and the SET of its values. */
static int next_attribute(const unsigned char ** p, size_t * left,
    GCERT_Der * type, GCERT_Der * values) {
  GCERT_Der attribute;
  const unsigned char * at;
  size_t n;

  if (gcert_der_next(p, left, &attribute) != GCERT_OK ||
      !gcert_der_is(&attribute, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return 0;
  }
  at = attribute.value;
  n = attribute.value_len;
  return gcert_der_next(&at, &n, type) == GCERT_OK &&
      gcert_der_is(type, GCERT_DER_UNIVERSAL, 0, OID) &&
      gcert_der_next(&at, &n, values) == GCERT_OK &&
      gcert_der_is(values, GCERT_DER_UNIVERSAL, 1, SET) && n == 0;
}

int gcert_cms_attribute_value(const unsigned char * input, size_t len,
    GCERT_CmsOid type, GCERT_Der * value) {
  GCERT_Der set;
  const unsigned char * p;
  size_t left;
  int found = 0;

  if (input == NULL) {
    return 0;
  }
  if (gcert_der_tlv(input, len, &set) != GCERT_OK) {
    return -1;
  }
  p = set.value;
  left = set.value_len;
  while (left != 0) {
    GCERT_Der name;
    GCERT_Der values;
    if (!next_attribute(&p, &left, &name, &values)) {
      return -1;
    }
    if (gcert_cms_oid_is(name.value, name.value_len, type)) {
      const unsigned char * at = values.value;
      size_t n = values.value_len;
      if (found != 0 || n == 0 || gcert_der_next(&at, &n, value) != GCERT_OK ||
          n != 0) {
        return -1;
      }
      found = 1;
    }
  }
  return found;
}

/* Whether the value is constructed, universal and of this tag. */
static int constructed_is(const GCERT_Ber * v, unsigned number) {
  return v->tag_class == GCERT_DER_UNIVERSAL && v->constructed &&
      v->number == number;
}

/* One Attribute, in BER: SEQUENCE { type OBJECT IDENTIFIER, values SET }. */
static int ber_attribute(GCERT_BerContext * context, GCERT_BerCursor * cursor,
    GCERT_Ber * type) {
  GCERT_Ber attribute;
  GCERT_Ber values;
  GCERT_BerCursor inner;

  if (gcert_ber_next(context, cursor, &attribute) != GCERT_OK ||
      !constructed_is(&attribute, SEQUENCE)) {
    return 0;
  }
  gcert_ber_enter(&attribute, &inner);
  if (inner.left == 0 ||
      gcert_ber_next(context, &inner, type) != GCERT_OK ||
      type->tag_class != GCERT_DER_UNIVERSAL || type->constructed ||
      type->number != OID || inner.left == 0 ||
      gcert_ber_next(context, &inner, &values) != GCERT_OK ||
      !constructed_is(&values, SET)) {
    return 0;
  }
  return inner.left == 0;
}

int gcert_cms_looks_like_attributes(const unsigned char * data, size_t len) {
  GCERT_BerContext context;
  GCERT_BerCursor cursor;
  GCERT_Ber set;
  int type = 0;
  int digest = 0;

  if (data == NULL || len == 0) {
    return 0;
  }
  /* BER, not DER: a signer whose attributes are not DER signs the octets it
   * sends, and those are what would be passed off as content. A header is at
   * least two octets and is read once for each of the few levels looked into,
   * so the budget does not run out on anything well formed. */
  context.elements = len < UINT32_MAX / 4u ? (uint32_t)len * 4u : UINT32_MAX;
  context.max_depth = GCERT_CMS_DEPTH_MAX;
  if (gcert_ber_read(&context, data, len, 1, &set) != GCERT_OK ||
      set.total_len != len || !constructed_is(&set, SET)) {
    return 0;
  }
  gcert_ber_enter(&set, &cursor);
  while (cursor.left != 0) {
    GCERT_Ber name;
    if (!ber_attribute(&context, &cursor, &name)) {
      return 0;
    }
    type |= gcert_cms_oid_is(name.value, name.value_len,
        gcert_cms_oid_content_type);
    digest |= gcert_cms_oid_is(name.value, name.value_len,
        gcert_cms_oid_message_digest);
  }
  return type && digest;
}

size_t gcert_cms_modulus_bits(const unsigned char * n, size_t n_len) {
  size_t bits;
  unsigned top;

  while (n_len != 0 && n[0] == 0) {
    n++;
    n_len--;
  }
  if (n_len == 0) {
    return 0;
  }
  bits = (n_len - 1u) * 8u;
  for (top = n[0]; top != 0; top >>= 1) {
    bits++;
  }
  return bits;
}

size_t gcert_cms_pq_digest_min(uint32_t key) {
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(key);

  if (pq == NULL) {
    return 0;
  }
  if (pq->mldsa != NULL) {
    /* Twice the collision strength of the set: 128, 192 and 256 bits. */
    return key == GCERT_X509_MLDSA44 ? 32u
        : key == GCERT_X509_MLDSA65 ? 48u : 64u;
  }
  /* SLH-DSA's public key is 2n octets, and a digest of 2n is what is asked. */
  return pq->pk_len;
}
