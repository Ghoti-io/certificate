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
 * Building CMS SignedData, and adding an unsigned attribute to one. See cms.h.
 * Nothing here is a secret: a private key stays inside its GCERT_Key.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/ocsp.h>

#include "../ber/ber_int.h"
#include "../core/allocator_int.h"
#include "../core/digest_int.h"
#include "../der/der_int.h"
#include "../key/key_int.h"
#include "../pqsig/pqsig_int.h"
#include "cms_int.h"
#include "../core/pss_int.h"

#include <string.h>

#define TAG_INTEGER 0x02u
#define TAG_OCTET_STRING 0x04u
#define TAG_OID 0x06u
#define TAG_SEQUENCE 0x30u
#define TAG_SET 0x31u
#define TAG_CONTEXT_0 0xa0u
#define TAG_CONTEXT_1 0xa1u
#define TAG_CONTEXT_2 0xa2u

/* The nesting of anything taken into a message. */
#define DEPTH 64u

/* ---- a growing buffer ---------------------------------------------------- */

/* The first failure is kept, and everything after it does nothing, so a whole
 * structure is written and the result looked at once. */
typedef struct {
  const GCERT_Allocator * allocator;
  unsigned char * p;
  size_t len;
  size_t cap;
  GCERT_Result result;
} Buf;

static void buf_init(Buf * b, const GCERT_Allocator * allocator) {
  b->allocator = allocator;
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
  b->result = GCERT_OK;
}

static void buf_fail(Buf * b, GCERT_Result result) {
  if (b->result == GCERT_OK) {
    b->result = result;
  }
}

static void buf_free(Buf * b) {
  gcert_wiped_free(b->allocator, b->p);
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
}

static int buf_room(Buf * b, size_t n) {
  unsigned char * bigger;
  size_t cap;

  if (b->result != GCERT_OK) {
    return 0;
  }
  if (n <= b->cap - b->len) {
    return 1;
  }
  if (n > SIZE_MAX / 4u || b->len > SIZE_MAX / 4u) {
    b->result = GCERT_ERR_LIMIT;
    return 0;
  }
  cap = (b->len + n) * 2u + 64u;
  bigger = (unsigned char *)gcert_wiped_calloc(b->allocator, cap, 1);
  if (bigger == NULL) {
    b->result = GCERT_ERR_OOM;
    return 0;
  }
  if (b->len != 0) {
    memcpy(bigger, b->p, b->len);
  }
  gcert_wiped_free(b->allocator, b->p);
  b->p = bigger;
  b->cap = cap;
  return 1;
}

static void put(Buf * b, const void * p, size_t n) {
  if (n != 0 && buf_room(b, n)) {
    memcpy(b->p + b->len, p, n);
    b->len += n;
  }
}

/* Make what was written from `from` on the contents of a value with this tag. */
static void wrap(Buf * b, size_t from, unsigned char tag) {
  if (b->result == GCERT_OK && b->len - from > UINT32_MAX) {
    b->result = GCERT_ERR_LIMIT;
  }
  if (buf_room(b, GCERT_DER_HEAD_MAX)) {
    b->len = from + gcert_der_wrap(b->p + from, b->len - from, tag);
  }
}

static void put_value(Buf * b, unsigned char tag, const void * p, size_t n) {
  size_t from = b->len;

  put(b, p, n);
  wrap(b, from, tag);
}

static void put_oid(Buf * b, GCERT_CmsOid oid) {
  put_value(b, TAG_OID, oid.p, oid.len);
}

static void put_version(Buf * b, unsigned char version) {
  put_value(b, TAG_INTEGER, &version, 1);
}

static void put_null(Buf * b) {
  static const unsigned char null_value[] = {0x05, 0x00};
  put(b, null_value, sizeof null_value);
}

static void put_buf(Buf * b, const Buf * from) {
  if (from->result != GCERT_OK) {
    buf_fail(b, from->result);
  }
  put(b, from->p, from->len);
}

/* Order the values written from `from` on as a SET OF has them. */
static void sort_from(Buf * b, size_t from) {
  if (b->result == GCERT_OK) {
    buf_fail(b, gcert_ber_sort(b->allocator, b->p + from, b->len - from));
  }
}

/* ---- what is taken in ---------------------------------------------------- */

/* Whether `p` is one whole value of well-formed BER, and with `der`, one that
 * is already in DER. */
static GCERT_Result one_value(const GCERT_Allocator * allocator,
    const void * p, size_t len, int der) {
  GCERT_BerContext context;
  GCERT_Ber value;
  GCERT_Result result;
  unsigned char * again = NULL;
  size_t again_len = 0;

  if (p == NULL || len == 0) {
    return GCERT_ERR_INVALID;
  }
  if (len > UINT32_MAX / 2u) {
    return GCERT_ERR_LIMIT;
  }
  context.elements = (uint32_t)len * 2u;
  context.max_depth = DEPTH;
  result = gcert_ber_read(&context, (const unsigned char *)p, len, 0, &value);
  if (result == GCERT_OK) {
    result = value.total_len == len
        ? gcert_ber_check(&context, &value) : GCERT_ERR_CORRUPT;
  }
  if (result == GCERT_OK && der) {
    context.elements = (uint32_t)len * 2u;
    result = gcert_ber_to_der(&context, allocator, &value, 0, &again,
        &again_len);
    if (result == GCERT_OK &&
        !gcert_der_eq(again, again_len, (const unsigned char *)p, len)) {
      result = GCERT_ERR_CORRUPT;
    }
    gcert_wiped_free(allocator, again);
  }
  return result == GCERT_ERR_CORRUPT ? GCERT_ERR_INVALID : result;
}

/* What a value handed in to be carried has to be. */
typedef enum { A_CERTIFICATE, A_CRL, AN_OCSP_RESPONSE } Carried;

static GCERT_Result read_as(Carried kind, const GCERT_CmsValue * value) {
  GCERT_X509 cert;
  GCERT_Crl crl;
  GCERT_Ocsp response;

  switch (kind) {
  case A_CERTIFICATE:
    return gcert_x509_parse(value->encoding, value->encoding_len, &cert);
  case A_CRL:
    return gcert_crl_parse(value->encoding, value->encoding_len, NULL, &crl);
  default:
    return gcert_ocsp_parse(value->encoding, value->encoding_len, &response);
  }
}

/* Certificates, CRLs or OCSPResponses handed in: DER, and what they are said
 * to be as this library reads one. */
static GCERT_Result values_ok(const GCERT_Allocator * allocator,
    const GCERT_CmsValue * values, size_t count, Carried kind) {
  size_t i;

  if (values == NULL && count != 0) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < count; i++) {
    GCERT_Result result = one_value(allocator, values[i].encoding,
        values[i].encoding_len, 1);
    if (result == GCERT_OK) {
      result = read_as(kind, &values[i]);
    }
    if (result != GCERT_OK) {
      return result == GCERT_ERR_CORRUPT ? GCERT_ERR_INVALID : result;
    }
  }
  return GCERT_OK;
}

/* Whether an OID's content octets are well formed. */
static int oid_ok(const void * p, size_t len) {
  GCERT_Der v;

  v.tag_class = GCERT_DER_UNIVERSAL;
  v.constructed = 0;
  v.number = TAG_OID;
  v.value = (const unsigned char *)p;
  v.value_len = len;
  v.total_len = 0;
  return p != NULL && len != 0 && gcert_der_oid_ok(&v) == GCERT_OK;
}

/* The caller's attributes. A signed one is in DER and its type appears once;
 * those this library writes itself, and on the unsigned side those that mean
 * something only under the signature, are refused. */
static GCERT_Result new_attributes(const GCERT_Allocator * allocator,
    const GCERT_CmsNewAttribute * attributes, size_t count, int is_signed) {
  const GCERT_CmsOid * managed[] = {&gcert_cms_oid_content_type,
      &gcert_cms_oid_message_digest, &gcert_cms_oid_signing_time,
      &gcert_cms_oid_signing_certificate,
      &gcert_cms_oid_signing_certificate_v2,
      &gcert_cms_oid_algorithm_protection};
  size_t i;
  size_t j;

  if (attributes == NULL && count != 0) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < count; i++) {
    const GCERT_CmsNewAttribute * a = &attributes[i];
    GCERT_Result result;

    if (!oid_ok(a->type, a->type_len)) {
      return GCERT_ERR_INVALID;
    }
    /* A countersignature is an unsigned attribute (RFC 5652 11.4), and
     * revocationInfoArchival a signed one. */
    if (gcert_cms_oid_is((const unsigned char *)a->type, a->type_len,
            is_signed ? gcert_cms_oid_countersignature
                      : gcert_cms_oid_revocation_archival)) {
      return GCERT_ERR_INVALID;
    }
    for (j = 0; j < sizeof managed / sizeof managed[0]; j++) {
      if (gcert_cms_oid_is((const unsigned char *)a->type, a->type_len,
              *managed[j])) {
        return GCERT_ERR_INVALID;
      }
    }
    for (j = 0; is_signed && j < i; j++) {
      if (gcert_der_eq(a->type, a->type_len, attributes[j].type,
              attributes[j].type_len)) {
        return GCERT_ERR_INVALID;
      }
    }
    result = one_value(allocator, a->value, a->value_len, is_signed);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

/* ---- attributes ---------------------------------------------------------- */

static void put_attribute(Buf * b, const void * type, size_t type_len,
    const void * value, size_t value_len) {
  size_t from = b->len;
  size_t values;

  put_value(b, TAG_OID, type, type_len);
  values = b->len;
  put(b, value, value_len);
  wrap(b, values, TAG_SET);
  wrap(b, from, TAG_SEQUENCE);
}

/* ---- one signer ---------------------------------------------------------- */

typedef struct {
  GCERT_X509 cert;
  uint32_t hash;
  int pss;
  GCERT_PssParams pss_params; /* what an RSA signature with pss is made with */
  uint32_t version;
  Buf digest_algorithm;
  Buf signature_algorithm;
  Buf signed_set;  /* the DER SET OF, empty without signed attributes */
  Buf info;        /* the SignerInfo */
} Signer;

static void signer_init(Signer * s, const GCERT_Allocator * allocator) {
  memset(&s->cert, 0, sizeof s->cert);
  s->hash = 0;
  s->pss = 0;
  s->version = 1;
  buf_init(&s->digest_algorithm, allocator);
  buf_init(&s->signature_algorithm, allocator);
  buf_init(&s->signed_set, allocator);
  buf_init(&s->info, allocator);
}

static void signer_free(Signer * s) {
  buf_free(&s->digest_algorithm);
  buf_free(&s->signature_algorithm);
  buf_free(&s->signed_set);
  buf_free(&s->info);
}

static int is_ec(uint32_t key) {
  return key == GCERT_X509_P256 || key == GCERT_X509_P384 ||
      key == GCERT_X509_P521;
}

/* The digest for a key when none is asked for: the one of its own strength,
 * and for SLH-DSA the one its trees are built with (RFC 9814 4). */
static uint32_t default_hash(uint32_t key) {
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(key);

  if (gcert_key_is_rsa(key) || key == GCERT_X509_P256) {
    return GSEC_RSA_SHA256;
  }
  if (key == GCERT_X509_P384) {
    return GSEC_RSA_SHA384;
  }
  switch (key) {
    case GCERT_X509_SLHDSA_SHAKE_128S:
    case GCERT_X509_SLHDSA_SHAKE_128F:
      return GSEC_RSA_SHAKE128;
    case GCERT_X509_SLHDSA_SHAKE_192S:
    case GCERT_X509_SLHDSA_SHAKE_192F:
    case GCERT_X509_SLHDSA_SHAKE_256S:
    case GCERT_X509_SLHDSA_SHAKE_256F:
      return GSEC_RSA_SHAKE256;
    default:
      break;
  }
  return pq != NULL && pq->mldsa == NULL && gcert_cms_pq_digest_min(key) <= 32u
      ? GSEC_RSA_SHA256 : GSEC_RSA_SHA512;
}

/* The digest for this signer: the one asked for, or the key's usual one. */
static GCERT_Result choose_hash(const GCERT_CmsNewContent * content,
    const GCERT_CmsNewSigner * in, Signer * s) {
  uint32_t key = s->cert.key;
  uint32_t hash = in->hash;
  int attributes = (in->flags & GCERT_CMS_SIGN_NO_ATTRIBUTES) == 0;
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(key);

  if (!gcert_key_is_rsa(key) && !is_ec(key) && key != GCERT_X509_ED25519 &&
      (pq == NULL || pq->prehash != 0)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (hash == 0 && content->data == NULL) {
    hash = content->digest_hash;
  }
  if (hash == 0) {
    /* A limited RSASSA-PSS key has one digest. */
    hash = key == GCERT_X509_RSA_PSS && s->cert.key_pss.hash != 0
        ? s->cert.key_pss.hash : default_hash(key);
  }
  /* What can be read is signed with, but MD5 and SHA-1. */
  if (gcert_cms_hash_len(hash) == 0 || hash == GSEC_RSA_MD5 ||
      hash == GSEC_RSA_SHA1) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* An id-RSASSA-PSS key signs no SHAKE, which has identifiers of its own,
   * and nothing outside its parameters (RFC 4055 3.3). */
  if (s->pss && !(key == GCERT_X509_RSA && gcert_digest_is_shake(hash)) &&
      !gcert_pss_choose(&s->cert.key_pss, hash, &s->pss_params)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (s->pss && key == GCERT_X509_RSA && gcert_digest_is_shake(hash)) {
    s->pss_params.hash = hash;
    s->pss_params.mgf_hash = hash;
    s->pss_params.salt_len = gcert_digest_len(hash);
  }
  /* A key may name SHA-1 for its mask alone, which is SHA-1 signed with. */
  if (s->pss && s->pss_params.mgf_hash == GSEC_RSA_SHA1) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* Under RSA a SHAKE has the one form, RSASSA-PSS-SHAKE (RFC 8702 3.2.1). */
  if (key == GCERT_X509_RSA && gcert_digest_is_shake(hash) &&
      (in->flags & GCERT_CMS_SIGN_PSS) == 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* RFC 8419 3: Ed25519 goes with SHA-512. */
  if (key == GCERT_X509_ED25519 && hash != GSEC_RSA_SHA512) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* RFC 9882 3.3: without signed attributes ML-DSA names SHA-512. */
  if (!attributes && pq != NULL && pq->mldsa != NULL &&
      hash != GSEC_RSA_SHA512) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (attributes && gcert_cms_hash_len(hash) < gcert_cms_pq_digest_min(key)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (content->data == NULL && content->digest_hash != hash) {
    return GCERT_ERR_INVALID;
  }
  s->hash = hash;
  return GCERT_OK;
}

static void put_hash_algorithm(Buf * b, uint32_t hash) {
  size_t from = b->len;

  /* The parameters are left out (RFC 5754 2). */
  put_oid(b, gcert_cms_hash_oid(hash));
  wrap(b, from, TAG_SEQUENCE);
}

static const unsigned char kRsa[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
static const unsigned char kMgf1[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08};
static const unsigned char kRsaPss[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a};
static const unsigned char kEd25519[] = {0x2b, 0x65, 0x70};
static const unsigned char kPssShake128[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1e};
static const unsigned char kPssShake256[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1f};

static void put_signature_algorithm(Buf * b, const Signer * s) {
  uint32_t key = s->cert.key;
  size_t from = b->len;

  if (key == GCERT_X509_RSA && gcert_digest_is_shake(s->hash)) {
    /* No parameters: the identifier fixes them all. */
    put_value(b, TAG_OID, s->hash == GSEC_RSA_SHAKE128 ? kPssShake128
                                                       : kPssShake256, 8);
  } else if (s->pss) {
    size_t params;
    size_t tagged;
    size_t mgf;
    unsigned char salt[2];
    size_t salt_at = 0;

    if (s->pss_params.salt_len > 0xffu) {
      salt[salt_at++] = (unsigned char)(s->pss_params.salt_len >> 8);
    } else if (s->pss_params.salt_len > 0x7fu) {
      salt[salt_at++] = 0;
    }
    salt[salt_at++] = (unsigned char)s->pss_params.salt_len;

    put_value(b, TAG_OID, kRsaPss, sizeof kRsaPss);
    params = b->len;
    tagged = b->len;
    put_hash_algorithm(b, s->hash);
    wrap(b, tagged, TAG_CONTEXT_0);
    tagged = b->len;
    mgf = b->len;
    put_value(b, TAG_OID, kMgf1, sizeof kMgf1);
    put_hash_algorithm(b, s->pss_params.mgf_hash);
    wrap(b, mgf, TAG_SEQUENCE);
    wrap(b, tagged, TAG_CONTEXT_1);
    /* DER leaves out the default. */
    if (s->pss_params.salt_len != 20u) {
      tagged = b->len;
      put_value(b, TAG_INTEGER, salt, salt_at);
      wrap(b, tagged, TAG_CONTEXT_2);
    }
    wrap(b, params, TAG_SEQUENCE);
  } else if (key == GCERT_X509_RSA) {
    put_value(b, TAG_OID, kRsa, sizeof kRsa);
    put_null(b);
  } else if (is_ec(key)) {
    GCERT_CmsOid oid = gcert_cms_ecdsa_oid(s->hash);
    put_value(b, TAG_OID, oid.p, oid.len);
  } else if (key == GCERT_X509_ED25519) {
    put_value(b, TAG_OID, kEd25519, sizeof kEd25519);
  } else {
    put_value(b, TAG_OID, gcert_pqsig_oid(gcert_pqsig_by_kind(key)), 9);
  }
  wrap(b, from, TAG_SEQUENCE);
}

/* The signed attributes (RFC 5652 11, RFC 5035 3, RFC 6211 2). */
static GCERT_Result build_attributes(const GCERT_CmsNewContent * content,
    const GCERT_CmsNewSigner * in, const unsigned char * content_digest,
    Signer * s) {
  Buf * set = &s->signed_set;
  Buf value;
  GCERT_CmsOid type = gcert_cms_oid_data;
  size_t i;

  if (content->type != NULL) {
    type.p = (const unsigned char *)content->type;
    type.len = content->type_len;
  }
  buf_init(&value, set->allocator);

  put_oid(&value, type);
  put_attribute(set, gcert_cms_oid_content_type.p,
      gcert_cms_oid_content_type.len, value.p, value.len);

  value.len = 0;
  put_value(&value, TAG_OCTET_STRING, content_digest,
      gcert_cms_hash_len(s->hash));
  put_attribute(set, gcert_cms_oid_message_digest.p,
      gcert_cms_oid_message_digest.len, value.p, value.len);

  if (in->has_signing_time) {
    unsigned char time[GCERT_DER_TIME_MAX];
    size_t n = gcert_der_time_write(in->signing_time, time);
    if (n == 0) {
      buf_fail(set, GCERT_ERR_INVALID);
    }
    put_attribute(set, gcert_cms_oid_signing_time.p,
        gcert_cms_oid_signing_time.len, time, n);
  }

  if ((in->flags & GCERT_CMS_SIGN_NO_SIGNING_CERTIFICATE) == 0) {
    unsigned char digest[GCERT_CMS_DIGEST_MAX];
    /* The signer's digest where it is one of SHA-2's three, which every
     * reader of the attribute computes, and else SHA-256 for a digest of up
     * to 32 octets and SHA-512 for a longer one, never a weaker one. */
    uint32_t ess = s->hash == GSEC_RSA_SHA256 || s->hash == GSEC_RSA_SHA384 ||
            s->hash == GSEC_RSA_SHA512
        ? s->hash
        : gcert_cms_hash_len(s->hash) <= 32u ? GSEC_RSA_SHA256
        : GSEC_RSA_SHA512;
    buf_fail(set, gcert_cms_hash(ess, s->cert.der, s->cert.der_len, digest));
    value.len = 0;
    /* ESSCertIDv2, whose hashAlgorithm is left out when it is the default. */
    if (ess != GSEC_RSA_SHA256) {
      put_hash_algorithm(&value, ess);
    }
    put_value(&value, TAG_OCTET_STRING, digest, gcert_cms_hash_len(ess));
    wrap(&value, 0, TAG_SEQUENCE); /* ESSCertIDv2 */
    wrap(&value, 0, TAG_SEQUENCE); /* certs */
    wrap(&value, 0, TAG_SEQUENCE); /* SigningCertificateV2 */
    put_attribute(set, gcert_cms_oid_signing_certificate_v2.p,
        gcert_cms_oid_signing_certificate_v2.len, value.p, value.len);
  }

  if ((in->flags & GCERT_CMS_SIGN_NO_ALGORITHM_PROTECTION) == 0) {
    value.len = 0;
    put_buf(&value, &s->digest_algorithm);
    i = value.len;
    put_buf(&value, &s->signature_algorithm);
    /* [1] IMPLICIT: the SEQUENCE's tag is replaced. */
    if (value.result == GCERT_OK) {
      value.p[i] = TAG_CONTEXT_1;
    }
    wrap(&value, 0, TAG_SEQUENCE);
    put_attribute(set, gcert_cms_oid_algorithm_protection.p,
        gcert_cms_oid_algorithm_protection.len, value.p, value.len);
  }

  for (i = 0; i < in->signed_attribute_count; i++) {
    const GCERT_CmsNewAttribute * a = &in->signed_attributes[i];
    put_attribute(set, a->type, a->type_len, a->value, a->value_len);
  }
  sort_from(set, 0);
  wrap(set, 0, TAG_SET);
  if (value.result != GCERT_OK) {
    buf_fail(set, value.result);
  }
  buf_free(&value);
  return set->result;
}

/* Everything about a signer but its signature. */
static GCERT_Result prepare(const GCERT_Allocator * allocator,
    const GCERT_CmsNewContent * content, const GCERT_CmsNewSigner * in,
    Signer * s) {
  unsigned char content_digest[GCERT_CMS_DIGEST_MAX];
  int attributes = (in->flags & GCERT_CMS_SIGN_NO_ATTRIBUTES) == 0;
  GCERT_Result result;

  if ((in->flags & ~(GCERT_CMS_SIGN_PSS | GCERT_CMS_SIGN_BY_KEY_ID |
          GCERT_CMS_SIGN_NO_ATTRIBUTES |
          GCERT_CMS_SIGN_NO_SIGNING_CERTIFICATE |
          GCERT_CMS_SIGN_NO_ALGORITHM_PROTECTION)) != 0 ||
      in->certificate == NULL) {
    return GCERT_ERR_INVALID;
  }
  result = gcert_x509_parse(in->certificate, in->certificate_len, &s->cert);
  if (result != GCERT_OK) {
    return result;
  }
  /* An RSASSA-PSS key has the one way to sign, asked for or not. */
  s->pss = (in->flags & GCERT_CMS_SIGN_PSS) != 0 ||
      s->cert.key == GCERT_X509_RSA_PSS;
  if (s->pss && !gcert_key_is_rsa(s->cert.key)) {
    return GCERT_ERR_INVALID;
  }
  if ((in->flags & GCERT_CMS_SIGN_BY_KEY_ID) != 0) {
    if (s->cert.ski_len == 0) {
      return GCERT_ERR_INVALID;
    }
    s->version = 3;
  }
  result = choose_hash(content, in, s);
  if (result != GCERT_OK) {
    return result;
  }
  result = new_attributes(allocator, in->signed_attributes,
      in->signed_attribute_count, 1);
  if (result == GCERT_OK) {
    result = new_attributes(allocator, in->unsigned_attributes,
        in->unsigned_attribute_count, 0);
  }
  if (result != GCERT_OK) {
    return result;
  }
  put_hash_algorithm(&s->digest_algorithm, s->hash);
  put_signature_algorithm(&s->signature_algorithm, s);
  if (s->digest_algorithm.result != GCERT_OK) {
    return s->digest_algorithm.result;
  }
  if (s->signature_algorithm.result != GCERT_OK) {
    return s->signature_algorithm.result;
  }
  if (!attributes) {
    /* RFC 5652 5.3: signed attributes may be left out only for id-data. */
    if (content->type != NULL && !gcert_cms_oid_is(
            (const unsigned char *)content->type, content->type_len,
            gcert_cms_oid_data)) {
      return GCERT_ERR_INVALID;
    }
    if (in->has_signing_time || in->signed_attribute_count != 0) {
      return GCERT_ERR_INVALID;
    }
    /* What signs the message itself needs it. */
    if (content->data == NULL && !gcert_key_is_rsa(s->cert.key) &&
        !is_ec(s->cert.key)) {
      return GCERT_ERR_INVALID;
    }
    /* Signed content that reads as signed attributes would be refused. */
    if (gcert_cms_looks_like_attributes(
            (const unsigned char *)content->data, content->data_len)) {
      return GCERT_ERR_INVALID;
    }
    return GCERT_OK;
  }
  if (content->data != NULL) {
    result = gcert_cms_hash(s->hash, content->data, content->data_len,
        content_digest);
    if (result != GCERT_OK) {
      return result;
    }
  } else {
    memcpy(content_digest, content->digest, content->digest_len);
  }
  return build_attributes(content, in, content_digest, s);
}

/* The longest signature a key of this certificate makes. */
static size_t signature_room(const GCERT_X509 * cert) {
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(cert->key);

  if (gcert_key_is_rsa(cert->key)) {
    return (gcert_cms_modulus_bits(cert->n, cert->n_len) + 7u) / 8u;
  }
  if (pq != NULL) {
    return pq->sig_len;
  }
  /* The longest ECDSA-Sig-Value here is P-521's, 139 octets. */
  return 144u;
}

static GCERT_Result sign_with_key(const GCERT_Key * key, const Signer * s,
    const GCERT_CmsSignRequest * request, unsigned char * out, size_t cap,
    size_t * out_len) {
  GCERT_Result result = gcert_key_same_numbers(key, &s->cert);
  unsigned scheme;

  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_key_is_rsa(s->cert.key) || is_ec(s->cert.key)) {
    return gcert_key_sign_hashed(key, s->hash,
        s->pss ? &s->pss_params : NULL, request->digest,
        request->digest_len, out, cap, out_len);
  }
  /* The rest have one scheme each: Ed25519, ML-DSA and SLH-DSA. */
  for (scheme = GCERT_SIG_ED25519; scheme <= GCERT_SIG_SLHDSA_SHAKE_256F;
       scheme++) {
    if (gcert_key_scheme_fits((GCERT_SigScheme)scheme, s->cert.key)) {
      return gcert_key_sign(key, (GCERT_SigScheme)scheme, request->message,
          request->message_len, out, cap, out_len);
    }
  }
  return GCERT_ERR_UNSUPPORTED;
}

/* Get the signature and write the SignerInfo. */
static GCERT_Result sign_one(const GCERT_Allocator * allocator,
    const GCERT_CmsNewContent * content, const GCERT_CmsNewSigner * in,
    Signer * s) {
  unsigned char digest[GCERT_CMS_DIGEST_MAX];
  GCERT_CmsSignRequest request;
  unsigned char * made = NULL;
  const unsigned char * signature = (const unsigned char *)in->signature;
  size_t signature_len = in->signature_len;
  int attributes = s->signed_set.len != 0;
  int sources = (in->key != NULL) + (in->sign != NULL) + (signature != NULL);
  GCERT_Result result;
  size_t from;
  size_t i;

  if (sources != 1) {
    return GCERT_ERR_INVALID;
  }
  if (signature == NULL) {
    size_t room = signature_room(&s->cert);
    request.key = s->cert.key;
    request.hash = s->hash;
    request.pss = s->pss;
    request.mgf_hash = s->pss ? s->pss_params.mgf_hash : 0;
    request.salt_len = s->pss ? s->pss_params.salt_len : 0;
    request.message = attributes ? s->signed_set.p
        : (const unsigned char *)content->data;
    request.message_len = attributes ? s->signed_set.len : content->data_len;
    if (request.message != NULL) {
      result = gcert_cms_hash(s->hash, request.message, request.message_len,
          digest);
      if (result != GCERT_OK) {
        return result;
      }
    } else {
      memcpy(digest, content->digest, content->digest_len);
    }
    request.digest = digest;
    request.digest_len = gcert_cms_hash_len(s->hash);
    made = (unsigned char *)gcert_wiped_calloc(allocator, room, 1);
    if (made == NULL) {
      return GCERT_ERR_OOM;
    }
    signature_len = 0;
    result = in->key != NULL
        ? sign_with_key(in->key, s, &request, made, room, &signature_len)
        : in->sign(in->sign_context, &request, made, room, &signature_len);
    if (result == GCERT_OK && signature_len > room) {
      result = GCERT_ERR_INVALID;
    }
    if (result != GCERT_OK) {
      gcert_wiped_free(allocator, made);
      return result;
    }
    signature = made;
  }

  from = s->info.len;
  put_version(&s->info, (unsigned char)s->version);
  if (s->version == 3) {
    put_value(&s->info, 0x80u, s->cert.ski, s->cert.ski_len);
  } else {
    size_t sid = s->info.len;
    size_t serial;
    put(&s->info, s->cert.issuer, s->cert.issuer_len);
    serial = s->info.len;
    /* The certificate holds the magnitude; a set top bit needs its zero. */
    if (s->cert.serial_len == 0 || (s->cert.serial[0] & 0x80u) != 0) {
      put(&s->info, "", 1);
    }
    put(&s->info, s->cert.serial, s->cert.serial_len);
    wrap(&s->info, serial, TAG_INTEGER);
    wrap(&s->info, sid, TAG_SEQUENCE);
  }
  put_buf(&s->info, &s->digest_algorithm);
  if (attributes) {
    size_t set = s->info.len;
    put_buf(&s->info, &s->signed_set);
    /* [0] IMPLICIT: the SET OF's tag is replaced. */
    if (s->info.result == GCERT_OK) {
      s->info.p[set] = TAG_CONTEXT_0;
    }
  }
  put_buf(&s->info, &s->signature_algorithm);
  put_value(&s->info, TAG_OCTET_STRING, signature, signature_len);
  if (in->unsigned_attribute_count != 0) {
    size_t set = s->info.len;
    for (i = 0; i < in->unsigned_attribute_count; i++) {
      const GCERT_CmsNewAttribute * a = &in->unsigned_attributes[i];
      put_attribute(&s->info, a->type, a->type_len, a->value, a->value_len);
    }
    sort_from(&s->info, set);
    wrap(&s->info, set, TAG_CONTEXT_1);
  }
  wrap(&s->info, from, TAG_SEQUENCE);
  gcert_wiped_free(allocator, made);
  return s->info.result;
}

/* ---- the message --------------------------------------------------------- */

static GCERT_Result content_ok(const GCERT_CmsNewContent * content) {
  if (content->type != NULL ? !oid_ok(content->type, content->type_len)
          : content->type_len != 0) {
    return GCERT_ERR_INVALID;
  }
  if (content->data != NULL) {
    return content->digest == NULL && content->digest_len == 0 &&
            content->digest_hash == 0
        ? GCERT_OK : GCERT_ERR_INVALID;
  }
  /* A digest stands only for content that travels elsewhere. */
  return content->data_len == 0 && content->digest != NULL &&
          content->detached && gcert_cms_hash_len(content->digest_hash) != 0 &&
          content->digest_len == gcert_cms_hash_len(content->digest_hash)
      ? GCERT_OK : GCERT_ERR_INVALID;
}

/* A SET OF member list without repeats: each value once. */
typedef struct {
  const unsigned char * p;
  size_t len;
} Span;

static void put_unique(Buf * b, const Span * spans, size_t count) {
  size_t i;
  size_t j;

  for (i = 0; i < count; i++) {
    for (j = 0; j < i; j++) {
      if (gcert_der_eq(spans[i].p, spans[i].len, spans[j].p, spans[j].len)) {
        break;
      }
    }
    if (j == i) {
      put(b, spans[i].p, spans[i].len);
    }
  }
}

static void assemble(Buf * out, const GCERT_CmsNewMessage * m,
    const Signer * signers, Span * spans) {
  const GCERT_CmsNewContent * content = &m->content;
  GCERT_CmsOid type = gcert_cms_oid_data;
  unsigned char version = 1;
  size_t signed_data;
  size_t from;
  size_t inner;
  size_t n;
  size_t i;

  if (content->type != NULL) {
    type.p = (const unsigned char *)content->type;
    type.len = content->type_len;
  }
  /* RFC 5652 5.1. */
  if (!gcert_cms_oid_is(type.p, type.len, gcert_cms_oid_data)) {
    version = 3;
  }
  for (i = 0; i < m->signer_count; i++) {
    if (signers[i].version == 3) {
      version = 3;
    }
  }
  if (m->ocsp_response_count != 0) {
    version = 5;
  }

  put_oid(out, gcert_cms_oid_signed_data);
  signed_data = out->len;
  put_version(out, version);

  from = out->len;
  for (i = 0; i < m->signer_count; i++) {
    spans[i].p = signers[i].digest_algorithm.p;
    spans[i].len = signers[i].digest_algorithm.len;
  }
  put_unique(out, spans, m->signer_count);
  sort_from(out, from);
  wrap(out, from, TAG_SET);

  from = out->len;
  put_oid(out, type);
  if (!content->detached) {
    inner = out->len;
    put_value(out, TAG_OCTET_STRING, content->data, content->data_len);
    wrap(out, inner, TAG_CONTEXT_0);
  }
  wrap(out, from, TAG_SEQUENCE);

  from = out->len;
  for (n = 0, i = 0; i < m->signer_count; i++, n++) {
    spans[n].p = signers[i].cert.der;
    spans[n].len = signers[i].cert.der_len;
  }
  for (i = 0; i < m->certificate_count; i++, n++) {
    spans[n].p = m->certificates[i].encoding;
    spans[n].len = m->certificates[i].encoding_len;
  }
  put_unique(out, spans, n);
  sort_from(out, from);
  wrap(out, from, TAG_CONTEXT_0);

  if (m->crl_count != 0 || m->ocsp_response_count != 0) {
    from = out->len;
    for (i = 0; i < m->crl_count; i++) {
      put(out, m->crls[i].encoding, m->crls[i].encoding_len);
    }
    for (i = 0; i < m->ocsp_response_count; i++) {
      /* other [1] IMPLICIT OtherRevocationInfoFormat (RFC 5940 2). */
      inner = out->len;
      put_oid(out, gcert_cms_oid_ocsp_response);
      put(out, m->ocsp_responses[i].encoding,
          m->ocsp_responses[i].encoding_len);
      wrap(out, inner, TAG_CONTEXT_1);
    }
    sort_from(out, from);
    wrap(out, from, TAG_CONTEXT_1);
  }

  from = out->len;
  for (i = 0; i < m->signer_count; i++) {
    put_buf(out, &signers[i].info);
  }
  sort_from(out, from);
  wrap(out, from, TAG_SET);

  wrap(out, signed_data, TAG_SEQUENCE);
  wrap(out, signed_data, TAG_CONTEXT_0);
  wrap(out, 0, TAG_SEQUENCE);
}

/* Read the message back and verify every signer, as a recipient would. */
static GCERT_Result read_back(const GCERT_Allocator * allocator,
    const GCERT_CmsNewMessage * m, const Signer * signers, const Buf * out) {
  GCERT_Limits limits;
  GCERT_Cms * cms = NULL;
  const GCERT_CmsSignedData * data;
  GCERT_CmsVerifyInput input;
  GCERT_Result result;
  size_t i;
  size_t j;

  if (out->len > UINT32_MAX / 2u) {
    return GCERT_ERR_LIMIT;
  }
  gcert_limits_default(&limits);
  limits.max_cms_bytes = (uint32_t)out->len;
  limits.max_cms_elements = (uint32_t)out->len * 2u;
  limits.max_cms_depth = DEPTH;
  limits.max_cms_entries = UINT32_MAX;
  result = gcert_cms_parse(allocator, out->p, out->len, 0, &limits, &cms);
  if (result != GCERT_OK) {
    /* What was handed in made something that cannot be read. */
    return result == GCERT_ERR_OOM ? result : GCERT_ERR_INVALID;
  }
  data = gcert_cms_signed_data(cms);
  memset(&input, 0, sizeof input);
  input.flags = GCERT_CMS_VERIFY_STRICT_DER;
  if (m->content.detached) {
    input.content = m->content.data;
    input.content_len = m->content.data_len;
    input.content_digest = m->content.digest;
    input.content_digest_len = m->content.digest_len;
    input.content_hash = m->content.digest_hash;
  }
  if (data->signer_count != m->signer_count) {
    result = GCERT_ERR_INTERNAL;
  }
  for (i = 0; result == GCERT_OK && i < data->signer_count; i++) {
    const GCERT_CmsSigner * s = &data->signers[i];
    GCERT_CmsSignerReport report;

    for (j = 0; j < m->signer_count; j++) {
      if (gcert_der_eq(s->encoding, s->encoding_len, signers[j].info.p,
              signers[j].info.len)) {
        break;
      }
    }
    if (j == m->signer_count) {
      result = GCERT_ERR_INTERNAL;
      break;
    }
    input.signer_certificate = signers[j].cert.der;
    input.signer_certificate_len = signers[j].cert.der_len;
    result = gcert_cms_verify_signer(cms, i, &input, &report);
    if (result == GCERT_OK &&
        (report.signature != GCERT_CMS_SIGNATURE_VERIFIES ||
            report.integrity != GCERT_CMS_INTEGRITY_INTACT)) {
      result = GCERT_ERR_MISMATCH;
    }
  }
  gcert_cms_free(cms);
  return result;
}

GCERT_Result gcert_cms_sign(const GCERT_Allocator * allocator,
    const GCERT_CmsNewMessage * message, unsigned char ** out,
    size_t * out_len) {
  Signer * signers = NULL;
  Span * spans = NULL;
  Buf buf;
  GCERT_Result result;
  size_t i;

  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (message == NULL || out == NULL || out_len == NULL ||
      message->signers == NULL || message->signer_count == 0) {
    return GCERT_ERR_INVALID;
  }
  if (message->signer_count > UINT16_MAX ||
      message->certificate_count > UINT16_MAX) {
    return GCERT_ERR_LIMIT;
  }
  result = content_ok(&message->content);
  if (result == GCERT_OK) {
    result = values_ok(allocator, message->certificates,
        message->certificate_count, A_CERTIFICATE);
  }
  if (result == GCERT_OK) {
    result = values_ok(allocator, message->crls, message->crl_count, A_CRL);
  }
  if (result == GCERT_OK) {
    result = values_ok(allocator, message->ocsp_responses,
        message->ocsp_response_count, AN_OCSP_RESPONSE);
  }
  if (result != GCERT_OK) {
    return result;
  }
  signers = (Signer *)gcert_wiped_calloc(allocator, message->signer_count,
      sizeof *signers);
  spans = (Span *)gcert_wiped_calloc(allocator,
      message->signer_count + message->certificate_count, sizeof *spans);
  if (signers == NULL || spans == NULL) {
    gcert_wiped_free(allocator, signers);
    gcert_wiped_free(allocator, spans);
    return GCERT_ERR_OOM;
  }
  for (i = 0; i < message->signer_count; i++) {
    signer_init(&signers[i], allocator);
  }
  for (i = 0; result == GCERT_OK && i < message->signer_count; i++) {
    result = prepare(allocator, &message->content, &message->signers[i],
        &signers[i]);
    if (result == GCERT_OK) {
      result = sign_one(allocator, &message->content, &message->signers[i],
          &signers[i]);
    }
  }
  buf_init(&buf, allocator);
  if (result == GCERT_OK) {
    assemble(&buf, message, signers, spans);
    result = buf.result;
  }
  if (result == GCERT_OK) {
    result = read_back(allocator, message, signers, &buf);
  }
  for (i = 0; i < message->signer_count; i++) {
    signer_free(&signers[i]);
  }
  gcert_wiped_free(allocator, signers);
  gcert_wiped_free(allocator, spans);
  if (result != GCERT_OK) {
    buf_free(&buf);
    return result;
  }
  *out = buf.p;
  *out_len = buf.len;
  return GCERT_OK;
}

GCERT_Result gcert_cms_signed_attributes(const GCERT_Allocator * allocator,
    const GCERT_CmsNewContent * content, const GCERT_CmsNewSigner * signer,
    unsigned char ** out, size_t * out_len, unsigned char * digest,
    size_t * digest_len) {
  Signer s;
  GCERT_Result result;

  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (digest_len != NULL) {
    *digest_len = 0;
  }
  if (content == NULL || signer == NULL || out == NULL || out_len == NULL ||
      (digest == NULL) != (digest_len == NULL) ||
      (signer->flags & GCERT_CMS_SIGN_NO_ATTRIBUTES) != 0) {
    return GCERT_ERR_INVALID;
  }
  result = content_ok(content);
  if (result != GCERT_OK) {
    return result;
  }
  signer_init(&s, allocator);
  result = prepare(allocator, content, signer, &s);
  if (result == GCERT_OK && digest != NULL) {
    result = gcert_cms_hash(s.hash, s.signed_set.p, s.signed_set.len, digest);
    if (result == GCERT_OK) {
      *digest_len = gcert_cms_hash_len(s.hash);
    }
  }
  if (result == GCERT_OK) {
    *out = s.signed_set.p;
    *out_len = s.signed_set.len;
    s.signed_set.p = NULL;
  }
  signer_free(&s);
  return result;
}

/* ---- an unsigned attribute, added to a message already made -------------- */

/* Copy the members of `value`, all but the last `leave` of them. */
static GCERT_Result copy_members(Buf * out, GCERT_BerContext * context,
    const GCERT_Ber * value, size_t leave, GCERT_Ber * left_out) {
  GCERT_BerCursor cursor;
  size_t count = 0;
  size_t i;
  GCERT_Result result;

  gcert_ber_enter(value, &cursor);
  while (cursor.left != 0) {
    GCERT_Ber member;
    result = gcert_ber_next(context, &cursor, &member);
    if (result != GCERT_OK) {
      return result;
    }
    count++;
  }
  if (count < leave) {
    return GCERT_ERR_INTERNAL;
  }
  gcert_ber_enter(value, &cursor);
  for (i = 0; i < count; i++) {
    GCERT_Ber member;
    result = gcert_ber_next(context, &cursor, &member);
    if (result != GCERT_OK) {
      return result;
    }
    if (i < count - leave) {
      put(out, member.start, member.total_len);
    } else if (left_out != NULL) {
      *left_out = member;
    }
  }
  return out->result;
}

/* A SignerInfo with the attribute added to its unsignedAttrs, [1]. */
static GCERT_Result add_to_signer(Buf * out, GCERT_BerContext * context,
    const GCERT_Ber * info, const GCERT_CmsNewAttribute * a) {
  GCERT_BerCursor cursor;
  GCERT_Ber last;
  size_t from = out->len;
  size_t set;
  int has = 0;
  GCERT_Result result = GCERT_OK;

  memset(&last, 0, sizeof last);
  gcert_ber_enter(info, &cursor);
  while (result == GCERT_OK && cursor.left != 0) {
    result = gcert_ber_next(context, &cursor, &last);
  }
  if (result != GCERT_OK) {
    return result;
  }
  has = last.tag_class == GCERT_DER_CONTEXT && last.number == 1;
  result = copy_members(out, context, info, has ? 1u : 0u, NULL);
  if (result != GCERT_OK) {
    return result;
  }
  set = out->len;
  if (has) {
    result = copy_members(out, context, &last, 0, NULL);
    if (result != GCERT_OK) {
      return result;
    }
  }
  put_attribute(out, a->type, a->type_len, a->value, a->value_len);
  sort_from(out, set);
  wrap(out, set, TAG_CONTEXT_1);
  wrap(out, from, TAG_SEQUENCE);
  return out->result;
}

/* ContentInfo, its [0], SignedData, signerInfos and the one SignerInfo: each
 * is written again around what changed, and everything else as it was. */
static GCERT_Result splice(Buf * out, GCERT_BerContext * context,
    const unsigned char * message, size_t len, size_t signer,
    const GCERT_CmsNewAttribute * a) {
  GCERT_Ber content_info;
  GCERT_Ber explicit_content;
  GCERT_Ber signed_data;
  GCERT_Ber signer_infos;
  GCERT_BerCursor cursor;
  size_t data_from;
  size_t set;
  size_t i;
  GCERT_Result result;

  result = gcert_ber_read(context, message, len, 0, &content_info);
  if (result != GCERT_OK) {
    return result;
  }
  result = copy_members(out, context, &content_info, 1, &explicit_content);
  if (result != GCERT_OK) {
    return result;
  }
  gcert_ber_enter(&explicit_content, &cursor);
  result = gcert_ber_next(context, &cursor, &signed_data);
  if (result != GCERT_OK) {
    return result;
  }
  data_from = out->len;
  result = copy_members(out, context, &signed_data, 1, &signer_infos);
  if (result != GCERT_OK) {
    return result;
  }
  set = out->len;
  gcert_ber_enter(&signer_infos, &cursor);
  for (i = 0; cursor.left != 0; i++) {
    GCERT_Ber info;
    result = gcert_ber_next(context, &cursor, &info);
    if (result != GCERT_OK) {
      return result;
    }
    if (i == signer) {
      result = add_to_signer(out, context, &info, a);
      if (result != GCERT_OK) {
        return result;
      }
    } else {
      put(out, info.start, info.total_len);
    }
  }
  sort_from(out, set);
  wrap(out, set, TAG_SET);
  wrap(out, data_from, TAG_SEQUENCE);
  wrap(out, data_from, TAG_CONTEXT_0);
  wrap(out, 0, TAG_SEQUENCE);
  return out->result;
}

GCERT_Result gcert_cms_add_unsigned_attribute(
    const GCERT_Allocator * allocator, const void * message, size_t len,
    size_t signer, const GCERT_CmsNewAttribute * attribute,
    const GCERT_Limits * limits, unsigned char ** out, size_t * out_len) {
  GCERT_Cms * cms = NULL;
  const GCERT_CmsSignedData * data;
  GCERT_BerContext context;
  Buf buf;
  GCERT_Result result;
  size_t taken = 0;

  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (message == NULL || attribute == NULL || out == NULL || out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  result = new_attributes(allocator, attribute, 1, 0);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_cms_parse(allocator, message, len,
      GCERT_CMS_ZERO_PADDED, limits, &cms);
  if (result != GCERT_OK) {
    return result;
  }
  data = gcert_cms_signed_data(cms);
  if (signer >= data->signer_count) {
    result = GCERT_ERR_INVALID;
  } else if (!data->signers[signer].understood) {
    result = GCERT_ERR_UNSUPPORTED;
  }
  taken = data->encoded_len;
  gcert_cms_free(cms);
  if (result != GCERT_OK) {
    return result;
  }
  if (taken > UINT32_MAX / 8u) {
    return GCERT_ERR_LIMIT;
  }
  /* The message has been read within the caller's limits already, which may
   * allow any depth the reader does. */
  context.elements = (uint32_t)taken * 8u;
  context.max_depth = GCERT_CMS_DEPTH_MAX;
  buf_init(&buf, allocator);
  result = splice(&buf, &context, (const unsigned char *)message, taken,
      signer, attribute);
  if (result != GCERT_OK) {
    buf_free(&buf);
    return result;
  }
  *out = buf.p;
  *out_len = buf.len;
  return GCERT_OK;
}

/* One list of revocationInfoArchival under its context tag. */
static void put_archived(Buf * b, const GCERT_CmsValue * values, size_t count,
    unsigned char tag) {
  size_t from = b->len;
  size_t i;

  if (count == 0) {
    return;
  }
  for (i = 0; i < count; i++) {
    put(b, values[i].encoding, values[i].encoding_len);
  }
  wrap(b, from, TAG_SEQUENCE);
  wrap(b, from, tag);
}

GCERT_Result gcert_cms_revocation_archival(const GCERT_Allocator * allocator,
    const GCERT_CmsValue * crls, size_t crl_count,
    const GCERT_CmsValue * ocsp_responses, size_t ocsp_response_count,
    unsigned char ** out, size_t * out_len) {
  Buf buf;
  GCERT_Result result;

  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  if (out != NULL) {
    *out = NULL;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  if (out == NULL || out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  result = values_ok(allocator, crls, crl_count, A_CRL);
  if (result == GCERT_OK) {
    result = values_ok(allocator, ocsp_responses, ocsp_response_count,
        AN_OCSP_RESPONSE);
  }
  if (result != GCERT_OK) {
    return result;
  }
  buf_init(&buf, allocator);
  put_archived(&buf, crls, crl_count, TAG_CONTEXT_0);
  put_archived(&buf, ocsp_responses, ocsp_response_count, TAG_CONTEXT_1);
  wrap(&buf, 0, TAG_SEQUENCE);
  if (buf.result != GCERT_OK) {
    result = buf.result;
    buf_free(&buf);
    return result;
  }
  *out = buf.p;
  *out_len = buf.len;
  return GCERT_OK;
}

void gcert_cms_encoding_free(const GCERT_Allocator * allocator,
    unsigned char * data) {
  gcert_wiped_free(allocator != NULL ? allocator : gcert_allocator_default(),
      data);
}
