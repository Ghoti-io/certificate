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
 * CMS EnvelopedData (RFC 5652 section 6) and AuthEnvelopedData (RFC 5083) over
 * the bounded BER reader. See envelope.h.
 */

#include <ghoti.io/certificate/macros.h>

#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "cms_int.h"
#include "envelope_int.h"

#include <string.h>

/* id-envelopedData, id-ct-authEnvelopedData (RFC 5083), id-ori-kem
 * (RFC 9629). */
static const unsigned char kEnvelopedData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03};
static const unsigned char kAuthEnvelopedData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17};
static const unsigned char kOriKem[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x0d, 0x03};
static const unsigned char kRsaV15[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};

/* One [0] EXPLICIT-style value: the single member of @p v. */
static GCERT_Result inside(Parse * p, const GCERT_Ber * v, GCERT_Ber * out) {
  GCERT_BerCursor c;
  GCERT_Result result;

  if (!v->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(v, &c);
  result = gcert_cms_next(p, &c, out);
  return result != GCERT_OK ? result : gcert_cms_end(&c);
}

/* RecipientIdentifier and KeyAgreeRecipientIdentifier: issuer and serial, or
 * [0] with the subject key identifier, which is an OCTET STRING itself for the
 * first and, for the second, the first member of a RecipientKeyIdentifier. */
static GCERT_Result identifier_read(Parse * p, const GCERT_Ber * v,
    int in_sequence, GCERT_CmsRecipient * r) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  GCERT_Result result;

  if (is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    r->id_kind = GCERT_CMS_SIGNER_ISSUER_AND_SERIAL;
    gcert_ber_enter(v, &c);
    result = gcert_cms_expect(p, &c, SEQUENCE, &item);
    if (result == GCERT_OK) {
      result = gcert_cms_der_of(p, &item, 0, &r->issuer, &r->issuer_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_expect(p, &c, INTEGER, &item);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_end(&c);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_serial_read(p, &item, &r->serial, &r->serial_len,
          &r->serial_negative);
    }
    return result;
  }
  if (!is_context(v, 0)) {
    return GCERT_ERR_CORRUPT;
  }
  r->id_kind = GCERT_CMS_SIGNER_SUBJECT_KEY_ID;
  if (in_sequence) {
    if (!v->constructed) {
      return GCERT_ERR_CORRUPT;
    }
    gcert_ber_enter(v, &c);
    result = gcert_cms_expect(p, &c, OCTET_STRING, &item);
    if (result == GCERT_OK) {
      result = gcert_cms_octets(p, &item, &r->key_id, &r->key_id_len);
    }
  } else {
    result = gcert_cms_octets(p, v, &r->key_id, &r->key_id_len);
  }
  if (result == GCERT_OK && r->key_id_len == 0) {
    result = GCERT_ERR_CORRUPT;
  }
  return result;
}

/* The next member, an AlgorithmIdentifier. */
static GCERT_Result next_algorithm(Parse * p, GCERT_BerCursor * c,
    GCERT_CmsAlgorithm * out) {
  GCERT_Ber v;
  GCERT_Result result = gcert_cms_next(p, c, &v);

  return result != GCERT_OK ? result : gcert_cms_algorithm_read(p, &v, out);
}

/* The next member, an OCTET STRING. */
static GCERT_Result next_octets(Parse * p, GCERT_BerCursor * c,
    const unsigned char ** out, size_t * out_len) {
  GCERT_Ber v;
  GCERT_Result result = gcert_cms_expect(p, c, OCTET_STRING, &v);

  return result != GCERT_OK ? result : gcert_cms_octets(p, &v, out, out_len);
}

/* An AlgorithmIdentifier held as the parameters of another, already in DER. */
static GCERT_Result nested_algorithm(const GCERT_CmsAlgorithm * outer,
    GCERT_CmsAlgorithm * out) {
  GCERT_Der sequence;
  GCERT_Der oid;
  const unsigned char * p;
  size_t left;

  if (outer->parameters == NULL ||
      gcert_der_tlv(outer->parameters, outer->parameters_len, &sequence) !=
          GCERT_OK ||
      !gcert_der_is(&sequence, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_OK; /* no wrap algorithm: unsupported when it is wanted */
  }
  p = sequence.value;
  left = sequence.value_len;
  if (gcert_der_next(&p, &left, &oid) != GCERT_OK ||
      !gcert_der_is(&oid, GCERT_DER_UNIVERSAL, 0, OID) ||
      gcert_der_oid_ok(&oid) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->oid = oid.value;
  out->oid_len = oid.value_len;
  if (left != 0) {
    out->parameters = p;
    out->parameters_len = left;
  }
  return GCERT_OK;
}

static unsigned wrap_weakness(const GCERT_CmsAlgorithm * algorithm) {
  const GCERT_CmsWrapInfo * w = algorithm->oid != NULL
      ? gcert_cms_env_wrap(algorithm->oid, algorithm->oid_len) : NULL;

  return w != NULL && w->des3 ? GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT : 0;
}

static GCERT_Result key_transport_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsRecipient * r) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  uint32_t version = 0;
  GCERT_Result result;

  r->kind = GCERT_CMS_RECIPIENT_KEY_TRANSPORT;
  gcert_ber_enter(v, &c);
  result = gcert_cms_version_read(p, &c, &version);
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  if (result == GCERT_OK) {
    result = identifier_read(p, &item, 0, r);
  }
  if (result == GCERT_OK) {
    result = next_algorithm(p, &c, &r->algorithm);
  }
  if (result == GCERT_OK) {
    result = next_octets(p, &c, &r->encrypted_key, &r->encrypted_key_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  if (result == GCERT_OK && oid_is(r->algorithm.oid, r->algorithm.oid_len,
          kRsaV15, sizeof kRsaV15)) {
    r->weaknesses = GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT;
  }
  return result;
}

/* originator [0] EXPLICIT OriginatorIdentifierOrKey. Only originatorKey [1]
 * gives a public value; a certificate named instead is left unopened. */
static GCERT_Result originator_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsRecipient * r) {
  GCERT_Ber choice;
  GCERT_Ber bits;
  GCERT_BerCursor c;
  const unsigned char * value = NULL;
  size_t n = 0;
  GCERT_Result result = inside(p, v, &choice);

  if (result != GCERT_OK || !is_context(&choice, 1)) {
    return result;
  }
  if (!choice.constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(&choice, &c);
  result = next_algorithm(p, &c, &r->originator_algorithm);
  if (result == GCERT_OK) {
    result = gcert_cms_expect(p, &c, 3u, &bits);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  if (result == GCERT_OK) {
    /* A public value is a whole number of octets, in one piece. */
    if (bits.constructed || bits.value_len < 1 || bits.value[0] != 0) {
      return GCERT_ERR_CORRUPT;
    }
    value = bits.value + 1;
    n = bits.value_len - 1u;
    r->originator_key = value;
    r->originator_key_len = n;
  }
  return result;
}

/* One KeyAgreeRecipientInfo, into as many recipients as it has encrypted keys;
 * with @p out NULL, only their number. */
static GCERT_Result key_agreement_read(Parse * p, const GCERT_Ber * v,
    size_t index, GCERT_CmsRecipient * out, size_t * count) {
  GCERT_CmsRecipient shared;
  GCERT_BerCursor c;
  GCERT_BerCursor keys;
  GCERT_Ber item;
  GCERT_Ber ukm;
  uint32_t version = 0;
  size_t n = 0;
  size_t i;
  GCERT_Result result;

  if (!v->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&shared, 0, sizeof shared);
  shared.kind = GCERT_CMS_RECIPIENT_KEY_AGREEMENT;
  shared.info_index = index;
  gcert_ber_enter(v, &c);
  result = gcert_cms_version_read(p, &c, &version);
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  if (result == GCERT_OK && !is_context(&item, 0)) {
    result = GCERT_ERR_CORRUPT;
  }
  if (result == GCERT_OK && out != NULL) {
    result = originator_read(p, &item, &shared);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  if (result == GCERT_OK && is_context(&item, 1)) {
    result = inside(p, &item, &ukm);
    if (result == GCERT_OK && !is_universal(&ukm, OCTET_STRING)) {
      result = GCERT_ERR_CORRUPT;
    }
    if (result == GCERT_OK && out != NULL) {
      result = gcert_cms_octets(p, &ukm, &shared.ukm, &shared.ukm_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_next(p, &c, &item);
    }
  }
  if (result == GCERT_OK && out != NULL) {
    result = gcert_cms_algorithm_read(p, &item, &shared.algorithm);
    if (result == GCERT_OK) {
      result = nested_algorithm(&shared.algorithm, &shared.wrap);
    }
    shared.weaknesses = wrap_weakness(&shared.wrap);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_expect(p, &c, SEQUENCE, &item);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (out == NULL) {
    result = gcert_cms_count_members(p, &item, &n);
    *count = n;
    return result;
  }
  if (!item.constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(&item, &keys);
  for (i = 0; keys.left != 0; i++) {
    GCERT_Ber key;
    GCERT_Ber rid;
    GCERT_BerCursor k;

    result = gcert_cms_expect(p, &keys, SEQUENCE, &key);
    if (result != GCERT_OK) {
      return result;
    }
    out[i] = shared;
    gcert_ber_enter(&key, &k);
    result = gcert_cms_next(p, &k, &rid);
    if (result == GCERT_OK) {
      result = identifier_read(p, &rid, 1, &out[i]);
    }
    if (result == GCERT_OK) {
      result = next_octets(p, &k, &out[i].encrypted_key,
          &out[i].encrypted_key_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_end(&k);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  *count = i;
  return GCERT_OK;
}

/* PasswordRecipientInfo (RFC 5652 6.2.4, RFC 3211). */
static GCERT_Result password_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsRecipient * r) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  uint32_t version = 0;
  GCERT_Result result;

  if (!v->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  r->kind = GCERT_CMS_RECIPIENT_PASSWORD;
  gcert_ber_enter(v, &c);
  result = gcert_cms_version_read(p, &c, &version);
  if (result == GCERT_OK && version != 0) {
    result = GCERT_ERR_UNSUPPORTED;
  }
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  /* keyDerivationAlgorithm [0] IMPLICIT, OPTIONAL: without it the key comes
   * from somewhere the message does not say. */
  if (result == GCERT_OK && is_context(&item, 0)) {
    result = gcert_cms_algorithm_members(p, &item, &r->kdf);
    if (result == GCERT_OK) {
      result = gcert_cms_next(p, &c, &item);
    }
  }
  if (result == GCERT_OK) {
    result = gcert_cms_algorithm_read(p, &item, &r->algorithm);
  }
  if (result == GCERT_OK) {
    result = nested_algorithm(&r->algorithm, &r->wrap);
  }
  if (result == GCERT_OK) {
    const GCERT_CmsCipherInfo * cipher = r->wrap.oid != NULL
        ? gcert_cms_env_cipher(r->wrap.oid, r->wrap.oid_len) : NULL;
    if (cipher != NULL && cipher->mode == GCERT_CMS_MODE_DES3) {
      r->weaknesses = GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT;
    }
    result = next_octets(p, &c, &r->encrypted_key, &r->encrypted_key_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  return result;
}

static GCERT_Result kek_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsRecipient * r) {
  GCERT_BerCursor c;
  GCERT_BerCursor id;
  GCERT_Ber item;
  uint32_t version = 0;
  GCERT_Result result;

  if (!v->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  r->kind = GCERT_CMS_RECIPIENT_KEK;
  gcert_ber_enter(v, &c);
  result = gcert_cms_version_read(p, &c, &version);
  if (result == GCERT_OK) {
    result = gcert_cms_expect(p, &c, SEQUENCE, &item);
  }
  if (result == GCERT_OK) {
    gcert_ber_enter(&item, &id);
    result = next_octets(p, &id, &r->key_id, &r->key_id_len);
  }
  if (result == GCERT_OK) {
    result = next_algorithm(p, &c, &r->algorithm);
  }
  if (result == GCERT_OK) {
    r->wrap = r->algorithm;
    r->weaknesses = wrap_weakness(&r->wrap);
    result = next_octets(p, &c, &r->encrypted_key, &r->encrypted_key_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  return result;
}

static GCERT_Result kem_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsRecipient * r) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  GCERT_Ber ukm;
  uint32_t version = 0;
  GCERT_Result result;

  if (!is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  r->kind = GCERT_CMS_RECIPIENT_KEM;
  gcert_ber_enter(v, &c);
  result = gcert_cms_version_read(p, &c, &version);
  if (result == GCERT_OK && version != 0) {
    result = GCERT_ERR_UNSUPPORTED;
  }
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  if (result == GCERT_OK) {
    result = identifier_read(p, &item, 0, r);
  }
  if (result == GCERT_OK) {
    result = next_algorithm(p, &c, &r->algorithm);
  }
  if (result == GCERT_OK) {
    result = next_octets(p, &c, &r->kem_ciphertext, &r->kem_ciphertext_len);
  }
  if (result == GCERT_OK) {
    result = next_algorithm(p, &c, &r->kdf);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_version_read(p, &c, &r->kek_length);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &item);
  }
  if (result == GCERT_OK && is_context(&item, 0)) {
    result = inside(p, &item, &ukm);
    if (result == GCERT_OK && !is_universal(&ukm, OCTET_STRING)) {
      result = GCERT_ERR_CORRUPT;
    }
    if (result == GCERT_OK) {
      result = gcert_cms_octets(p, &ukm, &r->ukm, &r->ukm_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_next(p, &c, &item);
    }
  }
  if (result == GCERT_OK) {
    result = gcert_cms_algorithm_read(p, &item, &r->wrap);
  }
  if (result == GCERT_OK) {
    r->weaknesses = wrap_weakness(&r->wrap);
    result = next_octets(p, &c, &r->encrypted_key, &r->encrypted_key_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  return result;
}

/* One RecipientInfo. @p out has room for what it holds, or is NULL to count
 * them. */
static GCERT_Result recipient_read(Parse * p, const GCERT_Ber * v, size_t index,
    GCERT_CmsRecipient * out, size_t * count) {
  GCERT_BerCursor c;
  GCERT_Ber type;
  GCERT_Ber value;
  GCERT_Result result = GCERT_OK;

  if (is_context(v, 1)) {
    return key_agreement_read(p, v, index, out, count);
  }
  *count = 1;
  if (out == NULL) {
    return GCERT_OK;
  }
  out->info_index = index;
  if (is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return key_transport_read(p, v, out);
  }
  if (is_context(v, 2)) {
    return kek_read(p, v, out);
  }
  if (is_context(v, 3)) {
    return password_read(p, v, out);
  }
  if (is_context(v, 4)) {
    const unsigned char * oid = NULL;
    size_t oid_len = 0;
    if (!v->constructed) {
      return GCERT_ERR_CORRUPT;
    }
    gcert_ber_enter(v, &c);
    result = gcert_cms_next(p, &c, &type);
    if (result == GCERT_OK) {
      result = gcert_cms_oid_read(&type, &oid, &oid_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_next(p, &c, &value);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_end(&c);
    }
    if (result == GCERT_OK &&
        oid_is(oid, oid_len, kOriKem, sizeof kOriKem)) {
      return kem_read(p, &value, out);
    }
    return result;
  }
  return GCERT_OK; /* a choice added since: listed, and not opened */
}

static GCERT_Result recipients_read(Parse * p, GCERT_CmsEnvelope * e,
    const GCERT_Ber * set) {
  GCERT_CmsRecipient * list;
  GCERT_BerCursor c;
  size_t infos = 0;
  size_t total = 0;
  size_t at = 0;
  size_t i;
  GCERT_Result result = gcert_cms_count_members(p, set, &infos);

  if (result != GCERT_OK) {
    return result;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < infos; i++) {
    GCERT_Ber v;
    size_t n = 0;
    result = gcert_cms_next(p, &c, &v);
    if (result == GCERT_OK) {
      result = recipient_read(p, &v, i, NULL, &n);
    }
    if (result != GCERT_OK) {
      return result;
    }
    total += n; /* bounded by the entries counted */
  }
  if (total == 0) {
    return GCERT_ERR_CORRUPT; /* SIZE (1..MAX) */
  }
  list = (GCERT_CmsRecipient *)gcert_cms_arena(p, total, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < infos; i++) {
    GCERT_Ber v;
    size_t n = 0;
    result = gcert_cms_next(p, &c, &v);
    if (result == GCERT_OK) {
      /* It writes what the first pass counted: the same octets are read.
       * Counting again would charge the recipients twice. */
      result = recipient_read(p, &v, i, list + at, &n);
    }
    if (result != GCERT_OK) {
      return result;
    }
    at += n;
  }
  e->data.recipients = list;
  e->data.recipient_count = total;
  return GCERT_OK;
}

static GCERT_Result content_read(Parse * p, GCERT_CmsEnvelope * e,
    const GCERT_Ber * v) {
  GCERT_CmsEnvelopedData * data = &e->data;
  const GCERT_CmsCipherInfo * cipher;
  GCERT_BerCursor c;
  GCERT_Ber item;
  GCERT_Result result;

  gcert_ber_enter(v, &c);
  result = gcert_cms_next(p, &c, &item);
  if (result == GCERT_OK) {
    result = gcert_cms_oid_read(&item, &data->content_type,
        &data->content_type_len);
  }
  if (result == GCERT_OK) {
    result = next_algorithm(p, &c, &data->content_algorithm);
  }
  if (result != GCERT_OK) {
    return result;
  }
  data->detached = c.left == 0;
  if (!data->detached) {
    result = gcert_cms_next(p, &c, &item);
    if (result == GCERT_OK && !is_context(&item, 0)) {
      result = GCERT_ERR_CORRUPT;
    }
    if (result == GCERT_OK) {
      result = gcert_cms_octets(p, &item, &data->encrypted_content,
          &data->encrypted_content_len);
    }
    if (result == GCERT_OK) {
      result = gcert_cms_end(&c);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  cipher = gcert_cms_env_cipher(data->content_algorithm.oid,
      data->content_algorithm.oid_len);
  if (cipher != NULL && cipher->mode != GCERT_CMS_MODE_AES_CBC &&
      cipher->mode != GCERT_CMS_MODE_AES_GCM &&
      cipher->mode != GCERT_CMS_MODE_AES_CCM &&
      cipher->mode != GCERT_CMS_MODE_CHACHA20_POLY1305) {
    data->weaknesses |= GCERT_CMS_ENVELOPE_WEAK_CIPHER;
  }
  if (cipher != NULL && cipher->mode == GCERT_CMS_MODE_AES_CCM) {
    const unsigned char * nonce;
    size_t nonce_len;
    size_t tag_len;
    /* Parameters that are wrong are reported by the decryption. */
    if (gcert_cms_env_ccm_parameters(&data->content_algorithm, &nonce,
            &nonce_len, &tag_len) == GCERT_OK &&
        tag_len < 8u) {
      data->weaknesses |= GCERT_CMS_ENVELOPE_WEAK_TAG;
    }
  }
  return GCERT_OK;
}

/* RFC 5083 2.1: authAttrs are required for content that is not id-data, and
 * name the content type. */
static GCERT_Result attributes_check(const GCERT_CmsEnvelopedData * data) {
  GCERT_Der value;
  int found;

  if (data->auth_attributes == NULL) {
    return oid_is(data->content_type, data->content_type_len,
               gcert_cms_oid_data.p, gcert_cms_oid_data.len)
        ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
  found = gcert_cms_attribute_value(data->auth_attributes,
      data->auth_attributes_len, gcert_cms_oid_content_type, &value);
  if (found != 1 || !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 0, OID) ||
      !gcert_der_eq(value.value, value.value_len, data->content_type,
          data->content_type_len)) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

static GCERT_Result body_read(Parse * p, GCERT_CmsEnvelope * e,
    const GCERT_Ber * body) {
  GCERT_CmsEnvelopedData * data = &e->data;
  GCERT_BerCursor c;
  GCERT_Ber v;
  GCERT_Result result;

  gcert_ber_enter(body, &c);
  result = gcert_cms_version_read(p, &c, &data->version);
  if (result != GCERT_OK) {
    return result;
  }
  if (data->authenticated ? data->version != 0
          : data->version != 0 && (data->version < 2 || data->version > 4)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_cms_next(p, &c, &v);
  if (result == GCERT_OK && is_context(&v, 0)) {
    result = gcert_cms_next(p, &c, &v); /* originatorInfo: nothing uses it */
  }
  if (result == GCERT_OK && !is_universal(&v, SET)) {
    result = GCERT_ERR_CORRUPT;
  }
  if (result == GCERT_OK) {
    result = recipients_read(p, e, &v);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_expect(p, &c, SEQUENCE, &v);
  }
  if (result == GCERT_OK) {
    result = content_read(p, e, &v);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (!data->authenticated) {
    data->weaknesses |= GCERT_CMS_ENVELOPE_UNAUTHENTICATED;
    if (c.left != 0) { /* unprotectedAttrs, not looked at */
      result = gcert_cms_next(p, &c, &v);
      if (result == GCERT_OK && !is_context(&v, 1)) {
        result = GCERT_ERR_CORRUPT;
      }
    }
    return result != GCERT_OK ? result : gcert_cms_end(&c);
  }
  result = gcert_cms_next(p, &c, &v);
  if (result == GCERT_OK && is_context(&v, 1)) {
    if (!v.constructed || v.value_len == 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_cms_der_of(p, &v, GCERT_BER_AS_SET, &data->auth_attributes,
        &data->auth_attributes_len);
    if (result == GCERT_OK) {
      result = gcert_cms_next(p, &c, &v);
    }
  }
  if (result == GCERT_OK && !is_universal(&v, OCTET_STRING)) {
    result = GCERT_ERR_CORRUPT;
  }
  if (result == GCERT_OK) {
    result = gcert_cms_octets(p, &v, &data->mac, &data->mac_len);
  }
  if (result == GCERT_OK && c.left != 0) { /* unauthAttrs */
    result = gcert_cms_next(p, &c, &v);
    if (result == GCERT_OK && !is_context(&v, 2)) {
      result = GCERT_ERR_CORRUPT;
    }
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  return result != GCERT_OK ? result : attributes_check(data);
}

static GCERT_Result content_info_read(Parse * p, GCERT_CmsEnvelope * e,
    const GCERT_Ber * root) {
  GCERT_BerCursor c;
  GCERT_Ber type;
  GCERT_Ber v;
  GCERT_Ber body;
  const unsigned char * oid = NULL;
  size_t oid_len = 0;
  GCERT_Result result;

  gcert_ber_enter(root, &c);
  result = gcert_cms_next(p, &c, &type);
  if (result == GCERT_OK) {
    result = gcert_cms_oid_read(&type, &oid, &oid_len);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_next(p, &c, &v);
  }
  if (result == GCERT_OK) {
    result = gcert_cms_end(&c);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (oid_is(oid, oid_len, kAuthEnvelopedData, sizeof kAuthEnvelopedData)) {
    e->data.authenticated = 1;
  } else if (!oid_is(oid, oid_len, kEnvelopedData, sizeof kEnvelopedData)) {
    return GCERT_ERR_FORMAT;
  }
  if (!is_context(&v, 0)) {
    return GCERT_ERR_CORRUPT;
  }
  result = inside(p, &v, &body);
  if (result == GCERT_OK && !is(&body, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    result = GCERT_ERR_CORRUPT;
  }
  return result != GCERT_OK ? result : body_read(p, e, &body);
}

GCERT_Result gcert_cms_envelope_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_CmsEnvelope ** out) {
  Parse p;
  GCERT_Ber root;
  GCERT_CmsEnvelope * e;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  result = gcert_cms_message_read(&p, data, len, flags, limits, &root);
  if (result != GCERT_OK) {
    return result;
  }
  e = (GCERT_CmsEnvelope *)gcert_wiped_calloc(allocator, 1, sizeof *e);
  if (e == NULL) {
    return GCERT_ERR_OOM;
  }
  e->arena.alloc = *allocator;
  e->data.encoded_len = root.total_len;
  e->max_iterations = limits != NULL ? limits->max_pbe_iterations
      : GCERT_PBE_ITERATIONS_DEFAULT;
  e->min_tag_len = limits != NULL && limits->min_cms_tag_len != 0
      ? limits->min_cms_tag_len : GCERT_CMS_MIN_TAG_LEN_DEFAULT;
  result = gcert_cms_message_keep(&p, &e->arena, &root);
  if (result == GCERT_OK) {
    result = content_info_read(&p, e, &root);
  }
  if (result != GCERT_OK) {
    gcert_cms_envelope_free(e);
    return result;
  }
  *out = e;
  return GCERT_OK;
}

const GCERT_CmsEnvelopedData * gcert_cms_enveloped_data(
    const GCERT_CmsEnvelope * envelope) {
  return envelope != NULL ? &envelope->data : NULL;
}

void gcert_cms_envelope_free(GCERT_CmsEnvelope * envelope) {
  GCERT_Allocator alloc;

  if (envelope == NULL) {
    return;
  }
  alloc = envelope->arena.alloc;
  gcert_cms_arena_free(&envelope->arena);
  gcert_wiped_free(&alloc, envelope);
}
