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
 * CMS SignedData, RFC 5652 section 5, over the bounded BER reader. See cms.h.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>

#include "../ber/ber_int.h"
#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "cms_int.h"

#include <string.h>

#define SEQUENCE 16u
#define SET 17u
#define INTEGER 2u
#define OCTET_STRING 4u
#define OID 6u

static const unsigned char kData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01};
static const unsigned char kSignedData[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
static const unsigned char kContentType[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03};
static const unsigned char kMessageDigest[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
static const unsigned char kSigningTime[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05};
static const unsigned char kCountersignature[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06};
/* id-aa-signingCertificate and V2 (RFC 5035), id-aa-CMSAlgorithmProtection
 * (RFC 6211). */
static const unsigned char kSigningCertificate[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c};
static const unsigned char kSigningCertificateV2[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f};
static const unsigned char kAlgorithmProtection[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34};
/* id-ri-ocsp-response, 1.3.6.1.5.5.7.16.2 (RFC 5940). */
static const unsigned char kOcspResponse[] = {
    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02};

/* One block of the arena: everything the view points at. */
typedef struct Block {
  struct Block * next;
} Block;

typedef union {
  Block block;
  max_align_t align;
} BlockHead;

struct GCERT_Cms {
  GCERT_Allocator alloc;
  Block * blocks;
  GCERT_CmsSignedData data;
};

/* What a parse carries along. */
typedef struct {
  GCERT_Cms * cms;
  GCERT_BerContext ber;
  uint32_t entries; /* list members that are left */
} Parse;

static void * arena(Parse * p, size_t n, size_t size) {
  BlockHead * head;

  if (size != 0 && n > (SIZE_MAX - sizeof *head) / size) {
    return NULL;
  }
  head = (BlockHead *)gcert_wiped_calloc(&p->cms->alloc, 1,
      sizeof *head + n * size);
  if (head == NULL) {
    return NULL;
  }
  head->block.next = p->cms->blocks;
  p->cms->blocks = &head->block;
  return head + 1;
}

/* Keep a block that ::gcert_ber_to_der made: copy it into the arena. */
static GCERT_Result der_of(Parse * p, const GCERT_Ber * value, unsigned flags,
    const unsigned char ** out, size_t * out_len) {
  unsigned char * der = NULL;
  unsigned char * kept;
  size_t n = 0;
  GCERT_Result result = gcert_ber_to_der(&p->ber, &p->cms->alloc, value, flags,
      &der, &n);

  if (result != GCERT_OK) {
    return result;
  }
  kept = (unsigned char *)arena(p, n, 1);
  if (kept != NULL) {
    memcpy(kept, der, n);
    *out = kept;
    *out_len = n;
  }
  gcert_wiped_free(&p->cms->alloc, der);
  return kept != NULL ? GCERT_OK : GCERT_ERR_OOM;
}

static int is(const GCERT_Ber * v, unsigned tag_class, unsigned constructed,
    unsigned number) {
  return v->tag_class == tag_class && v->constructed == constructed &&
      v->number == number;
}

static int is_universal(const GCERT_Ber * v, unsigned number) {
  return v->tag_class == GCERT_DER_UNIVERSAL && v->number == number;
}

static int is_context(const GCERT_Ber * v, unsigned number) {
  return v->tag_class == GCERT_DER_CONTEXT && v->number == number;
}

/* The next member, which has to be there. */
static GCERT_Result next(Parse * p, GCERT_BerCursor * c, GCERT_Ber * v) {
  if (c->left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  return gcert_ber_next(&p->ber, c, v);
}

/* The next member, which has to be a universal value of this type. */
static GCERT_Result expect(Parse * p, GCERT_BerCursor * c, unsigned number,
    GCERT_Ber * v) {
  GCERT_Result result = next(p, c, v);

  if (result != GCERT_OK) {
    return result;
  }
  return is_universal(v, number) ? GCERT_OK : GCERT_ERR_CORRUPT;
}

static GCERT_Result end(const GCERT_BerCursor * c) {
  return c->left == 0 ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* Count the members of a constructed value, against the bound on entries. */
static GCERT_Result count_members(Parse * p, const GCERT_Ber * list,
    size_t * count) {
  GCERT_BerCursor c;
  size_t n = 0;

  if (!list->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(list, &c);
  while (c.left != 0) {
    GCERT_Ber v;
    GCERT_Result result = gcert_ber_next(&p->ber, &c, &v);
    if (result != GCERT_OK) {
      return result;
    }
    if (p->entries == 0) {
      return GCERT_ERR_LIMIT;
    }
    p->entries--;
    n++;
  }
  *count = n;
  return GCERT_OK;
}

static GCERT_Result oid_read(const GCERT_Ber * v, const unsigned char ** oid,
    size_t * oid_len) {
  GCERT_Der view;

  if (!is(v, GCERT_DER_UNIVERSAL, 0, OID)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&view, 0, sizeof view);
  view.number = OID;
  view.value = v->value;
  view.value_len = v->value_len;
  if (gcert_der_oid_ok(&view) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  *oid = v->value;
  *oid_len = v->value_len;
  return GCERT_OK;
}

static int oid_is(const unsigned char * oid, size_t oid_len,
    const unsigned char * want, size_t want_len) {
  return gcert_der_eq(oid, oid_len, want, want_len);
}

/* A small non-negative INTEGER. One past 32 bits reads as UINT32_MAX, which is
 * no version this reads. */
static GCERT_Result version_read(Parse * p, GCERT_BerCursor * c, uint32_t * out) {
  GCERT_Ber v;
  GCERT_Result result = expect(p, c, INTEGER, &v);
  uint32_t value = 0;
  size_t i;

  if (result != GCERT_OK) {
    return result;
  }
  if (v.value_len == 0 || (v.value[0] & 0x80u) != 0 ||
      (v.value_len > 1 && v.value[0] == 0 && (v.value[1] & 0x80u) == 0)) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = 0; i < v.value_len; i++) {
    if (value > (UINT32_MAX >> 8)) {
      value = UINT32_MAX;
      break;
    }
    value = (value << 8) | v.value[i];
  }
  *out = value;
  return GCERT_OK;
}

/* An OCTET STRING's octets, pointing into the message when it came in one
 * piece and joined in the arena when it came in segments. */
static GCERT_Result octets(Parse * p, const GCERT_Ber * v,
    const unsigned char ** out, size_t * out_len) {
  unsigned char * joined;
  size_t n = 0;
  GCERT_Result result;

  if (!v->constructed) {
    *out = v->value;
    *out_len = v->value_len;
    return GCERT_OK;
  }
  result = gcert_ber_string(&p->ber, v, NULL, 0, &n);
  if (result != GCERT_OK) {
    return result;
  }
  joined = (unsigned char *)arena(p, n, 1);
  if (joined == NULL) {
    return GCERT_ERR_OOM;
  }
  result = gcert_ber_string(&p->ber, v, joined, n, out_len);
  *out = joined;
  return result;
}

static GCERT_Result algorithm_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsAlgorithm * out) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  GCERT_Result result;

  if (!is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(v, &c);
  result = next(p, &c, &item);
  if (result == GCERT_OK) {
    result = oid_read(&item, &out->oid, &out->oid_len);
  }
  if (result == GCERT_OK && c.left != 0) {
    result = gcert_ber_next(&p->ber, &c, &item);
    if (result == GCERT_OK) {
      result = end(&c);
      if (result == GCERT_OK) {
        result = der_of(p, &item, 0, &out->parameters, &out->parameters_len);
      }
    }
  }
  return result;
}

/* SET OF Attribute, or SignedAttributes and UnsignedAttributes, which are one
 * behind an implicit tag. */
static GCERT_Result attributes_read(Parse * p, const GCERT_Ber * set,
    const GCERT_CmsAttribute ** out, size_t * out_count) {
  GCERT_CmsAttribute * list;
  GCERT_BerCursor c;
  size_t count = 0;
  size_t i;
  GCERT_Result result = count_members(p, set, &count);

  if (result != GCERT_OK) {
    return result;
  }
  if (count == 0) {
    return GCERT_ERR_CORRUPT; /* SIZE (1..MAX) */
  }
  list = (GCERT_CmsAttribute *)arena(p, count, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < count; i++) {
    GCERT_Ber attribute;
    GCERT_Ber item;
    GCERT_BerCursor inner;
    GCERT_CmsValue * values;
    size_t n = 0;
    size_t k;

    result = expect(p, &c, SEQUENCE, &attribute);
    if (result != GCERT_OK) {
      return result;
    }
    gcert_ber_enter(&attribute, &inner);
    result = next(p, &inner, &item);
    if (result == GCERT_OK) {
      result = oid_read(&item, &list[i].type, &list[i].type_len);
    }
    if (result == GCERT_OK) {
      result = expect(p, &inner, SET, &item);
    }
    if (result == GCERT_OK) {
      result = end(&inner);
    }
    if (result == GCERT_OK) {
      result = count_members(p, &item, &n);
    }
    if (result != GCERT_OK) {
      return result;
    }
    if (n == 0) {
      continue;
    }
    values = (GCERT_CmsValue *)arena(p, n, sizeof *values);
    if (values == NULL) {
      return GCERT_ERR_OOM;
    }
    gcert_ber_enter(&item, &inner);
    for (k = 0; k < n; k++) {
      GCERT_Ber value;
      result = next(p, &inner, &value);
      if (result != GCERT_OK) {
        return result;
      }
      values[k].encoding = value.start;
      values[k].encoding_len = value.total_len;
    }
    list[i].values = values;
    list[i].value_count = n;
  }
  *out = list;
  *out_count = count;
  return GCERT_OK;
}

/* What the signed attributes of one of these types hold, from their DER.
 * `seen` counts the instances, and `bad` is set when one of them does not have
 * exactly one value. `value` is meaningful only for a single, good one. */
typedef struct {
  unsigned seen;
  int bad;
  GCERT_Ber value;
} Known;

static GCERT_Result known_read(Parse * p, GCERT_BerCursor * inner, Known * k) {
  GCERT_Ber set;
  GCERT_BerCursor values;
  GCERT_Result result = expect(p, inner, SET, &set);

  if (result != GCERT_OK) {
    return result;
  }
  k->seen++;
  gcert_ber_enter(&set, &values);
  if (values.left == 0) {
    k->bad = 1;
    return GCERT_OK;
  }
  result = gcert_ber_next(&p->ber, &values, &k->value);
  if (result == GCERT_OK && values.left != 0) {
    k->bad = 1;
  }
  return result;
}

/* The attribute types that RFC 5652 11, RFC 5035 and RFC 6211 allow a signer
 * once, and only signed. The first three are those this reads the value of;
 * the rest have a SEQUENCE for theirs. */
typedef struct {
  const unsigned char * oid;
  size_t oid_len;
} AttributeType;

enum { TYPE_CONTENT, TYPE_DIGEST, TYPE_TIME, TYPE_SEQUENCES };

static const AttributeType kSingle[] = {
    {kContentType, sizeof kContentType},
    {kMessageDigest, sizeof kMessageDigest},
    {kSigningTime, sizeof kSigningTime},
    {kSigningCertificate, sizeof kSigningCertificate},
    {kSigningCertificateV2, sizeof kSigningCertificateV2},
    {kAlgorithmProtection, sizeof kAlgorithmProtection},
};

#define SINGLE_COUNT (sizeof kSingle / sizeof kSingle[0])

/* The index of this type in kSingle, or SINGLE_COUNT. */
static size_t single_type(const unsigned char * oid, size_t oid_len) {
  size_t i;

  for (i = 0; i < SINGLE_COUNT; i++) {
    if (oid_is(oid, oid_len, kSingle[i].oid, kSingle[i].oid_len)) {
      break;
    }
  }
  return i;
}

/* What the signed attributes are required to be, and the values of
 * content-type, message-digest and signing-time. A repeated attribute gives no
 * value: there is none to prefer. */
static GCERT_Result known_attributes(Parse * p, GCERT_CmsSigner * s) {
  Known known[SINGLE_COUNT];
  Known archival;
  GCERT_Ber set;
  GCERT_BerCursor c;
  GCERT_Result result;
  size_t i;

  memset(known, 0, sizeof known);
  memset(&archival, 0, sizeof archival);
  result = gcert_ber_read(&p->ber, s->signed_input, s->signed_input_len, 1, &set);
  if (result != GCERT_OK) {
    return result;
  }
  gcert_ber_enter(&set, &c);
  while (c.left != 0) {
    GCERT_Ber attribute;
    GCERT_Ber name;
    GCERT_BerCursor inner;
    const unsigned char * oid = NULL;
    size_t oid_len = 0;

    result = expect(p, &c, SEQUENCE, &attribute);
    if (result != GCERT_OK) {
      return result;
    }
    gcert_ber_enter(&attribute, &inner);
    result = next(p, &inner, &name);
    if (result == GCERT_OK) {
      result = oid_read(&name, &oid, &oid_len);
    }
    if (result != GCERT_OK) {
      return result;
    }
    if (oid_is(oid, oid_len, kCountersignature, sizeof kCountersignature)) {
      s->faults |= GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE;
    }
    i = single_type(oid, oid_len);
    if (gcert_cms_oid_is(oid, oid_len, gcert_cms_oid_revocation_archival)) {
      result = known_read(p, &inner, &archival);
      if (result != GCERT_OK) {
        return result;
      }
    } else if (i < SINGLE_COUNT) {
      result = known_read(p, &inner, &known[i]);
      if (result != GCERT_OK) {
        return result;
      }
    }
  }
  for (i = 0; i < SINGLE_COUNT; i++) {
    const Known * k = &known[i];
    if (k->seen > 1) {
      s->faults |= GCERT_CMS_FAULT_REPEATED_ATTRIBUTE;
    }
    if (k->bad || (i >= TYPE_SEQUENCES && k->seen == 1 &&
            !is(&k->value, GCERT_DER_UNIVERSAL, 1, SEQUENCE))) {
      s->faults |= GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE;
    }
  }
  /* Not a fault of the signer's: nothing about the signature turns on it. */
  if (archival.seen == 1 && !archival.bad) {
    s->revocation_archival = archival.value.start;
    s->revocation_archival_len = archival.value.total_len;
  } else {
    s->revocation_archival_bad = archival.seen != 0;
  }
  if (known[TYPE_CONTENT].seen == 0) {
    s->faults |= GCERT_CMS_FAULT_NO_CONTENT_TYPE;
  } else if (known[TYPE_CONTENT].seen == 1 && !known[TYPE_CONTENT].bad &&
      oid_read(&known[TYPE_CONTENT].value, &s->content_type,
          &s->content_type_len) != GCERT_OK) {
    s->faults |= GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE;
  }
  if (known[TYPE_DIGEST].seen == 0) {
    s->faults |= GCERT_CMS_FAULT_NO_MESSAGE_DIGEST;
  } else if (known[TYPE_DIGEST].seen == 1 && !known[TYPE_DIGEST].bad) {
    const GCERT_Ber * v = &known[TYPE_DIGEST].value;
    if (!is(v, GCERT_DER_UNIVERSAL, 0, OCTET_STRING)) {
      s->faults |= GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE;
    } else {
      s->message_digest = v->value;
      s->message_digest_len = v->value_len;
    }
  }
  if (known[TYPE_TIME].seen == 1 && !known[TYPE_TIME].bad) {
    const GCERT_Ber * v = &known[TYPE_TIME].value;
    GCERT_Der view;
    memset(&view, 0, sizeof view);
    view.tag_class = v->tag_class;
    view.constructed = v->constructed;
    view.number = v->number;
    view.value = v->value;
    view.value_len = v->value_len;
    if (gcert_der_time(&view, &s->signing_time) != GCERT_OK) {
      s->faults |= GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE;
    } else {
      s->has_signing_time = 1;
    }
  }
  return GCERT_OK;
}

/* signedAttrs, [0] IMPLICIT: its attributes, and the two encodings of them
 * that a signature can have been made over. */
static GCERT_Result signed_attributes_read(Parse * p, const GCERT_Ber * field,
    GCERT_CmsSigner * s) {
  unsigned char * received;
  size_t head = 2;
  size_t left;
  size_t i;
  GCERT_Result result = attributes_read(p, field, &s->signed_attributes,
      &s->signed_attribute_count);

  if (result != GCERT_OK) {
    return result;
  }
  result = der_of(p, field, GCERT_BER_AS_SET, &s->signed_input,
      &s->signed_input_len);
  if (result != GCERT_OK) {
    return result;
  }
  if (field->value_len >= 128u) {
    for (left = field->value_len; left != 0; left >>= 8) {
      head++;
    }
  }
  received = (unsigned char *)arena(p, head + field->value_len, 1);
  if (received == NULL) {
    return GCERT_ERR_OOM;
  }
  received[0] = 0x31;
  if (head == 2) {
    received[1] = (unsigned char)field->value_len;
  } else {
    received[1] = (unsigned char)(0x80u | (head - 2u));
    for (i = 0, left = field->value_len; i < head - 2u; i++, left >>= 8) {
      received[head - 1u - i] = (unsigned char)left;
    }
  }
  memcpy(received + head, field->value, field->value_len);
  s->signed_received = received;
  s->signed_received_len = head + field->value_len;
  /* DER as it arrived: the same octets but for the tag, [0] for SET OF. */
  s->signed_attributes_der = !field->indefinite &&
      field->total_len == s->signed_input_len &&
      gcert_der_eq(field->start + 1, s->signed_input_len - 1u,
          s->signed_input + 1, s->signed_input_len - 1u);
  return known_attributes(p, s);
}

/* The sid and everything after it: RFC 5652 5.3's layout, which versions 1
 * and 3 share. */
static GCERT_Result signer_body(Parse * p, GCERT_BerCursor * c,
    GCERT_CmsSigner * s) {
  GCERT_Ber v;
  GCERT_Ber item;
  GCERT_BerCursor inner;
  GCERT_Result result = next(p, c, &v);

  if (result != GCERT_OK) {
    return result;
  }
  if (is(&v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    size_t n;
    s->id_kind = GCERT_CMS_SIGNER_ISSUER_AND_SERIAL;
    gcert_ber_enter(&v, &inner);
    result = expect(p, &inner, SEQUENCE, &item);
    if (result == GCERT_OK) {
      result = der_of(p, &item, 0, &s->issuer, &s->issuer_len);
    }
    if (result == GCERT_OK) {
      result = expect(p, &inner, INTEGER, &item);
    }
    if (result == GCERT_OK) {
      result = end(&inner);
    }
    if (result != GCERT_OK) {
      return result;
    }
    n = item.value_len;
    if (n == 0 || (n > 1 &&
        ((item.value[0] == 0x00 && (item.value[1] & 0x80u) == 0) ||
            (item.value[0] == 0xff && (item.value[1] & 0x80u) != 0)))) {
      return GCERT_ERR_CORRUPT;
    }
    s->serial = item.value;
    s->serial_len = n;
    s->serial_negative = (item.value[0] & 0x80u) != 0;
    if (s->serial_negative) {
      /* A leading zero, which no magnitude longer than one octet has, so that
       * -128 and 128 are not the same octets. */
      unsigned char * marked = (unsigned char *)arena(p, n + 1u, 1);
      if (marked == NULL) {
        return GCERT_ERR_OOM;
      }
      memcpy(marked + 1, item.value, n);
      s->serial = marked;
      s->serial_len = n + 1u;
    } else if (n > 1 && item.value[0] == 0x00) {
      s->serial++;
      s->serial_len--;
    }
  } else if (is_context(&v, 0)) {
    s->id_kind = GCERT_CMS_SIGNER_SUBJECT_KEY_ID;
    result = octets(p, &v, &s->key_id, &s->key_id_len);
    if (result != GCERT_OK) {
      return result;
    }
    /* A certificate without the extension has an identifier of no octets
     * too, and must not be taken for the signer's. */
    if (s->key_id_len == 0) {
      return GCERT_ERR_CORRUPT;
    }
  } else {
    return GCERT_ERR_CORRUPT;
  }
  /* 5.3: the version says which way the signer is named. */
  if (s->version !=
      (s->id_kind == GCERT_CMS_SIGNER_ISSUER_AND_SERIAL ? 1u : 3u)) {
    s->faults |= GCERT_CMS_FAULT_VERSION_MISMATCH;
  }
  result = next(p, c, &v);
  if (result == GCERT_OK) {
    result = algorithm_read(p, &v, &s->digest_algorithm);
  }
  if (result == GCERT_OK) {
    result = next(p, c, &v);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (is_context(&v, 0)) {
    result = signed_attributes_read(p, &v, s);
    if (result == GCERT_OK) {
      result = next(p, c, &v);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  result = algorithm_read(p, &v, &s->signature_algorithm);
  if (result == GCERT_OK) {
    result = expect(p, c, OCTET_STRING, &v);
  }
  if (result == GCERT_OK) {
    result = octets(p, &v, &s->signature, &s->signature_len);
  }
  if (result != GCERT_OK || c->left == 0) {
    return result;
  }
  result = gcert_ber_next(&p->ber, c, &v);
  if (result != GCERT_OK) {
    return result;
  }
  if (!is_context(&v, 1)) {
    return GCERT_ERR_CORRUPT;
  }
  result = attributes_read(p, &v, &s->unsigned_attributes,
      &s->unsigned_attribute_count);
  if (result == GCERT_OK) {
    result = end(c);
  }
  return result;
}

static GCERT_Result signer_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsSigner * s) {
  GCERT_BerCursor c;
  GCERT_Result result;
  size_t i;

  s->encoding = v->start;
  s->encoding_len = v->total_len;
  gcert_ber_enter(v, &c);
  result = version_read(p, &c, &s->version);
  if (result != GCERT_OK) {
    return result;
  }
  s->understood = 1;
  result = signer_body(p, &c, s);
  /* RFC 5652 5.1: a version that is not implemented is to be handled
   * gracefully. It is taken apart if it has this layout, and otherwise it is
   * listed and left. */
  if (result == GCERT_ERR_CORRUPT && s->version != 1 && s->version != 3) {
    uint32_t version = s->version;
    memset(s, 0, sizeof *s);
    s->encoding = v->start;
    s->encoding_len = v->total_len;
    s->version = version;
    return GCERT_OK;
  }
  if (result != GCERT_OK) {
    return result;
  }
  for (i = 0; i < s->unsigned_attribute_count; i++) {
    const GCERT_CmsAttribute * a = &s->unsigned_attributes[i];
    if (single_type(a->type, a->type_len) < SINGLE_COUNT) {
      s->faults |= GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE;
    }
  }
  return GCERT_OK;
}

static GCERT_Result encapsulated_read(Parse * p, const GCERT_Ber * v) {
  GCERT_CmsSignedData * data = &p->cms->data;
  GCERT_BerCursor c;
  GCERT_BerCursor inner;
  GCERT_Ber item;
  GCERT_Result result;

  gcert_ber_enter(v, &c);
  result = next(p, &c, &item);
  if (result == GCERT_OK) {
    result = oid_read(&item, &data->content_type, &data->content_type_len);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (c.left == 0) {
    data->detached = 1;
    return GCERT_OK;
  }
  result = gcert_ber_next(&p->ber, &c, &item);
  if (result == GCERT_OK) {
    result = end(&c);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (!item.constructed || !is_context(&item, 0)) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(&item, &inner);
  result = next(p, &inner, &item);
  if (result == GCERT_OK) {
    result = end(&inner);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (is_universal(&item, OCTET_STRING)) {
    return octets(p, &item, &data->content, &data->content_len);
  }
  /* PKCS #7's ANY. With an indefinite length the digested octets would
   * depend on how the value happened to be encoded. */
  if (item.indefinite) {
    return GCERT_ERR_UNSUPPORTED;
  }
  data->content_not_octets = 1;
  data->content = item.value;
  data->content_len = item.value_len;
  return GCERT_OK;
}

static GCERT_Result digest_algorithms_read(Parse * p, const GCERT_Ber * set) {
  GCERT_CmsAlgorithm * list;
  GCERT_BerCursor c;
  size_t count = 0;
  size_t i;
  GCERT_Result result = count_members(p, set, &count);

  if (result != GCERT_OK || count == 0) {
    return result;
  }
  list = (GCERT_CmsAlgorithm *)arena(p, count, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < count; i++) {
    GCERT_Ber v;
    result = next(p, &c, &v);
    if (result == GCERT_OK) {
      result = algorithm_read(p, &v, &list[i]);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  p->cms->data.digest_algorithms = list;
  p->cms->data.digest_algorithm_count = count;
  return GCERT_OK;
}

static GCERT_Result certificates_read(Parse * p, const GCERT_Ber * set) {
  GCERT_CmsCertificate * list;
  GCERT_BerCursor c;
  size_t count = 0;
  size_t i;
  GCERT_Result result = count_members(p, set, &count);

  if (result != GCERT_OK || count == 0) {
    return result;
  }
  list = (GCERT_CmsCertificate *)arena(p, count, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < count; i++) {
    GCERT_Ber v;
    result = next(p, &c, &v);
    if (result != GCERT_OK) {
      return result;
    }
    if (!v.constructed) {
      return GCERT_ERR_CORRUPT;
    }
    if (is_universal(&v, SEQUENCE)) {
      list[i].kind = GCERT_CMS_CERTIFICATE;
    } else if (v.tag_class == GCERT_DER_CONTEXT && v.number <= 3) {
      /* [0] to [3], in the order of the enumeration. */
      list[i].kind = (GCERT_CmsCertificateKind)(
          GCERT_CMS_EXTENDED_CERTIFICATE + v.number);
    } else {
      return GCERT_ERR_CORRUPT;
    }
    list[i].encoding = v.start;
    list[i].encoding_len = v.total_len;
  }
  p->cms->data.certificates = list;
  p->cms->data.certificate_count = count;
  return GCERT_OK;
}

static GCERT_Result revocations_read(Parse * p, const GCERT_Ber * set) {
  GCERT_CmsRevocation * list;
  GCERT_BerCursor c;
  size_t count = 0;
  size_t i;
  GCERT_Result result = count_members(p, set, &count);

  if (result != GCERT_OK || count == 0) {
    return result;
  }
  list = (GCERT_CmsRevocation *)arena(p, count, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < count; i++) {
    GCERT_Ber v;
    GCERT_Ber item;
    GCERT_BerCursor inner;

    result = next(p, &c, &v);
    if (result != GCERT_OK) {
      return result;
    }
    if (is(&v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      list[i].kind = GCERT_CMS_CRL;
      list[i].value = v.start;
      list[i].value_len = v.total_len;
      continue;
    }
    if (!v.constructed || !is_context(&v, 1)) {
      return GCERT_ERR_CORRUPT;
    }
    gcert_ber_enter(&v, &inner);
    result = next(p, &inner, &item);
    if (result == GCERT_OK) {
      result = oid_read(&item, &list[i].format, &list[i].format_len);
    }
    if (result == GCERT_OK) {
      result = next(p, &inner, &item);
    }
    if (result == GCERT_OK) {
      result = end(&inner);
    }
    if (result != GCERT_OK) {
      return result;
    }
    list[i].kind = oid_is(list[i].format, list[i].format_len, kOcspResponse,
                       sizeof kOcspResponse)
        ? GCERT_CMS_OCSP_RESPONSE : GCERT_CMS_OTHER_REVOCATION;
    list[i].value = item.start;
    list[i].value_len = item.total_len;
  }
  p->cms->data.revocations = list;
  p->cms->data.revocation_count = count;
  return GCERT_OK;
}

static GCERT_Result signers_read(Parse * p, const GCERT_Ber * set) {
  GCERT_CmsSigner * list;
  GCERT_BerCursor c;
  size_t count = 0;
  size_t i;
  GCERT_Result result = count_members(p, set, &count);

  if (result != GCERT_OK || count == 0) {
    return result;
  }
  list = (GCERT_CmsSigner *)arena(p, count, sizeof *list);
  if (list == NULL) {
    return GCERT_ERR_OOM;
  }
  gcert_ber_enter(set, &c);
  for (i = 0; i < count; i++) {
    GCERT_Ber v;
    result = expect(p, &c, SEQUENCE, &v);
    if (result == GCERT_OK) {
      result = signer_read(p, &v, &list[i]);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  p->cms->data.signers = list;
  p->cms->data.signer_count = count;
  return GCERT_OK;
}

/* RFC 5652 5.1's rule for the SignedData version. */
static uint32_t version_expected(const GCERT_CmsSignedData * data) {
  int other = 0;
  int v2 = 0;
  int v1 = 0;
  int signer3 = 0;
  size_t i;

  for (i = 0; i < data->certificate_count; i++) {
    other |= data->certificates[i].kind == GCERT_CMS_OTHER_CERTIFICATE;
    v2 |= data->certificates[i].kind == GCERT_CMS_ATTRIBUTE_CERT_V2;
    v1 |= data->certificates[i].kind == GCERT_CMS_ATTRIBUTE_CERT_V1;
  }
  for (i = 0; i < data->revocation_count; i++) {
    other |= data->revocations[i].kind != GCERT_CMS_CRL;
  }
  for (i = 0; i < data->signer_count; i++) {
    signer3 |= data->signers[i].version == 3;
  }
  if (other) {
    return 5;
  }
  if (v2) {
    return 4;
  }
  if (v1 || signer3 ||
      !oid_is(data->content_type, data->content_type_len, kData,
          sizeof kData)) {
    return 3;
  }
  return 1;
}

static GCERT_Result signed_data_read(Parse * p, const GCERT_Ber * signed_data) {
  GCERT_CmsSignedData * data = &p->cms->data;
  GCERT_BerCursor c;
  GCERT_Ber v;
  GCERT_Result result;
  size_t i;

  gcert_ber_enter(signed_data, &c);
  result = version_read(p, &c, &data->version);
  if (result != GCERT_OK) {
    return result;
  }
  if (data->version != 1 && (data->version < 3 || data->version > 5)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = expect(p, &c, SET, &v);
  if (result == GCERT_OK) {
    result = digest_algorithms_read(p, &v);
  }
  if (result == GCERT_OK) {
    result = expect(p, &c, SEQUENCE, &v);
  }
  if (result == GCERT_OK) {
    result = encapsulated_read(p, &v);
  }
  if (result == GCERT_OK) {
    result = next(p, &c, &v);
  }
  if (result == GCERT_OK && is_context(&v, 0)) {
    result = certificates_read(p, &v);
    if (result == GCERT_OK) {
      result = next(p, &c, &v);
    }
  }
  if (result == GCERT_OK && is_context(&v, 1)) {
    result = revocations_read(p, &v);
    if (result == GCERT_OK) {
      result = next(p, &c, &v);
    }
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (!is(&v, GCERT_DER_UNIVERSAL, 1, SET)) {
    return GCERT_ERR_CORRUPT;
  }
  result = signers_read(p, &v);
  if (result == GCERT_OK) {
    result = end(&c);
  }
  if (result != GCERT_OK) {
    return result;
  }
  data->version_expected = version_expected(data);
  for (i = 0; i < data->signer_count; i++) {
    data->signers_not_understood += !data->signers[i].understood;
  }
  /* 5.3: signed attributes MUST be present when the content is not id-data. */
  if (!oid_is(data->content_type, data->content_type_len, kData,
          sizeof kData)) {
    for (i = 0; i < data->signer_count; i++) {
      GCERT_CmsSigner * s = (GCERT_CmsSigner *)&data->signers[i];
      if (s->understood && s->signed_attribute_count == 0) {
        s->faults |= GCERT_CMS_FAULT_NO_SIGNED_ATTRIBUTES;
      }
    }
  }
  /* 5.6: the content-type attribute must be the eContentType. */
  for (i = 0; i < data->signer_count; i++) {
    GCERT_CmsSigner * s = (GCERT_CmsSigner *)&data->signers[i];
    if (s->content_type != NULL && !oid_is(s->content_type,
            s->content_type_len, data->content_type, data->content_type_len)) {
      s->faults |= GCERT_CMS_FAULT_CONTENT_TYPE_MISMATCH;
    }
  }
  return GCERT_OK;
}

/* ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content } */
static GCERT_Result content_info_read(Parse * p, const GCERT_Ber * root) {
  GCERT_BerCursor c;
  GCERT_BerCursor inner;
  GCERT_Ber v;
  const unsigned char * type = NULL;
  size_t type_len = 0;
  GCERT_Result result;

  gcert_ber_enter(root, &c);
  result = next(p, &c, &v);
  if (result == GCERT_OK) {
    result = oid_read(&v, &type, &type_len);
  }
  if (result == GCERT_OK) {
    result = next(p, &c, &v);
  }
  if (result == GCERT_OK) {
    result = end(&c);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (!v.constructed || !is_context(&v, 0)) {
    return GCERT_ERR_CORRUPT;
  }
  if (!oid_is(type, type_len, kSignedData, sizeof kSignedData)) {
    return GCERT_ERR_FORMAT;
  }
  gcert_ber_enter(&v, &inner);
  result = expect(p, &inner, SEQUENCE, &v);
  if (result == GCERT_OK) {
    result = end(&inner);
  }
  if (result == GCERT_OK) {
    result = signed_data_read(p, &v);
  }
  return result;
}

GCERT_Result gcert_cms_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_Cms ** out) {
  GCERT_Limits effective;
  Parse p;
  GCERT_Ber root;
  GCERT_Cms * cms;
  unsigned char * copy;
  const unsigned char * bytes = (const unsigned char *)data;
  uint32_t max_bytes;
  uint32_t elements;
  size_t i;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if ((data == NULL && len != 0) || (flags & ~GCERT_CMS_ZERO_PADDED) != 0) {
    return GCERT_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  gcert_limits_default(&effective);
  if (limits != NULL) {
    effective = *limits;
  }
  max_bytes = effective.max_cms_bytes != 0 ? effective.max_cms_bytes
      : GCERT_CMS_BYTES_DEFAULT;
  elements = effective.max_cms_elements != 0 ? effective.max_cms_elements
      : GCERT_CMS_ELEMENTS_DEFAULT;
  memset(&p, 0, sizeof p);
  p.ber.elements = elements;
  p.ber.max_depth = effective.max_cms_depth != 0 ? effective.max_cms_depth
      : GCERT_CMS_DEPTH_DEFAULT;
  if (p.ber.max_depth > GCERT_CMS_DEPTH_MAX) {
    p.ber.max_depth = GCERT_CMS_DEPTH_MAX;
  }
  p.entries = effective.max_cms_entries != 0 ? effective.max_cms_entries
      : GCERT_CMS_ENTRIES_DEFAULT;
  if (len > max_bytes) {
    return GCERT_ERR_LIMIT;
  }
  /* Where the message ends, before anything is allocated for it. */
  result = gcert_ber_read(&p.ber, bytes, len, 1, &root);
  if (result != GCERT_OK) {
    return result;
  }
  if (!is(&root, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = root.total_len; i < len; i++) {
    if ((flags & GCERT_CMS_ZERO_PADDED) == 0 || bytes[i] != 0) {
      return GCERT_ERR_CORRUPT;
    }
  }
  /* The whole message is BER, also what is handed over without being taken
   * apart: zero octets standing where a value should be are refused, which a
   * message cut short and filled out with them mostly has. */
  result = gcert_ber_check(&p.ber, &root);
  if (result != GCERT_OK) {
    return result;
  }
  cms = (GCERT_Cms *)gcert_wiped_calloc(allocator, 1, sizeof *cms);
  if (cms == NULL) {
    return GCERT_ERR_OOM;
  }
  cms->alloc = *allocator;
  cms->data.encoded_len = root.total_len;
  p.cms = cms;
  copy = (unsigned char *)arena(&p, root.total_len, 1);
  if (copy == NULL) {
    gcert_cms_free(cms);
    return GCERT_ERR_OOM;
  }
  memcpy(copy, bytes, root.total_len);
  root.value = copy + (root.value - root.start);
  root.start = copy;
  result = content_info_read(&p, &root);
  if (result != GCERT_OK) {
    gcert_cms_free(cms);
    return result;
  }
  *out = cms;
  return GCERT_OK;
}

const GCERT_CmsSignedData * gcert_cms_signed_data(const GCERT_Cms * cms) {
  return cms != NULL ? &cms->data : NULL;
}

void gcert_cms_free(GCERT_Cms * cms) {
  GCERT_Allocator alloc;
  Block * block;

  if (cms == NULL) {
    return;
  }
  alloc = cms->alloc;
  block = cms->blocks;
  while (block != NULL) {
    Block * following = block->next;
    gcert_wiped_free(&alloc, block);
    block = following;
  }
  gcert_wiped_free(&alloc, cms);
}
