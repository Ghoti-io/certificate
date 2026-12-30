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
 * RFC 3161: the request, the response and the token. The token is a CMS
 * SignedData, read and verified by the CMS code; what is here is TSTInfo and
 * the rules RFC 3161 adds to a signature.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/tsp.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>

#include "../ber/ber_int.h"
#include "../cms/cms_int.h"
#include "../core/digest_int.h"
#include "../der/der_int.h"
#include "../names/dn_int.h"

#include <string.h>

#define SEQUENCE 16u
#define SET 17u
#define INTEGER 2u
#define BOOLEAN 1u
#define OCTET_STRING 4u
#define OID 6u
#define BIT_STRING 3u
#define UTF8_STRING 12u
#define GENERALIZED_TIME 24u

/* id-ct-TSTInfo, 1.2.840.113549.1.9.16.1.4. */
static const unsigned char kTstInfo[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04
};

struct GCERT_TspToken {
  GCERT_Allocator alloc;
  GCERT_Cms * cms;
  GCERT_TspInfo info; /* into the CMS message's content */
};

static int universal(const GCERT_Der * v, unsigned number) {
  return gcert_der_is(v, GCERT_DER_UNIVERSAL, number == SEQUENCE || number == SET,
      number);
}

static GCERT_Result next(const unsigned char ** p, size_t * left, GCERT_Der * v) {
  return *left != 0 && gcert_der_next(p, left, v) == GCERT_OK
      ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* The magnitude of a non-negative INTEGER, without leading zeros (zero is one
 * zero octet). */
static GCERT_Result magnitude(const GCERT_Der * v, const unsigned char ** be,
    size_t * len) {
  if (v->value_len == 0 || (v->value[0] & 0x80u) != 0 ||
      (v->value_len > 1 && v->value[0] == 0 && (v->value[1] & 0x80u) == 0)) {
    return GCERT_ERR_CORRUPT;
  }
  *be = v->value;
  *len = v->value_len;
  if (*len > 1 && **be == 0) {
    (*be)++;
    (*len)--;
  }
  return GCERT_OK;
}

/* A small non-negative INTEGER, no more than @p most. */
static GCERT_Result small(const GCERT_Der * v, uint32_t most, uint32_t * out) {
  const unsigned char * be = NULL;
  size_t len = 0;
  uint64_t n = 0;
  size_t i;

  if (magnitude(v, &be, &len) != GCERT_OK || len > 4) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = 0; i < len; i++) {
    n = n << 8 | be[i];
  }
  if (n > most) {
    return GCERT_ERR_CORRUPT;
  }
  *out = (uint32_t)n;
  return GCERT_OK;
}

static GCERT_Result boolean(const GCERT_Der * v, int * out) {
  if (v->value_len != 1 || (v->value[0] != 0 && v->value[0] != 0xff)) {
    return GCERT_ERR_CORRUPT;
  }
  *out = v->value[0] != 0;
  return GCERT_OK;
}

/* MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage } */
static GCERT_Result imprint_read(const GCERT_Der * v, uint32_t * hash,
    const unsigned char ** oid, size_t * oid_len,
    const unsigned char ** digest, size_t * digest_len) {
  const unsigned char * p = v->value;
  size_t left = v->value_len;
  const unsigned char * a;
  size_t n;
  GCERT_Der algorithm;
  GCERT_Der name;
  GCERT_Der value;
  GCERT_CmsAlgorithm id;

  if (!universal(v, SEQUENCE) || next(&p, &left, &algorithm) != GCERT_OK ||
      !universal(&algorithm, SEQUENCE) || next(&p, &left, &value) != GCERT_OK ||
      !universal(&value, OCTET_STRING) || left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  a = algorithm.value;
  n = algorithm.value_len;
  if (next(&a, &n, &name) != GCERT_OK || !universal(&name, OID) ||
      gcert_der_oid_ok(&name) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  id.oid = name.value;
  id.oid_len = name.value_len;
  id.parameters = n != 0 ? a : NULL;
  id.parameters_len = n;
  *hash = gcert_cms_hash_of(&id);
  *oid = name.value;
  *oid_len = name.value_len;
  *digest = value.value;
  *digest_len = value.value_len;
  if (*digest_len == 0 ||
      (*hash != 0 && *digest_len != gcert_cms_hash_len(*hash))) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* ---- the request -------------------------------------------------------- */

typedef struct Out {
  unsigned char b[GCERT_TSP_REQUEST_MAX];
  size_t n;
} Out;

/* Every member is shorter than 128 octets and the whole less than 65536, by
 * the bounds gcert_tsp_request_build checks. */
static void put(Out * o, unsigned char tag, const void * p, size_t n) {
  o->b[o->n++] = tag;
  if (n >= 128u) {
    o->b[o->n++] = 0x81;
  }
  o->b[o->n++] = (unsigned char)n;
  memmove(o->b + o->n, p, n);
  o->n += n;
}

static int oid_content_ok(const void * p, size_t len) {
  GCERT_Der v;

  memset(&v, 0, sizeof v);
  v.number = OID;
  v.value = (const unsigned char *)p;
  v.value_len = len;
  return p != NULL && len != 0 && len <= GCERT_TSP_POLICY_MAX &&
      gcert_der_oid_ok(&v) == GCERT_OK;
}

GCERT_Result gcert_tsp_request_build(const GCERT_TspNewRequest * in, void * out,
    size_t cap, size_t * out_len) {
  static const unsigned char version = 1;
  static const unsigned char yes = 0xff;
  Out whole;
  Out imprint;
  Out algorithm;
  Out message;
  GCERT_CmsOid oid;

  if (in == NULL || out_len == NULL || (out == NULL && cap != 0) ||
      in->digest == NULL || in->hash == GSEC_RSA_MD5 ||
      in->hash == GSEC_RSA_SHA1 || gcert_cms_hash_len(in->hash) == 0 ||
      gcert_digest_is_shake(in->hash) ||
      in->digest_len != gcert_cms_hash_len(in->hash) ||
      (in->policy == NULL ? in->policy_len != 0
                          : !oid_content_ok(in->policy, in->policy_len)) ||
      (in->nonce == NULL ? in->nonce_len != 0
                         : in->nonce_len == 0 ||
                             in->nonce_len > GCERT_TSP_NONCE_MAX)) {
    return GCERT_ERR_INVALID;
  }
  oid = gcert_cms_hash_oid(in->hash);
  whole.n = imprint.n = algorithm.n = message.n = 0;
  /* The parameters are left out (RFC 5754 2). */
  put(&algorithm, 0x06, oid.p, oid.len);
  put(&imprint, 0x30, algorithm.b, algorithm.n);
  put(&imprint, 0x04, in->digest, in->digest_len);
  put(&message, 0x02, &version, 1);
  put(&message, 0x30, imprint.b, imprint.n);
  if (in->policy != NULL) {
    put(&message, 0x06, in->policy, in->policy_len);
  }
  if (in->nonce != NULL) {
    const unsigned char * nonce = (const unsigned char *)in->nonce;
    size_t len = in->nonce_len;
    unsigned char integer[GCERT_TSP_NONCE_MAX + 1u];
    size_t n = 0;
    while (len > 1 && *nonce == 0) {
      nonce++;
      len--;
    }
    if ((*nonce & 0x80u) != 0) {
      integer[n++] = 0;
    }
    memcpy(integer + n, nonce, len);
    put(&message, 0x02, integer, n + len);
  }
  if (in->cert_req) {
    put(&message, 0x01, &yes, 1);
  }
  put(&whole, 0x30, message.b, message.n);
  if (whole.n > cap) {
    return GCERT_ERR_LIMIT;
  }
  memcpy(out, whole.b, whole.n);
  *out_len = whole.n;
  return GCERT_OK;
}

GCERT_Result gcert_tsp_request_parse(const void * der, size_t len,
    GCERT_TspRequest * out) {
  const unsigned char * p = (const unsigned char *)der;
  size_t left = len;
  GCERT_TspRequest r;
  GCERT_Der top;
  GCERT_Der v;
  uint32_t version = 0;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (der == NULL && len != 0) {
    return GCERT_ERR_INVALID;
  }
  memset(&r, 0, sizeof r);
  if (next(&p, &left, &top) != GCERT_OK || left != 0 ||
      !universal(&top, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  p = top.value;
  left = top.value_len;
  if (next(&p, &left, &v) != GCERT_OK || !universal(&v, INTEGER) ||
      small(&v, UINT32_MAX, &version) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (version != 1) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (next(&p, &left, &v) != GCERT_OK ||
      imprint_read(&v, &r.hash, &r.hash_oid, &r.hash_oid_len, &r.digest,
          &r.digest_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  /* The optional members, in their order. */
  {
    int stage = 0;
    while (left != 0) {
      if (next(&p, &left, &v) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      if (universal(&v, OID) && stage < 1) {
        if (gcert_der_oid_ok(&v) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        r.policy = v.value;
        r.policy_len = v.value_len;
        stage = 1;
      } else if (universal(&v, INTEGER) && stage < 2) {
        if (magnitude(&v, &r.nonce, &r.nonce_len) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        stage = 2;
      } else if (universal(&v, BOOLEAN) && stage < 3) {
        if (boolean(&v, &r.cert_req) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        stage = 3;
      } else if (gcert_der_is(&v, GCERT_DER_CONTEXT, 1, 0) && stage < 4) {
        stage = 4;
      } else {
        return GCERT_ERR_CORRUPT;
      }
    }
  }
  *out = r;
  return GCERT_OK;
}

/* ---- the response ------------------------------------------------------- */

static int ber_is(const GCERT_Ber * v, unsigned constructed, unsigned number) {
  return v->tag_class == GCERT_DER_UNIVERSAL && v->constructed == constructed &&
      v->number == number;
}

/* PKIStatusInfo ::= SEQUENCE { status, statusString OPTIONAL, failInfo
 * OPTIONAL } */
static GCERT_Result status_read(GCERT_BerContext * ber, const GCERT_Ber * info,
    GCERT_TspResponse * r) {
  GCERT_BerCursor c;
  GCERT_Ber v;
  GCERT_Der number;
  uint32_t status = 0;
  int stage = 0;
  GCERT_Result result;

  gcert_ber_enter(info, &c);
  if (c.left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_ber_next(ber, &c, &v);
  if (result != GCERT_OK) {
    return result;
  }
  memset(&number, 0, sizeof number);
  number.value = v.value;
  number.value_len = v.value_len;
  if (!ber_is(&v, 0, INTEGER)) {
    return GCERT_ERR_CORRUPT;
  }
  if (small(&number, UINT32_MAX, &status) != GCERT_OK ||
      status > GCERT_TSP_REVOCATION_NOTIFICATION) {
    return GCERT_ERR_UNSUPPORTED;
  }
  r->status = (GCERT_TspStatus)status;
  while (c.left != 0) {
    result = gcert_ber_next(ber, &c, &v);
    if (result != GCERT_OK) {
      return result;
    }
    if (ber_is(&v, 1, SEQUENCE) && stage < 1) {
      GCERT_BerCursor strings;
      GCERT_Ber s;
      gcert_ber_enter(&v, &strings);
      if (strings.left == 0) {
        return GCERT_ERR_CORRUPT;
      }
      while (strings.left != 0) {
        result = gcert_ber_next(ber, &strings, &s);
        if (result != GCERT_OK) {
          return result;
        }
        if (s.tag_class != GCERT_DER_UNIVERSAL || s.number != UTF8_STRING) {
          return GCERT_ERR_CORRUPT;
        }
        if (r->status_text == NULL && !s.constructed) {
          r->status_text = s.value;
          r->status_text_len = s.value_len;
        }
      }
      stage = 1;
    } else if (ber_is(&v, 0, BIT_STRING) && stage < 2) {
      size_t i;
      if (v.value_len == 0 || v.value[0] > 7 ||
          (v.value_len == 1 && v.value[0] != 0)) {
        return GCERT_ERR_CORRUPT;
      }
      for (i = 0; i < (v.value_len - 1) * 8 - v.value[0]; i++) {
        static const uint32_t known = GCERT_TSP_FAIL_BAD_ALG |
            GCERT_TSP_FAIL_BAD_REQUEST | GCERT_TSP_FAIL_BAD_DATA_FORMAT |
            GCERT_TSP_FAIL_TIME_NOT_AVAILABLE |
            GCERT_TSP_FAIL_UNACCEPTED_POLICY |
            GCERT_TSP_FAIL_UNACCEPTED_EXTENSION |
            GCERT_TSP_FAIL_ADD_INFO_NOT_AVAILABLE |
            GCERT_TSP_FAIL_SYSTEM_FAILURE;
        if ((v.value[1 + i / 8] & (0x80u >> (i % 8))) == 0) {
          continue;
        }
        if (i >= 32 || (known & (1u << i)) == 0) {
          return GCERT_ERR_UNSUPPORTED;
        }
        r->fail_info |= 1u << i;
      }
      stage = 2;
    } else {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_tsp_response_parse(const void * der, size_t len,
    GCERT_TspResponse * out) {
  GCERT_BerContext ber;
  GCERT_Ber top;
  GCERT_Ber info;
  GCERT_Ber token;
  GCERT_BerCursor c;
  GCERT_TspResponse r;
  GCERT_Result result;
  int granted;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (der == NULL && len != 0) {
    return GCERT_ERR_INVALID;
  }
  if (len > GCERT_CMS_BYTES_DEFAULT) {
    return GCERT_ERR_LIMIT;
  }
  if (len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&r, 0, sizeof r);
  ber.elements = GCERT_CMS_ELEMENTS_DEFAULT;
  ber.max_depth = GCERT_CMS_DEPTH_DEFAULT;
  result = gcert_ber_read(&ber, (const unsigned char *)der, len, 1, &top);
  if (result == GCERT_OK) {
    result = gcert_ber_check(&ber, &top);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (top.total_len != len || !ber_is(&top, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(&top, &c);
  if (c.left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_ber_next(&ber, &c, &info);
  if (result != GCERT_OK) {
    return result;
  }
  if (!ber_is(&info, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  result = status_read(&ber, &info, &r);
  if (result != GCERT_OK) {
    return result;
  }
  granted = r.status == GCERT_TSP_GRANTED ||
      r.status == GCERT_TSP_GRANTED_WITH_MODS;
  if (c.left != 0) {
    result = gcert_ber_next(&ber, &c, &token);
    if (result != GCERT_OK) {
      return result;
    }
    if (!ber_is(&token, 1, SEQUENCE) || c.left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    r.token = token.start;
    r.token_len = token.total_len;
  }
  if (granted != (r.token != NULL)) {
    return GCERT_ERR_CORRUPT;
  }
  *out = r;
  return GCERT_OK;
}

/* ---- TSTInfo ------------------------------------------------------------ */

/* GeneralizedTime, "YYYYMMDDhhmmss[.s...]Z" with no trailing zero in the
 * fraction (RFC 3161 2.4.2). */
static GCERT_Result gen_time_read(const GCERT_Der * v, GCERT_TspInfo * out) {
  unsigned char whole[15];
  GCERT_Der plain = *v;
  size_t n = v->value_len;
  uint32_t scale = 100000000u;
  size_t i;

  if (n < 15 || v->value[n - 1] != 'Z') {
    return GCERT_ERR_CORRUPT;
  }
  memcpy(whole, v->value, 14);
  whole[14] = 'Z';
  if (n > 15) {
    if (v->value[14] != '.' || n == 16 || v->value[n - 2] == '0') {
      return GCERT_ERR_CORRUPT;
    }
    for (i = 15; i < n - 1; i++) {
      if (v->value[i] < '0' || v->value[i] > '9') {
        return GCERT_ERR_CORRUPT;
      }
      out->gen_time_nanos += (uint32_t)(v->value[i] - '0') * scale;
      scale /= 10u;
    }
  }
  plain.value = whole;
  plain.value_len = sizeof whole;
  return gcert_der_time(&plain, &out->gen_time) == GCERT_OK
      ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* Accuracy ::= SEQUENCE { seconds OPTIONAL, millis [0] OPTIONAL, micros [1]
 * OPTIONAL } */
static GCERT_Result accuracy_read(const GCERT_Der * v, GCERT_TspInfo * out) {
  const unsigned char * p = v->value;
  size_t left = v->value_len;
  int stage = 0;

  out->has_accuracy = 1;
  while (left != 0) {
    GCERT_Der m;
    if (next(&p, &left, &m) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (universal(&m, INTEGER) && stage < 1) {
      if (small(&m, UINT32_MAX, &out->accuracy_seconds) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 1;
    } else if (gcert_der_is(&m, GCERT_DER_CONTEXT, 0, 0) && stage < 2) {
      if (small(&m, 999, &out->accuracy_millis) != GCERT_OK ||
          out->accuracy_millis == 0) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 2;
    } else if (gcert_der_is(&m, GCERT_DER_CONTEXT, 0, 1) && stage < 3) {
      if (small(&m, 999, &out->accuracy_micros) != GCERT_OK ||
          out->accuracy_micros == 0) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 3;
    } else {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* Extensions: whether one is critical, and that they are extensions. */
static GCERT_Result extensions_read(const GCERT_Der * v, GCERT_TspInfo * out) {
  const unsigned char * p = v->value;
  size_t left = v->value_len;

  if (left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  out->extensions = p;
  out->extensions_len = left;
  while (left != 0) {
    GCERT_Der one;
    GCERT_Der m;
    const unsigned char * q;
    size_t n;
    if (next(&p, &left, &one) != GCERT_OK || !universal(&one, SEQUENCE)) {
      return GCERT_ERR_CORRUPT;
    }
    q = one.value;
    n = one.value_len;
    if (next(&q, &n, &m) != GCERT_OK || !universal(&m, OID) ||
        gcert_der_oid_ok(&m) != GCERT_OK || next(&q, &n, &m) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (universal(&m, BOOLEAN)) {
      int critical = 0;
      if (boolean(&m, &critical) != GCERT_OK || next(&q, &n, &m) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      out->critical_extension |= critical;
    }
    if (!universal(&m, OCTET_STRING) || n != 0) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

static GCERT_Result tst_info_read(const unsigned char * der, size_t len,
    GCERT_TspInfo * out) {
  const unsigned char * p = der;
  size_t left = len;
  GCERT_Der top;
  GCERT_Der v;
  uint32_t version = 0;
  int stage = 0;

  if (der == NULL || next(&p, &left, &top) != GCERT_OK || left != 0 ||
      !universal(&top, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  p = top.value;
  left = top.value_len;
  if (next(&p, &left, &v) != GCERT_OK || !universal(&v, INTEGER) ||
      small(&v, UINT32_MAX, &version) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (version != 1) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (next(&p, &left, &v) != GCERT_OK || !universal(&v, OID) ||
      gcert_der_oid_ok(&v) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->policy = v.value;
  out->policy_len = v.value_len;
  if (next(&p, &left, &v) != GCERT_OK ||
      imprint_read(&v, &out->hash, &out->hash_oid, &out->hash_oid_len,
          &out->imprint, &out->imprint_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (next(&p, &left, &v) != GCERT_OK || !universal(&v, INTEGER) ||
      magnitude(&v, &out->serial, &out->serial_len) != GCERT_OK ||
      next(&p, &left, &v) != GCERT_OK || !universal(&v, GENERALIZED_TIME) ||
      gen_time_read(&v, out) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  /* The optional members, in their order. */
  while (left != 0) {
    if (next(&p, &left, &v) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (universal(&v, SEQUENCE) && stage < 1) {
      if (accuracy_read(&v, out) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 1;
    } else if (universal(&v, BOOLEAN) && stage < 2) {
      if (boolean(&v, &out->ordering) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 2;
    } else if (universal(&v, INTEGER) && stage < 3) {
      if (magnitude(&v, &out->nonce, &out->nonce_len) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 3;
    } else if (gcert_der_is(&v, GCERT_DER_CONTEXT, 1, 0) && stage < 4) {
      /* GeneralName is a CHOICE, so its tag stays inside this one. */
      GCERT_Der name;
      const unsigned char * q = v.value;
      size_t n = v.value_len;
      if (next(&q, &n, &name) != GCERT_OK || n != 0 ||
          name.tag_class != GCERT_DER_CONTEXT) {
        return GCERT_ERR_CORRUPT;
      }
      out->tsa = v.value;
      out->tsa_len = v.value_len;
      stage = 4;
    } else if (gcert_der_is(&v, GCERT_DER_CONTEXT, 1, 1) && stage < 5) {
      if (extensions_read(&v, out) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      stage = 5;
    } else {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* ---- the token ---------------------------------------------------------- */

GCERT_Result gcert_tsp_token_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_TspToken ** out) {
  const GCERT_CmsSignedData * signed_data;
  GCERT_TspToken * token;
  GCERT_Cms * cms = NULL;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (allocator == NULL) {
    allocator = gcert_allocator_default();
  }
  result = gcert_cms_parse(allocator, data, len, flags, limits, &cms);
  if (result != GCERT_OK) {
    return result;
  }
  signed_data = gcert_cms_signed_data(cms);
  token = (GCERT_TspToken *)allocator->calloc_fn(allocator->ctx, 1,
      sizeof *token);
  if (token == NULL) {
    gcert_cms_free(cms);
    return GCERT_ERR_OOM;
  }
  token->alloc = *allocator;
  token->cms = cms;
  if (!gcert_der_eq(signed_data->content_type, signed_data->content_type_len,
          kTstInfo, sizeof kTstInfo)) {
    result = GCERT_ERR_FORMAT;
  } else if (signed_data->detached || signed_data->content_not_octets) {
    result = GCERT_ERR_CORRUPT;
  } else {
    result = tst_info_read(signed_data->content, signed_data->content_len,
        &token->info);
  }
  if (result != GCERT_OK) {
    gcert_tsp_token_free(token);
    return result;
  }
  *out = token;
  return GCERT_OK;
}

const GCERT_TspInfo * gcert_tsp_token_info(const GCERT_TspToken * token) {
  return token != NULL ? &token->info : NULL;
}

const GCERT_Cms * gcert_tsp_token_cms(const GCERT_TspToken * token) {
  return token != NULL ? token->cms : NULL;
}

void gcert_tsp_token_free(GCERT_TspToken * token) {
  GCERT_Allocator alloc;

  if (token == NULL) {
    return;
  }
  alloc = token->alloc;
  gcert_cms_free(token->cms);
  alloc.free_fn(alloc.ctx, token);
}

/* ---- verification ------------------------------------------------------- */

/* Does the tsa field name a subject name of @p cert: its subject, or an entry
 * of its subjectAltName of the same choice? A directoryName is compared as RFC
 * 5280 7.1 does, the others octet for octet.
 *
 * The token chooses the field and the certificate the entries, so neither is
 * read once for each of the other: the field's digest is made once, an entry
 * is compared with it by its own digest, and the first that shares it is the
 * one the two names are read against each other for. */
static GCERT_Result tsa_names(const GCERT_TspInfo * info,
    const GCERT_X509 * cert, int * out) {
  size_t cursor = 0;
  unsigned choice = 0;
  const unsigned char * value = NULL;
  size_t len = 0;
  unsigned char wanted[32];
  GCERT_Result result;

  *out = 0;
  result = gcert_general_names_next(info->tsa, info->tsa_len, &cursor, &choice,
      &value, &len);
  if (result != GCERT_OK) {
    return result == GCERT_ERR_OOM ? result : GCERT_OK;
  }
  if (choice == GCERT_SAN_DIRECTORY) {
    result = gcert_x509_name_equal(value, len, cert->subject,
        cert->subject_len);
    if (result == GCERT_ERR_OOM) {
      return result;
    }
    if (result == GCERT_OK) {
      *out = 1;
      return GCERT_OK;
    }
    result = gcert_dn_digest(value, len, wanted);
    if (result != GCERT_OK) {
      /* A name that cannot be read names nothing. */
      return result == GCERT_ERR_CORRUPT ? GCERT_OK : result;
    }
  }
  cursor = 0;
  while (cert->san != NULL) {
    unsigned other = 0;
    const unsigned char * entry = NULL;
    size_t entry_len = 0;
    if (gcert_x509_san_next(cert, &cursor, &other, &entry, &entry_len) !=
        GCERT_OK) {
      break;
    }
    if (other != choice) {
      continue;
    }
    if (choice == GCERT_SAN_DIRECTORY) {
      unsigned char digest[32];
      if (gcert_dn_digest(entry, entry_len, digest) != GCERT_OK ||
          !gcert_der_eq(digest, sizeof digest, wanted, sizeof wanted)) {
        continue;
      }
      result = gcert_x509_name_equal(value, len, entry, entry_len);
      if (result == GCERT_ERR_OOM) {
        return result;
      }
      *out = result == GCERT_OK;
      break;
    }
    if (gcert_der_eq(value, len, entry, entry_len)) {
      *out = 1;
      break;
    }
  }
  return GCERT_OK;
}

/* What RFC 3161 2.3 asks of the certificate. */
static GCERT_Result certificate_rules(const GCERT_TspInfo * info,
    const unsigned char * der, size_t len, GCERT_TspReport * report) {
  GCERT_X509 cert;
  size_t cursor = 0;
  const unsigned char * oid = NULL;
  size_t oid_len = 0;
  size_t purposes = 0;
  GCERT_Result result = gcert_x509_parse(der, len, &cert);

  if (result != GCERT_OK) {
    return result;
  }
  while (gcert_x509_eku_next(&cert, &cursor, &oid, &oid_len) == GCERT_OK) {
    purposes++;
  }
  /* A certificate without the extension has no purposes. */
  if (!cert.eku_critical || purposes != 1 ||
      cert.eku != GCERT_X509_EKU_TIME_STAMPING) {
    report->problems |= GCERT_TSP_PROBLEM_KEY_PURPOSE;
  }
  if (cert.key_usage_set && (cert.key_usage &
          (GCERT_X509_KU_DIGITAL_SIGNATURE |
              GCERT_X509_KU_CONTENT_COMMITMENT)) == 0) {
    report->problems |= GCERT_TSP_PROBLEM_KEY_USAGE;
  }
  if (info->gen_time < cert.not_before || info->gen_time > cert.not_after) {
    report->problems |= GCERT_TSP_PROBLEM_GEN_TIME;
  }
  if (info->tsa != NULL) {
    int named = 0;
    result = tsa_names(info, &cert, &named);
    if (result != GCERT_OK) {
      return result;
    }
    if (!named) {
      report->problems |= GCERT_TSP_PROBLEM_TSA_NAME;
    }
  }
  return GCERT_OK;
}

/* The imprint against everything @p in names. */
static GCERT_Result imprint_rules(const GCERT_TspInfo * info,
    const GCERT_TspVerifyInput * in, const GCERT_TspRequest * request,
    GCERT_TspReport * report) {
  int compared = 0;

  if (request != NULL) {
    compared = 1;
    if (!gcert_der_eq(request->hash_oid, request->hash_oid_len, info->hash_oid,
            info->hash_oid_len) ||
        !gcert_der_eq(request->digest, request->digest_len, info->imprint,
            info->imprint_len)) {
      report->problems |= GCERT_TSP_PROBLEM_IMPRINT;
    }
  }
  if (in->data != NULL) {
    if (info->hash != 0) {
      unsigned char digest[GCERT_CMS_DIGEST_MAX];
      GCERT_Result result = gcert_cms_hash(info->hash, in->data, in->data_len,
          digest);
      if (result != GCERT_OK) {
        return result;
      }
      compared = 1;
      if (!gcert_der_eq(digest, gcert_cms_hash_len(info->hash), info->imprint,
              info->imprint_len)) {
        report->problems |= GCERT_TSP_PROBLEM_IMPRINT;
      }
    } else {
      report->problems |= GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED;
    }
  }
  if (in->digest != NULL) {
    compared = 1;
    if (in->digest_hash != info->hash ||
        !gcert_der_eq((const unsigned char *)in->digest, in->digest_len,
            info->imprint, info->imprint_len)) {
      report->problems |= GCERT_TSP_PROBLEM_IMPRINT;
    }
  }
  if (!compared) {
    report->problems |= GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED;
  }
  if (info->hash == GSEC_RSA_MD5 || info->hash == GSEC_RSA_SHA1) {
    report->weaknesses |= GCERT_TSP_WEAK_IMPRINT;
  }
  return GCERT_OK;
}

GCERT_Result gcert_tsp_token_verify(const GCERT_TspToken * token,
    const GCERT_TspVerifyInput * input, GCERT_TspReport * report) {
  static const GCERT_TspVerifyInput nothing = {0};
  const GCERT_CmsSignedData * data;
  const GCERT_TspInfo * info;
  GCERT_CmsVerifyInput cms_input;
  GCERT_TspRequest parsed;
  const GCERT_TspRequest * request = NULL;
  GCERT_Result result;

  if (report == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(report, 0, sizeof *report);
  report->problems = GCERT_TSP_PROBLEM_SIGNATURE;
  if (input == NULL) {
    input = &nothing;
  }
  if (token == NULL || (input->request == NULL && input->request_len != 0) ||
      (input->data == NULL && input->data_len != 0) ||
      (input->digest == NULL
              ? input->digest_len != 0 || input->digest_hash != 0
              : gcert_cms_hash_len(input->digest_hash) == 0 ||
                  input->digest_len !=
                      gcert_cms_hash_len(input->digest_hash)) ||
      (input->signer_certificate == NULL &&
          input->signer_certificate_len != 0) ||
      (input->certificates == NULL && input->certificate_count != 0)) {
    return GCERT_ERR_INVALID;
  }
  if (input->request != NULL) {
    result = gcert_tsp_request_parse(input->request, input->request_len,
        &parsed);
    if (result != GCERT_OK) {
      return result;
    }
    request = &parsed;
  }
  info = &token->info;
  data = gcert_cms_signed_data(token->cms);
  report->problems = 0;
  if (data->signer_count != 1 || data->signers_not_understood != 0) {
    report->problems |= GCERT_TSP_PROBLEM_SIGNERS;
  }
  if (data->signer_count == 0) {
    report->problems |= GCERT_TSP_PROBLEM_SIGNATURE;
  } else {
    memset(&cms_input, 0, sizeof cms_input);
    cms_input.signer_certificate = input->signer_certificate;
    cms_input.signer_certificate_len = input->signer_certificate_len;
    cms_input.certificates = input->certificates;
    cms_input.certificate_count = input->certificate_count;
    result = gcert_cms_verify_signer(token->cms, 0, &cms_input,
        &report->signer);
    if (result != GCERT_OK) {
      report->problems |= GCERT_TSP_PROBLEM_SIGNATURE;
      return result;
    }
    if (report->signer.signature != GCERT_CMS_SIGNATURE_VERIFIES ||
        report->signer.integrity != GCERT_CMS_INTEGRITY_INTACT) {
      report->problems |= GCERT_TSP_PROBLEM_SIGNATURE;
    }
    /* The CMS report says whether an attribute names another certificate;
     * that there is one at all is RFC 3161's rule. */
    if (report->signer.certificate != NULL &&
        !report->signer.has_signing_certificate &&
        !report->signer.has_signing_certificate_v2) {
      report->problems |= GCERT_TSP_PROBLEM_NO_SIGNING_CERTIFICATE;
    }
    if (report->signer.certificate != NULL) {
      result = certificate_rules(info, report->signer.certificate,
          report->signer.certificate_len, report);
      if (result != GCERT_OK) {
        report->problems |= GCERT_TSP_PROBLEM_SIGNATURE;
        return result;
      }
    }
  }
  if (info->critical_extension) {
    report->problems |= GCERT_TSP_PROBLEM_CRITICAL_EXTENSION;
  }
  if (request != NULL) {
    if (request->nonce != NULL && (info->nonce == NULL ||
            !gcert_der_eq(request->nonce, request->nonce_len, info->nonce,
                info->nonce_len))) {
      report->problems |= GCERT_TSP_PROBLEM_NONCE;
    }
    if (request->policy != NULL && !gcert_der_eq(request->policy,
            request->policy_len, info->policy, info->policy_len)) {
      report->problems |= GCERT_TSP_PROBLEM_POLICY;
    }
    if (!request->cert_req && data->certificate_count != 0) {
      report->notes |= GCERT_TSP_NOTE_CERTIFICATES_NOT_ASKED;
    }
    if (request->cert_req && report->signer.certificate != NULL) {
      size_t i;
      for (i = 0; i < data->certificate_count; i++) {
        if (gcert_der_eq(data->certificates[i].encoding,
                data->certificates[i].encoding_len, report->signer.certificate,
                report->signer.certificate_len)) {
          break;
        }
      }
      if (i == data->certificate_count) {
        report->problems |= GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT;
      }
    } else if (request->cert_req) {
      report->problems |= GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT;
    }
  }
  if (info->hash == GSEC_RSA_MD5 ||
      (report->signer.weaknesses & GCERT_CMS_WEAK_MD5) != 0 ||
      (!input->allow_sha1 && (info->hash == GSEC_RSA_SHA1 ||
          (report->signer.weaknesses & GCERT_CMS_WEAK_DIGEST) != 0))) {
    report->problems |= GCERT_TSP_PROBLEM_WEAK_ALGORITHM;
  }
  result = imprint_rules(info, input, request, report);
  if (result != GCERT_OK) {
    report->problems |= GCERT_TSP_PROBLEM_SIGNATURE;
  }
  return result;
}

GCERT_Result gcert_tsp_token_verify_signature(const GCERT_TspToken * token,
    const GCERT_CmsSigner * signer, const GCERT_TspVerifyInput * input,
    GCERT_TspReport * report) {
  GCERT_TspVerifyInput in;

  if (report == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(report, 0, sizeof *report);
  report->problems = GCERT_TSP_PROBLEM_SIGNATURE;
  memset(&in, 0, sizeof in);
  if (input != NULL) {
    in = *input;
  }
  if (signer == NULL || signer->signature == NULL ||
      signer->signature_len == 0 || in.data != NULL || in.data_len != 0 ||
      in.digest != NULL) {
    return GCERT_ERR_INVALID;
  }
  in.data = signer->signature;
  in.data_len = signer->signature_len;
  return gcert_tsp_token_verify(token, &in, report);
}
