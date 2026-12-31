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
 * PKCS#8 PrivateKeyInfo, version 0 or 1. Parsing reads an unencrypted
 * key. Decryption opens PBES2 and then parses. The private key bytes
 * stay in the caller's buffer.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/secret.h>

#include "../core/out_of_line.h"
#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "pbes2.h"
#include "pkcs8_int.h"
#include <string.h>
#include "../core/pss_int.h"

static const unsigned char OID_RSA[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
};
static const unsigned char OID_EC[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
};
static const unsigned char OID_P256[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
static const unsigned char OID_P384[] = {
  0x2b, 0x81, 0x04, 0x00, 0x22
};
static const unsigned char OID_P521[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
static const unsigned char OID_ED25519[] = {
  0x2b, 0x65, 0x70
};
static const unsigned char OID_ED448[] = {0x2b, 0x65, 0x71};
/* RFC 5639 section 4.1. */
static const unsigned char OID_BRAINPOOLP256R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
static const unsigned char OID_BRAINPOOLP384R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b};
static const unsigned char OID_BRAINPOOLP512R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d};

static void clear_out(GCERT_Pkcs8 * out) {
  out->kind = 0;
  out->n = NULL;
  out->n_len = 0;
  out->e = NULL;
  out->e_len = 0;
  out->d = NULL;
  out->d_len = 0;
  out->scalar = NULL;
  out->scalar_len = 0;
  out->expanded = NULL;
  out->expanded_len = 0;
  out->pub = NULL;
  out->pub_len = 0;
  out->p = NULL;
  out->p_len = 0;
  out->q = NULL;
  out->q_len = 0;
  out->dp = NULL;
  out->dp_len = 0;
  out->dq = NULL;
  out->dq_len = 0;
  out->qinv = NULL;
  out->qinv_len = 0;
  memset(&out->pss, 0, sizeof out->pss);
}

GCERT_Result gcert_pkcs8_rsa_crt(const unsigned char * cursor, size_t left,
    GCERT_Pkcs8 * out) {
  const unsigned char * value[5];
  size_t len[5];
  size_t i;
  int all = 1;

  for (i = 0; i < 5 && left != 0; i++) {
    GCERT_Der field;
    size_t j;
    unsigned char any = 0;

    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK ||
        gcert_der_unsigned(&field, &value[i], &len[i]) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    for (j = 0; j < len[i]; j++) {
      any |= value[i][j];
    }
    all &= any != 0;
  }
  if (left != 0) {
    return GCERT_ERR_CORRUPT; /* nothing follows coefficient in two primes */
  }
  if (i < 5 || !all) {
    return GCERT_OK; /* a key without CRT values */
  }
  out->p = value[0];
  out->p_len = len[0];
  out->q = value[1];
  out->q_len = len[1];
  out->dp = value[2];
  out->dp_len = len[2];
  out->dq = value[3];
  out->dq_len = len[3];
  out->qinv = value[4];
  out->qinv_len = len[4];
  return GCERT_OK;
}

static GCERT_Result parse_rsa(const unsigned char * p, size_t n, GCERT_Pkcs8 * out) {
  GCERT_Der seq;
  GCERT_Der field;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;
  const unsigned char * be;
  size_t be_len;

  result = gcert_der_tlv(p, n, &seq);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_unsigned(&field, &be, &be_len);
  if (result != GCERT_OK || be_len != 1 || be[0] > 1) {
    return GCERT_ERR_CORRUPT;
  }
  if (be[0] == 1) {
    return GCERT_ERR_UNSUPPORTED; /* more than two primes */
  }
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_unsigned(&field, &out->n, &out->n_len);
  if (result != GCERT_OK || out->n_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_unsigned(&field, &out->e, &out->e_len);
  if (result != GCERT_OK || out->e_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_unsigned(&field, &out->d, &out->d_len);
  if (result != GCERT_OK || out->d_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_pkcs8_rsa_crt(cursor, left, out);
  if (result != GCERT_OK) {
    return result;
  }
  out->kind = GCERT_PKCS8_RSA;
  return GCERT_OK;
}

/* The curve a namedCurve identifier names, as a kind and the width of its
 * scalar and of each coordinate; 0 for anything else. */
static uint32_t ec_curve(const GCERT_Der * oid, size_t * width) {
  static const struct {
    const unsigned char * oid;
    size_t len;
    size_t width;
    uint32_t kind;
  } curves[] = {
    {OID_P256, sizeof OID_P256, 32, GCERT_PKCS8_P256},
    {OID_P384, sizeof OID_P384, 48, GCERT_PKCS8_P384},
    {OID_P521, sizeof OID_P521, 66, GCERT_PKCS8_P521},
    {OID_BRAINPOOLP256R1, sizeof OID_BRAINPOOLP256R1, 32,
        GCERT_PKCS8_BRAINPOOLP256R1},
    {OID_BRAINPOOLP384R1, sizeof OID_BRAINPOOLP384R1, 48,
        GCERT_PKCS8_BRAINPOOLP384R1},
    {OID_BRAINPOOLP512R1, sizeof OID_BRAINPOOLP512R1, 64,
        GCERT_PKCS8_BRAINPOOLP512R1},
  };
  size_t i;

  for (i = 0; i < sizeof curves / sizeof curves[0]; i++) {
    if (gcert_der_oid_is(oid, curves[i].oid, curves[i].len)) {
      *width = curves[i].width;
      return curves[i].kind;
    }
  }
  return 0;
}

/* Whether @p len octets at @p point are an encoding of a point on a curve with
 * @p width-octet coordinates that this library reads: uncompressed or
 * compressed. */
static GCERT_Result ec_point_form(const unsigned char * point, size_t len, size_t width) {
  if (len == 2u * width + 1u && (point[0] == 6 || point[0] == 7)) {
    return GCERT_ERR_UNSUPPORTED; /* the hybrid form, RFC 5480 section 2.2 */
  }
  if (!(len == 2u * width + 1u && point[0] == 4) &&
      !(len == width + 1u && (point[0] == 2 || point[0] == 3))) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

GCERT_Result gcert_pkcs8_ec_tail(const unsigned char * cursor, size_t left,
    uint32_t kind, int curve_given, GCERT_Pkcs8 * out) {
  GCERT_Der field;
  GCERT_Der inner;
  size_t width = kind == GCERT_PKCS8_P256 || kind == GCERT_PKCS8_BRAINPOOLP256R1
      ? 32u
      : kind == GCERT_PKCS8_P384 || kind == GCERT_PKCS8_BRAINPOOLP384R1 ? 48u
      : kind == GCERT_PKCS8_P521 ? 66u
      : kind == GCERT_PKCS8_BRAINPOOLP512R1 ? 64u : 0u;
  int next = 0; /* the first of parameters [0] and publicKey [1] still allowed */

  while (left != 0) {
    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.constructed != 1 ||
        field.number > 1 || (int)field.number < next ||
        gcert_der_tlv(field.value, field.value_len, &inner) != GCERT_OK ||
        inner.total_len != field.value_len) {
      return GCERT_ERR_CORRUPT;
    }
    next = (int)field.number + 1;
    if (field.number == 0) {
      size_t named_width;
      uint32_t named = ec_curve(&inner, &named_width);
      if (named == 0 && !curve_given) {
        return GCERT_ERR_UNSUPPORTED; /* a curve this library does not read */
      }
      /* A SEC1 key's curve is what its parameters name, when that curve's
       * scalars are the length given: the length alone says a NIST curve. */
      if (!curve_given && named != 0 && named_width == out->scalar_len) {
        kind = named;
        width = named_width;
        out->kind = named;
      }
      if (named == 0 || named != kind) {
        return GCERT_ERR_CORRUPT; /* not the curve the rest of the key is on */
      }
    } else {
      const unsigned char * point;
      size_t len;
      if (!gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 3) || inner.value_len < 2 ||
          inner.value[0] != 0) {
        return GCERT_ERR_CORRUPT;
      }
      point = inner.value + 1;
      len = inner.value_len - 1u;
      if (width != 0) {
        GCERT_Result form = ec_point_form(point, len, width);
        if (form != GCERT_OK) {
          return form;
        }
      }
      out->pub = point;
      out->pub_len = len;
    }
  }
  return GCERT_OK;
}

static GCERT_Result parse_ec(const unsigned char * p, size_t n, size_t want,
    uint32_t kind, GCERT_Pkcs8 * out) {
  GCERT_Der seq;
  GCERT_Der field;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = gcert_der_tlv(p, n, &seq);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  {
    const unsigned char * be;
    size_t be_len;
    result = gcert_der_unsigned(&field, &be, &be_len);
    if (result != GCERT_OK || be_len != 1 || be[0] != 1) {
      return GCERT_ERR_CORRUPT;
    }
  }
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_CORRUPT;
  }
  if (field.value_len != want) {
    return GCERT_ERR_CORRUPT;
  }
  out->scalar = field.value;
  out->scalar_len = field.value_len;
  /* RFC 5915 section 3: what follows is the curve again and the public key.
   * A curve here that is not the AlgorithmIdentifier's is two keys' worth of
   * claims about one scalar. */
  result = gcert_pkcs8_ec_tail(cursor, left, kind, 1, out);
  if (result != GCERT_OK) {
    return result;
  }
  out->kind = kind;
  return GCERT_OK;
}

/* RFC 9881 section 6: the privateKey of an ML-DSA key is one of
 *   seed [0] IMPLICIT OCTET STRING (SIZE (32)),
 *   expandedKey OCTET STRING,
 *   both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING },
 * told apart by the tag. Bytes with no tag around them are none of these. */
static GCERT_Result parse_mldsa(const unsigned char * p, size_t n, const GCERT_PqSig * m,
    GCERT_Pkcs8 * out) {
  GCERT_Der value;
  GCERT_Der seed;
  GCERT_Der expanded;
  const unsigned char * cursor;
  size_t left;
  GCERT_Result result = gcert_der_tlv(p, n, &value);

  if (result != GCERT_OK || value.total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_is(&value, GCERT_DER_CONTEXT, 0, 0)) {
    if (value.value_len != GSEC_MLDSA_SEED_LEN) {
      return GCERT_ERR_CORRUPT;
    }
    out->scalar = value.value;
    out->scalar_len = value.value_len;
  } else if (gcert_der_is(&value, GCERT_DER_UNIVERSAL, 0, 4)) {
    if (value.value_len != m->sk_len) {
      return GCERT_ERR_CORRUPT;
    }
    out->expanded = value.value;
    out->expanded_len = value.value_len;
  } else if (gcert_der_is(&value, GCERT_DER_UNIVERSAL, 1, 16)) {
    cursor = value.value;
    left = value.value_len;
    if (gcert_der_next(&cursor, &left, &seed) != GCERT_OK ||
        !gcert_der_is(&seed, GCERT_DER_UNIVERSAL, 0, 4) ||
        seed.value_len != GSEC_MLDSA_SEED_LEN ||
        gcert_der_next(&cursor, &left, &expanded) != GCERT_OK ||
        !gcert_der_is(&expanded, GCERT_DER_UNIVERSAL, 0, 4) ||
        expanded.value_len != m->sk_len || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    out->scalar = seed.value;
    out->scalar_len = seed.value_len;
    out->expanded = expanded.value;
    out->expanded_len = expanded.value_len;
  } else {
    return GCERT_ERR_CORRUPT;
  }
  out->kind = m->pkcs8_kind;
  return GCERT_OK;
}

/* RFC 9909 section 7: the privateKey of an SLH-DSA key is the standard's 4n
 * bytes themselves, with nothing around them. */
static GCERT_Result parse_slhdsa(const unsigned char * p, size_t n, const GCERT_PqSig * s,
    GCERT_Pkcs8 * out) {
  if (n != s->sk_len) {
    return GCERT_ERR_CORRUPT;
  }
  out->scalar = p;
  out->scalar_len = n;
  out->kind = s->pkcs8_kind;
  return GCERT_OK;
}

/* The deepest nesting read inside an attribute's value. */
#define ATTRIBUTE_DEPTH_MAX 16u

/* Whether @p v, which has been read, is DER all the way down: every value a
 * constructed one holds, and the universal types this can judge. What a value
 * means is not read. */
static GCERT_Result der_within(const GCERT_Der * v, unsigned depth) {
  const unsigned char * cursor = v->value;
  size_t left = v->value_len;

  if (v->tag_class == GCERT_DER_UNIVERSAL) {
    /* DER: a SEQUENCE or SET is constructed, everything else primitive. */
    int aggregate = v->number == 16 || v->number == 17;
    if (v->number == 0 || (v->constructed != 0) != aggregate) {
      return GCERT_ERR_CORRUPT;
    }
    if (v->number == 3) {
      const unsigned char * bits;
      size_t bits_len;
      return gcert_der_bit_payload(v, &bits, &bits_len);
    }
    if (v->number == 6) {
      return gcert_der_oid_ok(v);
    }
  }
  if (!v->constructed) {
    return GCERT_OK;
  }
  if (depth == ATTRIBUTE_DEPTH_MAX) {
    return GCERT_ERR_LIMIT;
  }
  while (left != 0) {
    GCERT_Der child;
    GCERT_Result result = gcert_der_next(&cursor, &left, &child);
    if (result == GCERT_OK) {
      result = der_within(&child, depth + 1u);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

/* Attributes [0]: an implicitly tagged SET OF Attribute, each a SEQUENCE of a
 * type and a non-empty SET of values (RFC 5958 section 2), in DER. */
static GCERT_Result check_attributes(const GCERT_Der * field) {
  GCERT_Der set = *field;
  const unsigned char * cursor = field->value;
  size_t left = field->value_len;
  GCERT_Result result;

  set.tag_class = GCERT_DER_UNIVERSAL;
  set.number = 17;
  result = gcert_der_set_sorted(&set);
  while (result == GCERT_OK && left != 0) {
    GCERT_Der attribute;
    GCERT_Der type;
    GCERT_Der values;
    const unsigned char * inner;
    size_t inner_left;

    if (gcert_der_next(&cursor, &left, &attribute) != GCERT_OK ||
        !gcert_der_is(&attribute, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    inner = attribute.value;
    inner_left = attribute.value_len;
    if (gcert_der_next(&inner, &inner_left, &type) != GCERT_OK ||
        gcert_der_oid_ok(&type) != GCERT_OK ||
        gcert_der_next(&inner, &inner_left, &values) != GCERT_OK ||
        !gcert_der_is(&values, GCERT_DER_UNIVERSAL, 1, 17) ||
        values.value_len == 0 || inner_left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = der_within(&values, 0);
  }
  return result;
}

/* RFC 5958's publicKey, [1], as an implicitly tagged BIT STRING: the octets of
 * the string whose content is @p n bytes at @p p. */
static GCERT_Result public_octets(const unsigned char * p, size_t n,
    const unsigned char ** pub, size_t * pub_len) {
  /* Every key here has a public key of whole octets. */
  if (n < 2 || p[0] != 0) {
    return GCERT_ERR_CORRUPT;
  }
  *pub = p + 1;
  *pub_len = n - 1u;
  return GCERT_OK;
}

/* What may follow the privateKey of any key (RFC 5958 section 2): attributes
 * [0], then, in a version 2 structure, publicKey [1]; nothing else. @p pub is
 * the public key's octets, or NULL. When @p explicit_too is set, publicKey may
 * also be tagged explicitly, which RFC 5958 does not allow: ring 0.16 writes
 * an Ed25519 key that way. */
static GCERT_Result parse_tail(const unsigned char * cursor, size_t left, int version,
    int explicit_too, const unsigned char ** pub, size_t * pub_len) {
  GCERT_Der field;
  GCERT_Result result;
  int attributes = 0;

  *pub = NULL;
  *pub_len = 0;
  while (left != 0) {
    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (!attributes && *pub == NULL &&
        gcert_der_is(&field, GCERT_DER_CONTEXT, 1, 0)) {
      attributes = 1;
      result = check_attributes(&field);
    } else if (version == 1 && *pub == NULL &&
        gcert_der_is(&field, GCERT_DER_CONTEXT, 0, 1)) {
      result = public_octets(field.value, field.value_len, pub, pub_len);
    } else if (explicit_too && version == 1 && *pub == NULL &&
        gcert_der_is(&field, GCERT_DER_CONTEXT, 1, 1)) {
      GCERT_Der bits;
      if (gcert_der_tlv(field.value, field.value_len, &bits) != GCERT_OK ||
          bits.total_len != field.value_len ||
          !gcert_der_is(&bits, GCERT_DER_UNIVERSAL, 0, 3)) {
        return GCERT_ERR_CORRUPT;
      }
      result = public_octets(bits.value, bits.value_len, pub, pub_len);
    } else {
      return GCERT_ERR_CORRUPT;
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

/* An RSA publicKey is the DER of an RSAPublicKey, as in a certificate's
 * SubjectPublicKeyInfo (RFC 8017 appendix A.1.1). It must be the modulus and
 * public exponent of the private key. */
GCERT_Result gcert_pkcs8_check_rsa_public(const unsigned char * p, size_t n,
    const GCERT_Pkcs8 * key) {
  GCERT_Der seq;
  GCERT_Der field;
  const unsigned char * cursor;
  size_t left;
  const unsigned char * value;
  size_t value_len;
  size_t i;

  if (gcert_der_tlv(p, n, &seq) != GCERT_OK || seq.total_len != n ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  for (i = 0; i < 2; i++) {
    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK ||
        gcert_der_unsigned(&field, &value, &value_len) != GCERT_OK ||
        !gcert_der_eq(value, value_len, i == 0 ? key->n : key->e,
            i == 0 ? key->n_len : key->e_len)) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return left == 0 ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* An EC publicKey is the point's octets, the same as the one an ECPrivateKey
 * may carry. When a file has both they must be one point, in whichever form
 * each is written, and the uncompressed one is kept: loading the key then
 * checks both coordinates against the scalar. */
static GCERT_Result check_ec_public(const unsigned char * p, size_t n, GCERT_Pkcs8 * out) {
  size_t width = out->scalar_len;
  const unsigned char * whole;
  const unsigned char * shorter;
  GCERT_Result result = ec_point_form(p, n, width);

  if (result != GCERT_OK) {
    return result;
  }
  if (out->pub == NULL) {
    out->pub = p;
    out->pub_len = n;
    return GCERT_OK;
  }
  if (n == out->pub_len) {
    return gcert_der_eq(p, n, out->pub, out->pub_len) ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
  whole = n > out->pub_len ? p : out->pub;
  shorter = n > out->pub_len ? out->pub : p;
  if (shorter[0] != (2u | (whole[2u * width] & 1u)) ||
      !gcert_der_eq(shorter + 1, width, whole + 1, width)) {
    return GCERT_ERR_CORRUPT;
  }
  out->pub = whole;
  out->pub_len = 2u * width + 1u;
  return GCERT_OK;
}

/* The publicKey of a version 2 structure, against the private key that has
 * just been read. What takes arithmetic (an EC point, an Ed25519, ML-DSA or
 * SLH-DSA public key) is left to loading the key, which has the public key to
 * compare with; its form is judged here. */
static GCERT_Result check_public(const unsigned char * p, size_t n, const GCERT_PqSig * pq,
    GCERT_Pkcs8 * out) {
  GCERT_Result result = GCERT_OK;

  if (p == NULL) {
    return GCERT_OK;
  }
  if (out->kind == GCERT_PKCS8_RSA || out->kind == GCERT_PKCS8_RSA_PSS) {
    result = gcert_pkcs8_check_rsa_public(p, n, out);
  } else if (pq != NULL) {
    result = n == pq->pk_len ? GCERT_OK : GCERT_ERR_CORRUPT;
  } else if (out->kind == GCERT_PKCS8_ED25519) {
    result = n == 32 ? GCERT_OK : GCERT_ERR_CORRUPT; /* RFC 8410 section 4 */
  } else if (out->kind == GCERT_PKCS8_ED448) {
    result = n == 57 ? GCERT_OK : GCERT_ERR_CORRUPT;
  } else {
    return check_ec_public(p, n, out);
  }
  if (result == GCERT_OK) {
    out->pub = p;
    out->pub_len = n;
  }
  return result;
}

GCERT_Result gcert_pkcs8_parse(const void * der, size_t len, GCERT_Pkcs8 * out) {
  GCERT_Der seq;
  GCERT_Der field;
  GCERT_Der oid;
  GCERT_Der param;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;
  const unsigned char * be;
  size_t be_len;
  const GCERT_PqSig * pq = NULL;
  int version;

  if (out == NULL || (der == NULL && len != 0)) {
    return GCERT_ERR_INVALID;
  }
  clear_out(out);
  if (len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(der, len, &seq);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.total_len != len) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 2)) {
    clear_out(out);
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_unsigned(&field, &be, &be_len);
  if (result != GCERT_OK || be_len != 1 || (be[0] != 0 && be[0] != 1)) {
    clear_out(out);
    return GCERT_ERR_CORRUPT;
  }
  version = be[0];
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    clear_out(out);
    return GCERT_ERR_CORRUPT;
  }
  {
    const unsigned char * alg = field.value;
    size_t alg_left = field.value_len;
    result = gcert_der_next(&alg, &alg_left, &oid);
    if (result != GCERT_OK) {
      clear_out(out);
      return result;
    }
    result = gcert_der_oid_ok(&oid);
    if (result != GCERT_OK) {
      clear_out(out);
      return result;
    }
    int pss = gcert_der_oid_is(&oid, gcert_oid_rsa_pss,
        sizeof gcert_oid_rsa_pss);
    if (pss || gcert_der_oid_is(&oid, OID_RSA, sizeof OID_RSA)) {
      GCERT_PssParams limit;
      memset(&limit, 0, sizeof limit);
      /* RFC 4055 1.2: rsaEncryption takes NULL, id-RSASSA-PSS nothing or the
       * parameters the key is limited to. */
      if (pss) {
        result = alg_left == 0 ? GCERT_OK
            : gcert_pss_params_read(alg, alg_left, &limit);
        if (result != GCERT_OK) {
          clear_out(out);
          return result;
        }
      } else if (alg_left == 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      if (!pss) {
        result = gcert_der_next(&alg, &alg_left, &param);
        if (result != GCERT_OK || alg_left != 0 ||
            !gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) ||
            param.value_len != 0) {
          clear_out(out);
          return GCERT_ERR_CORRUPT;
        }
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = parse_rsa(field.value, field.value_len, out);
      if (result == GCERT_OK && pss) {
        out->kind = GCERT_PKCS8_RSA_PSS;
        out->pss = limit;
      }
    } else if (gcert_der_oid_is(&oid, OID_EC, sizeof OID_EC)) {
      uint32_t kind;
      size_t want = 0;
      if (alg_left == 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&alg, &alg_left, &param);
      if (result != GCERT_OK || alg_left != 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      kind = ec_curve(&param, &want);
      if (kind == 0) {
        clear_out(out);
        return GCERT_ERR_UNSUPPORTED;
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = parse_ec(field.value, field.value_len, want, kind, out);
    } else if (gcert_der_oid_is(&oid, OID_ED25519, sizeof OID_ED25519) ||
        gcert_der_oid_is(&oid, OID_ED448, sizeof OID_ED448)) {
      int ed448 = gcert_der_oid_is(&oid, OID_ED448, sizeof OID_ED448);
      size_t seed_len = ed448 ? 57u : 32u;
      if (alg_left != 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      {
        /* RFC 8410 section 7: CurvePrivateKey, an OCTET STRING, inside the
         * privateKey one. */
        GCERT_Der inner;
        result = gcert_der_tlv(field.value, field.value_len, &inner);
        if (result != GCERT_OK || inner.total_len != field.value_len ||
            !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 4) ||
            inner.value_len != seed_len) {
          clear_out(out);
          return GCERT_ERR_CORRUPT;
        }
        out->scalar = inner.value;
      }
      out->scalar_len = seed_len;
      out->kind = ed448 ? GCERT_PKCS8_ED448 : GCERT_PKCS8_ED25519;
      result = GCERT_OK;
    } else if ((pq = gcert_pqsig_by_oid(&oid)) != NULL) {
      /* RFC 9881 section 2 and RFC 9909 section 3: the parameters are
       * absent. */
      if (alg_left != 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = pq->mldsa != NULL ? parse_mldsa(field.value, field.value_len, pq, out)
          : parse_slhdsa(field.value, field.value_len, pq, out);
    } else {
      clear_out(out);
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  if (result == GCERT_OK) {
    const unsigned char * pub;
    size_t pub_len;
    result = parse_tail(cursor, left, version,
        out->kind == GCERT_PKCS8_ED25519, &pub, &pub_len);
    if (result == GCERT_OK) {
      result = check_public(pub, pub_len, pq, out);
    }
  }
  if (result != GCERT_OK) {
    clear_out(out);
  }
  return result;
}

GCERT_OUT_OF_LINE
static GCERT_Result pkcs8_decrypt_body(const void * der, size_t len,
    const void * password, size_t password_len, void * out, size_t out_cap,
    size_t * out_len, const GCERT_Limits * limits) {
  GCERT_Limits caps;
  GCERT_Der seq;
  GCERT_Der alg;
  GCERT_Der data;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  GCERT_Pkcs8 key;

  if (out_len == NULL || (der == NULL && len != 0) ||
      (password == NULL && password_len != 0)) {
    return GCERT_ERR_INVALID;
  }
  if (len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (limits == NULL) {
    gcert_limits_default(&caps);
  } else {
    caps = *limits;
  }
  result = gcert_der_tlv(der, len, &seq);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.total_len != len) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&p, &left, &alg);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_der_is(&alg, GCERT_DER_UNIVERSAL, 0, 2)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &data);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&data, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_pbe_decrypt(caps.max_pbe_iterations, &alg, data.value,
      data.value_len, password,
      password_len, out, out_cap, out_len);
  if (result != GCERT_OK) {
    if (result == GCERT_ERR_MISMATCH && out != NULL) {
      gsec_wipe(out, out_cap);
    }
    return result;
  }
  result = gcert_pkcs8_parse(out, *out_len, &key);
  if (result != GCERT_OK) {
    gsec_wipe(out, out_cap < data.value_len ? out_cap : data.value_len);
    return result == GCERT_ERR_INVALID ? result : GCERT_ERR_MISMATCH;
  }
  return GCERT_OK;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_pkcs8_decrypt(const void * der, size_t len,
    const void * password, size_t password_len, void * out, size_t out_cap,
    size_t * out_len, const GCERT_Limits * limits) {
  GCERT_Result result = pkcs8_decrypt_body(
      der, len, password, password_len, out, out_cap, out_len, limits);

  if (result != GCERT_OK && out != NULL) {
    (void)gsec_wipe(out, out_cap);
  }
  (void)gsec_registers_clear();
  return result;
}
