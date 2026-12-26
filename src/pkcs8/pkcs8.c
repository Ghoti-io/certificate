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

#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "pbes2.h"
#include "pkcs8_int.h"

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
}

void gcert_pkcs8_rsa_crt(const unsigned char * cursor, size_t left, GCERT_Pkcs8 * out) {
  const unsigned char * value[5];
  size_t len[5];
  size_t i;

  for (i = 0; i < 5; i++) {
    GCERT_Der field;
    size_t j;
    unsigned char any = 0;

    if (left == 0 || gcert_der_next(&cursor, &left, &field) != GCERT_OK ||
        !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 2) ||
        gcert_der_unsigned(&field, &value[i], &len[i]) != GCERT_OK) {
      return;
    }
    for (j = 0; j < len[i]; j++) {
      any |= value[i][j];
    }
    if (any == 0) {
      return;
    }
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
  if (result != GCERT_OK || be_len != 1 || be[0] != 0) {
    return GCERT_ERR_CORRUPT;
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
  gcert_pkcs8_rsa_crt(cursor, left, out);
  while (left != 0) {
    result = gcert_der_next(&cursor, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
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

GCERT_Result gcert_pkcs8_ec_tail(const unsigned char * cursor, size_t left,
    uint32_t kind, int curve_given, GCERT_Pkcs8 * out) {
  GCERT_Der field;
  GCERT_Der inner;
  size_t width = kind == GCERT_PKCS8_P256 ? 32u
      : (kind == GCERT_PKCS8_P384 ? 48u : (kind == GCERT_PKCS8_P521 ? 66u : 0u));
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
        if (len == 2u * width + 1u && (point[0] == 6 || point[0] == 7)) {
          return GCERT_ERR_UNSUPPORTED; /* the hybrid form, RFC 5480 section 2.2 */
        }
        if (!(len == 2u * width + 1u && point[0] == 4) &&
            !(len == width + 1u && (point[0] == 2 || point[0] == 3))) {
          return GCERT_ERR_CORRUPT;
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

/* What may follow an ML-DSA or SLH-DSA privateKey (RFC 5958 section 2):
 * attributes [0], and in a version 2 structure the publicKey [1], which is
 * read, since a key whose public half is not its own is not one to use. */
static GCERT_Result parse_pqsig_tail(const unsigned char * cursor, size_t left, int version,
    const GCERT_PqSig * m, GCERT_Pkcs8 * out) {
  GCERT_Der field;
  int attributes = 0;

  while (left != 0) {
    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (!attributes && out->pub == NULL &&
        gcert_der_is(&field, GCERT_DER_CONTEXT, 1, 0)) {
      attributes = 1;
    } else if (version == 1 && out->pub == NULL &&
        gcert_der_is(&field, GCERT_DER_CONTEXT, 0, 1) &&
        field.value_len == m->pk_len + 1u && field.value[0] == 0) {
      out->pub = field.value + 1;
      out->pub_len = m->pk_len;
    } else {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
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
    if (gcert_der_oid_is(&oid, OID_RSA, sizeof OID_RSA)) {
      if (alg_left == 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&alg, &alg_left, &param);
      if (result != GCERT_OK || alg_left != 0 ||
          !gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) ||
          param.value_len != 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = parse_rsa(field.value, field.value_len, out);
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
    } else if (gcert_der_oid_is(&oid, OID_ED25519, sizeof OID_ED25519)) {
      if (alg_left != 0) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&cursor, &left, &field);
      if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
        clear_out(out);
        return GCERT_ERR_CORRUPT;
      }
      if (field.value_len == 32) {
        out->scalar = field.value;
      } else {
        GCERT_Der inner;
        result = gcert_der_tlv(field.value, field.value_len, &inner);
        if (result != GCERT_OK || inner.total_len != field.value_len ||
            !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 4) ||
            inner.value_len != 32) {
          clear_out(out);
          return GCERT_ERR_CORRUPT;
        }
        out->scalar = inner.value;
      }
      out->scalar_len = 32;
      out->kind = GCERT_PKCS8_ED25519;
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
      if (result == GCERT_OK) {
        result = parse_pqsig_tail(cursor, left, version, pq, out);
        left = 0;
      }
    } else {
      clear_out(out);
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  if (result != GCERT_OK) {
    clear_out(out);
    return result;
  }
  while (left != 0) {
    result = gcert_der_next(&cursor, &left, &field);
    if (result != GCERT_OK) {
      clear_out(out);
      return result;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_pkcs8_decrypt(const void * der, size_t len,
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
