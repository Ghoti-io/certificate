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

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>

#include <string.h>

#include "../der/der_int.h"
#include "digest_int.h"
#include "pss_int.h"

#define SEQUENCE 16u
#define INTEGER 2u
#define OID 6u

const unsigned char gcert_oid_rsa_pss[9] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a
};
static const unsigned char OID_MGF1[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08
};

/* A digest named in the parameters: what MD5 and SHAKE are not. */
static int pss_digest(uint32_t hash) {
  return hash != 0 && hash != GSEC_RSA_MD5 && gcert_digest_len(hash) != 0 &&
      !gcert_digest_is_shake(hash);
}

int gcert_pss_params_ok(const GCERT_PssParams * p) {
  return pss_digest(p->hash) && pss_digest(p->mgf_hash) &&
      p->salt_len <= GCERT_PSS_SALT_MAX;
}

/* One element that is all of @p n bytes. */
static int whole_element(const unsigned char * p, size_t n, GCERT_Der * out) {
  return gcert_der_tlv(p, n, out) == GCERT_OK && out->total_len == n;
}

/* An AlgorithmIdentifier: its identifier, and its parameters element whole. */
static int algorithm(const GCERT_Der * v, GCERT_Der * oid,
    const unsigned char ** parameters, size_t * parameters_len) {
  const unsigned char * p;
  size_t left;
  GCERT_Der item;

  if (!gcert_der_is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return 0;
  }
  p = v->value;
  left = v->value_len;
  if (gcert_der_next(&p, &left, oid) != GCERT_OK ||
      gcert_der_oid_ok(oid) != GCERT_OK) {
    return 0;
  }
  *parameters = NULL;
  *parameters_len = 0;
  if (left != 0) {
    if (!whole_element(p, left, &item)) {
      return 0;
    }
    *parameters = p;
    *parameters_len = left;
  }
  return 1;
}

static GCERT_Result hash_algorithm(const GCERT_Der * v, uint32_t * hash) {
  GCERT_Der oid;
  const unsigned char * parameters;
  size_t parameters_len;
  uint32_t id;

  if (!algorithm(v, &oid, &parameters, &parameters_len)) {
    return GCERT_ERR_CORRUPT;
  }
  id = gcert_digest_of_algorithm(oid.value, oid.value_len, parameters,
      parameters_len);
  if (!pss_digest(id)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  *hash = id;
  return GCERT_OK;
}

static GCERT_Result mask_algorithm(const GCERT_Der * v, uint32_t * hash) {
  GCERT_Der oid;
  GCERT_Der inner;
  const unsigned char * parameters;
  size_t parameters_len;

  if (!algorithm(v, &oid, &parameters, &parameters_len)) {
    return GCERT_ERR_CORRUPT;
  }
  if (!gcert_der_oid_is(&oid, OID_MGF1, sizeof OID_MGF1)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* MGF1's parameter, its digest, is not optional. */
  if (parameters_len == 0 || !whole_element(parameters, parameters_len, &inner)) {
    return GCERT_ERR_CORRUPT;
  }
  return hash_algorithm(&inner, hash);
}

/* A small INTEGER; anything past @p max is a value not done here. */
static GCERT_Result number(const GCERT_Der * v, size_t max, size_t * out) {
  const unsigned char * be;
  size_t n;
  size_t value = 0;
  size_t i;

  if (gcert_der_unsigned(v, &be, &n) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (n > 2u) {
    return GCERT_ERR_UNSUPPORTED;
  }
  for (i = 0; i < n; i++) {
    value = (value << 8) | be[i];
  }
  if (value > max) {
    return GCERT_ERR_UNSUPPORTED;
  }
  *out = value;
  return GCERT_OK;
}

static GCERT_Result read_fields(const unsigned char * der, size_t len,
    GCERT_PssParams * out) {
  GCERT_Der seq;
  GCERT_Der field;
  GCERT_Der inner;
  const unsigned char * p;
  size_t left;
  unsigned next = 0; /* the lowest tag still allowed */

  if (!whole_element(der, len, &seq) ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  out->hash = GSEC_RSA_SHA1;
  out->mgf_hash = GSEC_RSA_SHA1;
  out->salt_len = 20;
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Result result = GCERT_OK;
    size_t trailer = 1;

    if (gcert_der_next(&p, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.constructed != 1 ||
        field.number < next || field.number > 3 ||
        !whole_element(field.value, field.value_len, &inner)) {
      return GCERT_ERR_CORRUPT;
    }
    next = (unsigned)field.number + 1u;
    switch (field.number) {
      case 0:
        result = hash_algorithm(&inner, &out->hash);
        break;
      case 1:
        result = mask_algorithm(&inner, &out->mgf_hash);
        break;
      case 2:
        result = number(&inner, GCERT_PSS_SALT_MAX, &out->salt_len);
        break;
      default:
        /* trailerFieldBC is the only one there is. */
        result = number(&inner, 1u, &trailer);
        if (result == GCERT_OK && trailer != 1u) {
          result = GCERT_ERR_UNSUPPORTED;
        }
        break;
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_pss_params_read(const unsigned char * der, size_t len,
    GCERT_PssParams * out) {
  GCERT_Result result = read_fields(der, len, out);

  if (result != GCERT_OK) {
    memset(out, 0, sizeof *out);
  }
  return result;
}

/* An OBJECT IDENTIFIER, at @p out. */
static size_t put_oid(unsigned char * out, const unsigned char * oid, size_t len) {
  memcpy(out, oid, len);
  return gcert_der_wrap(out, len, OID);
}

/* A digest's AlgorithmIdentifier: NULL parameters for SHA-1 and SHA-2, as RFC
 * 4055 2.1 writes them in these, and none for SHA-3. */
static size_t put_hash(unsigned char * out, uint32_t hash) {
  const unsigned char * oid = NULL;
  size_t len = 0;
  size_t n;

  (void)gcert_digest_oid(hash, &oid, &len);
  n = put_oid(out, oid, len);
  if (hash == GSEC_RSA_SHA1 || hash == GSEC_RSA_SHA224 ||
      hash == GSEC_RSA_SHA256 || hash == GSEC_RSA_SHA384 ||
      hash == GSEC_RSA_SHA512) {
    out[n++] = 0x05;
    out[n++] = 0x00;
  }
  return gcert_der_wrap(out, n, 0x30);
}

size_t gcert_pss_algorithm_write(const GCERT_PssParams * p,
    unsigned char out[GCERT_PSS_ALGORITHM_MAX]) {
  size_t n = put_oid(out, gcert_oid_rsa_pss, sizeof gcert_oid_rsa_pss);
  unsigned char * params = out + n;
  size_t at = 0;
  size_t part;

  if (p->hash == 0) {
    return gcert_der_wrap(out, n, 0x30);
  }
  if (!gcert_pss_params_ok(p)) {
    return 0;
  }
  /* DER leaves out what has its default value. */
  if (p->hash != GSEC_RSA_SHA1) {
    part = put_hash(params + at, p->hash);
    at += gcert_der_wrap(params + at, part, 0xa0);
  }
  if (p->mgf_hash != GSEC_RSA_SHA1) {
    part = put_oid(params + at, OID_MGF1, sizeof OID_MGF1);
    part += put_hash(params + at + part, p->mgf_hash);
    part = gcert_der_wrap(params + at, part, 0x30);
    at += gcert_der_wrap(params + at, part, 0xa1);
  }
  if (p->salt_len != 20u) {
    unsigned char * v = params + at;
    part = 0;
    if (p->salt_len > 0xffu) {
      v[part++] = (unsigned char)(p->salt_len >> 8);
    } else if (p->salt_len > 0x7fu) {
      v[part++] = 0;
    }
    v[part++] = (unsigned char)p->salt_len;
    part = gcert_der_wrap(v, part, INTEGER);
    at += gcert_der_wrap(v, part, 0xa2);
  }
  n += gcert_der_wrap(params, at, 0x30);
  return gcert_der_wrap(out, n, 0x30);
}

int gcert_pss_allows(const GCERT_PssParams * key,
    const GCERT_PssParams * signature) {
  return key->hash == 0 ||
      (key->hash == signature->hash && key->mgf_hash == signature->mgf_hash &&
          signature->salt_len >= key->salt_len);
}

int gcert_pss_choose(const GCERT_PssParams * key, uint32_t hash,
    GCERT_PssParams * out) {
  if (!pss_digest(hash) || (key->hash != 0 && key->hash != hash)) {
    return 0;
  }
  out->hash = hash;
  out->mgf_hash = key->hash != 0 ? key->mgf_hash : hash;
  out->salt_len = gcert_digest_len(hash);
  if (key->hash != 0 && key->salt_len > out->salt_len) {
    out->salt_len = key->salt_len;
  }
  return 1;
}
