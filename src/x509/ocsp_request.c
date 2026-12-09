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
 * The OCSP request (RFC 6960 4.1, profiled by RFC 5019 2.1), its nonce
 * (RFC 8954), and the URL that carries it in a GET (RFC 6960 A.1, RFC 5019
 * section 5).
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include "../core/sec_result.h"
#include "../names/dn_int.h"
#include "../pem/b64_int.h"

#include <string.h>

/* AlgorithmIdentifier with NULL parameters, as every responder writes it
 * back (RFC 5019 2.1's example; hash_of in ocsp.c reads it with or
 * without the NULL). */
static const unsigned char ALG_SHA1[] = {
  0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00
};
static const unsigned char ALG_SHA256[] = {
  0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
  0x05, 0x00
};
static const unsigned char ALG_SHA384[] = {
  0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
  0x05, 0x00
};
static const unsigned char ALG_SHA512[] = {
  0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
  0x05, 0x00
};
/* id-pkix-ocsp-nonce, as a whole OID TLV. */
static const unsigned char OID_NONCE_TLV[] = {
  0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02
};

/* A DER writer into a fixed buffer. Every request it writes is far below
 * GCERT_OCSP_REQUEST_MAX, and `bad` catches the impossible overflow. */
typedef struct Out {
  unsigned char b[GCERT_OCSP_REQUEST_MAX];
  size_t n;
  int bad;
} Out;

static void put(Out * o, const void * p, size_t n) {
  if (o->bad || n > sizeof o->b - o->n) {
    o->bad = 1;
    return;
  }
  memcpy(o->b + o->n, p, n);
  o->n += n;
}

static void put_len(Out * o, size_t n) {
  unsigned char l[3];
  if (n < 0x80u) {
    l[0] = (unsigned char)n;
    put(o, l, 1);
  } else if (n < 0x100u) {
    l[0] = 0x81;
    l[1] = (unsigned char)n;
    put(o, l, 2);
  } else {
    l[0] = 0x82;
    l[1] = (unsigned char)(n >> 8);
    l[2] = (unsigned char)n;
    put(o, l, 3);
  }
}

static void put_tlv(Out * o, unsigned char tag, const void * p, size_t n) {
  put(o, &tag, 1);
  put_len(o, n);
  put(o, p, n);
}

/* Wrap everything written since @p from in @p tag. */
static void wrap(Out * o, size_t from, unsigned char tag) {
  unsigned char inner[GCERT_OCSP_REQUEST_MAX];
  size_t n;
  if (o->bad) {
    return;
  }
  n = o->n - from;
  memcpy(inner, o->b + from, n);
  o->n = from;
  put_tlv(o, tag, inner, n);
}

static int digest(uint32_t hash, const unsigned char * p, size_t n, unsigned char * out,
    size_t * out_len) {
  GSEC_Result r;
  switch (hash) {
    case GSEC_HMAC_SHA1:
      r = gsec_sha1(p, n, out);
      *out_len = 20;
      break;
    case GSEC_HMAC_SHA256:
      r = gsec_sha256(p, n, out);
      *out_len = 32;
      break;
    case GSEC_HMAC_SHA384:
      r = gsec_sha384(p, n, out);
      *out_len = 48;
      break;
    case GSEC_HMAC_SHA512:
      r = gsec_sha512(p, n, out);
      *out_len = 64;
      break;
    default:
      return 0;
  }
  return r == GSEC_OK;
}

GCERT_Result gcert_ocsp_request_build(const GCERT_X509 * cert,
    const GCERT_X509 * issuer, uint32_t hash, const void * nonce,
    size_t nonce_len, void * out, size_t cap, size_t * out_len) {
  Out o;
  const unsigned char * alg;
  size_t alg_len;
  unsigned char name[64];
  unsigned char key[64];
  size_t name_len = 0;
  size_t key_len = 0;
  const unsigned char * serial;
  size_t serial_len;

  if (cert == NULL || issuer == NULL || out_len == NULL || (out == NULL && cap != 0) ||
      cert->serial == NULL || cert->serial_len == 0 || cert->serial_len > 20 ||
      cert->issuer == NULL ||
      issuer->subject == NULL || issuer->key_bits == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (nonce == NULL ? nonce_len != 0 : nonce_len != GCERT_OCSP_NONCE_LEN) {
    return GCERT_ERR_INVALID;
  }
  if (hash == 0) {
    hash = GSEC_HMAC_SHA1;
  }
  switch (hash) {
    case GSEC_HMAC_SHA1:
      alg = ALG_SHA1;
      alg_len = sizeof ALG_SHA1;
      break;
    case GSEC_HMAC_SHA256:
      alg = ALG_SHA256;
      alg_len = sizeof ALG_SHA256;
      break;
    case GSEC_HMAC_SHA384:
      alg = ALG_SHA384;
      alg_len = sizeof ALG_SHA384;
      break;
    case GSEC_HMAC_SHA512:
      alg = ALG_SHA512;
      alg_len = sizeof ALG_SHA512;
      break;
    default:
      return GCERT_ERR_INVALID;
  }
  if (!gcert_dn_same(cert->issuer, cert->issuer_len, issuer->subject, issuer->subject_len)) {
    return GCERT_ERR_MISMATCH;
  }
  /* RFC 6960 4.1.1: the hash of the issuer's DN, and of the issuer's public
   * key bits. The issuer's own subject is what a responder hashes when it
   * builds its index from the CA certificate. */
  if (!digest(hash, issuer->subject, issuer->subject_len, name, &name_len) ||
      !digest(hash, issuer->key_bits, issuer->key_bits_len, key, &key_len)) {
    return GCERT_ERR_INTERNAL;
  }
  serial = cert->serial;
  serial_len = cert->serial_len;
  while (serial_len > 1 && serial[0] == 0) {
    serial++;
    serial_len--;
  }
  memset(&o, 0, sizeof o);
  /* OCSPRequest { TBSRequest { requestList { Request { CertID } } [, [2]
   * requestExtensions] } }: version is DEFAULT v1 and so absent in DER. */
  {
    size_t tbs_at = o.n;
    size_t list_at;
    size_t req_at;
    size_t id_at;
    list_at = o.n;
    req_at = o.n;
    id_at = o.n;
    put(&o, alg, alg_len);
    put_tlv(&o, 0x04, name, name_len);
    put_tlv(&o, 0x04, key, key_len);
    {
      unsigned char zero = 0;
      size_t at = o.n;
      if ((serial[0] & 0x80u) != 0) {
        put(&o, &zero, 1);
      }
      put(&o, serial, serial_len);
      wrap(&o, at, 0x02);
    }
    wrap(&o, id_at, 0x30);       /* CertID */
    wrap(&o, req_at, 0x30);      /* Request */
    wrap(&o, list_at, 0x30);     /* requestList */
    if (nonce != NULL) {
      size_t ext_at = o.n;
      size_t value_at;
      put(&o, OID_NONCE_TLV, sizeof OID_NONCE_TLV);
      value_at = o.n;
      put_tlv(&o, 0x04, nonce, nonce_len);   /* Nonce ::= OCTET STRING */
      wrap(&o, value_at, 0x04);             /* extnValue */
      wrap(&o, ext_at, 0x30);               /* Extension */
      wrap(&o, ext_at, 0x30);               /* Extensions */
      wrap(&o, ext_at, 0xa2);               /* [2] EXPLICIT */
    }
    wrap(&o, tbs_at, 0x30);      /* TBSRequest */
    wrap(&o, tbs_at, 0x30);      /* OCSPRequest */
  }
  if (o.bad) {
    return GCERT_ERR_INTERNAL;
  }
  if (o.n > cap) {
    return GCERT_ERR_LIMIT;
  }
  memcpy(out, o.b, o.n);
  *out_len = o.n;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_nonce_generate(unsigned char out[GCERT_OCSP_NONCE_LEN]) {
  GSEC_Result r;
  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  r = gsec_random_bytes(out, GCERT_OCSP_NONCE_LEN, NULL);
  if (r != GSEC_OK) {
    memset(out, 0, GCERT_OCSP_NONCE_LEN);
  }
  return gcert_from_gsec(r);
}

GCERT_Result gcert_ocsp_request_url(const char * url, size_t url_len, const void * req,
    size_t req_len, char * out, size_t cap, size_t * out_len) {
  const unsigned char * raw = (const unsigned char *)req;
  size_t need;
  size_t i;
  size_t o;
  int slash;

  if (url == NULL || url_len == 0 || req == NULL || req_len == 0 || out_len == NULL ||
      (out == NULL && cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  slash = url[url_len - 1] != '/';
  /* Measure first, so that a short buffer is refused with nothing written. */
  need = url_len + (slash ? 1u : 0u);
  for (i = 0; i < req_len; i += 3) {
    char group[4];
    size_t k;
    gcert_b64_group(raw + i, req_len - i < 3 ? req_len - i : 3, group);
    for (k = 0; k < 4; k++) {
      need += (group[k] == '+' || group[k] == '/' || group[k] == '=') ? 3u : 1u;
    }
  }
  if (need > cap) {
    return GCERT_ERR_LIMIT;
  }
  memcpy(out, url, url_len);
  o = url_len;
  if (slash) {
    out[o++] = '/';
  }
  for (i = 0; i < req_len; i += 3) {
    char group[4];
    size_t k;
    gcert_b64_group(raw + i, req_len - i < 3 ? req_len - i : 3, group);
    for (k = 0; k < 4; k++) {
      /* RFC 3986 2.1: these three are reserved in a path segment. */
      if (group[k] == '+' || group[k] == '/' || group[k] == '=') {
        out[o++] = '%';
        out[o++] = group[k] == '+' ? '2' : group[k] == '/' ? '2' : '3';
        out[o++] = group[k] == '+' ? 'B' : group[k] == '/' ? 'F' : 'D';
      } else {
        out[o++] = group[k];
      }
    }
  }
  *out_len = o;
  return GCERT_OK;
}
