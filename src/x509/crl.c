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
 * CertificateList (RFC 5280 5.1 to 5.3): the parse, which reads every CRL
 * extension and leaves the entries in the caller's buffer; the entry walk;
 * the lookup by issuer and serial; and the sorted index.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/identity.h>

#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "crl_int.h"
#include "extensions_int.h"
#include "signed.h"

#include <stdlib.h>
#include <string.h>

/* id-ce (2.5.29) arcs of the CRL and entry extensions RFC 5280 defines. */
static const unsigned char OID_AKI[] = {0x55, 0x1d, 0x23};
static const unsigned char OID_CRL_NUMBER[] = {0x55, 0x1d, 0x14};
static const unsigned char OID_IDP[] = {0x55, 0x1d, 0x1c};
static const unsigned char OID_DELTA[] = {0x55, 0x1d, 0x1b};
static const unsigned char OID_FRESHEST[] = {0x55, 0x1d, 0x2e};
static const unsigned char OID_AIA[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01};
static const unsigned char OID_EXPIRED_CERTS[] = {0x55, 0x1d, 0x3c};
static const unsigned char OID_REASON[] = {0x55, 0x1d, 0x15};
static const unsigned char OID_INVALIDITY[] = {0x55, 0x1d, 0x18};
static const unsigned char OID_CERT_ISSUER[] = {0x55, 0x1d, 0x1d};

/* CRLReason removeFromCRL; reason 7 is unassigned. */
#define REASON_MAX 10
#define REASON_UNASSIGNED 7

static int strip_zeros(const unsigned char ** p, size_t * n) {
  while (*n > 1 && (*p)[0] == 0) {
    (*p)++;
    (*n)--;
  }
  return 1;
}

/* The first differing byte of two equal-length runs, by a loop over all of
 * them: these are public bytes, but the library spells an ordering compare
 * one way everywhere, so that no early-exit compare is there to be copied. */
static int run_cmp(const unsigned char * a, const unsigned char * b, size_t n) {
  int c = 0;
  size_t i;
  for (i = 0; i < n; i++) {
    if (c == 0 && a[i] != b[i]) {
      c = a[i] < b[i] ? -1 : 1;
    }
  }
  return c;
}

int gcert_crl_bytes_cmp(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  size_t n = a_len < b_len ? a_len : b_len;
  int c;
  if (a == NULL || b == NULL) {
    return (a != NULL) - (b != NULL);
  }
  c = run_cmp(a, b, n);
  if (c != 0) {
    return c;
  }
  return a_len < b_len ? -1 : a_len > b_len ? 1 : 0;
}

int gcert_crl_number_cmp(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  strip_zeros(&a, &a_len);
  strip_zeros(&b, &b_len);
  if (a_len != b_len) {
    return a_len < b_len ? -1 : 1;
  }
  return run_cmp(a, b, a_len);
}

static GCERT_Result whole(const unsigned char * p, size_t n, GCERT_Der * out) {
  if (p == NULL || n == 0 || gcert_der_tlv(p, n, out) != GCERT_OK || out->total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* One Extension: its extnID, criticality and extnValue's contents. */
static GCERT_Result extension(const GCERT_Der * ext, GCERT_Der * oid, int * critical,
    GCERT_Der * value) {
  const unsigned char * p;
  size_t left;
  GCERT_Der field;

  if (!gcert_der_is(ext, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = ext->value;
  left = ext->value_len;
  if (gcert_der_next(&p, &left, oid) != GCERT_OK || gcert_der_oid_ok(oid) != GCERT_OK ||
      gcert_der_next(&p, &left, &field) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  *critical = 0;
  if (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 1)) {
    /* DER leaves the FALSE default out, but an explicit FALSE is accepted
     * as not critical, as the certificate parser accepts it. */
    if (field.value_len != 1 || (field.value[0] != 0 && field.value[0] != 0xff)) {
      return GCERT_ERR_CORRUPT;
    }
    *critical = field.value[0] == 0xff;
    if (gcert_der_next(&p, &left, &field) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  if (left != 0 || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_CORRUPT;
  }
  *value = field;
  return GCERT_OK;
}

/* RFC 5280 5.2 and 5.3: an extnID appears at most once. Every extension
 * before @p end in @p body has been read by extension(), so this walk cannot
 * fail; the caller has bounded the count, so the comparison is bounded. */
static int repeated(const unsigned char * body, const unsigned char * end,
    const GCERT_Der * oid) {
  const unsigned char * p = body;
  size_t left = (size_t)(end - body);
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der other;
    const unsigned char * ep;
    size_t eleft;
    if (gcert_der_next(&p, &left, &ext) != GCERT_OK) {
      return 0;
    }
    ep = ext.value;
    eleft = ext.value_len;
    if (gcert_der_next(&ep, &eleft, &other) != GCERT_OK) {
      return 0;
    }
    if (gcert_der_eq(other.value, other.value_len, oid->value, oid->value_len)) {
      return 1;
    }
  }
  return 0;
}

/* A cRLNumber or BaseCRLNumber: a non-negative INTEGER of at most 20 octets,
 * the whole extension value. */
static GCERT_Result crl_number(const GCERT_Der * value, const unsigned char ** be,
    size_t * be_len) {
  GCERT_Der num;
  if (whole(value->value, value->value_len, &num) != GCERT_OK ||
      gcert_der_unsigned(&num, be, be_len) != GCERT_OK || *be_len > GCERT_CRL_NUMBER_MAX) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* AuthorityKeyIdentifier: keyIdentifier [0], authorityCertIssuer [1],
 * authorityCertSerialNumber [2], in order, each at most once. */
static GCERT_Result aki(const GCERT_Der * value, GCERT_Crl * out) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  int last = -1;

  if (whole(value->value, value->value_len, &seq) != GCERT_OK ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der field;
    if (gcert_der_next(&p, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.number > 2 ||
        (int)field.number <= last) {
      return GCERT_ERR_CORRUPT;
    }
    last = (int)field.number;
    if (field.number == 0) {
      if (field.constructed != 0) {
        return GCERT_ERR_CORRUPT;
      }
      if (field.value_len != 0) {
        out->aki = field.value;
        out->aki_len = field.value_len;
      }
    } else if (field.number == 1) {
      /* authorityCertIssuer: GeneralNames, IMPLICIT, so constructed. */
      if (field.constructed != 1 ||
          gcert_ext_general_names_ok(field.value, field.value_len) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    } else if (field.constructed != 0 || field.value_len == 0) {
      /* authorityCertSerialNumber: an INTEGER, IMPLICIT, so primitive. */
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* issuingDistributionPoint (RFC 5280 5.2.5). Its fields are IMPLICIT, so a
 * BOOLEAN is a primitive [n] holding one octet, and DER leaves a FALSE
 * default out: a present one must be TRUE. */
static GCERT_Result idp(const GCERT_Der * value, GCERT_Crl * out) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  int last = -1;
  GCERT_CrlIdp got;

  if (whole(value->value, value->value_len, &seq) != GCERT_OK ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&got, 0, sizeof got);
  got.name_kind = GCERT_DP_NAME_NONE;
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der field;
    if (gcert_der_next(&p, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.number > 5 ||
        (int)field.number <= last) {
      return GCERT_ERR_CORRUPT;
    }
    last = (int)field.number;
    switch (field.number) {
      case 0:
        if (gcert_ext_dp_name(&field, &got.name_kind, &got.name, &got.name_len) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        break;
      case 3:
        if (gcert_ext_reasons_read(&field, &got.only_some_reasons) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        got.only_some_reasons_set = 1;
        break;
      default:
        if (field.constructed != 0 || field.value_len != 1 || field.value[0] != 0xff) {
          return GCERT_ERR_CORRUPT;
        }
        if (field.number == 1) {
          got.only_user_certs = 1;
        } else if (field.number == 2) {
          got.only_ca_certs = 1;
        } else if (field.number == 4) {
          got.indirect_crl = 1;
        } else {
          got.only_attribute_certs = 1;
        }
        break;
    }
  }
  if (got.only_user_certs + got.only_ca_certs + got.only_attribute_certs > 1) {
    return GCERT_ERR_CORRUPT;
  }
  out->idp_set = 1;
  out->idp = got;
  out->idp_value = value->value;
  out->idp_value_len = value->value_len;
  return GCERT_OK;
}

/* crlExtensions' contents: [0] EXPLICIT Extensions. */
static GCERT_Result crl_extensions(const GCERT_Der * wrapper, GCERT_Crl * out) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  size_t count = 0;
  GCERT_Result result;

  if (wrapper->constructed != 1 || whole(wrapper->value, wrapper->value_len, &seq) != GCERT_OK ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  /* The count first, so the repeat check below is bounded before it runs. */
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der ext;
    if (gcert_der_next(&p, &left, &ext) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (++count > GCERT_X509_EXTENSIONS_MAX) {
      return GCERT_ERR_LIMIT;
    }
  }
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der oid;
    GCERT_Der value;
    int critical;
    const unsigned char * here = p;
    if (gcert_der_next(&p, &left, &ext) != GCERT_OK ||
        extension(&ext, &oid, &critical, &value) != GCERT_OK ||
        repeated(seq.value, here, &oid)) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_oid_is(&oid, OID_AKI, sizeof OID_AKI)) {
      result = aki(&value, out);
    } else if (gcert_der_oid_is(&oid, OID_CRL_NUMBER, sizeof OID_CRL_NUMBER)) {
      result = crl_number(&value, &out->crl_number, &out->crl_number_len);
      out->crl_number_set = result == GCERT_OK;
    } else if (gcert_der_oid_is(&oid, OID_IDP, sizeof OID_IDP)) {
      result = idp(&value, out);
      out->idp_critical = critical;
    } else if (gcert_der_oid_is(&oid, OID_DELTA, sizeof OID_DELTA)) {
      result = crl_number(&value, &out->base_crl_number, &out->base_crl_number_len);
      out->delta = result == GCERT_OK;
      out->delta_critical = critical;
    } else if (gcert_der_oid_is(&oid, OID_FRESHEST, sizeof OID_FRESHEST)) {
      result = gcert_ext_dp_list_ok(value.value, value.value_len);
      out->freshest_crl = value.value;
      out->freshest_crl_len = value.value_len;
    } else if (gcert_der_oid_is(&oid, OID_EXPIRED_CERTS, sizeof OID_EXPIRED_CERTS)) {
      GCERT_Der when;
      result = gcert_der_tlv(value.value, value.value_len, &when) == GCERT_OK &&
              when.total_len == value.value_len &&
              gcert_der_is(&when, GCERT_DER_UNIVERSAL, 0, 24)
          ? gcert_der_time(&when, &out->expired_certs_since) : GCERT_ERR_CORRUPT;
      out->expired_certs_set = result == GCERT_OK;
      if (result != GCERT_OK) {
        /* One that cannot be read says nothing: the list is as it would be
         * with an extension not known here. */
        out->expired_certs_since = 0;
        if (critical) {
          out->unusable_critical = 1;
        }
        result = GCERT_OK;
      }
    } else if (gcert_der_oid_is(&oid, OID_AIA, sizeof OID_AIA)) {
      result = gcert_ext_aia_ok(value.value, value.value_len);
      out->aia = value.value;
      out->aia_len = value.value_len;
    } else {
      /* RFC 5280 5.2: a critical extension not understood means the list
       * MUST NOT be used. Not a broken encoding, so the parse goes on and
       * says so. */
      if (critical) {
        out->unusable_critical = 1;
      }
      result = GCERT_OK;
    }
    if (result != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_crl_parse(const void * der, size_t len, const GCERT_Limits * limits,
    GCERT_Crl * out) {
  GCERT_Der seq;
  GCERT_Der tbs;
  GCERT_Der alg;
  GCERT_Der sig;
  GCERT_Der field;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  const unsigned char * bits;
  size_t bits_len;
  uint32_t inner_key;
  uint32_t inner_hash;
  const unsigned char * inner_alg = NULL;
  size_t inner_alg_len = 0;
  const unsigned char * outer_alg;
  uint32_t max_bytes = GCERT_CRL_BYTES_DEFAULT;
  int v2 = 0;

  if (out == NULL || (der == NULL && len != 0)) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (limits != NULL && limits->max_crl_bytes != 0) {
    max_bytes = limits->max_crl_bytes;
  }
  if (len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (len > max_bytes) {
    return GCERT_ERR_LIMIT;
  }
  result = gcert_der_tlv(der, len, &seq);
  if (result != GCERT_OK || seq.total_len != len ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&p, &left, &tbs);
  if (result != GCERT_OK || !gcert_der_is(&tbs, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->tbs = p - tbs.total_len;
  out->tbs_len = tbs.total_len;
  if (gcert_der_next(&p, &left, &alg) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  outer_alg = p - alg.total_len;
  if (gcert_der_next(&p, &left, &sig) != GCERT_OK || left != 0) {
    return GCERT_ERR_CORRUPT;
  }

  /* TBSCertList: version (v2) OPTIONAL, signature, issuer, thisUpdate,
   * nextUpdate OPTIONAL, revokedCertificates OPTIONAL, crlExtensions [0]
   * OPTIONAL. */
  p = tbs.value;
  left = tbs.value_len;
  if (gcert_der_next(&p, &left, &field) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 2)) {
    const unsigned char * be;
    size_t be_len;
    result = gcert_der_unsigned(&field, &be, &be_len);
    if (result != GCERT_OK || be_len != 1 || be[0] != 1 ||
        gcert_der_next(&p, &left, &field) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    v2 = 1;
  }
  result = x509_sig_alg(&field, &inner_key, &inner_hash, &out->sig_pss);
  if (result != GCERT_OK) {
    return result;
  }
  inner_alg = p - field.total_len;
  inner_alg_len = field.total_len;
  if (gcert_der_next(&p, &left, &field) != GCERT_OK ||
      !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->issuer = p - field.total_len;
  out->issuer_len = field.total_len;
  if (gcert_der_next(&p, &left, &field) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_time(&field, &out->this_update);
  if (result != GCERT_OK) {
    return result;
  }
  if (left != 0) {
    if (gcert_der_next(&p, &left, &field) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 23) ||
        gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 24)) {
      result = gcert_der_time(&field, &out->next_update);
      if (result != GCERT_OK) {
        return result;
      }
      out->next_set = 1;
      field.total_len = 0;  /* consumed */
      if (left != 0 && gcert_der_next(&p, &left, &field) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
    if (field.total_len != 0 && gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
      out->revoked = field.value;
      out->revoked_len = field.value_len;
      field.total_len = 0;
      if (left != 0 && gcert_der_next(&p, &left, &field) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
    if (field.total_len != 0) {
      /* RFC 5280 5.1.2.1: extensions only in a v2 list. */
      if (field.tag_class != GCERT_DER_CONTEXT || field.number != 0 || left != 0 || !v2) {
        return GCERT_ERR_CORRUPT;
      }
      result = crl_extensions(&field, out);
      if (result != GCERT_OK) {
        return result;
      }
    }
  }
  /* RFC 5280 5.2.4: a delta CRL MUST carry a cRLNumber. Without one there is
   * no way to place it after a complete list, so it may not be used. */
  if (out->delta && !out->crl_number_set) {
    out->unusable_critical = 1;
  }
  result = x509_sig_alg(&alg, &out->sig_key, &out->sig_hash, &out->sig_pss);
  /* RFC 5280 5.1.1.2: the same identifier, and with parameters to differ in,
   * the same bytes. */
  if (result != GCERT_OK || out->sig_key != inner_key || out->sig_hash != inner_hash ||
      (inner_key == GCERT_X509_RSA_PSS &&
          !gcert_der_eq(outer_alg, alg.total_len, inner_alg, inner_alg_len))) {
    return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
  }
  result = gcert_der_signature_payload(&sig, &bits, &bits_len);
  if (result != GCERT_OK) {
    return result;
  }
  return x509_sig_bits(out->sig_key, bits, bits_len, &out->sig, &out->sig_len,
      out->ecdsa_raw);
}

GCERT_Result gcert_crl_signed_by(const GCERT_Crl * crl, const GCERT_X509 * issuer) {
  if (crl == NULL || crl->tbs == NULL) {
    return GCERT_ERR_INVALID;
  }
  return x509_sig_verify(crl->sig_key, crl->sig_hash, &crl->sig_pss, crl->sig,
      crl->sig_len,
      crl->tbs, crl->tbs_len, issuer);
}

GCERT_Result gcert_crl_freshest_next(const GCERT_Crl * crl, size_t * cursor,
    GCERT_DistPoint * out) {
  if (crl == NULL || cursor == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (crl->freshest_crl == NULL) {
    return crl->freshest_crl_len != 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_FORMAT;
  }
  return gcert_ext_dp_list_next(crl->freshest_crl, crl->freshest_crl_len, cursor, out);
}

GCERT_Result gcert_crl_aia_next(const GCERT_Crl * crl, size_t * cursor,
    GCERT_AccessDescription * out) {
  if (crl == NULL || cursor == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (crl->aia == NULL) {
    return crl->aia_len != 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_FORMAT;
  }
  return gcert_ext_aia_next(crl->aia, crl->aia_len, cursor, out);
}

/* --- Entries --------------------------------------------------------------- */

/* ReasonFlags bit 6, certificateHold (RFC 5280 4.2.1.13). */
#define REASON_FLAG_HOLD (1u << 6)

/* A serial: any minimally encoded INTEGER (gcert_der_next has refused a
 * non-minimal one). A positive one is reported as its magnitude. */
static GCERT_Result entry_serial(const GCERT_Der * num, GCERT_CrlEntry * out) {
  if (!gcert_der_is(num, GCERT_DER_UNIVERSAL, 0, 2) || num->value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if ((num->value[0] & 0x80u) != 0) {
    if (num->value_len >= 2 && num->value[0] == 0xff && (num->value[1] & 0x80u) != 0) {
      return GCERT_ERR_CORRUPT;  /* not minimal */
    }
    out->negative = 1;
    out->serial = num->value;
    out->serial_len = num->value_len;
    return GCERT_OK;
  }
  return gcert_der_unsigned(num, &out->serial, &out->serial_len) == GCERT_OK
      ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* crlEntryExtensions: Extensions, a SEQUENCE SIZE (1..MAX). */
static GCERT_Result entry_extensions(const GCERT_Der * seq, GCERT_CrlEntry * out,
    const unsigned char ** carry, size_t * carry_len) {
  const unsigned char * p;
  size_t left;
  size_t count = 0;

  if (!gcert_der_is(seq, GCERT_DER_UNIVERSAL, 1, 16) || seq->value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq->value;
  left = seq->value_len;
  while (left != 0) {
    GCERT_Der ext;
    if (gcert_der_next(&p, &left, &ext) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    /* Counted before any two are compared: the repeat check is quadratic,
     * and it runs for every entry of a list that may hold millions. */
    if (++count > GCERT_CRL_ENTRY_EXTENSIONS_MAX) {
      return GCERT_ERR_LIMIT;  /* as too many CRL extensions is */
    }
  }
  p = seq->value;
  left = seq->value_len;
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der oid;
    GCERT_Der value;
    GCERT_Der inner;
    int critical;
    const unsigned char * here = p;
    if (gcert_der_next(&p, &left, &ext) != GCERT_OK ||
        extension(&ext, &oid, &critical, &value) != GCERT_OK ||
        repeated(seq->value, here, &oid)) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_oid_is(&oid, OID_REASON, sizeof OID_REASON)) {
      /* CRLReason ::= ENUMERATED, 0 to 10, 7 unassigned. */
      if (whole(value.value, value.value_len, &inner) != GCERT_OK ||
          !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 10) || inner.value_len != 1 ||
          inner.value[0] > REASON_MAX || inner.value[0] == REASON_UNASSIGNED) {
        return GCERT_ERR_CORRUPT;
      }
      out->reason_code = inner.value[0];
    } else if (gcert_der_oid_is(&oid, OID_INVALIDITY, sizeof OID_INVALIDITY)) {
      if (whole(value.value, value.value_len, &inner) != GCERT_OK ||
          !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 24) ||
          gcert_der_time(&inner, &out->invalidity_date) != GCERT_OK) {
        /* The entry still revokes, as an OCSP answer with such a date does:
         * refusing the list would lose every revocation on it. */
        out->invalidity_date = 0;
        out->invalidity_unreadable = 1;
      }
    } else if (gcert_der_oid_is(&oid, OID_CERT_ISSUER, sizeof OID_CERT_ISSUER)) {
      if (whole(value.value, value.value_len, &inner) != GCERT_OK ||
          !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 1, 16) ||
          gcert_ext_general_names_ok(inner.value, inner.value_len) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      out->has_cert_issuer = 1;
      *carry = inner.value;
      *carry_len = inner.value_len;
    } else if (critical) {
      out->critical_unknown = 1;
    }
  }
  return GCERT_OK;
}

/* Does the TBSCertList open with a version, which only v2 carries? */
static int is_v2(const GCERT_Crl * crl) {
  GCERT_Der tbs;
  GCERT_Der first;
  const unsigned char * p;
  size_t left;
  if (gcert_der_tlv(crl->tbs, crl->tbs_len, &tbs) != GCERT_OK) {
    return 0;
  }
  p = tbs.value;
  left = tbs.value_len;
  return gcert_der_next(&p, &left, &first) == GCERT_OK &&
      gcert_der_is(&first, GCERT_DER_UNIVERSAL, 0, 2);
}

/* Is an entry of @p crl with @p reason a permanent revocation: see
 * GCERT_CrlEntry::permanent. */
static int entry_permanent(const GCERT_Crl * crl, int reason) {
  if (reason > 0) {
    return gcert_crl_reason_permanent(reason);
  }
  return !(crl->idp_set && crl->idp.only_some_reasons_set &&
      (crl->idp.only_some_reasons & REASON_FLAG_HOLD) != 0);
}

GCERT_Result gcert_crl_entry_next(const GCERT_Crl * crl, size_t * cursor,
    const unsigned char ** carry, size_t * carry_len, GCERT_CrlEntry * out) {
  const unsigned char * p;
  size_t left;
  GCERT_Der entry;
  GCERT_Der field;
  const unsigned char * ep;
  size_t eleft;
  GCERT_CrlEntry got;
  GCERT_Result result;

  if (*cursor > crl->revoked_len) {
    return GCERT_ERR_CORRUPT;
  }
  if (*cursor == crl->revoked_len) {
    return GCERT_ERR_FORMAT;
  }
  p = crl->revoked + *cursor;
  left = crl->revoked_len - *cursor;
  if (gcert_der_next(&p, &left, &entry) != GCERT_OK ||
      !gcert_der_is(&entry, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&got, 0, sizeof got);
  got.reason_code = -1;
  got.at = *cursor;
  ep = entry.value;
  eleft = entry.value_len;
  if (gcert_der_next(&ep, &eleft, &field) != GCERT_OK || entry_serial(&field, &got) != GCERT_OK ||
      gcert_der_next(&ep, &eleft, &field) != GCERT_OK ||
      gcert_der_time(&field, &got.revoked_at) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (eleft != 0) {
    /* RFC 5280 5.1.2.1: entry extensions only in a v2 list. */
    if (gcert_der_next(&ep, &eleft, &field) != GCERT_OK || eleft != 0 || !is_v2(crl)) {
      return GCERT_ERR_CORRUPT;
    }
    result = entry_extensions(&field, &got, carry, carry_len);
    if (result != GCERT_OK) {
      return result;
    }
  }
  got.permanent = entry_permanent(crl, got.reason_code);
  got.issuer = *carry;
  got.issuer_len = *carry_len;
  *out = got;
  *cursor = (size_t)(p - crl->revoked);
  return GCERT_OK;
}

int gcert_crl_names_hold_dn(const unsigned char * names, size_t names_len,
    const unsigned char * name, size_t name_len) {
  size_t cursor = 0;
  unsigned choice;
  const unsigned char * v;
  size_t vlen;
  while (gcert_general_names_next(names, names_len, &cursor, &choice, &v, &vlen) == GCERT_OK) {
    if (choice == GCERT_SAN_DIRECTORY && gcert_dn_same(v, vlen, name, name_len)) {
      return 1;
    }
  }
  return 0;
}

/* Is @p e about the certificate with this issuer and serial? */
static int entry_is(const GCERT_Crl * crl, const GCERT_CrlEntry * e,
    const unsigned char * cert_issuer, size_t cert_issuer_len, const unsigned char * serial,
    size_t serial_len) {
  if (e->negative || gcert_crl_number_cmp(e->serial, e->serial_len, serial, serial_len) != 0) {
    return 0;
  }
  if (e->issuer == NULL) {
    return gcert_dn_same(crl->issuer, crl->issuer_len, cert_issuer, cert_issuer_len);
  }
  return gcert_crl_names_hold_dn(e->issuer, e->issuer_len, cert_issuer, cert_issuer_len);
}

/* --- The index ------------------------------------------------------------- */

typedef struct IndexEntry {
  const unsigned char * serial;   /* magnitude, leading zeros stripped */
  uint32_t serial_len : 31;
  uint32_t permanent : 1;         /* GCERT_CrlEntry::permanent */
  uint32_t group;                 /* index into groups */
  size_t at;                      /* offset of the entry in GCERT_Crl::revoked */
} IndexEntry;

typedef struct Group {
  const unsigned char * issuer;   /* certificateIssuer contents, or NULL for the list's issuer */
  size_t issuer_len;
  size_t first;                   /* first entry of this group, once sorted */
  size_t count;
} Group;

struct GCERT_CrlIndex {
  const GCERT_Allocator * alloc;
  const unsigned char * revoked;  /* the list this indexes */
  size_t revoked_len;
  IndexEntry * entries;
  size_t count;
  Group * groups;
  size_t group_count;
  int critical_unknown;
  int cert_issuer_seen;
  int has_permanent;              /* some entry is permanent */
  int twice;                      /* some certificate may have two entries */
};

/* Name comparisons an index build may spend on finding a certificate entered
 * twice under two encodings of one issuer: past it the list is taken to have
 * one. The list is not authenticated yet, so its author must not choose the
 * cost. */
#define TWICE_COMPARES 1024u

int gcert_crl_reason_permanent(int reason) {
  return reason > 0 && reason != 6 /* certificateHold */ && reason != 8 /* removeFromCRL */;
}

#define bytes_cmp gcert_crl_bytes_cmp

static int serial_cmp(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  if (a_len != b_len) {
    return a_len < b_len ? -1 : 1;
  }
  return run_cmp(a, b, a_len);
}

static int group_order(const void * x, const void * y) {
  const Group * a = (const Group *)x;
  const Group * b = (const Group *)y;
  int c = bytes_cmp(a->issuer, a->issuer_len, b->issuer, b->issuer_len);
  if (c != 0) {
    return c;
  }
  /* Raw groups of equal bytes keep their order (first holds their first). */
  return a->first < b->first ? -1 : a->first > b->first ? 1 : 0;
}

static int entry_order(const void * x, const void * y) {
  const IndexEntry * a = (const IndexEntry *)x;
  const IndexEntry * b = (const IndexEntry *)y;
  if (a->group != b->group) {
    return a->group < b->group ? -1 : 1;
  }
  return serial_cmp(a->serial, a->serial_len, b->serial, b->serial_len);
}

/* By serial alone, then by group. */
static int entry_serial_order(const void * x, const void * y) {
  const IndexEntry * a = (const IndexEntry *)x;
  const IndexEntry * b = (const IndexEntry *)y;
  int c = serial_cmp(a->serial, a->serial_len, b->serial, b->serial_len);
  return c != 0 ? c : a->group < b->group ? -1 : a->group > b->group ? 1 : 0;
}

/* May a certificate's issuer be named by both groups? */
static int groups_meet(const GCERT_Crl * crl, const Group * a, const Group * b, size_t * spent) {
  size_t cursor = 0;
  unsigned choice;
  const unsigned char * v;
  size_t vlen;
  if (a->issuer == NULL) {
    const Group * t = a;
    a = b;
    b = t;
  }
  if (a->issuer == NULL) {
    return 1;
  }
  while (gcert_general_names_next(a->issuer, a->issuer_len, &cursor, &choice, &v, &vlen) ==
      GCERT_OK) {
    size_t bc = 0;
    unsigned other;
    const unsigned char * bv = crl->issuer;
    size_t blen = crl->issuer_len;
    if (choice != GCERT_SAN_DIRECTORY) {
      continue;
    }
    while (b->issuer == NULL ||
        gcert_general_names_next(b->issuer, b->issuer_len, &bc, &other, &bv, &blen) == GCERT_OK) {
      if (++*spent > TWICE_COMPARES ||
          ((b->issuer == NULL || other == GCERT_SAN_DIRECTORY) &&
              gcert_dn_same(v, vlen, bv, blen))) {
        return 1;
      }
      if (b->issuer == NULL) {
        break;
      }
    }
  }
  return 0;
}

/* With the entries of @p idx in entry_serial_order: may two of them, in
 * different groups, be one certificate's? */
static int twice_across(const GCERT_Crl * crl, const GCERT_CrlIndex * idx) {
  size_t spent = 0;
  size_t i;
  size_t j;
  for (i = 0; i < idx->count; i++) {
    for (j = i + 1; j < idx->count && serial_cmp(idx->entries[i].serial,
             idx->entries[i].serial_len, idx->entries[j].serial,
             idx->entries[j].serial_len) == 0; j++) {
      if (++spent > TWICE_COMPARES || idx->entries[i].group == idx->entries[j].group ||
          groups_meet(crl, &idx->groups[idx->entries[i].group],
              &idx->groups[idx->entries[j].group], &spent)) {
        return 1;
      }
    }
  }
  return 0;
}

size_t gcert_crl_index_bytes(const GCERT_CrlIndex * index) {
  if (index == NULL) {
    return 0;
  }
  return sizeof *index + index->count * sizeof *index->entries +
      index->group_count * sizeof *index->groups;
}

void gcert_crl_index_free(GCERT_CrlIndex * index) {
  const GCERT_Allocator * a;
  if (index == NULL) {
    return;
  }
  a = index->alloc;
  if (index->entries != NULL) {
    a->free_fn(a->ctx, index->entries);
  }
  if (index->groups != NULL) {
    a->free_fn(a->ctx, index->groups);
  }
  a->free_fn(a->ctx, index);
}

GCERT_Result gcert_crl_index_build(const GCERT_Crl * crl, const GCERT_Limits * limits,
    const GCERT_Allocator * alloc, GCERT_CrlIndex ** out) {
  GCERT_CrlIndex * idx;
  uint32_t max_entries = GCERT_CRL_ENTRIES_DEFAULT;
  size_t cursor = 0;
  const unsigned char * carry = NULL;
  size_t carry_len = 0;
  size_t walked = 0;
  size_t cap = 0;
  size_t group_cap = 0;
  size_t * remap = NULL;
  size_t i;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (crl == NULL || crl->tbs == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (alloc == NULL) {
    alloc = gcert_allocator_default();
  }
  if (limits != NULL && limits->max_crl_entries != 0) {
    max_entries = limits->max_crl_entries;
  }
  idx = (GCERT_CrlIndex *)alloc->calloc_fn(alloc->ctx, 1, sizeof *idx);
  if (idx == NULL) {
    return GCERT_ERR_OOM;
  }
  idx->alloc = alloc;
  idx->revoked = crl->revoked;
  idx->revoked_len = crl->revoked_len;

  for (;;) {
    GCERT_CrlEntry e;
    const unsigned char * before = carry;
    result = gcert_crl_entry_next(crl, &cursor, &carry, &carry_len, &e);
    if (result == GCERT_ERR_FORMAT) {
      break;
    }
    if (result != GCERT_OK) {
      goto fail;
    }
    if (++walked > max_entries) {
      result = GCERT_ERR_LIMIT;
      goto fail;
    }
    idx->critical_unknown |= e.critical_unknown;
    idx->cert_issuer_seen |= e.has_cert_issuer;
    /* A new certificateIssuer, or the first entry, opens a raw group. */
    if (idx->group_count == 0 || e.has_cert_issuer || before != carry) {
      if (idx->group_count == group_cap) {
        size_t next = group_cap == 0 ? 4 : group_cap * 2;
        Group * g;
        /* A caller may raise max_crl_entries past what a 32-bit size can
         * hold as a table; that is a bound reached, not memory exhausted. */
        if (next > ((size_t)-1) / sizeof *g) {
          result = GCERT_ERR_LIMIT;
          goto fail;
        }
        g = (Group *)alloc->realloc_fn(alloc->ctx, idx->groups, next * sizeof *g);
        if (g == NULL) {
          result = GCERT_ERR_OOM;
          goto fail;
        }
        idx->groups = g;
        group_cap = next;
      }
      idx->groups[idx->group_count].issuer = e.issuer;
      idx->groups[idx->group_count].issuer_len = e.issuer_len;
      idx->groups[idx->group_count].first = idx->group_count;
      idx->groups[idx->group_count].count = 0;
      idx->group_count++;
    }
    if (e.negative) {
      continue;  /* checked, and matches no certificate */
    }
    idx->has_permanent |= e.permanent;
    if (idx->count == cap) {
      size_t next = cap == 0 ? 64 : cap * 2;
      IndexEntry * v;
      if (next > max_entries) {
        next = max_entries;
      }
      if (next > ((size_t)-1) / sizeof *v) {
        result = GCERT_ERR_LIMIT;
        goto fail;
      }
      v = (IndexEntry *)alloc->realloc_fn(alloc->ctx, idx->entries, next * sizeof *v);
      if (v == NULL) {
        result = GCERT_ERR_OOM;
        goto fail;
      }
      idx->entries = v;
      cap = next;
    }
    strip_zeros(&e.serial, &e.serial_len);
    if (e.serial_len > 0x7fffffffu) {
      result = GCERT_ERR_LIMIT;
      goto fail;
    }
    idx->entries[idx->count].serial = e.serial;
    idx->entries[idx->count].permanent = e.permanent != 0;
    idx->entries[idx->count].serial_len = (uint32_t)e.serial_len;
    idx->entries[idx->count].group = (uint32_t)(idx->group_count - 1);
    idx->entries[idx->count].at = e.at;
    idx->count++;
  }

  /* One group per distinct encoded issuer: sort the raw groups by their
   * bytes, and map each raw group to the first of its kind. */
  if (idx->group_count != 0) {
    size_t distinct = 0;
    remap = (size_t *)alloc->calloc_fn(alloc->ctx, idx->group_count, sizeof *remap);
    if (remap == NULL) {
      result = GCERT_ERR_OOM;
      goto fail;
    }
    qsort(idx->groups, idx->group_count, sizeof *idx->groups, group_order);
    for (i = 0; i < idx->group_count; i++) {
      if (i != 0 && bytes_cmp(idx->groups[i].issuer, idx->groups[i].issuer_len,
              idx->groups[distinct - 1].issuer, idx->groups[distinct - 1].issuer_len) == 0) {
        remap[idx->groups[i].first] = distinct - 1;
        continue;
      }
      remap[idx->groups[i].first] = distinct;
      idx->groups[distinct] = idx->groups[i];
      distinct++;
    }
    idx->group_count = distinct;
    for (i = 0; i < idx->count; i++) {
      idx->entries[i].group = (uint32_t)remap[idx->entries[i].group];
    }
    alloc->free_fn(alloc->ctx, remap);
    remap = NULL;
  }
  if (idx->count != 0) {
    if (idx->group_count > 1) {
      qsort(idx->entries, idx->count, sizeof *idx->entries, entry_serial_order);
      idx->twice = twice_across(crl, idx);
    }
    qsort(idx->entries, idx->count, sizeof *idx->entries, entry_order);
    for (i = 1; i < idx->count; i++) {
      idx->twice |= entry_order(&idx->entries[i - 1], &idx->entries[i]) == 0;
    }
  }
  for (i = 0; i < idx->group_count; i++) {
    idx->groups[i].first = 0;
    idx->groups[i].count = 0;
  }
  for (i = 0; i < idx->count; i++) {
    Group * g = &idx->groups[idx->entries[i].group];
    if (g->count == 0) {
      g->first = i;
    }
    g->count++;
  }
  /* Two entries for one certificate are refused by the lookup that asks about
   * it, as the walk refuses them: a list is not refused here for a duplicate
   * nobody asked about, only marked (gcert_crl_index_could_decide). */
  *out = idx;
  return GCERT_OK;

fail:
  if (remap != NULL) {
    alloc->free_fn(alloc->ctx, remap);
  }
  gcert_crl_index_free(idx);
  return result;
}

/* Re-read the entry at @p at; the issuer in effect is the caller's. */
static GCERT_Result entry_at(const GCERT_Crl * crl, size_t at, const unsigned char * issuer,
    size_t issuer_len, GCERT_CrlEntry * out) {
  size_t cursor = at;
  const unsigned char * carry = issuer;
  size_t carry_len = issuer_len;
  GCERT_Result result = gcert_crl_entry_next(crl, &cursor, &carry, &carry_len, out);
  if (result != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->issuer = issuer;
  out->issuer_len = issuer_len;
  return GCERT_OK;
}

GCERT_Result gcert_crl_lookup(const GCERT_Crl * crl, const GCERT_CrlIndex * index,
    const unsigned char * cert_issuer, size_t cert_issuer_len, const unsigned char * serial,
    size_t serial_len, GCERT_CrlLookup * out) {
  GCERT_Result result;

  memset(out, 0, sizeof *out);
  strip_zeros(&serial, &serial_len);
  if (index != NULL) {
    size_t g;
    if (index->revoked != crl->revoked || index->revoked_len != crl->revoked_len) {
      return GCERT_ERR_INVALID;
    }
    out->critical_unknown = index->critical_unknown;
    out->cert_issuer_seen = index->cert_issuer_seen;
    for (g = 0; g < index->group_count; g++) {
      const Group * grp = &index->groups[g];
      size_t lo = grp->first;
      size_t hi = grp->first + grp->count;   /* the search is over [lo, hi) */
      int match = grp->issuer == NULL
          ? gcert_dn_same(crl->issuer, crl->issuer_len, cert_issuer, cert_issuer_len)
          : gcert_crl_names_hold_dn(grp->issuer, grp->issuer_len, cert_issuer, cert_issuer_len);
      if (!match) {
        continue;
      }
      while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const IndexEntry * e = &index->entries[mid];
        int c = serial_cmp(e->serial, e->serial_len, serial, serial_len);
        if (c == 0) {
          GCERT_CrlEntry got;
          /* Sorted, so a second entry for this serial is a neighbor. */
          if ((mid > grp->first && serial_cmp(index->entries[mid - 1].serial,
                   index->entries[mid - 1].serial_len, serial, serial_len) == 0) ||
              (mid + 1 < grp->first + grp->count &&
               serial_cmp(index->entries[mid + 1].serial, index->entries[mid + 1].serial_len,
                   serial, serial_len) == 0)) {
            return GCERT_ERR_CORRUPT;
          }
          if (out->found) {
            /* Under two encodings of one issuer: the list answers twice. */
            return GCERT_ERR_CORRUPT;
          }
          result = entry_at(crl, e->at, grp->issuer, grp->issuer_len, &got);
          if (result != GCERT_OK) {
            return result;
          }
          out->found = 1;
          out->entry = got;
          break;
        }
        if (c < 0) {
          lo = mid + 1;
        } else {
          hi = mid;
        }
      }
    }
    return GCERT_OK;
  }
  {
    /* The small-list path: every entry walked and checked. */
    size_t cursor = 0;
    const unsigned char * carry = NULL;
    size_t carry_len = 0;
    for (;;) {
      GCERT_CrlEntry e;
      result = gcert_crl_entry_next(crl, &cursor, &carry, &carry_len, &e);
      if (result == GCERT_ERR_FORMAT) {
        return GCERT_OK;
      }
      if (result != GCERT_OK) {
        return result;
      }
      out->critical_unknown |= e.critical_unknown;
      out->cert_issuer_seen |= e.has_cert_issuer;
      if (entry_is(crl, &e, cert_issuer, cert_issuer_len, serial, serial_len)) {
        if (out->found) {
          return GCERT_ERR_CORRUPT;
        }
        out->found = 1;
        out->entry = e;
      }
    }
  }
}

int gcert_crl_entries_usable(const GCERT_Crl * crl, int critical_unknown, int cert_issuer_seen) {
  return !critical_unknown && (!cert_issuer_seen || (crl->idp_set && crl->idp.indirect_crl));
}

int gcert_crl_index_could_decide(const GCERT_Crl * crl, const GCERT_CrlIndex * index) {
  return index != NULL && !crl->unusable_critical && !index->twice &&
      gcert_crl_entries_usable(crl, index->critical_unknown, index->cert_issuer_seen);
}

int gcert_crl_index_states_permanent(const GCERT_Crl * crl, const GCERT_CrlIndex * index) {
  return index != NULL && index->has_permanent && !crl->unusable_critical &&
      gcert_crl_entries_usable(crl, index->critical_unknown, index->cert_issuer_seen);
}

int gcert_crl_index_repeats(const GCERT_CrlIndex * index, const GCERT_CrlIndex * later) {
  size_t g;
  size_t h = 0;
  if (index == NULL || later == NULL || later->twice) {
    return 0;
  }
  for (g = 0; g < index->group_count; g++) {
    const Group * a = &index->groups[g];
    const Group * b = NULL;
    size_t i;
    size_t j;
    /* Both indexes have their groups in the order of their bytes. */
    while (h < later->group_count && bytes_cmp(later->groups[h].issuer,
               later->groups[h].issuer_len, a->issuer, a->issuer_len) < 0) {
      h++;
    }
    if (h < later->group_count && bytes_cmp(later->groups[h].issuer,
            later->groups[h].issuer_len, a->issuer, a->issuer_len) == 0) {
      b = &later->groups[h];
    }
    j = b != NULL ? b->first : 0;
    for (i = a->first; i < a->first + a->count; i++) {
      const IndexEntry * e = &index->entries[i];
      if (!e->permanent) {
        continue;
      }
      while (b != NULL && j < b->first + b->count && serial_cmp(later->entries[j].serial,
                 later->entries[j].serial_len, e->serial, e->serial_len) < 0) {
        j++;
      }
      if (b == NULL || j == b->first + b->count || !later->entries[j].permanent ||
          serial_cmp(later->entries[j].serial, later->entries[j].serial_len, e->serial,
              e->serial_len) != 0) {
        return 0;
      }
    }
  }
  return 1;
}

int gcert_crl_delta_fits(const GCERT_Crl * d, const GCERT_Crl * l) {
  return d->delta && !l->delta && d->crl_number_set && l->crl_number_set &&
      bytes_cmp(d->idp_value, d->idp_value_len, l->idp_value, l->idp_value_len) == 0 &&
      bytes_cmp(d->aki, d->aki_len, l->aki, l->aki_len) == 0 &&
      gcert_crl_number_cmp(d->base_crl_number, d->base_crl_number_len, l->crl_number,
          l->crl_number_len) <= 0 &&
      gcert_crl_number_cmp(d->crl_number, d->crl_number_len, l->crl_number,
          l->crl_number_len) > 0;
}

int gcert_crl_later(const GCERT_Crl * n, const GCERT_Crl * l) {
  if (n->crl_number_set && l->crl_number_set) {
    return gcert_crl_number_cmp(n->crl_number, n->crl_number_len, l->crl_number,
        l->crl_number_len) > 0;
  }
  return !n->crl_number_set && !l->crl_number_set && n->this_update > l->this_update;
}

int gcert_crl_index_may_list(const GCERT_Crl * crl, const GCERT_CrlIndex * index,
    int list_issuer, int permanent_only, const unsigned char * serial, size_t serial_len) {
  size_t g;
  if (index == NULL || index->revoked != crl->revoked ||
      index->revoked_len != crl->revoked_len) {
    return 1;  /* nothing to search by: assume it may */
  }
  strip_zeros(&serial, &serial_len);
  for (g = 0; g < index->group_count; g++) {
    const Group * grp = &index->groups[g];
    size_t lo = grp->first;
    size_t hi = grp->first + grp->count;
    if (grp->issuer == NULL && !list_issuer) {
      continue;
    }
    while (lo < hi) {
      size_t mid = lo + (hi - lo) / 2;
      const IndexEntry * e = &index->entries[mid];
      int c = serial_cmp(e->serial, e->serial_len, serial, serial_len);
      if (c == 0) {
        GCERT_CrlEntry got;
        /* removeFromCRL lifts nothing here, and revokes nothing either. An
         * entry that no longer reads, or a second entry for the serial (a
         * corrupt list), is taken as a revocation. */
        if ((mid > grp->first && serial_cmp(index->entries[mid - 1].serial,
                 index->entries[mid - 1].serial_len, serial, serial_len) == 0) ||
            (mid + 1 < grp->first + grp->count &&
             serial_cmp(index->entries[mid + 1].serial, index->entries[mid + 1].serial_len,
                 serial, serial_len) == 0) ||
            entry_at(crl, e->at, grp->issuer, grp->issuer_len, &got) != GCERT_OK ||
            (permanent_only ? got.permanent : got.reason_code != 8)) {
          return 1;
        }
        break;
      }
      if (c < 0) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
  }
  return 0;
}

GCERT_Result gcert_crl_contains(const GCERT_Crl * crl, const void * serial,
    size_t serial_len) {
  GCERT_CrlLookup found;
  GCERT_Result result;

  if (crl == NULL || crl->issuer == NULL || serial == NULL || serial_len == 0) {
    return GCERT_ERR_INVALID;
  }
  result = gcert_crl_lookup(crl, NULL, crl->issuer, crl->issuer_len,
      (const unsigned char *)serial, serial_len, &found);
  if (result != GCERT_OK) {
    return result;
  }
  if (found.critical_unknown) {
    return GCERT_ERR_UNSUPPORTED;
  }
  return found.found ? GCERT_OK : GCERT_ERR_MISMATCH;
}
