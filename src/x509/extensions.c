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
 * authorityInfoAccess (RFC 5280 4.2.2.1), cRLDistributionPoints (4.2.1.13),
 * freshestCRL (4.2.1.15), the TLS feature extension (RFC 7633) and
 * id-pkix-ocsp-nocheck (RFC 6960 4.2.2.2.1): their validators, their
 * iterators, and RFC 7633 4.2.2's constraint between a certificate and its
 * issuer. x509.h documents the rules.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/x509.h>

#include "../der/der_int.h"
#include "extensions_int.h"

#include <string.h>

/* id-ad-ocsp and id-ad-caIssuers, under id-ad (1.3.6.1.5.5.7.48). */
static const unsigned char OID_AD_OCSP[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01
};
static const unsigned char OID_AD_CA_ISSUERS[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02
};

/* One element of a SEQUENCE OF, checked and decoded. @p out may be NULL when
 * only the check is wanted. */
typedef GCERT_Result (*Entry)(const GCERT_Der * v, void * out);

static GCERT_Result whole(const unsigned char * p, size_t n, GCERT_Der * out) {
  if (p == NULL || n == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_tlv(p, n, out) != GCERT_OK || out->total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* --- GeneralName ---------------------------------------------------------- */

GCERT_Result gcert_ext_general_name_ok(const GCERT_Der * gn) {
  size_t i;

  if (gn->tag_class != GCERT_DER_CONTEXT || gn->number > GCERT_SAN_REGISTERED_ID) {
    return GCERT_ERR_CORRUPT;
  }
  switch (gn->number) {
    case GCERT_SAN_OTHER:
    case GCERT_SAN_X400:
    case GCERT_SAN_EDI:
      return gn->constructed == 1 ? GCERT_OK : GCERT_ERR_CORRUPT;
    case GCERT_SAN_DIRECTORY: {
      /* [4] EXPLICIT Name: exactly one SEQUENCE, nothing after it. */
      GCERT_Der name;
      if (gn->constructed != 1 || whole(gn->value, gn->value_len, &name) != GCERT_OK ||
          !gcert_der_is(&name, GCERT_DER_UNIVERSAL, 1, 16)) {
        return GCERT_ERR_CORRUPT;
      }
      return GCERT_OK;
    }
    case GCERT_SAN_EMAIL:
    case GCERT_SAN_DNS:
    case GCERT_SAN_URI:
      /* An empty mailbox, host or URI names nothing. */
      if (gn->constructed != 0 || gn->value_len == 0) {
        return GCERT_ERR_CORRUPT;
      }
      for (i = 0; i < gn->value_len; i++) {
        if (gn->value[i] >= 0x80u) {
          return GCERT_ERR_CORRUPT;
        }
      }
      return GCERT_OK;
    case GCERT_SAN_REGISTERED_ID: {
      GCERT_Der oid = *gn;
      if (gn->constructed != 0) {
        return GCERT_ERR_CORRUPT;
      }
      /* The implicit tag stands where OBJECT IDENTIFIER's would. */
      oid.tag_class = GCERT_DER_UNIVERSAL;
      oid.number = 6;
      return gcert_der_oid_ok(&oid) == GCERT_OK ? GCERT_OK : GCERT_ERR_CORRUPT;
    }
    default:
      /* iPAddress: an IPv4 or IPv6 address. The 8- and 32-octet forms are
       * a name constraint's, and none of these extensions holds one. */
      return gn->constructed == 0 && (gn->value_len == 4 || gn->value_len == 16)
          ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
}

GCERT_Result gcert_ext_general_names_ok(const unsigned char * p, size_t n) {
  if (p == NULL || n == 0) {
    return GCERT_ERR_CORRUPT;  /* SIZE (1..MAX) */
  }
  while (n != 0) {
    GCERT_Der gn;
    if (gcert_der_next(&p, &n, &gn) != GCERT_OK ||
        gcert_ext_general_name_ok(&gn) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* --- A SEQUENCE OF, checked whole or walked one entry at a time ----------- */

/* The whole value: one SEQUENCE with nothing after it, every element of
 * which @p entry accepts, and at least one when @p nonempty. On success
 * *body is the SEQUENCE's contents. */
static GCERT_Result seq_of_ok(const unsigned char * p, size_t n, int nonempty,
    Entry entry, const unsigned char ** body, size_t * body_len) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;

  if (whole(p, n, &seq) != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) ||
      (nonempty && seq.value_len == 0)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der v;
    if (gcert_der_next(&cursor, &left, &v) != GCERT_OK || entry(&v, NULL) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  *body = seq.value;
  *body_len = seq.value_len;
  return GCERT_OK;
}

/* One step of a walk, as gcert_x509_eku_next takes it: a cursor of 0 checks
 * the value whole first; any other reads one entry from where the last call
 * left off, so a whole walk is linear. @p decoded receives the entry, and the
 * caller copies it out only on GCERT_OK. */
static GCERT_Result seq_of_step(const unsigned char * value, size_t value_len,
    int nonempty, Entry entry, size_t * cursor, void * decoded) {
  const unsigned char * body;
  size_t body_len;
  const unsigned char * p;
  size_t left;
  GCERT_Der v;

  if (*cursor == 0) {
    if (seq_of_ok(value, value_len, nonempty, entry, &body, &body_len) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  } else {
    GCERT_Der seq;
    if (whole(value, value_len, &seq) != GCERT_OK ||
        !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) || *cursor > seq.value_len) {
      return GCERT_ERR_CORRUPT;
    }
    body = seq.value;
    body_len = seq.value_len;
  }
  p = body + *cursor;
  left = body_len - *cursor;
  if (left == 0) {
    return GCERT_ERR_FORMAT;
  }
  if (gcert_der_next(&p, &left, &v) != GCERT_OK || entry(&v, decoded) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  *cursor = (size_t)(p - body);
  return GCERT_OK;
}

/* --- authorityInfoAccess -------------------------------------------------- */

static GCERT_Result aia_entry(const GCERT_Der * ad, void * out) {
  const unsigned char * p;
  size_t left;
  GCERT_Der method;
  GCERT_Der location;
  GCERT_AccessDescription got;

  if (!gcert_der_is(ad, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = ad->value;
  left = ad->value_len;
  if (gcert_der_next(&p, &left, &method) != GCERT_OK ||
      gcert_der_oid_ok(&method) != GCERT_OK ||
      gcert_der_next(&p, &left, &location) != GCERT_OK || left != 0 ||
      gcert_ext_general_name_ok(&location) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (out == NULL) {
    return GCERT_OK;
  }
  memset(&got, 0, sizeof got);
  if (gcert_der_oid_is(&method, OID_AD_OCSP, sizeof OID_AD_OCSP)) {
    got.method = GCERT_AIA_OCSP;
  } else if (gcert_der_oid_is(&method, OID_AD_CA_ISSUERS, sizeof OID_AD_CA_ISSUERS)) {
    got.method = GCERT_AIA_CA_ISSUERS;
  } else {
    got.method = GCERT_AIA_OTHER;
  }
  got.method_oid = method.value;
  got.method_oid_len = method.value_len;
  got.location_choice = location.number;
  got.location = location.value;
  got.location_len = location.value_len;
  memcpy(out, &got, sizeof got);
  return GCERT_OK;
}

GCERT_Result gcert_ext_parse_aia(const unsigned char * p, size_t n, int critical,
    GCERT_X509 * out) {
  const unsigned char * body;
  size_t body_len;

  if (seq_of_ok(p, n, 1, aia_entry, &body, &body_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->aia = p;
  out->aia_len = n;
  out->aia_critical = critical;
  return GCERT_OK;
}

GCERT_Result gcert_x509_aia_next(const GCERT_X509 * cert, size_t * cursor,
    GCERT_AccessDescription * out) {
  GCERT_AccessDescription got;
  size_t at;
  GCERT_Result result;

  if (cert == NULL || cursor == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (cert->aia == NULL) {
    return cert->aia_len != 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_FORMAT;
  }
  at = *cursor;
  result = seq_of_step(cert->aia, cert->aia_len, 1, aia_entry, &at, &got);
  if (result != GCERT_OK) {
    return result;
  }
  *out = got;
  *cursor = at;
  return GCERT_OK;
}

/* --- cRLDistributionPoints and freshestCRL -------------------------------- */

/* nameRelativeToCRLIssuer: [1] IMPLICIT RelativeDistinguishedName, a SET
 * SIZE (1..MAX) OF AttributeTypeAndValue in DER order. */
static GCERT_Result rdn_ok(const GCERT_Der * rdn) {
  GCERT_Der set = *rdn;
  const unsigned char * p;
  size_t left;

  if (rdn->constructed != 1 || rdn->value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  set.tag_class = GCERT_DER_UNIVERSAL;
  set.number = 17;
  if (gcert_der_set_sorted(&set) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  p = rdn->value;
  left = rdn->value_len;
  while (left != 0) {
    GCERT_Der atv;
    GCERT_Der oid;
    GCERT_Der value;
    const unsigned char * ap;
    size_t aleft;
    if (gcert_der_next(&p, &left, &atv) != GCERT_OK ||
        !gcert_der_is(&atv, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    ap = atv.value;
    aleft = atv.value_len;
    if (gcert_der_next(&ap, &aleft, &oid) != GCERT_OK ||
        gcert_der_oid_ok(&oid) != GCERT_OK ||
        gcert_der_next(&ap, &aleft, &value) != GCERT_OK || aleft != 0) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* ReasonFlags, [1] IMPLICIT BIT STRING: at most two octets, in DER. Bit n of the result is the BIT STRING's bit n, which ASN.1 counts
 * from the first octet's most significant end; past aACompromise (bit 8)
 * nothing is defined, and a set bit there is malformed. */
GCERT_Result gcert_ext_reasons_read(const GCERT_Der * field, unsigned * reasons) {
  GCERT_Der bits = *field;
  const unsigned char * payload;
  size_t payload_len;
  unsigned out;
  unsigned i;

  if (field->constructed != 0) {
    return GCERT_ERR_CORRUPT;
  }
  bits.tag_class = GCERT_DER_UNIVERSAL;
  bits.number = 3;
  if (gcert_der_bit_payload(&bits, &payload, &payload_len) != GCERT_OK ||
      payload_len > 2) {
    return GCERT_ERR_CORRUPT;
  }
  /* X.690 11.2.2: a named bit list in DER has its trailing zero bits
   * removed, so the last bit encoded is a 1. That refuses a trailing zero
   * octet, and an unused-bits count smaller than it could be. No bits at
   * all is the empty list, encoded as the one octet 00. */
  if (payload_len != 0 &&
      (payload[payload_len - 1u] & (1u << field->value[0])) == 0) {
    return GCERT_ERR_CORRUPT;
  }
  out = 0;
  for (i = 0; i < payload_len * 8u; i++) {
    if ((payload[i / 8u] & (0x80u >> (i % 8u))) == 0) {
      continue;
    }
    if (i > 8u) {
      return GCERT_ERR_CORRUPT;
    }
    out |= 1u << i;
  }
  *reasons = out;
  return GCERT_OK;
}

/* distributionPoint [0]: a DistributionPointName, a CHOICE, so its [0] is
 * explicit. Shared by cRLDistributionPoints, freshestCRL and a CRL's
 * issuingDistributionPoint, which all carry one. */
GCERT_Result gcert_ext_dp_name(const GCERT_Der * field, unsigned * kind,
    const unsigned char ** name_out, size_t * name_len) {
  GCERT_Der name;

  if (field->constructed != 1 || whole(field->value, field->value_len, &name) != GCERT_OK ||
      name.tag_class != GCERT_DER_CONTEXT) {
    return GCERT_ERR_CORRUPT;
  }
  if (name.number == 0) {
    if (name.constructed != 1 ||
        gcert_ext_general_names_ok(name.value, name.value_len) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    *kind = GCERT_DP_NAME_FULL;
    *name_out = name.value;
    *name_len = name.value_len;
    return GCERT_OK;
  }
  if (name.number == 1) {
    if (rdn_ok(&name) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    *kind = GCERT_DP_NAME_RELATIVE;
    *name_out = field->value;
    *name_len = field->value_len;
    return GCERT_OK;
  }
  return GCERT_ERR_CORRUPT;
}

static GCERT_Result dp_entry(const GCERT_Der * dp, void * out) {
  const unsigned char * p;
  size_t left;
  int last;
  GCERT_DistPoint got;

  if (!gcert_der_is(dp, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&got, 0, sizeof got);
  got.name_kind = GCERT_DP_NAME_NONE;
  p = dp->value;
  left = dp->value_len;
  last = -1;
  while (left != 0) {
    GCERT_Der field;
    if (gcert_der_next(&p, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.number > 2 ||
        (int)field.number <= last) {
      return GCERT_ERR_CORRUPT;  /* not [0], [1], [2], in order, once each */
    }
    last = (int)field.number;
    if (field.number == 0) {
      if (gcert_ext_dp_name(&field, &got.name_kind, &got.name, &got.name_len) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    } else if (field.number == 1) {
      if (gcert_ext_reasons_read(&field, &got.reasons) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      got.reasons_set = 1;
    } else {
      if (field.constructed != 1 ||
          gcert_ext_general_names_ok(field.value, field.value_len) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      got.crl_issuer = field.value;
      got.crl_issuer_len = field.value_len;
    }
  }
  /* RFC 5280 4.2.1.13: a DistributionPoint MUST hold a distributionPoint or
   * a cRLIssuer. reasons alone names no list. */
  if (got.name_kind == GCERT_DP_NAME_NONE && got.crl_issuer == NULL) {
    return GCERT_ERR_CORRUPT;
  }
  if (out != NULL) {
    memcpy(out, &got, sizeof got);
  }
  return GCERT_OK;
}

GCERT_Result gcert_ext_parse_crl_dp(const unsigned char * p, size_t n, int critical,
    unsigned which, GCERT_X509 * out) {
  const unsigned char * body;
  size_t body_len;

  if (seq_of_ok(p, n, 1, dp_entry, &body, &body_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (which == GCERT_X509_CDP) {
    out->crl_dp = p;
    out->crl_dp_len = n;
    out->crl_dp_critical = critical;
  } else {
    out->freshest_crl = p;
    out->freshest_crl_len = n;
    out->freshest_crl_critical = critical;
  }
  return GCERT_OK;
}

GCERT_Result gcert_x509_crl_dp_next(const GCERT_X509 * cert, unsigned which,
    size_t * cursor, GCERT_DistPoint * out) {
  GCERT_DistPoint got;
  const unsigned char * value;
  size_t value_len;
  size_t at;
  GCERT_Result result;

  if (cert == NULL || cursor == NULL || out == NULL ||
      (which != GCERT_X509_CDP && which != GCERT_X509_FRESHEST_CRL)) {
    return GCERT_ERR_INVALID;
  }
  value = which == GCERT_X509_CDP ? cert->crl_dp : cert->freshest_crl;
  value_len = which == GCERT_X509_CDP ? cert->crl_dp_len : cert->freshest_crl_len;
  if (value == NULL) {
    return value_len != 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_FORMAT;
  }
  at = *cursor;
  result = seq_of_step(value, value_len, 1, dp_entry, &at, &got);
  if (result != GCERT_OK) {
    return result;
  }
  *out = got;
  *cursor = at;
  return GCERT_OK;
}

/* The same two walks over a value that is not in a certificate: a CRL's
 * freshestCRL and authorityInfoAccess. */
GCERT_Result gcert_ext_dp_list_ok(const unsigned char * p, size_t n) {
  const unsigned char * body;
  size_t body_len;
  return seq_of_ok(p, n, 1, dp_entry, &body, &body_len);
}

GCERT_Result gcert_ext_dp_list_next(const unsigned char * p, size_t n, size_t * cursor,
    GCERT_DistPoint * out) {
  GCERT_DistPoint got;
  size_t at = *cursor;
  GCERT_Result result = seq_of_step(p, n, 1, dp_entry, &at, &got);
  if (result != GCERT_OK) {
    return result;
  }
  *out = got;
  *cursor = at;
  return GCERT_OK;
}

GCERT_Result gcert_ext_aia_ok(const unsigned char * p, size_t n) {
  const unsigned char * body;
  size_t body_len;
  return seq_of_ok(p, n, 1, aia_entry, &body, &body_len);
}

GCERT_Result gcert_ext_aia_next(const unsigned char * p, size_t n, size_t * cursor,
    GCERT_AccessDescription * out) {
  GCERT_AccessDescription got;
  size_t at = *cursor;
  GCERT_Result result = seq_of_step(p, n, 1, aia_entry, &at, &got);
  if (result != GCERT_OK) {
    return result;
  }
  *out = got;
  *cursor = at;
  return GCERT_OK;
}

/* --- The TLS feature extension -------------------------------------------- */

/* One feature: a non-negative INTEGER no larger than 65535. gcert_der_next
 * has already refused a non-minimal INTEGER, and gcert_der_unsigned refuses
 * a negative one. */
static GCERT_Result feature_entry(const GCERT_Der * v, void * out) {
  const unsigned char * be;
  size_t be_len;
  uint16_t value;

  if (gcert_der_unsigned(v, &be, &be_len) != GCERT_OK || be_len == 0 || be_len > 2) {
    return GCERT_ERR_CORRUPT;
  }
  value = be_len == 2 ? (uint16_t)(((unsigned)be[0] << 8) | be[1]) : be[0];
  if (out != NULL) {
    memcpy(out, &value, sizeof value);
  }
  return GCERT_OK;
}

GCERT_Result gcert_ext_parse_tls_feature(const unsigned char * p, size_t n,
    int critical, GCERT_X509 * out) {
  const unsigned char * body;
  size_t body_len;

  /* SEQUENCE OF, not SIZE (1..MAX): an empty list is well formed. */
  if (seq_of_ok(p, n, 0, feature_entry, &body, &body_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->tls_feature_set = 1;
  out->tls_feature_critical = critical;
  out->tls_feature = p;
  out->tls_feature_len = n;
  return GCERT_OK;
}

static GCERT_Result tls_feature_view(const GCERT_X509 * cert) {
  if ((cert->tls_feature == NULL) != (cert->tls_feature_set == 0) ||
      (cert->tls_feature == NULL && cert->tls_feature_len != 0)) {
    return GCERT_ERR_CORRUPT;  /* a view that disagrees with itself */
  }
  return GCERT_OK;
}

GCERT_Result gcert_x509_tls_feature_next(const GCERT_X509 * cert, size_t * cursor,
    uint16_t * feature) {
  uint16_t got;
  size_t at;
  GCERT_Result result;

  if (cert == NULL || cursor == NULL || feature == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (tls_feature_view(cert) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (cert->tls_feature == NULL) {
    return GCERT_ERR_FORMAT;
  }
  at = *cursor;
  result = seq_of_step(cert->tls_feature, cert->tls_feature_len, 0, feature_entry,
      &at, &got);
  if (result != GCERT_OK) {
    return result;
  }
  *feature = got;
  *cursor = at;
  return GCERT_OK;
}

/* The features' contents, checked whole. */
static GCERT_Result tls_feature_body(const GCERT_X509 * cert,
    const unsigned char ** body, size_t * body_len) {
  if (tls_feature_view(cert) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  return seq_of_ok(cert->tls_feature, cert->tls_feature_len, 0, feature_entry, body,
      body_len);
}

/* Every feature in a checked body, with @p mark setting (1) or testing (0)
 * each one's bit. In test mode GCERT_ERR_MISMATCH at the first unset bit. */
static GCERT_Result features_each(const unsigned char * p, size_t left,
    unsigned char * bits, int mark) {
  while (left != 0) {
    GCERT_Der v;
    uint16_t f;
    if (gcert_der_next(&p, &left, &v) != GCERT_OK || feature_entry(&v, &f) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (mark) {
      bits[f >> 3] = (unsigned char)(bits[f >> 3] | (1u << (f & 7u)));
    } else if ((bits[f >> 3] & (1u << (f & 7u))) == 0) {
      return GCERT_ERR_MISMATCH;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_ext_tls_feature_covers(const GCERT_X509 * cert,
    const GCERT_X509 * issuer) {
  /* One bit per TLS extension number: the certificate's features are
   * marked, then each of the issuer's is looked up, so the check is linear
   * in the two lists however long they are. */
  unsigned char bits[65536u / 8u];
  const unsigned char * issuer_body;
  size_t issuer_len;
  const unsigned char * body;
  size_t len;

  if (!issuer->tls_feature_set && issuer->tls_feature == NULL) {
    return GCERT_OK;
  }
  if (tls_feature_body(issuer, &issuer_body, &issuer_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (issuer_len == 0) {
    return GCERT_OK;  /* an issuer that lists nothing constrains nothing */
  }
  if (!cert->tls_feature_set && cert->tls_feature == NULL) {
    return GCERT_ERR_MISMATCH;
  }
  if (tls_feature_body(cert, &body, &len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  memset(bits, 0, sizeof bits);
  if (features_each(body, len, bits, 1) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  return features_each(issuer_body, issuer_len, bits, 0);
}

/* --- id-pkix-ocsp-nocheck ------------------------------------------------- */

GCERT_Result gcert_ext_parse_ocsp_nocheck(const unsigned char * p, size_t n,
    int critical, GCERT_X509 * out) {
  /* RFC 6960 4.2.2.2.1: the extension's value is NULL, and only NULL. */
  if (p == NULL || n != 2 || p[0] != 0x05 || p[1] != 0x00) {
    return GCERT_ERR_CORRUPT;
  }
  out->ocsp_nocheck = 1;
  out->ocsp_nocheck_critical = critical;
  return GCERT_OK;
}
