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
 * BasicOCSPResponse. The single responses, the ResponderID, the certificates
 * and the nonce stay in the caller's buffer.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/certificate/ocsp.h>

#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "ocsp_int.h"
#include "signed.h"

#include <string.h>

static const unsigned char OID_BASIC[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01
};
static const unsigned char OID_SHA1[] = {0x2b, 0x0e, 0x03, 0x02, 0x1a};
static const unsigned char OID_SHA256[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
};
static const unsigned char OID_SHA384[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02
};
static const unsigned char OID_SHA512[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03
};
static const unsigned char OID_NONCE[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02
};

static const unsigned char OID_ARCHIVE_CUTOFF[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x06
};
static const unsigned char OID_INVALIDITY[] = {0x55, 0x1d, 0x18};

static int known_ext(const GCERT_Der * oid) {
  return gcert_der_oid_is(oid, OID_NONCE, sizeof OID_NONCE) ||
      gcert_der_oid_is(oid, OID_INVALIDITY, sizeof OID_INVALIDITY) ||
      gcert_der_oid_is(oid, OID_ARCHIVE_CUTOFF, sizeof OID_ARCHIVE_CUTOFF);
}

/* Extensions, the SEQUENCE: each one well formed, and none critical that is
 * not understood. When @p nonce is not NULL, the nonce extension's extnValue
 * contents are reported there, and a second nonce extension is corrupt. */
static GCERT_Result walk_extensions(const unsigned char * p, size_t n,
    const unsigned char ** nonce, size_t * nonce_len) {
  GCERT_Der seq;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = gcert_der_tlv(p, n, &seq);
  if (result != GCERT_OK || seq.total_len != n ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der field;
    GCERT_Der oid;
    const unsigned char * ep;
    size_t eleft;
    int critical = 0;
    result = gcert_der_next(&cursor, &left, &ext);
    if (result != GCERT_OK || !gcert_der_is(&ext, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    ep = ext.value;
    eleft = ext.value_len;
    result = gcert_der_next(&ep, &eleft, &oid);
    if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_next(&ep, &eleft, &field);
    if (result != GCERT_OK) {
      return result;
    }
    if (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 1)) {
      if (field.value_len != 1 || (field.value[0] != 0 && field.value[0] != 0xff)) {
        return GCERT_ERR_CORRUPT;
      }
      critical = field.value[0] == 0xff;
      result = gcert_der_next(&ep, &eleft, &field);
      if (result != GCERT_OK) {
        return result;
      }
    }
    if (eleft != 0 || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4)) {
      return GCERT_ERR_CORRUPT;
    }
    if (critical && !known_ext(&oid)) {
      return GCERT_ERR_UNSUPPORTED;
    }
    if (nonce != NULL && gcert_der_oid_is(&oid, OID_NONCE, sizeof OID_NONCE)) {
      if (*nonce != NULL) {
        return GCERT_ERR_CORRUPT;  /* RFC 5280 4.2's rule: one of each */
      }
      *nonce = field.value;
      *nonce_len = field.value_len;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_extensions_check(const unsigned char * p, size_t n) {
  return walk_extensions(p, n, NULL, NULL);
}

int gcert_ocsp_invalidity_date(const unsigned char * p, size_t n, int64_t * date) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;
  int found = 0;
  if (p == NULL || gcert_der_tlv(p, n, &seq) != GCERT_OK || seq.total_len != n ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return 0;  /* gcert_ocsp_extensions_check says what is wrong with it */
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der oid;
    GCERT_Der field;
    GCERT_Der when;
    const unsigned char * ep;
    size_t eleft;
    if (gcert_der_next(&cursor, &left, &ext) != GCERT_OK) {
      break;
    }
    ep = ext.value;
    eleft = ext.value_len;
    if (gcert_der_next(&ep, &eleft, &oid) != GCERT_OK ||
        !gcert_der_oid_is(&oid, OID_INVALIDITY, sizeof OID_INVALIDITY)) {
      continue;
    }
    /* The extnValue is the last field, past the critical flag if any. */
    field.value = NULL;
    while (eleft != 0 && gcert_der_next(&ep, &eleft, &field) == GCERT_OK) {
    }
    if (found || field.value == NULL ||
        !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4) ||
        gcert_der_tlv(field.value, field.value_len, &when) != GCERT_OK ||
        when.total_len != field.value_len ||
        !gcert_der_is(&when, GCERT_DER_UNIVERSAL, 0, 24) ||
        gcert_der_time(&when, date) != GCERT_OK) {
      *date = 0;
      return -1;
    }
    found = 1;
  }
  return found;
}

int gcert_ocsp_archive_cutoff(const unsigned char * p, size_t n, int64_t * cutoff) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;
  if (p == NULL || gcert_der_tlv(p, n, &seq) != GCERT_OK || seq.total_len != n ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return 0;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der oid;
    GCERT_Der field;
    GCERT_Der when;
    const unsigned char * ep;
    size_t eleft;
    if (gcert_der_next(&cursor, &left, &ext) != GCERT_OK) {
      return 0;
    }
    ep = ext.value;
    eleft = ext.value_len;
    if (gcert_der_next(&ep, &eleft, &oid) != GCERT_OK) {
      return 0;
    }
    if (!gcert_der_oid_is(&oid, OID_ARCHIVE_CUTOFF, sizeof OID_ARCHIVE_CUTOFF)) {
      continue;
    }
    /* The critical flag, when there is one, comes before the value. */
    do {
      if (gcert_der_next(&ep, &eleft, &field) != GCERT_OK) {
        return 0;
      }
    } while (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 1));
    return gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 4) &&
        gcert_der_tlv(field.value, field.value_len, &when) == GCERT_OK &&
        when.total_len == field.value_len &&
        gcert_der_is(&when, GCERT_DER_UNIVERSAL, 0, 24) &&
        gcert_der_time(&when, cutoff) == GCERT_OK;
  }
  return 0;
}

/* Identifier and length octets for a constructed or primitive value of @p n
 * octets, written when @p out is not NULL. */
static size_t wrap_header(unsigned char * out, unsigned char tag, size_t n) {
  size_t octets = 0;
  size_t v;
  size_t i;
  for (v = n < 0x80 ? 0 : n; v != 0; v >>= 8) {
    octets++;
  }
  if (out != NULL) {
    out[0] = tag;
    out[1] = (unsigned char)(octets == 0 ? n : 0x80 | octets);
    for (i = 0; i < octets; i++) {
      out[2 + i] = (unsigned char)(n >> (8 * (octets - 1 - i)));
    }
  }
  return 2 + octets;
}

size_t gcert_ocsp_wrap_basic(const unsigned char * basic, size_t len, unsigned char * out) {
  /* responseStatus successful, then [0] { SEQUENCE { id-pkix-ocsp-basic,
   * OCTET STRING { basic } } }. */
  size_t octets = wrap_header(NULL, 0x04, len) + len;
  size_t bytes = 2 + sizeof OID_BASIC + octets;
  size_t inner = wrap_header(NULL, 0x30, bytes) + bytes;
  size_t body = 3 + wrap_header(NULL, 0xa0, inner) + inner;
  size_t total = wrap_header(NULL, 0x30, body) + body;
  unsigned char * p = out;
  if (out == NULL) {
    return total;
  }
  p += wrap_header(p, 0x30, body);
  *p++ = 0x0a;
  *p++ = 0x01;
  *p++ = 0x00;
  p += wrap_header(p, 0xa0, inner);
  p += wrap_header(p, 0x30, bytes);
  *p++ = 0x06;
  *p++ = (unsigned char)sizeof OID_BASIC;
  memcpy(p, OID_BASIC, sizeof OID_BASIC);
  p += sizeof OID_BASIC;
  p += wrap_header(p, 0x04, len);
  memcpy(p, basic, len);
  return total;
}

static int hash_of(const GCERT_Der * alg, uint32_t * hash, size_t * dig) {
  const unsigned char * p;
  size_t left;
  GCERT_Der oid;
  GCERT_Der param;

  if (!gcert_der_is(alg, GCERT_DER_UNIVERSAL, 1, 16)) {
    return 0;
  }
  p = alg->value;
  left = alg->value_len;
  if (gcert_der_next(&p, &left, &oid) != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return 0;
  }
  if (left != 0) {
    if (gcert_der_next(&p, &left, &param) != GCERT_OK || left != 0 ||
        !gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) || param.value_len != 0) {
      return 0;
    }
  }
  if (gcert_der_oid_is(&oid, OID_SHA1, sizeof OID_SHA1)) {
    *hash = GSEC_HMAC_SHA1;
    *dig = 20;
  } else if (gcert_der_oid_is(&oid, OID_SHA256, sizeof OID_SHA256)) {
    *hash = GSEC_HMAC_SHA256;
    *dig = 32;
  } else if (gcert_der_oid_is(&oid, OID_SHA384, sizeof OID_SHA384)) {
    *hash = GSEC_HMAC_SHA384;
    *dig = 48;
  } else if (gcert_der_oid_is(&oid, OID_SHA512, sizeof OID_SHA512)) {
    *hash = GSEC_HMAC_SHA512;
    *dig = 64;
  } else {
    return 0;
  }
  return 1;
}

/* ResponderID ::= CHOICE { byName [1] Name, byKey [2] KeyHash }, explicitly
 * tagged (RFC 6960's module is EXPLICIT TAGS). KeyHash is the SHA-1 of the
 * key bits, so 20 octets. */
static GCERT_Result responder_id(const GCERT_Der * field, GCERT_Ocsp * out) {
  GCERT_Der inner;
  GCERT_Result result;
  size_t rdns = 0;

  if (field->tag_class != GCERT_DER_CONTEXT || field->constructed != 1 ||
      (field->number != 1 && field->number != 2)) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(field->value, field->value_len, &inner);
  if (result != GCERT_OK || inner.total_len != field->value_len) {
    return GCERT_ERR_CORRUPT;
  }
  if (field->number == 1) {
    if (!gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 1, 16) ||
        gcert_dn_check(field->value, field->value_len, &rdns) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    out->responder_id_kind = GCERT_OCSP_BY_NAME;
    out->responder_id = field->value;
    out->responder_id_len = field->value_len;
    return GCERT_OK;
  }
  if (!gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 4) || inner.value_len != 20) {
    return GCERT_ERR_CORRUPT;
  }
  out->responder_id_kind = GCERT_OCSP_BY_KEY;
  out->responder_id = inner.value;
  out->responder_id_len = inner.value_len;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_parse(const void * der, size_t len, GCERT_Ocsp * out) {
  GCERT_Der seq;
  GCERT_Der status;
  GCERT_Der bytes;
  GCERT_Der basic_wrap;
  GCERT_Der oid;
  GCERT_Der oct;
  GCERT_Der basic;
  GCERT_Der tbs;
  GCERT_Der alg;
  GCERT_Der sig;
  GCERT_Der field;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  const unsigned char * bits;
  size_t bits_len;
  const unsigned char * be;
  size_t be_len;

  if (out == NULL || (der == NULL && len != 0)) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (len == 0 || len > GCERT_OCSP_DER_MAX) {
    return len == 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_LIMIT;
  }
  result = gcert_der_tlv(der, len, &seq);
  if (result != GCERT_OK || seq.total_len != len ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&p, &left, &status);
  if (result != GCERT_OK || !gcert_der_is(&status, GCERT_DER_UNIVERSAL, 0, 10)) {
    return GCERT_ERR_CORRUPT;
  }
  if (status.value_len != 1 || status.value[0] != 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &bytes);
  if (result != GCERT_OK || left != 0 || bytes.tag_class != GCERT_DER_CONTEXT ||
      bytes.constructed != 1 || bytes.number != 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(bytes.value, bytes.value_len, &basic_wrap);
  if (result != GCERT_OK || basic_wrap.total_len != bytes.value_len ||
      !gcert_der_is(&basic_wrap, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = basic_wrap.value;
  left = basic_wrap.value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (!gcert_der_oid_is(&oid, OID_BASIC, sizeof OID_BASIC)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_der_next(&p, &left, &oct);
  if (result != GCERT_OK || left != 0 ||
      !gcert_der_is(&oct, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(oct.value, oct.value_len, &basic);
  if (result != GCERT_OK || basic.total_len != oct.value_len ||
      !gcert_der_is(&basic, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = basic.value;
  left = basic.value_len;
  result = gcert_der_next(&p, &left, &tbs);
  if (result != GCERT_OK || !gcert_der_is(&tbs, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->tbs = p - tbs.total_len;
  out->tbs_len = tbs.total_len;
  result = gcert_der_next(&p, &left, &alg);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_next(&p, &left, &sig);
  if (result != GCERT_OK) {
    return result;
  }
  if (left != 0) {
    /* certs [0] EXPLICIT SEQUENCE OF Certificate. Kept, not parsed: a
     * delegated responder's certificate is here (RFC 5019 2.2.2), and
     * gcert_ocsp_check is what reads it. */
    GCERT_Der certs;
    GCERT_Der one;
    result = gcert_der_next(&p, &left, &certs);
    if (result != GCERT_OK || left != 0 || certs.tag_class != GCERT_DER_CONTEXT ||
        certs.constructed != 1 || certs.number != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_tlv(certs.value, certs.value_len, &one);
    if (result != GCERT_OK || one.total_len != certs.value_len ||
        !gcert_der_is(&one, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    out->certs = one.value;
    out->certs_len = one.value_len;
  }
  result = x509_sig_alg(&alg, &out->sig_key, &out->sig_hash, &out->sig_pss);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_signature_payload(&sig, &bits, &bits_len);
  if (result != GCERT_OK) {
    return result;
  }
  result = x509_sig_bits(out->sig_key, bits, bits_len, &out->sig, &out->sig_len,
      out->ecdsa_raw);
  if (result != GCERT_OK) {
    return result;
  }
  p = tbs.value;
  left = tbs.value_len;
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (field.tag_class == GCERT_DER_CONTEXT && field.constructed == 1 &&
      field.number == 0) {
    GCERT_Der ver;
    result = gcert_der_tlv(field.value, field.value_len, &ver);
    if (result != GCERT_OK || ver.total_len != field.value_len) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_unsigned(&ver, &be, &be_len);
    if (result != GCERT_OK || be_len != 1 || be[0] != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
  }
  result = responder_id(&field, out);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_time(&field, &out->produced_at);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->responses = field.value;
  out->responses_len = field.value_len;
  if (left != 0) {
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK || left != 0 || field.tag_class != GCERT_DER_CONTEXT ||
        field.constructed != 1 || field.number != 1) {
      return GCERT_ERR_CORRUPT;
    }
    result = walk_extensions(field.value, field.value_len, &out->nonce_value,
        &out->nonce_value_len);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

int gcert_ocsp_same_uint(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  while (a_len > 0 && a[0] == 0) {
    a++;
    a_len--;
  }
  while (b_len > 0 && b[0] == 0) {
    b++;
    b_len--;
  }
  return gcert_der_eq(a, a_len, b, b_len);
}

GCERT_Result gcert_ocsp_signed_by(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer) {
  if (ocsp == NULL || ocsp->tbs == NULL) {
    return GCERT_ERR_INVALID;
  }
  return x509_sig_verify(ocsp->sig_key, ocsp->sig_hash, &ocsp->sig_pss,
      ocsp->sig, ocsp->sig_len,
      ocsp->tbs, ocsp->tbs_len, issuer);
}

/* RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
 *   revocationReason [0] EXPLICIT CRLReason OPTIONAL }, under its [1]
 * IMPLICIT tag. CRLReason is an ENUMERATED, 0 to 10 with 7 unused (RFC 5280
 * 5.3.1); its DER is one content octet for every one of them. */
static GCERT_Result revoked_info(const GCERT_Der * st, GCERT_Ocsp_Single * out) {
  GCERT_Der when;
  GCERT_Der tagged;
  GCERT_Der reason;
  GCERT_Result result;
  const unsigned char * rp = st->value;
  size_t rleft = st->value_len;

  result = gcert_der_next(&rp, &rleft, &when);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_time(&when, &out->revoked_at);
  if (result != GCERT_OK) {
    return result;
  }
  if (rleft == 0) {
    return GCERT_OK;
  }
  result = gcert_der_next(&rp, &rleft, &tagged);
  if (result != GCERT_OK || rleft != 0 || tagged.tag_class != GCERT_DER_CONTEXT ||
      tagged.constructed != 1 || tagged.number != 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(tagged.value, tagged.value_len, &reason);
  if (result != GCERT_OK || reason.total_len != tagged.value_len ||
      !gcert_der_is(&reason, GCERT_DER_UNIVERSAL, 0, 10) || reason.value_len != 1 ||
      reason.value[0] > 10 || reason.value[0] == 7) {
    return GCERT_ERR_CORRUPT;
  }
  out->reason_code = reason.value[0];
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_entry_next(const unsigned char ** p, size_t * left,
    GCERT_OcspEntry * out) {
  GCERT_Der one;
  GCERT_Der cert_id;
  GCERT_Der alg;
  GCERT_Der name;
  GCERT_Der key;
  GCERT_Der num;
  GCERT_Der st;
  const unsigned char * ep;
  size_t eleft;
  size_t dig = 0;
  GCERT_Result result;

  memset(out, 0, sizeof *out);
  out->single.status = GCERT_OCSP_UNKNOWN;
  out->single.reason_code = -1;
  result = gcert_der_next(p, left, &one);
  if (result != GCERT_OK || !gcert_der_is(&one, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  ep = one.value;
  eleft = one.value_len;
  result = gcert_der_next(&ep, &eleft, &cert_id);
  if (result != GCERT_OK || !gcert_der_is(&cert_id, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  {
    const unsigned char * cp = cert_id.value;
    size_t cleft = cert_id.value_len;
    result = gcert_der_next(&cp, &cleft, &alg);
    if (result != GCERT_OK) {
      return result;
    }
    result = gcert_der_next(&cp, &cleft, &name);
    if (result != GCERT_OK || !gcert_der_is(&name, GCERT_DER_UNIVERSAL, 0, 4)) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_next(&cp, &cleft, &key);
    if (result != GCERT_OK || cleft == 0 ||
        !gcert_der_is(&key, GCERT_DER_UNIVERSAL, 0, 4)) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_next(&cp, &cleft, &num);
    if (result != GCERT_OK || cleft != 0 || !gcert_der_is(&num, GCERT_DER_UNIVERSAL, 0, 2)) {
      return GCERT_ERR_CORRUPT;
    }
  }
  /* A hash this library does not know, or a serial that is not a positive
   * DER INTEGER, cannot be the CertID of any certificate it parsed: the
   * entry is read for its shape and can match nothing. */
  if (hash_of(&alg, &out->hash, &dig)) {
    out->name_hash = name.value;
    out->name_hash_len = name.value_len;
    out->key_hash = key.value;
    out->key_hash_len = key.value_len;
    if (gcert_der_unsigned(&num, &out->serial, &out->serial_len) != GCERT_OK) {
      out->hash = 0;
      out->serial = NULL;
      out->serial_len = 0;
    }
  } else {
    out->hash = 0;
  }
  result = gcert_der_next(&ep, &eleft, &st);
  if (result != GCERT_OK || st.tag_class != GCERT_DER_CONTEXT) {
    return GCERT_ERR_CORRUPT;
  }
  if (st.number == 0 && st.constructed == 0 && st.value_len == 0) {
    out->single.status = GCERT_OCSP_GOOD;
  } else if (st.number == 2 && st.constructed == 0 && st.value_len == 0) {
    out->single.status = GCERT_OCSP_UNKNOWN;
  } else if (st.number == 1 && st.constructed == 1) {
    out->single.status = GCERT_OCSP_REVOKED;
    result = revoked_info(&st, &out->single);
    if (result != GCERT_OK) {
      return result;
    }
  } else {
    return GCERT_ERR_CORRUPT;
  }
  /* thisUpdate, then nextUpdate if it is there, then singleExtensions if
   * they are; nothing else. Without the times a caller has no way to tell
   * a fresh response from one replayed out of a capture. */
  result = gcert_der_next(&ep, &eleft, &st);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_time(&st, &out->single.this_update);
  if (result != GCERT_OK) {
    return result;
  }
  if (eleft == 0) {
    return GCERT_OK;
  }
  result = gcert_der_next(&ep, &eleft, &st);
  if (result != GCERT_OK) {
    return result;
  }
  if (st.tag_class == GCERT_DER_CONTEXT && st.constructed == 1 && st.number == 0) {
    GCERT_Der when;
    result = gcert_der_tlv(st.value, st.value_len, &when);
    if (result != GCERT_OK || when.total_len != st.value_len) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_time(&when, &out->single.next_update);
    if (result != GCERT_OK) {
      return result;
    }
    out->single.have_next_update = 1;
    if (out->single.next_update < out->single.this_update) {
      return GCERT_ERR_CORRUPT;
    }
    if (eleft == 0) {
      return GCERT_OK;
    }
    result = gcert_der_next(&ep, &eleft, &st);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (eleft != 0 || st.tag_class != GCERT_DER_CONTEXT || st.constructed != 1 ||
      st.number != 1) {
    return GCERT_ERR_CORRUPT;
  }
  out->extensions = st.value;
  out->extensions_len = st.value_len;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_status(const GCERT_Ocsp * ocsp, uint32_t hash,
    const void * name_hash, size_t name_hash_len, const void * key_hash,
    size_t key_hash_len, const void * serial, size_t serial_len,
    GCERT_Ocsp_Single * out) {
  const unsigned char * p;
  size_t left;
  size_t expect;
  GCERT_Ocsp_Single answer;
  int found = 0;

  if (ocsp == NULL || out == NULL || (name_hash == NULL && name_hash_len != 0) ||
      (key_hash == NULL && key_hash_len != 0) || (serial == NULL && serial_len != 0)) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  out->status = GCERT_OCSP_UNKNOWN;
  out->reason_code = -1;
  if (hash == GSEC_HMAC_SHA1) {
    expect = 20;
  } else if (hash == GSEC_HMAC_SHA256) {
    expect = 32;
  } else if (hash == GSEC_HMAC_SHA384) {
    expect = 48;
  } else if (hash == GSEC_HMAC_SHA512) {
    expect = 64;
  } else {
    return GCERT_ERR_INVALID;
  }
  if (name_hash_len != expect || key_hash_len != expect) {
    return GCERT_ERR_INVALID;
  }
  /* Every entry is parsed, including those after the answer: the response
   * is well-formed or it is not, whichever certificate is asked about. */
  p = ocsp->responses;
  left = ocsp->responses_len;
  while (left != 0) {
    GCERT_OcspEntry e;
    GCERT_Result result = gcert_ocsp_entry_next(&p, &left, &e);
    if (result != GCERT_OK) {
      return result;
    }
    if (found || e.hash != hash ||
        !gcert_der_eq(e.name_hash, e.name_hash_len, (const unsigned char *)name_hash,
            name_hash_len) ||
        !gcert_der_eq(e.key_hash, e.key_hash_len, (const unsigned char *)key_hash,
            key_hash_len) ||
        !gcert_ocsp_same_uint(e.serial, e.serial_len, (const unsigned char *)serial,
            serial_len)) {
      continue;
    }
    /* singleExtensions of the entry being answered, and a critical one this
     * parser does not understand refuses the answer rather than being read
     * past. Only this entry's: a critical extension on another certificate's
     * entry says nothing about this one. */
    if (e.extensions != NULL) {
      result = gcert_ocsp_extensions_check(e.extensions, e.extensions_len);
      if (result != GCERT_OK) {
        return result;
      }
    }
    answer = e.single;
    found = 1;
  }
  if (!found) {
    return GCERT_ERR_MISMATCH;
  }
  *out = answer;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_responder_id(const GCERT_Ocsp * ocsp, uint32_t * kind,
    const unsigned char ** value, size_t * len) {
  if (ocsp == NULL || kind == NULL || value == NULL || len == NULL ||
      ocsp->responder_id == NULL ||
      (ocsp->responder_id_kind != GCERT_OCSP_BY_NAME &&
       ocsp->responder_id_kind != GCERT_OCSP_BY_KEY)) {
    return GCERT_ERR_INVALID;
  }
  *kind = ocsp->responder_id_kind;
  *value = ocsp->responder_id;
  *len = ocsp->responder_id_len;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_nonce(const GCERT_Ocsp * ocsp, const unsigned char ** value,
    size_t * len) {
  GCERT_Der inner;

  if (ocsp == NULL || value == NULL || len == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (ocsp->nonce_value == NULL) {
    return GCERT_ERR_FORMAT;
  }
  /* RFC 8954 2.1: Nonce ::= OCTET STRING (SIZE(1..32)), inside extnValue. */
  if (gcert_der_tlv(ocsp->nonce_value, ocsp->nonce_value_len, &inner) != GCERT_OK ||
      inner.total_len != ocsp->nonce_value_len ||
      !gcert_der_is(&inner, GCERT_DER_UNIVERSAL, 0, 4) || inner.value_len == 0 ||
      inner.value_len > GCERT_OCSP_NONCE_MAX) {
    return GCERT_ERR_CORRUPT;
  }
  *value = inner.value;
  *len = inner.value_len;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_certs_check(const GCERT_Ocsp * ocsp, uint32_t max,
    size_t * count) {
  const unsigned char * p = ocsp->certs;
  size_t left = ocsp->certs_len;
  size_t n = 0;

  if (p == NULL) {
    left = 0;
  }
  while (left != 0) {
    GCERT_Der one;
    if (gcert_der_next(&p, &left, &one) != GCERT_OK ||
        !gcert_der_is(&one, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    n++;
    if (n > max) {
      return GCERT_ERR_LIMIT;
    }
  }
  *count = n;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_cert_next(const GCERT_Ocsp * ocsp, size_t * cursor,
    const unsigned char ** der, size_t * len) {
  const unsigned char * p;
  size_t left;
  GCERT_Der one;

  if (ocsp == NULL || cursor == NULL || der == NULL || len == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (ocsp->certs == NULL) {
    return *cursor == 0 ? GCERT_ERR_FORMAT : GCERT_ERR_CORRUPT;
  }
  if (*cursor > ocsp->certs_len) {
    return GCERT_ERR_CORRUPT;
  }
  if (*cursor == 0) {
    size_t count = 0;
    GCERT_Result result = gcert_ocsp_certs_check(ocsp, GCERT_OCSP_CERTS_DEFAULT, &count);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (*cursor == ocsp->certs_len) {
    return GCERT_ERR_FORMAT;
  }
  p = ocsp->certs + *cursor;
  left = ocsp->certs_len - *cursor;
  if (gcert_der_next(&p, &left, &one) != GCERT_OK ||
      !gcert_der_is(&one, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  *der = p - one.total_len;
  *len = one.total_len;
  *cursor += one.total_len;
  return GCERT_OK;
}
