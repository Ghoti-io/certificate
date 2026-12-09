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
 * The checks around a CRL or an OCSP response. The rules are in
 * revocation.h; the one place a decision is made is
 * gcert_revocation_verdict.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../core/sec_result.h"
#include "../x509/ocsp_int.h"

#include <stdint.h>

#include <string.h>

void gcert_revocation_policy_default(GCERT_RevocationPolicy * policy) {
  if (policy == NULL) {
    return;
  }
  memset(policy, 0, sizeof *policy);
  policy->clock_skew = GCERT_REVOCATION_SKEW_DEFAULT;
  policy->max_age = GCERT_REVOCATION_MAX_AGE_DEFAULT;
}

static void resolve(const GCERT_RevocationPolicy * in, GCERT_RevocationPolicy * out) {
  gcert_revocation_policy_default(out);
  if (in == NULL) {
    return;
  }
  out->soft_fail = in->soft_fail;
  out->require_next_update = in->require_next_update;
  out->require_nonce = in->require_nonce;
  if (in->clock_skew > 0) {
    out->clock_skew = in->clock_skew;
  }
  if (in->max_age > 0) {
    out->max_age = in->max_age;
  }
}

static void unusable(GCERT_Revocation * out, GCERT_RevocationReason why) {
  memset(out, 0, sizeof *out);
  out->status = GCERT_REVOCATION_UNUSABLE;
  out->reason = why;
  out->reason_code = GCERT_REVOCATION_NO_REASON;
}

static int64_t add_sat(int64_t a, int64_t b) {
  if (b > 0 && a > INT64_MAX - b) {
    return INT64_MAX;
  }
  return a + b;
}

/* The answer's times, and when it stops being fresh under @p p. */
static void set_times(GCERT_Revocation * out, int64_t this_update, int have_next,
    int64_t next_update, const GCERT_RevocationPolicy * p) {
  out->this_update = this_update;
  out->next_update = have_next ? next_update : 0;
  out->expires = have_next ? add_sat(next_update, p->clock_skew)
                           : add_sat(this_update, p->max_age);
}

/* Names are compared as path validation compares them (gcert_x509_name_equal):
 * a list or a response is about the certificates of the CA whose name it
 * carries, however that name was encoded. */
static int issued_by(const GCERT_X509 * cert, const GCERT_X509 * issuer) {
  return gcert_dn_same(cert->issuer, cert->issuer_len, issuer->subject, issuer->subject_len);
}

/* May @p issuer sign a list or a response: a CA when it says anything about
 * being one, with cRLSign when it restricts its key usage. @p need_crl_sign is
 * 0 for OCSP, where the issuer signing directly needs no cRLSign. */
static int may_sign(const GCERT_X509 * issuer, int need_crl_sign) {
  if (issuer->basic_constraints && !issuer->ca) {
    return 0;
  }
  if (need_crl_sign && issuer->key_usage_set && (issuer->key_usage & GCERT_X509_KU_CRL_SIGN) == 0) {
    return 0;
  }
  return 1;
}

/* GCERT_REVOCATION_NONE when an answer produced at @p this_update, good until
 * @p next_update, is fresh at @p now. */
/* @p later is after @p earlier by more than @p limit. The difference is
 * taken unsigned once the order is known: far-apart times would overflow a
 * signed subtraction. @p limit is positive (resolve and in_force see to it). */
static int past(int64_t later, int64_t earlier, int64_t limit) {
  return later > earlier && (uint64_t)later - (uint64_t)earlier > (uint64_t)limit;
}

static GCERT_RevocationReason fresh(int64_t this_update, int have_next, int64_t next_update,
    int64_t now, const GCERT_RevocationPolicy * p) {
  if (past(this_update, now, p->clock_skew)) {
    return GCERT_REVOCATION_NOT_YET_VALID;
  }
  if (have_next) {
    if (past(now, next_update, p->clock_skew)) {
      return GCERT_REVOCATION_STALE;
    }
  } else if (past(now, this_update, p->max_age)) {
    return GCERT_REVOCATION_STALE;
  }
  return GCERT_REVOCATION_NONE;
}

GCERT_Result gcert_crl_check(const GCERT_Crl * crl, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_RevocationPolicy * policy,
    GCERT_Revocation * out) {
  GCERT_RevocationPolicy p;
  GCERT_RevocationReason why;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  unusable(out, GCERT_REVOCATION_MALFORMED);
  if (crl == NULL || issuer == NULL || cert == NULL || cert->serial == NULL ||
      crl->issuer == NULL) {
    return GCERT_ERR_INVALID;
  }
  resolve(policy, &p);
  if (!issued_by(cert, issuer) ||
      !gcert_dn_same(crl->issuer, crl->issuer_len, issuer->subject, issuer->subject_len)) {
    unusable(out, GCERT_REVOCATION_WRONG_ISSUER);
    return GCERT_OK;
  }
  if (!may_sign(issuer, 1)) {
    unusable(out, GCERT_REVOCATION_CANNOT_SIGN);
    return GCERT_OK;
  }
  result = gcert_crl_signed_by(crl, issuer);
  if (result != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_BAD_SIGNATURE);
    return GCERT_OK;
  }
  why = fresh(crl->this_update, crl->next_set, crl->next_update, now, &p);
  if (why != GCERT_REVOCATION_NONE) {
    unusable(out, why);
    set_times(out, crl->this_update, crl->next_set, crl->next_update, &p);
    return GCERT_OK;
  }
  result = gcert_crl_contains(crl, cert->serial, cert->serial_len);
  unusable(out, GCERT_REVOCATION_NONE);
  if (result == GCERT_OK || result == GCERT_ERR_MISMATCH) {
    out->status = result == GCERT_OK ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_GOOD;
    set_times(out, crl->this_update, crl->next_set, crl->next_update, &p);
    return GCERT_OK;
  }
  unusable(out, GCERT_REVOCATION_MALFORMED);
  return GCERT_OK;
}

/* The digest an OCSP CertID names, by its GSEC_HMAC_* id. */
static int digest(uint32_t hash, const unsigned char * p, size_t n, unsigned char * out) {
  GSEC_Result r;
  switch (hash) {
    case GSEC_HMAC_SHA1:
      r = gsec_sha1(p, n, out);
      break;
    case GSEC_HMAC_SHA256:
      r = gsec_sha256(p, n, out);
      break;
    case GSEC_HMAC_SHA384:
      r = gsec_sha384(p, n, out);
      break;
    case GSEC_HMAC_SHA512:
      r = gsec_sha512(p, n, out);
      break;
    default:
      return 0;
  }
  return r == GSEC_OK;
}

static const uint32_t HASHES[4] = {
  GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384, GSEC_HMAC_SHA512
};
static const size_t DIGEST_LEN[4] = {20, 32, 48, 64};

/* Does the response's ResponderID name @p cand? -1 when a hash fails. */
static int id_names(const GCERT_Ocsp * ocsp, const GCERT_X509 * cand) {
  unsigned char h[20];
  if (ocsp->responder_id_kind == GCERT_OCSP_BY_NAME) {
    return cand->subject != NULL &&
        gcert_dn_same(ocsp->responder_id, ocsp->responder_id_len, cand->subject,
            cand->subject_len);
  }
  if (ocsp->responder_id_kind != GCERT_OCSP_BY_KEY || cand->key_bits == NULL) {
    return 0;
  }
  if (gsec_sha1(cand->key_bits, cand->key_bits_len, h) != GSEC_OK) {
    return -1;
  }
  return gcert_der_eq(h, sizeof h, ocsp->responder_id, ocsp->responder_id_len);
}

/* In force at @p now, with @p skew of tolerance either side (RFC 6960
 * 4.2.2.2.1 does not exempt a responder from the clock everyone else has). */
static int in_force(const GCERT_X509 * c, int64_t now, int64_t skew) {
  if (skew < 0) {
    skew = 0;
  }
  return !past(c->not_before, now, skew) && !past(now, c->not_after, skew);
}

/* RFC 6960 4.2.2.2, the third criterion: issued directly by the CA that
 * issued the certificate in question, for OCSP signing. */
static int delegated_ok(const GCERT_X509 * r, const GCERT_X509 * issuer, int64_t now,
    int64_t skew) {
  return r->tbs != NULL && gcert_x509_signed_by(r, issuer) == GCERT_OK &&
      r->issuer != NULL &&
      gcert_dn_same(r->issuer, r->issuer_len, issuer->subject, issuer->subject_len) &&
      r->eku_set && (r->eku & GCERT_X509_EKU_OCSP_SIGNING) != 0 &&
      (!r->key_usage_set || (r->key_usage & GCERT_X509_KU_DIGITAL_SIGNATURE) != 0) &&
      in_force(r, now, skew);
}

static int same_tbs(const GCERT_X509 * a, const GCERT_X509 * b) {
  return a->tbs != NULL && b->tbs != NULL &&
      gcert_der_eq(a->tbs, a->tbs_len, b->tbs, b->tbs_len);
}

/* The signer, chosen by the ResponderID; see gcert_ocsp_check in
 * revocation.h for the order. *why is the reason when none signs, and
 * GCERT_REVOCATION_NONE when one does. @p held receives a certificate from
 * `certs` when that is the signer, so @p *signer can point at it. */
static GCERT_Result choose_signer(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    int64_t now, const GCERT_OcspOptions * opt, const GCERT_RevocationPolicy * p,
    uint32_t max_certs, GCERT_X509 * held, const GCERT_X509 ** signer,
    GCERT_OcspSigner * kind, GCERT_RevocationReason * why) {
  int qualified = 0;
  int cannot_sign = 0;
  int named;
  size_t i;

  *signer = NULL;
  *kind = GCERT_OCSP_SIGNER_NONE;
  *why = GCERT_REVOCATION_NONE;
  for (i = 0; opt != NULL && i < opt->local_count; i++) {
    const GCERT_OcspLocalResponder * lr = &opt->local_responders[i];
    if (lr->for_ca != NULL && !same_tbs(lr->for_ca, issuer)) {
      continue;
    }
    named = id_names(ocsp, lr->responder);
    if (named < 0) {
      return GCERT_ERR_INTERNAL;
    }
    if (!named) {
      continue;
    }
    qualified = 1;
    if (gcert_ocsp_signed_by(ocsp, lr->responder) == GCERT_OK) {
      *signer = lr->responder;
      *kind = GCERT_OCSP_SIGNER_LOCAL;
      return GCERT_OK;
    }
  }
  named = id_names(ocsp, issuer);
  if (named < 0) {
    return GCERT_ERR_INTERNAL;
  }
  if (named) {
    if (!may_sign(issuer, 0)) {
      cannot_sign = 1;
    } else {
      qualified = 1;
      if (gcert_ocsp_signed_by(ocsp, issuer) == GCERT_OK) {
        *signer = issuer;
        *kind = GCERT_OCSP_SIGNER_ISSUER;
        return GCERT_OK;
      }
    }
  }
  if (opt != NULL && opt->responder != NULL) {
    named = id_names(ocsp, opt->responder);
    if (named < 0) {
      return GCERT_ERR_INTERNAL;
    }
    if (named && delegated_ok(opt->responder, issuer, now, p->clock_skew)) {
      qualified = 1;
      if (gcert_ocsp_signed_by(ocsp, opt->responder) == GCERT_OK) {
        *signer = opt->responder;
        *kind = GCERT_OCSP_SIGNER_DELEGATED;
        return GCERT_OK;
      }
    }
  }
  {
    /* RFC 5019 2.2.2: a delegated responder's certificate "MUST be
     * referenced in the BasicOCSPResponse.certs". Bounded before any of them
     * is parsed. */
    size_t count = 0;
    size_t cursor = 0;
    GCERT_Result result = gcert_ocsp_certs_check(ocsp, max_certs, &count);
    if (result != GCERT_OK) {
      return result;
    }
    while (cursor < ocsp->certs_len) {
      GCERT_Der one;
      const unsigned char * at = ocsp->certs + cursor;
      size_t left = ocsp->certs_len - cursor;
      if (gcert_der_next(&at, &left, &one) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      if (gcert_x509_parse(ocsp->certs + cursor, one.total_len, held) == GCERT_OK) {
        named = id_names(ocsp, held);
        if (named < 0) {
          return GCERT_ERR_INTERNAL;
        }
        if (named && delegated_ok(held, issuer, now, p->clock_skew)) {
          qualified = 1;
          if (gcert_ocsp_signed_by(ocsp, held) == GCERT_OK) {
            *signer = held;
            *kind = GCERT_OCSP_SIGNER_DELEGATED;
            return GCERT_OK;
          }
        }
      }
      cursor += one.total_len;
    }
  }
  *why = qualified ? GCERT_REVOCATION_BAD_SIGNATURE
       : cannot_sign ? GCERT_REVOCATION_CANNOT_SIGN : GCERT_REVOCATION_RESPONDER;
  return GCERT_OK;
}

GCERT_Result gcert_ocsp_check(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_OcspOptions * opt,
    GCERT_Revocation * out) {
  GCERT_RevocationPolicy p;
  GCERT_Limits lim;
  GCERT_RevocationReason why;
  GCERT_X509 held;
  const GCERT_X509 * signer = NULL;
  GCERT_OcspSigner kind = GCERT_OCSP_SIGNER_NONE;
  const unsigned char * nonce = NULL;
  size_t nonce_len = 0;
  int responder_unchecked = 0;
  int64_t vouched_until = INT64_MAX;
  const unsigned char * names[2];
  size_t name_lens[2];
  size_t name_count;
  unsigned char name_hash[4][2][64];
  unsigned char key_hash[4][64];
  GCERT_Ocsp_Single answer;
  int found = 0;
  int conflict = 0;
  uint32_t walked = 0;
  const unsigned char * rp;
  size_t rleft;
  GCERT_Result result;
  size_t i;
  size_t h;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  unusable(out, GCERT_REVOCATION_MALFORMED);
  if (ocsp == NULL || issuer == NULL || cert == NULL || cert->serial == NULL ||
      issuer->key_bits == NULL || issuer->subject == NULL || cert->issuer == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (opt != NULL) {
    if ((opt->local_responders == NULL && opt->local_count != 0) ||
        (opt->responder_crls == NULL && opt->responder_crl_count != 0) ||
        (opt->nonce == NULL ? opt->nonce_len != 0
                            : opt->nonce_len == 0 || opt->nonce_len > GCERT_OCSP_NONCE_MAX)) {
      return GCERT_ERR_INVALID;
    }
    for (i = 0; i < opt->local_count; i++) {
      if (opt->local_responders[i].responder == NULL) {
        return GCERT_ERR_INVALID;
      }
    }
    for (i = 0; i < opt->responder_crl_count; i++) {
      if (opt->responder_crls[i] == NULL) {
        return GCERT_ERR_INVALID;
      }
    }
  }
  resolve(opt != NULL ? opt->policy : NULL, &p);
  gcert_limits_default(&lim);
  if (opt != NULL && opt->limits != NULL) {
    if (opt->limits->max_ocsp_singles != 0) {
      lim.max_ocsp_singles = opt->limits->max_ocsp_singles;
    }
    if (opt->limits->max_ocsp_certs != 0) {
      lim.max_ocsp_certs = opt->limits->max_ocsp_certs;
    }
  }

  /* 1. About this issuer's certificates, and readable. */
  if (!issued_by(cert, issuer)) {
    unusable(out, GCERT_REVOCATION_WRONG_ISSUER);
    return GCERT_OK;
  }
  result = gcert_ocsp_nonce(ocsp, &nonce, &nonce_len);
  if (result == GCERT_ERR_FORMAT) {
    nonce = NULL;
    nonce_len = 0;
  } else if (result != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
    return GCERT_OK;
  }

  /* 2. Who signed it, and may they. */
  result = choose_signer(ocsp, issuer, now, opt, &p, lim.max_ocsp_certs, &held, &signer,
      &kind, &why);
  if (result != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
    return result == GCERT_ERR_LIMIT || result == GCERT_ERR_INTERNAL ? result : GCERT_OK;
  }
  if (signer == NULL) {
    unusable(out, why);
    return GCERT_OK;
  }

  /* 3. A delegated responder's own revocation. A local responder and the
   * issuer are not asked about: the first is the caller's statement, and
   * the second is the path's business. */
  if (kind == GCERT_OCSP_SIGNER_DELEGATED && !signer->ocsp_nocheck) {
    int good = 0;
    for (i = 0; opt != NULL && i < opt->responder_crl_count; i++) {
      GCERT_Revocation verdict;
      result = gcert_crl_check(opt->responder_crls[i], issuer, signer, now, &p, &verdict);
      if (result != GCERT_OK) {
        unusable(out, GCERT_REVOCATION_MALFORMED);
        return result;
      }
      if (verdict.status == GCERT_REVOCATION_REVOKED) {
        unusable(out, GCERT_REVOCATION_RESPONDER);
        out->responder = signer->der;
        out->responder_len = signer->der != NULL ? signer->der_len : 0;
        return GCERT_OK;
      }
      if (verdict.status == GCERT_REVOCATION_GOOD) {
        good = 1;
        if (verdict.expires < vouched_until) {
          vouched_until = verdict.expires;
        }
      }
    }
    responder_unchecked = !good;
  }

  /* 4. The nonce of a request the caller sent. */
  if (opt != NULL && opt->nonce != NULL) {
    if (nonce != NULL ? !gcert_der_eq(nonce, nonce_len, opt->nonce, opt->nonce_len)
                      : p.require_nonce) {
      unusable(out, GCERT_REVOCATION_NONCE);
      return GCERT_OK;
    }
  }

  /* 5. Every entry for this certificate. RFC 6960 4.1.1 hashes the issuer
   * field of the certificate being checked. issued_by compares names as RFC
   * 5280 7.1 does, so that field can be encoded differently from the
   * issuer's subject; a responder may hash either, so both are tried when
   * they differ. */
  names[0] = cert->issuer;
  name_lens[0] = cert->issuer_len;
  names[1] = issuer->subject;
  name_lens[1] = issuer->subject_len;
  name_count = gcert_der_eq(names[0], name_lens[0], names[1], name_lens[1]) ? 1 : 2;
  for (h = 0; h < 4; h++) {
    if (!digest(HASHES[h], issuer->key_bits, issuer->key_bits_len, key_hash[h])) {
      return GCERT_ERR_INTERNAL;
    }
    for (i = 0; i < name_count; i++) {
      if (!digest(HASHES[h], names[i], name_lens[i], name_hash[h][i])) {
        return GCERT_ERR_INTERNAL;
      }
    }
  }
  memset(&answer, 0, sizeof answer);
  rp = ocsp->responses;
  rleft = ocsp->responses_len;
  while (rleft != 0) {
    GCERT_OcspEntry e;
    int name_ok = 0;
    walked++;
    if (walked > lim.max_ocsp_singles) {
      unusable(out, GCERT_REVOCATION_MALFORMED);
      return GCERT_ERR_LIMIT;
    }
    if (gcert_ocsp_entry_next(&rp, &rleft, &e) != GCERT_OK) {
      unusable(out, GCERT_REVOCATION_MALFORMED);
      return GCERT_OK;
    }
    for (h = 0; h < 4 && HASHES[h] != e.hash; h++) {
    }
    if (h == 4 || e.key_hash_len != DIGEST_LEN[h] ||
        !gcert_der_eq(e.key_hash, e.key_hash_len, key_hash[h], DIGEST_LEN[h]) ||
        !gcert_ocsp_same_uint(e.serial, e.serial_len, cert->serial, cert->serial_len)) {
      continue;
    }
    for (i = 0; i < name_count; i++) {
      if (gcert_der_eq(e.name_hash, e.name_hash_len, name_hash[h][i], DIGEST_LEN[h])) {
        name_ok = 1;
      }
    }
    if (!name_ok) {
      continue;
    }
    /* A critical singleExtension this library does not understand, on an
     * entry for this certificate, refuses the answer. */
    if (e.extensions != NULL &&
        gcert_ocsp_extensions_check(e.extensions, e.extensions_len) != GCERT_OK) {
      unusable(out, GCERT_REVOCATION_MALFORMED);
      return GCERT_OK;
    }
    if (!found) {
      answer = e.single;
      found = 1;
      continue;
    }
    /* Two answers for one certificate. If they disagree, neither can be
     * believed: reading the first would make the order of entries decide
     * whether a revoked certificate is good. */
    if (e.single.status != answer.status ||
        e.single.revoked_at != answer.revoked_at ||
        e.single.reason_code != answer.reason_code) {
      conflict = 1;
      continue;
    }
    if (e.single.this_update > answer.this_update) {
      answer.this_update = e.single.this_update;
    }
    if (e.single.have_next_update &&
        (!answer.have_next_update || e.single.next_update < answer.next_update)) {
      answer.next_update = e.single.next_update;
      answer.have_next_update = 1;
    }
  }
  /* Agreeing entries merged from different SingleResponses can end before
   * they begin, an order gcert_ocsp_entry_next refuses within one entry. */
  if (conflict || (found && answer.have_next_update && answer.next_update < answer.this_update)) {
    unusable(out, GCERT_REVOCATION_CONFLICT);
    return GCERT_OK;
  }
  if (!found) {
    unusable(out, GCERT_REVOCATION_UNKNOWN_CERT);
    return GCERT_OK;
  }

  /* From here the entry for the certificate was found and read: the times
   * and the signer are reported whatever the outcome. */
  if (answer.status == GCERT_OCSP_UNKNOWN) {
    why = GCERT_REVOCATION_UNKNOWN_CERT;
  } else {
    /* 6. Fresh at @p now. */
    why = fresh(answer.this_update, answer.have_next_update, answer.next_update, now, &p);
    if (why == GCERT_REVOCATION_NONE && !answer.have_next_update && p.require_next_update) {
      why = GCERT_REVOCATION_STALE;
    }
    /* An unchecked responder holds back only a good answer: believing a
     * revocation from it can only refuse. */
    if (why == GCERT_REVOCATION_NONE && responder_unchecked &&
        answer.status == GCERT_OCSP_GOOD) {
      why = GCERT_REVOCATION_RESPONDER_UNCHECKED;
    }
  }
  unusable(out, why);
  set_times(out, answer.this_update, answer.have_next_update, answer.next_update, &p);
  if (vouched_until < out->expires) {
    out->expires = vouched_until;
  }
  out->signer = kind;
  if (why == GCERT_REVOCATION_RESPONDER_UNCHECKED) {
    out->responder = signer->der;
    out->responder_len = signer->der != NULL ? signer->der_len : 0;
  }
  if (why != GCERT_REVOCATION_NONE) {
    return GCERT_OK;
  }
  if (answer.status == GCERT_OCSP_GOOD) {
    out->status = GCERT_REVOCATION_GOOD;
  } else {
    out->status = GCERT_REVOCATION_REVOKED;
    out->revoked_at = answer.revoked_at;
    out->reason_code = answer.reason_code;
  }
  return GCERT_OK;
}

GCERT_Result gcert_revocation_verdict(const GCERT_Revocation * evidence, size_t count,
    const GCERT_RevocationPolicy * policy) {
  size_t i;
  int good = 0;

  if (evidence == NULL && count != 0) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < count; i++) {
    if (evidence[i].status == GCERT_REVOCATION_REVOKED) {
      return GCERT_ERR_MISMATCH;
    }
    if (evidence[i].status == GCERT_REVOCATION_GOOD) {
      good = 1;
    }
  }
  if (good) {
    return GCERT_OK;
  }
  return policy != NULL && policy->soft_fail ? GCERT_OK : GCERT_ERR_MISMATCH;
}
