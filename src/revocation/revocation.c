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

#include <ghoti.io/certificate/chain.h>
#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../core/sec_result.h"
#include "../chain/chain_int.h"
#include "../x509/crl_int.h"
#include "../x509/ocsp_int.h"
#include "../x509/policy_int.h"
#include "../x509/signed.h"
#include "revocation_int.h"

#include <stdint.h>

#include <stdlib.h>
#include <string.h>

void gcert_revocation_policy_default(GCERT_RevocationPolicy * policy) {
  if (policy == NULL) {
    return;
  }
  memset(policy, 0, sizeof *policy);
  policy->clock_skew = GCERT_REVOCATION_SKEW_DEFAULT;
  policy->max_age = GCERT_REVOCATION_MAX_AGE_DEFAULT;
  policy->use_deltas = 1;
}

void gcert_revocation_policy_resolve(const GCERT_RevocationPolicy * in,
    GCERT_RevocationPolicy * out) {
  gcert_revocation_policy_default(out);
  if (in == NULL) {
    return;
  }
  out->soft_fail = in->soft_fail;
  out->require_next_update = in->require_next_update;
  out->require_nonce = in->require_nonce;
  out->refuse_p256_ca_keys = in->refuse_p256_ca_keys != 0;
  out->allow_sha1 = in->allow_sha1 != 0;
  out->use_deltas = in->use_deltas < 0 ? -1 : 1;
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

/* What is past its freshness has an expiry no later than @p now, whatever made
 * it so: without a nextUpdate that the policy requires, an answer was never
 * fresh, and the age limit set_times goes by does not apply. */
static void not_after(GCERT_Revocation * out, int64_t now) {
  if (out->expires >= now) {
    out->expires = out->this_update < now ? out->this_update : now;
  }
}

/* Names are compared as path validation compares them (gcert_x509_name_equal):
 * a list or a response is about the certificates of the CA whose name it
 * carries, however that name was encoded. */
static int issued_by(const GCERT_X509 * cert, const GCERT_X509 * issuer) {
  return gcert_dn_same(cert->issuer, cert->issuer_len, issuer->subject, issuer->subject_len);
}

/* May @p x be a CA: not when it says that it is none. An issuer that signs an OCSP
 * response itself needs no more. */
static int may_be_ca(const GCERT_X509 * x) {
  return !x->basic_constraints || x->ca;
}

/* May @p x sign a list? RFC 5280 6.3.3 (f) asks for cRLSign when keyUsage is
 * there, and then it is enough: a CRL issuer need not be a CA, and 4.2.1.9 has
 * basicConstraints speak for the signing of certificates only. Without keyUsage
 * the RFC would let any end entity's certificate sign lists; here one that says
 * it is no CA may not. */
static int may_sign_lists(const GCERT_X509 * x) {
  return x->key_usage_set ? (x->key_usage & GCERT_X509_KU_CRL_SIGN) != 0 : may_be_ca(x);
}

/* GCERT_REVOCATION_NONE when an answer produced at @p this_update, good until
 * @p next_update, is fresh at @p now. */
/* @p later is after @p earlier by more than @p limit. The difference is
 * taken unsigned once the order is known: far-apart times would overflow a
 * signed subtraction. @p limit is positive (gcert_revocation_policy_resolve and in_force see
 * to it). */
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

/* --- CRLs: RFC 5280 6.3.3 -------------------------------------------------- */

static int same_tbs(const GCERT_X509 * a, const GCERT_X509 * b);


/* all-reasons: ReasonFlags bits 1 (keyCompromise) to 8 (aACompromise). Bit 0,
 * `unused`, names no reason, so a list need not cover it. */
#define ALL_REASONS 0x1feu
#define REASON_REMOVE_FROM_CRL 8
#define REASON_CERTIFICATE_HOLD 6

/* The reasons a list can fail for, least telling first. When no list
 * decides, the answer is the most telling reason any list failed for, which
 * does not depend on the order the lists came in. */
static int rank(GCERT_RevocationReason r) {
  switch (r) {
    case GCERT_REVOCATION_WRONG_ISSUER:
      return 1;
    case GCERT_REVOCATION_SCOPE:
      return 2;
    case GCERT_REVOCATION_REASONS:
      return 3;
    case GCERT_REVOCATION_MALFORMED:
      return 4;
    case GCERT_REVOCATION_NOT_YET_VALID:
      return 5;
    case GCERT_REVOCATION_STALE:
      return 6;
    case GCERT_REVOCATION_CANNOT_SIGN:
      return 7;
    case GCERT_REVOCATION_BAD_SIGNATURE:
      return 8;
    case GCERT_REVOCATION_KEY_REFUSED:
      return 9;
    case GCERT_REVOCATION_WEAK_SIGNATURE:
      return 10;
    case GCERT_REVOCATION_SIGNER:
      return 11;
    case GCERT_REVOCATION_SIGNER_UNCHECKED:
      return 12;
    case GCERT_REVOCATION_EXPIRED_CERT:
      return 13;
    case GCERT_REVOCATION_UNPROVEN:
      return 14;
    default:
      return 0;
  }
}

/* What a signature on revocation evidence, or on the certificate of a delegated
 * responder, is worth. In RSASSA-PSS the mask's digest counts too. */
typedef enum Strength {
  SIG_FINE,
  SIG_WEAK,    /* SHA-1, unless the policy allows it: it may only revoke */
  SIG_BROKEN   /* MD5: not evidence of anything */
} Strength;

static Strength strength(uint32_t sig_hash, uint32_t mgf_hash,
    const GCERT_RevocationPolicy * p) {
  if (sig_hash == GSEC_RSA_MD5 || mgf_hash == GSEC_RSA_MD5) {
    return SIG_BROKEN;
  }
  if (!p->allow_sha1 && (sig_hash == GSEC_RSA_SHA1 || mgf_hash == GSEC_RSA_SHA1)) {
    return SIG_WEAK;
  }
  return SIG_FINE;
}

int gcert_revocation_weak(uint32_t sig_hash, uint32_t mgf_hash,
    const GCERT_RevocationPolicy * p) {
  return strength(sig_hash, mgf_hash, p) != SIG_FINE;
}

int gcert_revocation_weak_certs(const GCERT_Ocsp * ocsp, const GCERT_RevocationPolicy * p) {
  size_t at = 0;
  size_t found = 0;
  int n;
  for (n = 0; n < (int)GCERT_OCSP_CERTS_DEFAULT && at < ocsp->certs_len; n++) {
    GCERT_Der one;
    GCERT_X509 cert;
    const unsigned char * next = ocsp->certs + at;
    size_t left = ocsp->certs_len - at;
    if (gcert_der_next(&next, &left, &one) != GCERT_OK ||
        gcert_x509_parse(ocsp->certs + at, one.total_len, &cert) != GCERT_OK) {
      break;
    }
    at += one.total_len;
    if (gcert_der_eq(cert.subject, cert.subject_len, cert.issuer, cert.issuer_len)) {
      continue;
    }
    if (strength(cert.sig_hash, cert.sig_pss.mgf_hash, p) == SIG_FINE) {
      return 0;
    }
    found++;
  }
  return found != 0;
}

static Strength crl_strength(const GCERT_Crl * l, const GCERT_RevocationPolicy * p) {
  return strength(l->sig_hash, l->sig_pss.mgf_hash, p);
}

/* A distribution point's names: a GeneralNames' contents, or one
 * directoryName (a relative name made full). */
typedef struct Names {
  const unsigned char * list;
  size_t list_len;
  const unsigned char * dn;
  size_t dn_len;
  unsigned char * owned;      /* @p dn, when allocated here */
} Names;

/* What a search for a pool certificate's path to the anchor came to. */
typedef struct CertPath {
  int found;                  /* 0 not tried, 1 a path, -1 none */
  int refused;                /* none, for want of a verification */
  const GCERT_X509 * avoid;   /* the certificate whose key it was to leave out, or NULL */
  int64_t from;               /* at an earlier time (signer_path): one found holds from here */
  int64_t until;              /* until there, and none was at @p from */
  const GCERT_X509 * issuer;  /* the certificate it ends at: in the pool, or the anchor */
  GCERT_Chain chain;
} CertPath;

/* A CRL issuer's own revocation, decided at depth 1 (signer_status). */
typedef struct Standing {
  const GCERT_X509 * issuer;  /* the issuer it was decided with, or NULL */
  GCERT_Revocation status;
  int doubted;                /* revoked by a list whose signer may only revoke */
  GCERT_RevUnread unread;     /* what that left unread */
} Standing;

/* A certificate from GCERT_CrlOptions::pool, parsed when first needed, and
 * what has been learned of it as a CRL issuer. What is learned among the
 * certificates that may vouch and what is learned among all of them are two
 * things, kept apart by Ctx::wide. */
typedef struct PoolCert {
  int parsed;                 /* 0 not yet, 1 parsed, -1 does not parse */
  GCERT_X509 x;
  CertPath way[2][2];         /* by wide, and by whether it is at an earlier time */
  CertPath clear[2][2];       /* the last one asked for that leaves a key out */
  Standing standing[2];       /* by wide */
} PoolCert;

/* What has been learned of one candidate in this check, so that each costly
 * step is taken once per candidate rather than once per (point, list). */
typedef struct Memo {
  int fresh_done;
  GCERT_RevocationReason fresh;     /* step 5's answer for it */
  const GCERT_X509 * sig_by;        /* the last key its signature was tried with */
  int sig_ok;
  int sig_refused;                  /* sig_ok is 0 only because no verification could be had */
  const GCERT_X509 * look_for;      /* the certificate last looked up in it */
  GCERT_Result look_r;
  GCERT_CrlLookup look;
  const GCERT_X509 * signer_issuer; /* the (issuer, certificate, wide, self, late) step 4 last ran for */
  const GCERT_X509 * signer_cert;
  int signer_wide;
  int signer_self;
  int signer_late;
  int signer_outlived;              /* its path was valid at the list's thisUpdate, and is not now */
  int signer_fell;                  /* its own status is not good, nor that of another with its key */
  int signer_weak;                  /* what it revokes counts, and nothing else it says */
  const GCERT_X509 * signer_end;    /* the end of its path, or NULL when it needs none, */
  int signer_any;                   /* and whether that goes through any pool certificate */
  int signer_passed;                /* see find_signer */
  int signer_refused;
  GCERT_RevocationReason signer_why;
  const GCERT_X509 * signer;
  long pool_at;
  int64_t until;              /* GCERT_RevHook::unproven, of the signer */
  const GCERT_X509 * delta_signer;  /* the (signer, certificate) step 8 last ran for */
  const GCERT_X509 * delta_cert;
  size_t delta;                     /* the candidate it chose, or NONE */
  const GCERT_X509 * rescued_for;   /* the certificate a delta last kept it in force for */
  size_t place;                     /* into Ctx::places */
} Memo;

#define NONE ((size_t)-1)

/* One candidate in Ctx::rows, which holds them in the order they are read. */
typedef struct Row {
  const GCERT_Crl * crl;
  size_t i;                   /* the candidate */
  unsigned char name[32];     /* its issuer's digest */
  const GCERT_Crl * least;    /* a delta: see arrange */
} Row;

/* The candidates of one issuer, scope and authorityKeyIdentifier: Ctx::rows
 * up to @p end, the deltas from @p deltas on. */
typedef struct Place {
  size_t deltas;
  size_t end;
  size_t wins;                /* the first of its Win, or NONE */
} Place;

/* A complete list that verified and could decide (see displaced). */
typedef struct Win {
  size_t i;
  const GCERT_X509 * signer;
  const GCERT_X509 * cert;
  size_t next;
} Win;

/* A distribution point and its names, a relative one made full. */
typedef struct Point {
  GCERT_DistPoint dp;
  Names names;
} Point;

typedef struct Ctx {
  const GCERT_CrlCandidate * crls;
  size_t count;
  Memo * memo;                /* one per candidate */
  Row * rows;                 /* the same number */
  Place * places;             /* no more than that */
  Win * wins;
  size_t win_count;
  size_t win_cap;
  const GCERT_CrlOptions * opt;
  GCERT_RevocationPolicy p;
  GCERT_Limits lim;
  const GCERT_Allocator * alloc;
  int64_t now;
  GCERT_TrustStore * store;   /* the anchor, made when a path is first wanted */
  GCERT_X509 anchor;
  int anchor_parsed;          /* 0 not yet, 1 parsed, -1 does not parse */
  PoolCert * pool;
  size_t vouch;               /* the first so many of the pool may vouch (GCERT_RevHook::vouch) */
  int wide;                   /* the status asked is that of a signer that may only revoke: any may vouch */
  const void ** clear;        /* the pool without a key (signer_path) */
  const GCERT_RevHook * hook; /* every signature verification, or NULL */
  GCERT_Result error;         /* GCERT_ERR_OOM or _INVALID: ends the check */
  /* Nonzero: the second reading of a good answer under
   * GCERT_RevocationPolicy::refuse_p256_ca_keys (strictly_good), in which no
   * refused CA key signs anything or is a step of a path. */
  int strict;
  struct Ctx * base;          /* then, the first reading */
} Ctx;

/* What one certificate's check has gathered so far. */
typedef struct Gather {
  unsigned mask;              /* reasons_mask */
  int revoked;
  int weak;                   /* the revoking entry is from what may only revoke */
  int doubted;                /* at depth 1: a list whose signer may only revoke says revoked */
  int stale;                  /* the revoking entry is on a list past its freshness */
  int delta_only;             /* ... on a delta with no complete list in force beside it */
  GCERT_CrlEntry entry;       /* the revoking entry */
  GCERT_RevUnread unread;
  int have_times;             /* a list decided: the times below are its */
  int64_t this_update;
  int64_t next_update;
  int64_t expires;
  int64_t floor;              /* the earliest expiry of a CRL issuer's verdict relied on */
  GCERT_RevocationReason fail;
  int fail_times;
  int64_t fail_this;
  int64_t fail_next;
  int64_t fail_expires;
  const unsigned char * responder;
  size_t responder_len;
  const GCERT_X509 * responder_issuer;
  /* A check of a past instant: the revocation dated after it that a list
   * calling the certificate good states, and how lately the oldest of what
   * calls it good was issued (GCERT_RevHook::issued). */
  int has_later;
  GCERT_CrlEntry later;
  int64_t said;
  /* The latest delta of a list read by itself that leaves the list's hold on
   * the certificate standing: the hold is lifted only after that. */
  int64_t held;
} Gather;

static int same_bytes(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  if (a == NULL || b == NULL) {
    return a == NULL && b == NULL;
  }
  return gcert_der_eq(a, a_len, b, b_len);
}

static void list_times(const GCERT_Crl * l, const GCERT_RevocationPolicy * p, int64_t * tu,
    int64_t * nu, int64_t * exp) {
  GCERT_Revocation r;
  set_times(&r, l->this_update, l->next_set, l->next_update, p);
  *tu = r.this_update;
  *nu = r.next_update;
  *exp = r.expires;
}

/* <0, 0 or >0 as @p a is less than, equal to or greater than @p b. */
static int cmp_i64(int64_t a, int64_t b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/* Times compared so that one of two lists is chosen whatever their order:
 * the earlier expiry, then the earlier thisUpdate, then the earlier
 * nextUpdate. */
static int times_cmp(int64_t exp_a, int64_t tu_a, int64_t nu_a, int64_t exp_b, int64_t tu_b,
    int64_t nu_b) {
  int c = cmp_i64(exp_a, exp_b);
  if (c == 0) {
    c = cmp_i64(tu_a, tu_b);
  }
  return c != 0 ? c : cmp_i64(nu_a, nu_b);
}

/* Record that a list failed for @p why; @p l is set when it was read as far
 * as its times. Between two failures of one rank the choice does not depend
 * on the order the lists came in: one with times before one without, then by
 * times_cmp, then the lesser certificate in question (none first). */
static void failed(Gather * g, GCERT_RevocationReason why, const GCERT_Crl * l,
    const GCERT_RevocationPolicy * p, const unsigned char * responder, size_t responder_len) {
  int64_t tu = 0;
  int64_t nu = 0;
  int64_t exp = 0;
  if (rank(why) < rank(g->fail)) {
    return;
  }
  if (l != NULL) {
    list_times(l, p, &tu, &nu, &exp);
  }
  if (rank(why) == rank(g->fail)) {
    int c;
    if ((l != NULL) != (g->fail_times != 0)) {
      c = l != NULL ? -1 : 1;
    } else {
      c = l != NULL ? times_cmp(exp, tu, nu, g->fail_expires, g->fail_this, g->fail_next) : 0;
    }
    if (c == 0) {
      if (responder == NULL || g->responder == NULL) {
        c = responder == NULL ? (g->responder == NULL ? 0 : -1) : 1;
      } else {
        c = gcert_crl_bytes_cmp(responder, responder_len, g->responder, g->responder_len);
      }
    }
    if (c >= 0) {
      return;
    }
  }
  g->fail = why;
  g->fail_times = l != NULL;
  g->fail_this = tu;
  g->fail_next = nu;
  g->fail_expires = exp;
  g->responder = responder;
  g->responder_len = responder_len;
}

/* Fold a deciding list's times in: the one that expires first binds, and of
 * two that expire together, times_cmp chooses. */
static void decided_by(Gather * g, int64_t tu, int64_t nu, int64_t exp) {
  if (!g->have_times || times_cmp(exp, tu, nu, g->expires, g->this_update, g->next_update) < 0) {
    g->have_times = 1;
    g->this_update = tu;
    g->next_update = nu;
    g->expires = exp;
  }
}

int gcert_revocation_order(GCERT_RevocationFooting a, GCERT_RevocationFooting b) {
  int c = (a.stale != 0) - (b.stale != 0);
  if (c == 0) {
    c = (b.permanent != 0) - (a.permanent != 0);
  }
  return c != 0 ? c : (a.delta_only != 0) - (b.delta_only != 0);
}

/* Order two revoking entries: by gcert_revocation_order, then the earlier
 * revocationDate decides, then the lesser reasonCode (none first), then the
 * earlier invalidityDate, so that which entry is reported does not depend on
 * the order of the lists. */
static int entry_cmp(const GCERT_CrlEntry * a, int stale_a, int alone_a,
    const GCERT_CrlEntry * b, int stale_b, int alone_b) {
  GCERT_RevocationFooting fa = {a->permanent, stale_a, alone_a};
  GCERT_RevocationFooting fb = {b->permanent, stale_b, alone_b};
  int c = gcert_revocation_order(fa, fb);
  if (c == 0) {
    c = cmp_i64(a->revoked_at, b->revoked_at);
  }
  if (c == 0) {
    c = a->reason_code < b->reason_code ? -1 : a->reason_code > b->reason_code ? 1 : 0;
  }
  return c != 0 ? c : cmp_i64(a->invalidity_date, b->invalidity_date);
}

/* A DER length, written at @p out. */
static size_t put_len(unsigned char * out, size_t n) {
  size_t k = 0;
  size_t i;
  size_t m;
  if (n < 0x80u) {
    out[0] = (unsigned char)n;
    return 1;
  }
  for (m = n; m != 0; m >>= 8) {
    k++;
  }
  out[0] = (unsigned char)(0x80u | k);
  for (i = 0; i < k; i++) {
    out[1 + i] = (unsigned char)(n >> (8 * (k - 1 - i)));
  }
  return 1 + k;
}

/* @p base, a Name, with the RDN @p rdn (its whole TLV, tag [1] IMPLICIT)
 * appended: a nameRelativeToCRLIssuer made a full name (RFC 5280
 * 4.2.1.13). The result is allocated. */
static GCERT_Result append_rdn(Ctx * c, const unsigned char * base, size_t base_len,
    const unsigned char * rdn, size_t rdn_len, unsigned char ** out, size_t * out_len) {
  GCERT_Der b;
  GCERT_Der r;
  unsigned char head[12];
  size_t set_hl;
  size_t inner;
  size_t seq_hl;
  unsigned char * buf;

  if (gcert_der_tlv(base, base_len, &b) != GCERT_OK || b.total_len != base_len ||
      gcert_der_tlv(rdn, rdn_len, &r) != GCERT_OK || r.total_len != rdn_len ||
      r.value_len > ((size_t)-1) / 4 || b.value_len > ((size_t)-1) / 4) {
    return GCERT_ERR_CORRUPT;
  }
  head[0] = 0x31;
  set_hl = 1 + put_len(head + 1, r.value_len);
  inner = b.value_len + set_hl + r.value_len;
  buf = (unsigned char *)c->alloc->malloc_fn(c->alloc->ctx, inner + 12);
  if (buf == NULL) {
    return GCERT_ERR_OOM;
  }
  buf[0] = 0x30;
  seq_hl = 1 + put_len(buf + 1, inner);
  memcpy(buf + seq_hl, b.value, b.value_len);
  memcpy(buf + seq_hl + b.value_len, head, set_hl);
  memcpy(buf + seq_hl + b.value_len + set_hl, r.value, r.value_len);
  *out = buf;
  *out_len = seq_hl + inner;
  return GCERT_OK;
}

static GCERT_Result names_of(Ctx * c, unsigned kind, const unsigned char * name, size_t len,
    const unsigned char * base, size_t base_len, Names * out) {
  memset(out, 0, sizeof *out);
  if (kind == GCERT_DP_NAME_FULL) {
    out->list = name;
    out->list_len = len;
    return GCERT_OK;
  }
  if (kind == GCERT_DP_NAME_RELATIVE) {
    GCERT_Result r;
    if (base == NULL) {
      return GCERT_OK;  /* nothing to append to: it names nothing */
    }
    r = append_rdn(c, base, base_len, name, len, &out->owned, &out->dn_len);
    out->dn = out->owned;
    return r;
  }
  return GCERT_OK;
}

static void names_free(Ctx * c, Names * n) {
  if (n->owned != NULL) {
    c->alloc->free_fn(c->alloc->ctx, n->owned);
  }
  memset(n, 0, sizeof *n);
}

/* Does the GeneralName (@p choice, @p v) match one of @p b? directoryNames by
 * RFC 5280 7.1, anything else by its bytes. */
static int name_in(unsigned choice, const unsigned char * v, size_t vlen, const Names * b) {
  size_t cursor = 0;
  unsigned bc;
  const unsigned char * bv;
  size_t blen;
  if (b->dn != NULL) {
    return choice == GCERT_SAN_DIRECTORY && gcert_dn_same(v, vlen, b->dn, b->dn_len);
  }
  if (b->list == NULL) {
    return 0;
  }
  while (gcert_general_names_next(b->list, b->list_len, &cursor, &bc, &bv, &blen) == GCERT_OK) {
    if (bc != choice) {
      continue;
    }
    if (choice == GCERT_SAN_DIRECTORY ? gcert_dn_same(v, vlen, bv, blen)
                                      : gcert_der_eq(v, vlen, bv, blen)) {
      return 1;
    }
  }
  return 0;
}

static int names_match(const Names * a, const Names * b) {
  size_t cursor = 0;
  unsigned ac;
  const unsigned char * av;
  size_t alen;
  if (a->dn != NULL) {
    return name_in(GCERT_SAN_DIRECTORY, a->dn, a->dn_len, b);
  }
  if (a->list == NULL) {
    return 0;
  }
  while (gcert_general_names_next(a->list, a->list_len, &cursor, &ac, &av, &alen) == GCERT_OK) {
    if (name_in(ac, av, alen, b)) {
      return 1;
    }
  }
  return 0;
}

/* The first directoryName of a GeneralNames' contents, or NULL. */
static const unsigned char * first_dn(const unsigned char * list, size_t list_len,
    size_t * out_len) {
  size_t cursor = 0;
  unsigned choice;
  const unsigned char * v;
  size_t vlen;
  while (gcert_general_names_next(list, list_len, &cursor, &choice, &v, &vlen) == GCERT_OK) {
    if (choice == GCERT_SAN_DIRECTORY) {
      *out_len = vlen;
      return v;
    }
  }
  return NULL;
}

/* The list's authorityKeyIdentifier does not rule @p x out. */
static int aki_fits(const GCERT_Crl * l, const GCERT_X509 * x) {
  return l->aki == NULL || x->ski == NULL || gcert_der_eq(l->aki, l->aki_len, x->ski, x->ski_len);
}

static PoolCert * pool_cert(Ctx * c, size_t k) {
  PoolCert * pc = &c->pool[k];
  if (pc->parsed == 0) {
    pc->parsed = gcert_x509_parse(c->opt->pool[k], c->opt->pool_lens[k], &pc->x) == GCERT_OK
        ? 1 : -1;
  }
  return pc->parsed == 1 ? pc : NULL;
}

/* Verifications the hook has refused so far, its budget spent. */
static uint32_t refused(const Ctx * c) {
  return c->hook != NULL && c->hook->refused != NULL ? *c->hook->refused : 0;
}

/* The same signer: one certificate, or two with one key, as when a CRL
 * issuer's certificate was renewed. */
static int same_key(const GCERT_X509 * a, const GCERT_X509 * b) {
  return a == b || (a->spki != NULL && same_bytes(a->spki, a->spki_len, b->spki, b->spki_len));
}

/* How many of the pool's certificates may be a signer that vouches, or a step
 * of its path. */
static size_t may_vouch(const Ctx * c) {
  return c->wide ? c->opt->pool_count : c->vouch;
}

/* Build the path from pool certificate @p k, which is not the anchor, to the
 * anchor as of @p at, through the first @p count certificates of the pool and
 * none with the key of CertPath::avoid, and when Ctx::strict through no refused
 * CA key. 1 with CertPath::issuer and the path;
 * 0 when there is none, CertPath::refused set when that is for want of a
 * verification, or with the error in @p c. */
static int build_path(Ctx * c, size_t k, int64_t at, size_t count, CertPath * way) {
  const void * const * pool = c->opt->pool;
  GCERT_PolicyInputs inputs;
  GCERT_Chain chain;
  GCERT_Result r;
  uint32_t before = refused(c);
  size_t i;

  if (c->anchor_parsed == 0) {
    c->anchor_parsed = gcert_x509_parse(c->opt->anchor, c->opt->anchor_len, &c->anchor) ==
        GCERT_OK ? 1 : -1;
  }
  if (c->anchor_parsed != 1) {
    return 0;
  }
  if (c->store == NULL) {
    r = gcert_trust_new(c->alloc, NULL, &c->store);
    if (r == GCERT_OK) {
      r = gcert_trust_add_der(c->store, c->opt->anchor, c->opt->anchor_len);
    }
    if (r != GCERT_OK) {
      /* No store to build against: no pool certificate gets a path. */
      gcert_trust_free(c->store);
      c->store = NULL;
      c->anchor_parsed = -1;
      if (r == GCERT_ERR_OOM) {
        c->error = r;
      }
      return 0;
    }
  }
  if (way->avoid != NULL) {
    if (c->clear == NULL) {
      c->clear = (const void **)c->alloc->calloc_fn(c->alloc->ctx, c->opt->pool_count,
          sizeof *c->clear);
      if (c->clear == NULL) {
        c->error = GCERT_ERR_OOM;
        return 0;
      }
    }
    for (i = 0; i < count; i++) {
      const PoolCert * pc = pool_cert(c, i);
      c->clear[i] = pc != NULL && !same_key(&pc->x, way->avoid) ? c->opt->pool[i] : NULL;
    }
    pool = c->clear;
  }
  /* Through the hook, so that the path's verifications count against the
   * caller's budget and are remembered with the others. */
  memset(&inputs, 0, sizeof inputs);
  inputs.refuse_p256_ca_keys = c->strict;
  inputs.avoid_p256_ca_keys = c->strict;  /* by another path, if there is one */
  r = gcert_chain_build_sig(c->store, c->opt->pool[k], c->opt->pool_lens[k], pool,
      c->opt->pool_lens, count, at, 0, &inputs, &c->lim,
      c->hook != NULL ? c->hook->cert_sig : NULL,
      c->hook != NULL ? c->hook->ctx : NULL, &chain);
  /* A bound passed is this candidate refused, as gcert_chain_build treats a
   * refused issuer: the list it would sign fails, and the check goes on. */
  if (r == GCERT_ERR_OOM) {
    c->error = r;
    return 0;
  }
  if (r != GCERT_OK) {
    way->refused |= refused(c) != before;
    return 0;
  }
  way->issuer = &c->anchor;
  if (chain.mid_count != 0) {
    PoolCert * up = pool_cert(c, chain.mid[chain.mid_count - 1]);
    if (up == NULL) {
      return 0;
    }
    way->issuer = &up->x;
  }
  way->chain = chain;
  return 1;
}

static int is_anchor(const Ctx * c, size_t k) {
  return c->opt->anchor != NULL && gcert_der_eq(c->opt->pool[k], c->opt->pool_lens[k],
      c->opt->anchor, c->opt->anchor_len);
}

/* Narrow what CertPath @p way remembers to when @p x is in force. */
static void path_within(CertPath * way, const GCERT_X509 * x) {
  if (x->not_before > way->from) {
    way->from = x->not_before;
  }
  if (x->not_after < way->until) {
    way->until = x->not_after;
  }
}

/* Has pool certificate @p k, which is not the anchor, a path as CertPath @p way
 * wants it? Remembered in @p way. Without @p then, one at the check's time.
 * With it, one at @p at, a list's thisUpdate, or the clock skew to either side
 * of it: the last path found is remembered with how long it held, and the last
 * time there was none. */
static int path_as(Ctx * c, size_t k, int then, int64_t at, int wide, CertPath * way) {
  const int64_t early = at < INT64_MIN + c->p.clock_skew ? INT64_MIN : at - c->p.clock_skew;
  const int64_t when[3] = {then ? at : c->now, early, add_sat(at, c->p.clock_skew)};
  size_t i;
  size_t j;

  if (then ? way->found == 1 && way->from <= when[2] && when[1] <= way->until : way->found == 1) {
    return 1;
  }
  if (way->found == -1 && (!then || way->from == at)) {
    return 0;
  }
  way->found = -1;
  way->from = at;
  way->refused = 0;
  for (i = 0; i < (then ? 3u : 1u) && c->error == GCERT_OK; i++) {
    if (build_path(c, k, when[i], wide ? c->opt->pool_count : c->vouch, way)) {
      way->found = 1;
      way->from = c->anchor.not_before;
      way->until = c->anchor.not_after;
      path_within(way, &c->pool[k].x);
      for (j = 0; j < way->chain.mid_count; j++) {
        const PoolCert * up = pool_cert(c, way->chain.mid[j]);
        if (up != NULL) {
          path_within(way, &up->x);
        }
      }
      return 1;
    }
  }
  return 0;
}

/* The earliest notAfter of CRL issuer @p pc and of the certificates of its
 * path @p way below the anchor: whoever has the key of any of them that has
 * ended can date what it signs, or certifies, as they like. */
static int64_t vouched_until_of(Ctx * c, const PoolCert * pc, const CertPath * way) {
  int64_t until = pc->x.not_after;
  size_t j;
  for (j = 0; j < way->chain.mid_count; j++) {
    const PoolCert * up = pool_cert(c, way->chain.mid[j]);
    if (up != NULL && up->x.not_after < until) {
      until = up->x.not_after;
    }
  }
  return until;
}

/* The path of pool certificate @p k, which is not the anchor, to the anchor,
 * among those that may vouch, or among @p any: now, or with @p then at @p at. Of
 * those that may vouch, one that goes through @p cert, or through another
 * certificate with its key, is no path for a list about @p cert: another is
 * looked for. NULL when there is none, *refusal
 * set when that is for want of a verification, or with the error in @p c. */
static const CertPath * signer_path(Ctx * c, size_t k, const GCERT_X509 * cert, int any,
    int then, int64_t at, int * refusal) {
  const int wide = any || may_vouch(c) == c->opt->pool_count;
  CertPath * way = &c->pool[k].way[wide][then];
  size_t i;

  if (c->opt->anchor == NULL) {
    return NULL;
  }
  if (!path_as(c, k, then, at, wide, way)) {
    *refusal |= way->refused;
    return NULL;
  }
  for (i = 0; !any && i < way->chain.mid_count; i++) {
    const PoolCert * pc = pool_cert(c, way->chain.mid[i]);
    if (pc != NULL && same_key(&pc->x, cert)) {
      break;
    }
  }
  if (any || i == way->chain.mid_count) {
    return way;
  }
  way = &c->pool[k].clear[wide][then];
  if (way->avoid != cert) {
    memset(way, 0, sizeof *way);
    way->avoid = cert;
  }
  if (!path_as(c, k, then, at, wide, way)) {
    *refusal |= way->refused;
    return NULL;
  }
  return way;
}

/* Step 5's freshness of candidate @p i, decided once. */
static GCERT_RevocationReason list_fresh(Ctx * c, size_t i) {
  Memo * m = &c->memo[i];
  if (!m->fresh_done) {
    const GCERT_Crl * l = c->crls[i].crl;
    m->fresh_done = 1;
    m->fresh = fresh(l->this_update, l->next_set, l->next_update, c->now, &c->p);
  }
  return m->fresh;
}

/* Did @p x's key sign candidate @p i? The last key tried is remembered, and
 * whether the answer is only that the hook would not verify. */
static int signed_by(Ctx * c, size_t i, const GCERT_X509 * x) {
  Memo * m = &c->memo[i];
  if (m->sig_by != x) {
    uint32_t before = refused(c);
    GCERT_Result r = c->hook != NULL ? c->hook->crl_sig(c->hook->ctx, c->crls[i].crl, x)
                                     : gcert_crl_signed_by(c->crls[i].crl, x);
    if (r == GCERT_ERR_OOM) {
      c->error = r;  /* no answer about this key: none is remembered */
      m->sig_by = NULL;
      m->sig_refused = 0;
      return 0;
    }
    m->sig_by = x;
    m->sig_ok = r == GCERT_OK;
    m->sig_refused = refused(c) != before;
  }
  return m->sig_ok;
}

/* Look @p cert up in candidate @p i. Before the list's signature has verified
 * what this finds is only a hint: whether verifying it could matter, and, when
 * no verification can be had, what was left unread. The last certificate
 * looked up is remembered. */
static GCERT_Result lookup(Ctx * c, size_t i, const GCERT_X509 * cert, GCERT_CrlLookup * out) {
  Memo * m = &c->memo[i];
  if (m->look_for != cert) {
    m->look_for = cert;
    m->look_r = gcert_crl_lookup(c->crls[i].crl, c->crls[i].index, cert->issuer,
        cert->issuer_len, cert->serial, cert->serial_len, &m->look);
  }
  *out = m->look;
  if (m->look_r == GCERT_ERR_INVALID) {
    c->error = GCERT_ERR_INVALID;  /* an index built from another list */
  }
  return m->look_r;
}

/* Can what candidate @p i says of @p cert be used (step 6)? */
static int readable(Ctx * c, size_t i, const GCERT_X509 * cert, GCERT_CrlLookup * out) {
  return lookup(c, i, cert, out) == GCERT_OK &&
      gcert_crl_entries_usable(c->crls[i].crl, out->critical_unknown, out->cert_issuer_seen);
}

/* --- The candidates in order ----------------------------------------------- */

/* By place, then as the place is read: complete lists before deltas; a
 * numbered one before one without a number; the latest first; and of two that
 * nothing orders, the lesser signed bytes, so that the order the candidates
 * came in never chooses. */
static int row_cmp(const void * x, const void * y) {
  const Row * a = (const Row *)x;
  const Row * b = (const Row *)y;
  const GCERT_Crl * l = a->crl;
  const GCERT_Crl * m = b->crl;
  int c = gcert_crl_bytes_cmp(l->idp_value, l->idp_value_len, m->idp_value, m->idp_value_len);
  if (c == 0) {
    c = gcert_crl_bytes_cmp(l->aki, l->aki_len, m->aki, m->aki_len);
  }
  if (c == 0) {
    c = gcert_crl_bytes_cmp(a->name, sizeof a->name, b->name, sizeof b->name);
  }
  if (c == 0) {
    c = (l->delta != 0) - (m->delta != 0);
  }
  if (c == 0) {
    c = (m->crl_number_set != 0) - (l->crl_number_set != 0);
  }
  if (c == 0 && l->crl_number_set) {
    c = gcert_crl_number_cmp(m->crl_number, m->crl_number_len, l->crl_number, l->crl_number_len);
  }
  if (c == 0 && !l->delta) {
    c = cmp_i64(m->this_update, l->this_update);
  }
  return c != 0 ? c : gcert_crl_bytes_cmp(l->tbs, l->tbs_len, m->tbs, m->tbs_len);
}

static int row_same_place(const Row * a, const Row * b) {
  return same_bytes(a->crl->idp_value, a->crl->idp_value_len, b->crl->idp_value,
             b->crl->idp_value_len) &&
      same_bytes(a->crl->aki, a->crl->aki_len, b->crl->aki, b->crl->aki_len) &&
      same_bytes(a->name, sizeof a->name, b->name, sizeof b->name);
}

static int row_name_cmp(const void * x, const void * y) {
  const Row * a = (const Row *)x;
  const Row * b = (const Row *)y;
  return gcert_crl_bytes_cmp(a->crl->issuer, a->crl->issuer_len, b->crl->issuer,
      b->crl->issuer_len);
}

/* The latest first, whatever the place: how stale evidence is read. */
static int late_cmp(const void * x, const void * y) {
  const Row * a = *(const Row * const *)x;
  const Row * b = *(const Row * const *)y;
  int c = cmp_i64(b->crl->this_update, a->crl->this_update);
  return c != 0 ? c : row_cmp(a, b);
}

/* The first delta of @p p whose cRLNumber is not above candidate @p l's (or
 * that has none): those before it are all the later ones. */
static size_t deltas_above(const Ctx * c, const Place * p, const GCERT_Crl * l) {
  size_t lo = p->deltas;
  size_t hi = p->end;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const GCERT_Crl * d = c->rows[mid].crl;
    if (d->crl_number_set &&
        gcert_crl_number_cmp(d->crl_number, d->crl_number_len, l->crl_number,
            l->crl_number_len) > 0) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/* Put the candidates in order and group them by place: the issuer (names RFC
 * 5280 7.1 calls equal have one digest), the issuingDistributionPoint and the
 * authorityKeyIdentifier. Everything that asks which list is later looks only
 * inside a place, so the cost does not grow with what other places hold. */
static GCERT_Result arrange(Ctx * c) {
  size_t i;
  size_t places = 0;
  const Row * before = NULL;
  for (i = 0; i < c->count; i++) {
    c->rows[i].crl = c->crls[i].crl;
    c->rows[i].i = i;
  }
  qsort(c->rows, c->count, sizeof *c->rows, row_name_cmp);
  for (i = 0; i < c->count; i++) {
    Row * r = &c->rows[i];
    if (i != 0 && row_name_cmp(&c->rows[i - 1], r) == 0) {
      memcpy(r->name, c->rows[i - 1].name, sizeof r->name);
    } else if (gcert_dn_digest(r->crl->issuer, r->crl->issuer_len, r->name) != GCERT_OK &&
        gsec_sha256(r->crl->issuer, r->crl->issuer_len, r->name) != GSEC_OK) {
      return GCERT_ERR_INTERNAL;
    }
  }
  qsort(c->rows, c->count, sizeof *c->rows, row_cmp);
  for (i = 0; i < c->count; i++) {
    Row * r = &c->rows[i];
    Place * p;
    int first = i == 0 || !row_same_place(r, &c->rows[i - 1]);
    if (first) {
      p = &c->places[places++];
      p->deltas = c->count;
      p->wins = NONE;
      before = NULL;
    } else {
      p = &c->places[places - 1];
    }
    p->end = i + 1;
    if (!r->crl->delta) {
      p->deltas = i + 1;
    } else if (p->deltas == c->count) {
      p->deltas = i;
    }
    c->memo[r->i].place = places - 1;
    /* The least base of the deltas in force down to here. What they could do
     * for a list is known without them being verified; that they do it is
     * not. */
    if (r->crl->delta) {
      r->least = before != NULL ? before->least : NULL;
      if (r->crl->crl_number_set && !r->crl->unusable_critical &&
          crl_strength(r->crl, &c->p) != SIG_BROKEN &&
          list_fresh(c, r->i) == GCERT_REVOCATION_NONE) {
        if (r->least == NULL ||
            gcert_crl_number_cmp(r->crl->base_crl_number, r->crl->base_crl_number_len,
                r->least->base_crl_number, r->least->base_crl_number_len) < 0) {
          r->least = r->crl;
        }
      }
      before = r;
    }
  }
  return GCERT_OK;
}

/* The last delta later than candidate @p i, a complete list, when some delta
 * in force could update that list; NULL otherwise. */
static const Row * could_update(const Ctx * c, size_t i) {
  const GCERT_Crl * l = c->crls[i].crl;
  const Place * p = &c->places[c->memo[i].place];
  size_t at;
  const Row * r;
  if (c->p.use_deltas < 0 || !l->crl_number_set || p->deltas >= p->end) {
    return NULL;
  }
  at = deltas_above(c, p, l);
  if (at == p->deltas) {
    return NULL;
  }
  r = &c->rows[at - 1];
  return r->least != NULL &&
      gcert_crl_number_cmp(r->least->base_crl_number, r->least->base_crl_number_len, l->crl_number,
          l->crl_number_len) <= 0 ? r : NULL;
}

/* Could the stale complete list @p i be kept by a delta (step 5)? */
static int rescuable(Ctx * c, size_t i, const GCERT_X509 * cert) {
  return (cert->freshest_crl != NULL || c->crls[i].crl->freshest_crl != NULL) &&
      could_update(c, i) != NULL;
}

/* --- What was left unread --------------------------------------------------- */

/* Candidate @p i could not be read for want of a verification. What it says is
 * not evidence, and it still tells apart two ways a check can end: nothing
 * left unread names the certificate, or something does. */
static void unread(Ctx * c, Gather * g, size_t i, const GCERT_X509 * cert) {
  GCERT_CrlLookup look;
  GCERT_RevocationReason why = list_fresh(c, i);
  g->unread.other = 1;
  if (!readable(c, i, cert, &look) || !look.found ||
      look.entry.reason_code == REASON_REMOVE_FROM_CRL) {
    return;
  }
  if (why == GCERT_REVOCATION_NONE ||
      (why == GCERT_REVOCATION_STALE && (look.entry.permanent ||
          (!c->crls[i].crl->delta && rescuable(c, i, cert))))) {
    g->unread.revocation = 1;
  }
}

/* --- The current list ------------------------------------------------------- */

/* Remember that complete candidate @p i, which @p signer signed, could decide
 * for @p cert: every older list of its place and key is passed over. */
static void add_win(Ctx * c, size_t i, const GCERT_X509 * signer, const GCERT_X509 * cert) {
  Place * p = &c->places[c->memo[i].place];
  Win * w;
  size_t at;
  for (at = p->wins; at != NONE; at = c->wins[at].next) {
    if (c->wins[at].i == i && c->wins[at].signer == signer && c->wins[at].cert == cert) {
      return;
    }
  }
  if (c->win_count == c->win_cap) {
    size_t cap = c->win_cap == 0 ? 8 : c->win_cap * 2;
    Win * t = (Win *)c->alloc->calloc_fn(c->alloc->ctx, cap, sizeof *t);
    if (t == NULL) {
      c->error = GCERT_ERR_OOM;
      return;
    }
    if (c->wins != NULL) {
      memcpy(t, c->wins, c->win_count * sizeof *t);
      c->alloc->free_fn(c->alloc->ctx, c->wins);
    }
    c->wins = t;
    c->win_cap = cap;
  }
  w = &c->wins[c->win_count];
  w->i = i;
  w->signer = signer;
  w->cert = cert;
  w->next = p->wins;
  p->wins = c->win_count++;
}

/* Does the delta @p d update the complete list @p l (RFC 5280 6.3.3 (c)): the
 * same issuer, scope and key, built on a list no newer than @p l, and itself
 * newer? Its signature and its freshness are not looked at. The issuer is the
 * place's. */
static int delta_fits(const GCERT_Crl * d, const GCERT_Crl * l) {
  return !d->unusable_critical && gcert_crl_delta_fits(d, l);
}

/* Step 8: the delta that applies to candidate @p i, if any, and what it says
 * about @p cert. The greatest number first, so the first that qualifies. */
static const GCERT_Crl * find_delta(Ctx * c, size_t i, const GCERT_X509 * signer,
    const GCERT_X509 * cert, Gather * g, GCERT_CrlLookup * dlook) {
  const GCERT_Crl * l = c->crls[i].crl;
  Memo * m = &c->memo[i];
  size_t k;
  size_t end;

  if (could_update(c, i) == NULL) {
    return NULL;
  }
  if (m->delta_signer != signer || m->delta_cert != cert) {
    size_t found = NONE;
    end = deltas_above(c, &c->places[m->place], l);
    for (k = c->places[m->place].deltas; k < end && found == NONE; k++) {
      size_t j = c->rows[k].i;
      const GCERT_Crl * d = c->crls[j].crl;
      GCERT_CrlLookup look;
      if (!delta_fits(d, l) || list_fresh(c, j) != GCERT_REVOCATION_NONE ||
          crl_strength(d, &c->p) == SIG_BROKEN) {
        continue;
      }
      if (!signed_by(c, j, signer)) {
        if (c->memo[j].sig_refused) {
          unread(c, g, j, cert);
        }
        continue;
      }
      if (readable(c, j, cert, &look)) {
        found = j;
      }
      if (c->error != GCERT_OK) {
        return NULL;
      }
    }
    m->delta_signer = signer;
    m->delta_cert = cert;
    m->delta = found;
  }
  if (m->delta == NONE) {
    return NULL;
  }
  (void)lookup(c, m->delta, cert, dlook);
  return c->crls[m->delta].crl;
}

/* Has a complete list that @p x's key signed, and that could decide for
 * @p cert, taken the place of candidate @p i, were @p i signed by that key
 * too? Of a complete list: is one of its place later (gcert_crl_later)? RFC
 * 5280 uses the current CRL, and a hold the newer list lifted must not revoke
 * from the older. Of a delta: is one at least as new, itself or with the delta
 * that updates it (which may be this one: it has then been read beside that
 * list)? Asked before a signature check is spent on @p i, since the answer is
 * the same if it verifies and if it does not. A list signed by another key, or
 * one that could not decide, displaces nothing. */
static int displaced(Ctx * c, size_t i, const GCERT_X509 * x, const GCERT_X509 * cert,
    Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  size_t at;
  for (at = c->places[c->memo[i].place].wins; at != NONE; at = c->wins[at].next) {
    const Win w = c->wins[at];
    const GCERT_Crl * n = c->crls[w.i].crl;
    GCERT_CrlLookup look;
    const GCERT_Crl * d;
    if (w.i == i || !same_key(w.signer, x) || w.cert != cert) {
      continue;
    }
    if (!l->delta) {
      if (gcert_crl_later(n, l)) {
        return 1;
      }
      continue;
    }
    if (!n->crl_number_set || !l->crl_number_set) {
      continue;
    }
    if (gcert_crl_number_cmp(n->crl_number, n->crl_number_len, l->crl_number,
            l->crl_number_len) >= 0) {
      return 1;
    }
    d = find_delta(c, w.i, w.signer, cert, g, &look);
    if (c->error != GCERT_OK) {
      return 0;
    }
    if (d != NULL && gcert_crl_number_cmp(d->crl_number, d->crl_number_len, l->crl_number,
                         l->crl_number_len) >= 0) {
      return 1;
    }
  }
  return 0;
}

static GCERT_Result run(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    GCERT_Revocation * out, GCERT_RevUnread * left, int * doubted);

static const Standing * signer_status(Ctx * c, size_t k, const GCERT_X509 * issuer, int wide);

/* A CRL issuer stands in the strict reading only if it stands in the first one
 * too. The strict reading does not take the word of a refused key, and that
 * word may be that the CRL issuer is revoked: what the first reading found of
 * it, both along the path it took and along the strict one (@p issuer), is
 * what holds. */
static void as_first_read(Ctx * base, size_t k, const GCERT_X509 * issuer, Standing * st) {
  const Standing * first = &base->pool[k].standing[0];
  int i;
  if (pool_cert(base, k) == NULL) {
    return;  /* it parsed for the caller, from the same bytes */
  }
  for (i = first->issuer != NULL ? 0 : 1; i < 2; i++) {
    const Standing * b = i == 0 ? first : signer_status(base, k, issuer, 0);
    if (st->status.status != GCERT_REVOCATION_GOOD) {
      break;
    }
    if (b->status.status != GCERT_REVOCATION_GOOD) {
      st->status = b->status;
      st->unread = b->unread;
    } else if (b->doubted) {
      unusable(&st->status, GCERT_REVOCATION_SIGNER);
    }
  }
}

/* Step 7: the own revocation of CRL issuer @p k, whose path ended at @p issuer,
 * decided once per check, issuer and @p wide. A signer that may vouch is judged
 * by those that may, and a revocation by any other leaves it Standing::doubted.
 * With @p wide, one that may only revoke is judged by everything there is:
 * whatever calls it good, only a revocation can come of it. */
static const Standing * signer_status(Ctx * c, size_t k, const GCERT_X509 * issuer, int wide) {
  Standing * st = &c->pool[k].standing[wide];
  if (st->issuer != issuer) {
    GCERT_Result r;
    c->wide = wide;
    memset(st, 0, sizeof *st);
    st->issuer = issuer;
    r = run(c, &c->pool[k].x, issuer, 1, &st->status, &st->unread, &st->doubted);
    c->wide = 0;
    if (r != GCERT_OK && c->error == GCERT_OK) {
      c->error = r;
    }
    if (!wide && c->hook != NULL && c->hook->standing != NULL) {
      int revoked = st->status.status == GCERT_REVOCATION_REVOKED;
      const int found = revoked;
      c->hook->standing(c->hook->ctx, &c->pool[k].x, &revoked, &st->doubted);
      if (revoked && !found) {
        unusable(&st->status, GCERT_REVOCATION_NONE);
        st->status.status = GCERT_REVOCATION_REVOKED;
        st->status.permanent = 1;  /* nothing left unread here lifts it */
      }
    }
    if (c->strict) {
      as_first_read(c->base, k, issuer, st);
    }
  }
  return st;
}

/* Would candidate @p i, or a delta that may update it, revoke @p cert if its
 * signature verified? */
static int may_revoke(Ctx * c, size_t i, const GCERT_X509 * cert) {
  const Place * p = &c->places[c->memo[i].place];
  GCERT_CrlLookup look;
  size_t k;
  if (readable(c, i, cert, &look) && look.found &&
      look.entry.reason_code != REASON_REMOVE_FROM_CRL) {
    return 1;
  }
  if (c->crls[i].crl->delta || could_update(c, i) == NULL) {
    return 0;
  }
  for (k = p->deltas; k < p->end && c->error == GCERT_OK; k++) {
    if (readable(c, c->rows[k].i, cert, &look) && look.found &&
        look.entry.reason_code != REASON_REMOVE_FROM_CRL) {
      return 1;
    }
  }
  return 0;
}

/* Step 4: who signed candidate @p i, a list about @p cert. *signer and
 * *pool_at (-1 for @p issuer) on GCERT_REVOCATION_NONE; otherwise why none
 * did, with Memo::signer_passed when a list verified by a key it might carry
 * has displaced it, and Memo::signer_refused when a verification it needed was
 * refused. @p cert itself signs a list that decides its own status only when
 * @p self_ok: its own distribution point names a cRLIssuer, so its CA said
 * where its status is kept (PKITS 4.14.30). Through a point without one the
 * list's issuer stands for @p cert's issuer, and a key of that name that is
 * @p cert would vouch for itself (the shape of PKITS 4.4.19). At depth 0 not
 * even then does its own key call it good (own_key). A pool certificate's path
 * comes before the list's signature, so that no key without one is ever
 * remembered as having signed a list.
 *
 * Those that may vouch come first (may_vouch, signer_path). When none of them
 * signed the list, any other pool certificate with a path will do, with
 * Memo::signer_weak: whoever holds @p cert's key may have made it, so what it
 * revokes counts and nothing else it says. It is looked for only when the list
 * may revoke @p cert.
 *
 * @p late: the list is read for a permanent revocation only, and was accepted
 * before its signer's certificate ended (GCERT_RevHook::known). When no signer
 * has a path now, one that had a path at the list's thisUpdate is taken, with
 * Memo::signer_outlived: RFC 5280 6.3.3 (f) validates the path as of now, and
 * the revocation was final when it was signed.
 *
 * Several pool certificates may have the key, and only some of them stand
 * (step 7): the first that does is taken. When none does, it is the first
 * found, or the first whose status is only not known, which a fetch can
 * settle; signer_stands says why it fails. */
static GCERT_RevocationReason find_signer(Ctx * c, size_t i, const GCERT_X509 * cert,
    int self_ok, const GCERT_X509 * issuer, int depth, int late, Gather * g,
    const GCERT_X509 ** signer, long * pool_at) {
  const GCERT_Crl * l = c->crls[i].crl;
  Memo * m = &c->memo[i];
  GCERT_RevocationReason own = GCERT_REVOCATION_NONE;
  const Standing * standing = NULL;
  int passed = 0;
  int refusal = 0;
  int outlived = 0;
  int fell = 0;
  int weak = 0;
  const GCERT_X509 * end_of = NULL;
  int64_t until_of = INT64_MAX;
  int64_t until = INT64_MAX;
  int any_of = 0;
  int pass;
  size_t k;

  if (m->signer_issuer == issuer && m->signer_cert == cert && m->signer_wide == c->wide &&
      m->signer_self == self_ok && m->signer_late == late) {
    *signer = m->signer;
    *pool_at = m->pool_at;
    return m->signer_why;
  }
  *signer = NULL;
  *pool_at = -1;
  if (gcert_dn_same(l->issuer, l->issuer_len, issuer->subject, issuer->subject_len) &&
      aki_fits(l, issuer)) {
    if (!may_sign_lists(issuer)) {
      own = GCERT_REVOCATION_CANNOT_SIGN;
    } else if (gcert_ca_key_refused(issuer, c->strict)) {
      own = GCERT_REVOCATION_KEY_REFUSED;
    } else if (displaced(c, i, issuer, cert, g)) {
      passed = 1;
    } else if (signed_by(c, i, issuer)) {
      *signer = issuer;
      /* The CA that certified a CRL signer: its end counts too (at depth 0
       * the issuer is the path's, which GCERT_RevHook::unproven asks). */
      if (depth != 0 && !(c->opt->anchor != NULL && gcert_der_eq(issuer->der, issuer->der_len,
                              c->opt->anchor, c->opt->anchor_len))) {
        until_of = issuer->not_after;
      }
    } else {
      refusal |= m->sig_refused;
      own = GCERT_REVOCATION_BAD_SIGNATURE;
    }
  }
  /* Those that may vouch, now and then as of the list's thisUpdate; then all of
   * them, the same way. */
  for (pass = 0; pass < 4 && (*signer == NULL || fell) && c->error == GCERT_OK; pass++) {
    const int then = pass & 1;
    const int any = pass >> 1;
    const size_t count = any ? c->opt->pool_count : may_vouch(c);
    /* One that may only revoke says nothing the strict reading asks. */
    if ((then && !late) || (any && (c->strict || !may_revoke(c, i, cert)))) {
      continue;
    }
    for (k = 0; (*signer == NULL || fell) && c->error == GCERT_OK && k < count; k++) {
      PoolCert * pc = pool_cert(c, k);
      const GCERT_X509 * end = NULL;
      if (pc == NULL || pc->x.subject == NULL ||
          !gcert_dn_same(pc->x.subject, pc->x.subject_len, l->issuer, l->issuer_len) ||
          !aki_fits(l, &pc->x) || same_tbs(&pc->x, issuer) ||
          (!self_ok && same_tbs(&pc->x, cert)) || !may_sign_lists(&pc->x) ||
          (fell && !same_key(*signer, &pc->x)) ||
          gcert_ca_key_refused(&pc->x, c->strict)) {
        continue;
      }
      if (is_anchor(c, k)) {
        if (pass != 0) {
          continue;
        }
      } else {
        int no = 0;
        const CertPath * way = then && signer_path(c, k, cert, any, 0, 0, &no) != NULL
            ? NULL : signer_path(c, k, cert, any, then, l->this_update, &refusal);
        if (way == NULL) {
          continue;
        }
        end = way->issuer;
        until = vouched_until_of(c, pc, way);
      }
      if (displaced(c, i, &pc->x, cert, g)) {
        passed = 1;
      } else if (fell || signed_by(c, i, &pc->x)) {
        const Standing * st = depth == 0 && end != NULL ? signer_status(c, k, end, any) : NULL;
        const int stands = st == NULL || st->status.status == GCERT_REVOCATION_GOOD;
        if (!fell || stands || (st->status.status != GCERT_REVOCATION_REVOKED &&
                standing->status.status == GCERT_REVOCATION_REVOKED)) {
          *signer = &pc->x;
          *pool_at = (long)k;
          standing = st;
          end_of = end;
          until_of = end != NULL ? until : INT64_MAX;
          any_of = any;
          outlived = then;
          weak = any || (st != NULL && st->doubted);
        }
        fell = !stands;
        refusal |= !stands && st->unread.other && !st->status.permanent;
      } else {
        refusal |= m->sig_refused;
      }
    }
  }
  if (c->error != GCERT_OK) {
    *signer = NULL;
    return GCERT_REVOCATION_SIGNER;  /* not remembered: the check ends */
  }
  /* None found: the issuer's own failure, when it was a candidate, says
   * more than that no other certificate stood in for it. */
  m->signer_why = *signer != NULL ? GCERT_REVOCATION_NONE
                : own != GCERT_REVOCATION_NONE ? own : GCERT_REVOCATION_SIGNER;
  m->signer_passed = passed;
  m->signer_refused = refusal;
  m->signer_outlived = outlived;
  m->signer_fell = fell;
  m->signer_weak = weak;
  m->signer_issuer = issuer;
  m->signer_cert = cert;
  m->signer_wide = c->wide;
  m->signer_self = self_ok;
  m->signer_late = late;
  m->signer = *signer;
  m->signer_end = end_of;
  m->until = until_of;
  m->signer_any = any_of;
  m->pool_at = *pool_at;
  return m->signer_why;
}

/* May what candidate @p i revokes only be reported when nothing else revokes?
 * Its signer is not one that may vouch, or its signature is weak. */
static int may_only_revoke(const Ctx * c, size_t i) {
  return c->memo[i].signer_any || crl_strength(c->crls[i].crl, &c->p) != SIG_FINE;
}

/* Take @p hit, an entry of candidate @p i or its delta that revokes, into @p g
 * with the times it stands on: those of @p a, and of @p b when it is not NULL,
 * bounded by @p floor. @p alone: it is on a delta with no complete list in force
 * beside it.
 *
 * At @p depth 1 the revoked one is a CRL issuer, and to believe it is to let go
 * of what its lists revoke. The word of a signer that may only revoke is not
 * enough for that, or whoever holds the key of a certificate that such a list
 * revokes would have a way to be rid of it. It leaves the CRL issuer doubted:
 * what its lists revoke still counts, and they say good of nothing.
 *
 * What may only revoke ranks last whatever it states, so that it changes
 * neither the reason nor the date another entry gives. */
static void revoke(Ctx * c, Gather * g, size_t i, int depth, const GCERT_CrlEntry * hit,
    int stale, int alone, const GCERT_Crl * a, const GCERT_Crl * b, int64_t floor) {
  const int weak = may_only_revoke(c, i);
  int cmp = !g->revoked ? -1
      : weak != g->weak ? weak - g->weak
      : entry_cmp(hit, stale, alone, &g->entry, g->stale, g->delta_only);
  int k;
  if (depth != 0 && c->memo[i].signer_weak) {
    g->doubted = 1;
    return;
  }
  if (cmp > 0) {
    return;
  }
  if (cmp < 0) {
    g->revoked = 1;
    g->weak = weak;
    g->stale = stale;
    g->delta_only = alone;
    g->entry = *hit;
    g->have_times = 0;
  }
  /* Equal entries on two lists: the times fold, earliest binding. */
  for (k = 0; k < 2; k++) {
    const GCERT_Crl * l = k == 0 ? a : b;
    if (l != NULL) {
      int64_t tu, nu, exp;
      list_times(l, &c->p, &tu, &nu, &exp);
      decided_by(g, tu, nu, exp < floor ? exp : floor);
    }
  }
}

/* Candidate @p i, or its delta @p l, by @p signer, decided at @p depth. One level
 * down nothing asks how its signer stands (signer_stands). */
static void used(Ctx * c, size_t i, const GCERT_Crl * l, const GCERT_X509 * signer, int depth) {
  if (c->hook != NULL && c->hook->crl_used != NULL &&
      (c->hook->used_only == NULL || c->hook->used_only == l)) {
    c->hook->crl_used(c->hook->ctx, l, depth != 0 ? signer : NULL,
        c->wide || c->memo[i].signer_weak ? GCERT_VOUCHED_NOT
        : crl_strength(l, &c->p) != SIG_FINE ? GCERT_VOUCHED_TO_REVOKE : GCERT_VOUCHED);
  }
}

/* Step 9: the entry of a complete list, or of the fresh delta beside it
 * (@p dlook, NULL without one), that revokes the certificate; NULL when none
 * does. The delta is the later word: its removeFromCRL means not revoked,
 * whatever the complete list says and for whatever reason (RFC 5280 6.3.3 (i)
 * to (k)). */
static const GCERT_CrlEntry * revoking_entry(const GCERT_CrlLookup * look,
    const GCERT_CrlLookup * dlook) {
  const GCERT_CrlLookup * says = dlook != NULL && dlook->found ? dlook : look;
  return says->found && says->entry.reason_code != REASON_REMOVE_FROM_CRL ? &says->entry : NULL;
}

/* Step 7: may the CRL issuer at @p pool_at (-1: the certificate's issuer) be
 * relied on for candidate @p i, going by its own revocation, one level down
 * and no further? *floor becomes when that answer expires. 0 with the failure
 * in @p g, or with the error in @p c. */
static int signer_stands(Ctx * c, long pool_at, int depth, size_t i, const GCERT_X509 * cert,
    Gather * g, int64_t * floor) {
  const GCERT_Crl * l = c->crls[i].crl;
  const Memo * m = &c->memo[i];
  const int another = m->signer_refused;  /* one with its key could not be read */
  const Standing * own;
  const GCERT_Revocation * st;
  if (pool_at < 0 || depth != 0 || m->signer_end == NULL) {
    return 1;
  }
  own = signer_status(c, (size_t)pool_at, m->signer_end, m->signer_any);
  st = &own->status;
  if (c->error != GCERT_OK) {
    return 0;
  }
  if (own->unread.deferred) {
    g->unread.deferred = 1;  /* it could take this list away */
  }
  if (st->status == GCERT_REVOCATION_REVOKED) {
    if ((own->unread.other && !st->permanent) || another) {
      unread(c, g, i, cert);  /* what was not read may have lifted it */
    }
    failed(g, GCERT_REVOCATION_SIGNER, l, &c->p, NULL, 0);
    return 0;
  }
  if (st->status != GCERT_REVOCATION_GOOD) {
    if (own->unread.other || another) {
      unread(c, g, i, cert);
    }
    failed(g, GCERT_REVOCATION_SIGNER_UNCHECKED, l, &c->p, c->pool[pool_at].x.der,
        c->pool[pool_at].x.der_len);
    if (g->responder == c->pool[pool_at].x.der) {
      g->responder_issuer = m->signer_end;
    }
    return 0;
  }
  *floor = st->expires;
  return 1;
}

static int is_ca(const GCERT_X509 * x) {
  return x->basic_constraints && x->ca;
}

/* Steps 1 to 3 for candidate @p i through point @p at: the reasons it covers
 * there, or 0 with the failure in @p g (or the error in @p c). The numbering
 * is revocation.h's, and documentation/design.md's. */
static unsigned in_scope(Ctx * c, const GCERT_X509 * cert, const Point * at, size_t i,
    Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_DistPoint * dp = &at->dp;
  unsigned interim;

  /* 1. Issuer. */
  if (dp->crl_issuer != NULL) {
    if (!gcert_crl_names_hold_dn(dp->crl_issuer, dp->crl_issuer_len, l->issuer,
            l->issuer_len)) {
      failed(g, GCERT_REVOCATION_WRONG_ISSUER, NULL, &c->p, NULL, 0);
      return 0;
    }
    if (!(l->idp_set && l->idp.indirect_crl)) {
      failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
      return 0;
    }
  } else if (!gcert_dn_same(l->issuer, l->issuer_len, cert->issuer, cert->issuer_len)) {
    failed(g, GCERT_REVOCATION_WRONG_ISSUER, NULL, &c->p, NULL, 0);
    return 0;
  }
  /* A delta says that a certificate is not revoked only beside its complete
   * list (step 8). What it says on its own is consider_delta's; short of
   * that it is a list from the right issuer that does not answer, whatever
   * the step it fails. */
  if (l->delta && c->p.use_deltas < 0) {
    failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    return 0;
  }
  /* 2. Scope. */
  if (l->idp_set) {
    if (l->idp.name_kind != GCERT_DP_NAME_NONE) {
      Names mine;
      int ok;
      GCERT_Result r = names_of(c, l->idp.name_kind, l->idp.name, l->idp.name_len, l->issuer,
          l->issuer_len, &mine);
      if (r != GCERT_OK) {
        names_free(c, &mine);
        if (r == GCERT_ERR_OOM) {
          c->error = r;
        }
        failed(g, l->delta ? GCERT_REVOCATION_SCOPE : GCERT_REVOCATION_MALFORMED, NULL, &c->p,
            NULL, 0);
        return 0;
      }
      if (dp->name_kind != GCERT_DP_NAME_NONE) {
        ok = names_match(&mine, &at->names);
      } else if (dp->crl_issuer != NULL) {
        Names theirs;
        memset(&theirs, 0, sizeof theirs);
        theirs.list = dp->crl_issuer;
        theirs.list_len = dp->crl_issuer_len;
        ok = names_match(&mine, &theirs);
      } else {
        ok = 0;  /* a partition, and nothing puts the certificate in it */
      }
      names_free(c, &mine);
      if (!ok) {
        failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
        return 0;
      }
    }
    if ((l->idp.only_user_certs && is_ca(cert)) || (l->idp.only_ca_certs && !is_ca(cert)) ||
        l->idp.only_attribute_certs) {
      failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
      return 0;
    }
  }
  interim = (dp->reasons_set ? dp->reasons : ALL_REASONS) &
      (l->idp_set && l->idp.only_some_reasons_set ? l->idp.only_some_reasons : ALL_REASONS) &
      ALL_REASONS;
  if (interim == 0) {
    failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    return 0;
  }
  /* 3. Usable as a list. */
  if (l->unusable_critical) {
    failed(g, l->delta ? GCERT_REVOCATION_SCOPE : GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL,
        0);
    return 0;
  }
  return interim;
}

/* Would @p cert's own key call it good: a list by @p signer, a pool certificate
 * with that key, whichever certificate it is? With @p self_ok 0 a CA is let off:
 * one that changes keys has two certificates for the new key, and the list of
 * its name, signed with it, says how either stands. */
static int own_key(const GCERT_X509 * signer, const GCERT_X509 * cert, int self_ok) {
  return (self_ok || !is_ca(cert)) && same_key(signer, cert);
}

int gcert_revocation_by(int64_t revoked_at, int64_t invalidity_date, int64_t at,
    int64_t skew) {
  if (invalidity_date != 0 && invalidity_date < revoked_at) {
    revoked_at = invalidity_date;
  }
  return revoked_at == 0 || !past(revoked_at, at, skew);
}

/* In a check of a past instant, is evidence dated after @p cert ended one
 * that may have dropped its entry? It is unless it says, with @p keeps and
 * @p since, that it keeps what expired at or after then. */
static int dropped(const GCERT_X509 * cert, int64_t issued, int keeps, int64_t since) {
  return issued > cert->not_after && !(keeps && since <= cert->not_after);
}

/* Is this a check of a past instant about @p cert itself? */
static int about_subject(const GCERT_RevHook * hook, const GCERT_X509 * cert) {
  return hook != NULL && hook->at != 0 && hook->subject == cert;
}

/* Does @p e revoke @p cert only after the instant a check asks about? */
static int only_later(const Ctx * c, const GCERT_X509 * cert, const GCERT_CrlEntry * e) {
  return about_subject(c->hook, cert) &&
      !gcert_revocation_by(e->revoked_at, e->invalidity_date, c->hook->at, c->p.clock_skew);
}

/* In a check of a past instant, why @p l, with its delta @p d or NULL, both
 * signed by a signer good until @p until, may not call @p cert good then;
 * GCERT_REVOCATION_NONE when they may. What a good answer relies on, each
 * meets the same rules. */
static GCERT_RevocationReason past_lists(const Ctx * c, const GCERT_X509 * cert,
    const GCERT_Crl * l, const GCERT_Crl * d, int64_t until) {
  const GCERT_RevHook * hook = c->hook;
  const GCERT_Crl * relied[2] = {l, d};
  int k;
  if (hook == NULL || hook->at == 0 || hook->collect != NULL) {
    return GCERT_REVOCATION_NONE;
  }
  for (k = 0; k < 2; k++) {
    const GCERT_Crl * x = relied[k];
    if (x != NULL && dropped(cert, x->this_update, x->expired_certs_set, x->expired_certs_since)) {
      return GCERT_REVOCATION_EXPIRED_CERT;
    }
  }
  for (k = 0; k < 2; k++) {
    if (relied[k] != NULL && hook->unproven != NULL &&
        hook->unproven(hook->ctx, relied[k], NULL, until)) {
      return GCERT_REVOCATION_UNPROVEN;
    }
  }
  if (cert == hook->after_for && (d != NULL ? d : l)->this_update < hook->at) {
    return GCERT_REVOCATION_STALE;
  }
  return GCERT_REVOCATION_NONE;
}

/* The same of the answer @p issued of @p ocsp, whose signer ends at
 * @p until. */
static GCERT_RevocationReason past_answer(const GCERT_RevHook * hook, const GCERT_X509 * cert,
    int64_t issued, int keeps, int64_t since, const GCERT_Ocsp * ocsp, int64_t until) {
  if (dropped(cert, issued, keeps, since)) {
    return GCERT_REVOCATION_EXPIRED_CERT;
  }
  if (hook->unproven != NULL && hook->unproven(hook->ctx, NULL, ocsp, until)) {
    return GCERT_REVOCATION_UNPROVEN;
  }
  if (cert == hook->after_for && issued < hook->at) {
    return GCERT_REVOCATION_STALE;
  }
  return GCERT_REVOCATION_NONE;
}

/* A complete list that is in force, or that a delta may keep in force, through
 * steps 4 to 9. */
static void consider_list(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    const Point * at, size_t i, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_X509 * signer = NULL;
  long pool_at = -1;
  GCERT_RevocationReason why;
  GCERT_CrlLookup look;
  GCERT_CrlLookup dlook;
  const GCERT_Crl * d = NULL;
  const GCERT_CrlEntry * hit;
  const GCERT_CrlEntry * later = NULL;
  unsigned interim = in_scope(c, cert, at, i, g);
  int rescued = 0;
  int weak;
  int64_t floor = INT64_MAX;

  if (interim == 0) {
    return;
  }
  if (crl_strength(l, &c->p) == SIG_BROKEN) {
    failed(g, GCERT_REVOCATION_WEAK_SIGNATURE, l, &c->p, NULL, 0);
    return;
  }
  if (list_fresh(c, i) == GCERT_REVOCATION_NOT_YET_VALID) {
    /* Step 5 already: it can say nothing, so it costs nothing. */
    failed(g, GCERT_REVOCATION_NOT_YET_VALID, l, &c->p, NULL, 0);
    return;
  }
  /* 4. The CRL issuer; and only the current list of an issuer, scope and key
   * counts: an older one is passed over, neither deciding nor failing. */
  why = find_signer(c, i, cert, at->dp.crl_issuer != NULL, issuer, depth, 0, g, &signer,
      &pool_at);
  if (c->error != GCERT_OK) {
    return;
  }
  if (why != GCERT_REVOCATION_NONE) {
    if (c->memo[i].signer_refused) {
      unread(c, g, i, cert);
    }
    if (!c->memo[i].signer_passed) {
      failed(g, why, NULL, &c->p, NULL, 0);
    }
    return;
  }
  /* 5. Fresh. A stale complete list stands when a fresh delta updates it
   * and the certificate or the list points at deltas (6.3.3 (a)(1)(i)). One
   * that does not is read as stale (consider_stale). */
  why = list_fresh(c, i);
  memset(&dlook, 0, sizeof dlook);
  if (why == GCERT_REVOCATION_STALE) {
    d = find_delta(c, i, signer, cert, g, &dlook);
    if (d == NULL || c->error != GCERT_OK) {
      return;
    }
    rescued = 1;
    c->memo[i].rescued_for = cert;
  }
  /* 6. Usable as far as its entries go. */
  if (!readable(c, i, cert, &look)) {
    if (c->error == GCERT_OK) {
      failed(g, GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL, 0);
    }
    return;
  }
  weak = c->memo[i].signer_weak;
  if (!c->memo[i].signer_fell && !weak) {
    add_win(c, i, signer, cert);  /* one that cannot decide displaces nothing */
  }
  /* 7. The CRL issuer's own revocation, one level down and no further. */
  if (c->error != GCERT_OK || !signer_stands(c, pool_at, depth, i, cert, g, &floor)) {
    return;
  }
  /* 8. A delta, unless it was looked for already. */
  if (!rescued) {
    d = find_delta(c, i, signer, cert, g, &dlook);
    if (c->error != GCERT_OK) {
      return;
    }
  }
  /* 9. The status. Every step before it passed: the list, and its delta,
   * decide. */
  hit = revoking_entry(&look, d != NULL ? &dlook : NULL);
  /* A later revocation's date that cannot be read may be an earlier one. */
  if (hit != NULL && !weak && hit->invalidity_unreadable && only_later(c, cert, hit)) {
    failed(g, GCERT_REVOCATION_MALFORMED, l, &c->p, NULL, 0);
    return;
  }
  /* A revocation dated after the instant asked about is a statement that the
   * certificate stood then, and from here is read as one: it passes what a
   * good answer passes or the list gives no answer. From what may only revoke
   * it stays a revocation, which the caller of this check passes over. */
  if (hit != NULL && !weak && only_later(c, cert, hit) &&
      crl_strength(l, &c->p) == SIG_FINE && (d == NULL || crl_strength(d, &c->p) == SIG_FINE)) {
    later = hit;
    hit = NULL;
  }
  if (hit == NULL && (weak || (depth == 0 && pool_at >= 0 &&
          own_key(signer, cert, at->dp.crl_issuer != NULL)))) {
    /* Whoever has @p cert's key would say so, the certificate revoked or not. */
    failed(g, GCERT_REVOCATION_SIGNER, l, &c->p, NULL, 0);
    return;
  }
  if (hit == NULL) {
    why = past_lists(c, cert, l, d, c->memo[i].until);
    if (why != GCERT_REVOCATION_NONE) {
      failed(g, why, l, &c->p, NULL, 0);
      return;
    }
  }
  if (!rescued || hit != NULL) {
    used(c, i, l, signer, depth);
  }
  if (d != NULL) {
    used(c, i, d, signer, depth);
  }
  if (hit != NULL) {
    /* The list that revoked binds; a complete list also with its delta,
     * which alone binds when the complete list was stale. */
    revoke(c, g, i, depth, hit, 0, 0, hit == &look.entry && !rescued ? l : NULL, d, floor);
    return;
  }
  /* Not revoked on this list: its reasons are covered, unless something later
   * than the list, or than the delta that brings it up to date, is known. */
  if (c->hook != NULL && c->hook->outdated != NULL &&
      c->hook->outdated(c->hook->ctx, d != NULL ? d : l, NULL)) {
    failed(g, GCERT_REVOCATION_STALE, l, &c->p, NULL, 0);
    return;
  }
  g->mask |= interim;
  if (c->hook != NULL && c->hook->at != 0) {
    const int64_t said = d != NULL && d->this_update > l->this_update ? d->this_update
                                                                      : l->this_update;
    if (said < g->said) {
      g->said = said;
    }
    if (later != NULL &&
        (!g->has_later || entry_cmp(later, 0, 0, &g->later, 0, 0) < 0)) {
      g->has_later = 1;
      g->later = *later;
    }
  }
  if (!g->revoked) {
    int64_t tu, nu, exp;
    /* A rescued list's own times bind nothing: the delta's do. */
    if (!rescued) {
      list_times(l, &c->p, &tu, &nu, &exp);
      decided_by(g, tu, nu, exp);
    }
    if (d != NULL) {
      list_times(d, &c->p, &tu, &nu, &exp);
      decided_by(g, tu, nu, exp);
    }
    if (floor < g->floor) {
      g->floor = floor;
    }
  }
}

/* What is left of a list past its freshness, complete or delta: a permanent
 * revocation, which nothing said since takes back. An entry stays on every
 * list until the certificate has expired (RFC 5280 3.3), and removeFromCRL
 * lifts only a hold (5.3.1). It covers no reason, and what else it says is
 * not evidence. It is read after every list in force, and what it costs is
 * decided first: it goes no further unless it names the certificate for a
 * permanent reason, and the issuer's current list has not taken its place
 * (displaced).
 *
 * The signer's certificate may have expired too, provided it was in force when
 * the list was issued (find_signer) and the list was accepted by then
 * (GCERT_RevHook::known): whoever has the key of an expired one can date a list
 * back. A list still fresh by its own dates whose signer's has is read here for
 * the same: what it revokes for good must not depend on which of the two ended
 * first. Why it failed is said already. */
static void consider_stale(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    const Point * at, size_t i, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_RevocationReason fail = l->delta ? GCERT_REVOCATION_SCOPE : GCERT_REVOCATION_STALE;
  const GCERT_X509 * signer = NULL;
  long pool_at = -1;
  GCERT_RevocationReason why;
  GCERT_CrlLookup look;
  int64_t floor = INT64_MAX;
  int alone = l->delta;
  const int fresh_yet = list_fresh(c, i) == GCERT_REVOCATION_NONE;
  const int late = c->hook != NULL && c->hook->known != NULL &&
      c->hook->known(c->hook->ctx, l, NULL);
  size_t w;

  if (fresh_yet && !late) {
    return;  /* read already, as a list in force */
  }
  if (in_scope(c, cert, at, i, g) == 0 || crl_strength(l, &c->p) == SIG_BROKEN) {
    return;
  }
  /* In a check of a past instant a CRL issuer, or a responder, that any list
   * has revoked does not call anything good: what a stale one states of it
   * counts as a permanent revocation does. */
  if (!readable(c, i, cert, &look) || !look.found || only_later(c, cert, &look.entry) ||
      !(look.entry.permanent || (c->hook != NULL && c->hook->at != 0 &&
          c->hook->subject != cert && look.entry.reason_code != REASON_REMOVE_FROM_CRL))) {
    if (c->error == GCERT_OK && !fresh_yet) {
      failed(g, fail, l->delta ? NULL : l, &c->p, NULL, 0);
    }
    return;
  }
  if (c->hook != NULL && c->hook->defer_stale) {
    g->unread.deferred = 1;
    if (!fresh_yet) {
      failed(g, fail, l->delta ? NULL : l, &c->p, NULL, 0);
    }
    return;
  }
  why = find_signer(c, i, cert, at->dp.crl_issuer != NULL, issuer, depth, late, g, &signer,
      &pool_at);
  if (c->error != GCERT_OK) {
    return;
  }
  if (why != GCERT_REVOCATION_NONE) {
    if (c->memo[i].signer_refused) {
      unread(c, g, i, cert);
    }
    if (!c->memo[i].signer_passed && !fresh_yet) {
      failed(g, l->delta ? GCERT_REVOCATION_SCOPE : why, NULL, &c->p, NULL, 0);
    }
    return;
  }
  if (fresh_yet && !c->memo[i].signer_outlived) {
    if (c->memo[i].signer_refused) {
      unread(c, g, i, cert);  /* one that had a path then may have signed it */
    }
    return;  /* read already, as a list in force */
  }
  if (!signer_stands(c, pool_at, depth, i, cert, g, &floor)) {
    return;
  }
  if (fresh_yet && floor > c->now) {
    floor = c->now;  /* stale: it does not outlast the caller's clock */
  }
  if (!c->memo[i].signer_outlived) {
    used(c, i, l, signer, depth);  /* otherwise it was known already, and displaces nothing now */
  }
  for (w = c->places[c->memo[i].place].wins; alone && w != NONE; w = c->wins[w].next) {
    alone = !(same_key(c->wins[w].signer, signer) && c->wins[w].cert == cert &&
        delta_fits(l, c->crls[c->wins[w].i].crl));
  }
  revoke(c, g, i, depth, &look.entry, 1, alone, l, NULL, floor);
}

/* A delta in force read on its own. RFC 5280 6.3.3 looks for the certificate
 * on the delta first (i), and on the complete list only when it is not there
 * (j): the complete list is needed to say not revoked, and an entry on the
 * delta is the issuer's own later word whatever that list holds. So an entry
 * for a permanent reason revokes, here and, once the delta is stale, in
 * consider_stale. Nothing else on a lone delta counts: it covers no reason,
 * and a hold, which a list not seen may have lifted, is no evidence. */
static void consider_delta(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    const Point * at, size_t i, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_X509 * signer = NULL;
  long pool_at = -1;
  GCERT_CrlLookup look;
  int64_t floor = INT64_MAX;

  if (in_scope(c, cert, at, i, g) == 0) {
    return;
  }
  if (crl_strength(l, &c->p) == SIG_BROKEN) {
    failed(g, GCERT_REVOCATION_WEAK_SIGNATURE, NULL, &c->p, NULL, 0);
    return;
  }
  /* A hold on a delta alone may have been lifted by a list not seen, and is
   * no evidence; on a list signed with what may only revoke it is taken all the
   * same, such a list being read for what it revokes and for nothing else. */
  if (list_fresh(c, i) != GCERT_REVOCATION_NONE || !readable(c, i, cert, &look) || !look.found ||
      only_later(c, cert, &look.entry) || !(look.entry.permanent || (crl_strength(l, &c->p) == SIG_WEAK &&
                                    look.entry.reason_code != REASON_REMOVE_FROM_CRL))) {
    if (c->error == GCERT_OK) {
      failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    }
    return;
  }
  if (find_signer(c, i, cert, at->dp.crl_issuer != NULL, issuer, depth, 0, g, &signer,
          &pool_at) != GCERT_REVOCATION_NONE) {
    if (c->error == GCERT_OK) {
      if (c->memo[i].signer_refused) {
        unread(c, g, i, cert);
      }
      if (!c->memo[i].signer_passed) {
        failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
      }
    }
    return;
  }
  if (!signer_stands(c, pool_at, depth, i, cert, g, &floor)) {
    return;
  }
  used(c, i, l, signer, depth);
  revoke(c, g, i, depth, &look.entry, 0, 1, l, NULL, floor);
}

/* A delta of @p l that does not name @p cert says that, as of its own time,
 * nothing about it has changed: a hold @p l states stands then too, whether or
 * not the two are still in force at any instant they are read at. One whose
 * signature there is no verification left for is taken at its word, which can
 * only keep the hold. */
static void held_by_deltas(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer,
    int depth, const Point * at, const GCERT_Crl * l, Gather * g) {
  size_t k;
  for (k = 0; k < c->count && c->error == GCERT_OK; k++) {
    const size_t j = c->rows[k].i;
    const GCERT_Crl * d = c->crls[j].crl;
    const GCERT_X509 * signer = NULL;
    long pool_at = -1;
    GCERT_RevocationReason why;
    GCERT_CrlLookup look;

    if (!d->delta || d->this_update <= g->held || !delta_fits(d, l) ||
        in_scope(c, cert, at, j, g) == 0 || crl_strength(d, &c->p) == SIG_BROKEN) {
      continue;
    }
    why = find_signer(c, j, cert, at->dp.crl_issuer != NULL, issuer, depth, 0, g, &signer,
        &pool_at);
    if (c->error == GCERT_OK &&
        (why == GCERT_REVOCATION_NONE || c->memo[j].signer_refused) &&
        readable(c, j, cert, &look) && !look.found) {
      g->held = d->this_update;
    }
  }
}

/* Does candidate @p i, complete or delta, state that @p cert is revoked? Asked
 * by a check of a past instant of each list by itself (GCERT_RevHook::collect):
 * what a list states does not depend on whether it was still in force, on a
 * newer one, or on its complete list. Its scope, signature, signer and the
 * signer's own revocation are what they are for any list. */
static void consider_statement(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer,
    int depth, const Point * at, size_t i, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_X509 * signer = NULL;
  long pool_at = -1;
  GCERT_RevocationReason why;
  GCERT_CrlLookup look;
  int64_t floor = INT64_MAX;

  if (in_scope(c, cert, at, i, g) == 0) {
    return;
  }
  if (crl_strength(l, &c->p) == SIG_BROKEN ||
      list_fresh(c, i) == GCERT_REVOCATION_NOT_YET_VALID) {
    return;
  }
  why = find_signer(c, i, cert, at->dp.crl_issuer != NULL, issuer, depth, 0, g, &signer,
      &pool_at);
  if (c->error != GCERT_OK) {
    return;
  }
  if (why != GCERT_REVOCATION_NONE) {
    if (c->memo[i].signer_refused) {
      unread(c, g, i, cert);
    }
    failed(g, why, NULL, &c->p, NULL, 0);
    return;
  }
  if (!readable(c, i, cert, &look) || !look.found ||
      look.entry.reason_code == REASON_REMOVE_FROM_CRL ||
      !signer_stands(c, pool_at, depth, i, cert, g, &floor)) {
    return;
  }
  revoke(c, g, i, depth, &look.entry, 0, l->delta, l, NULL, floor);
  if (!l->delta && look.entry.reason_code == REASON_CERTIFICATE_HOLD) {
    held_by_deltas(c, cert, issuer, depth, at, l, g);
  }
}

static void points_free(Ctx * c, Point * points, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    names_free(c, &points[i].names);
  }
  if (points != NULL) {
    c->alloc->free_fn(c->alloc->ctx, points);
  }
}

/* The distribution points of @p cert, or one implicit point. One whose name
 * cannot be read is a failure in @p g and is left out; a list of points that
 * cannot be read ends there. */
static GCERT_Result points_of(Ctx * c, const GCERT_X509 * cert, Gather * g, Point ** out,
    size_t * count) {
  Point * points = NULL;
  size_t n = 0;
  size_t cap = 0;
  size_t cursor = 0;
  int implicit = cert->crl_dp == NULL;
  do {
    Point p;
    const unsigned char * base = cert->issuer;
    size_t base_len = cert->issuer_len;
    GCERT_Result r;
    memset(&p, 0, sizeof p);
    p.dp.name_kind = GCERT_DP_NAME_NONE;
    if (!implicit) {
      r = gcert_x509_crl_dp_next(cert, GCERT_X509_CDP, &cursor, &p.dp);
      if (r == GCERT_ERR_FORMAT) {
        break;
      }
      if (r != GCERT_OK) {
        failed(g, GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL, 0);
        break;
      }
    }
    if (p.dp.crl_issuer != NULL) {
      base = first_dn(p.dp.crl_issuer, p.dp.crl_issuer_len, &base_len);
    }
    r = names_of(c, p.dp.name_kind, p.dp.name, p.dp.name_len, base, base_len, &p.names);
    if (r == GCERT_OK && n == cap) {
      size_t next = cap == 0 ? 4 : cap * 2;
      Point * t = (Point *)c->alloc->calloc_fn(c->alloc->ctx, next, sizeof *t);
      if (t == NULL) {
        r = GCERT_ERR_OOM;
      } else {
        if (points != NULL) {
          memcpy(t, points, n * sizeof *t);
          c->alloc->free_fn(c->alloc->ctx, points);
        }
        points = t;
        cap = next;
      }
    }
    if (r == GCERT_OK) {
      points[n++] = p;
      continue;
    }
    names_free(c, &p.names);
    if (r == GCERT_ERR_OOM) {
      points_free(c, points, n);
      return r;
    }
    failed(g, GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL, 0);
  } while (!implicit);
  *out = points;
  *count = n;
  return GCERT_OK;
}

/* Every list in force first, the complete ones before the deltas, so that a
 * check that may verify only so many signatures spends them on what can say
 * good and on what revokes now. Then, unless one of those revoked, the stale,
 * and those no certificate now valid signed, latest first, until one revokes:
 * what an older one adds is only another date. A revocation by what may only
 * revoke does not end it: a stale list that states more is still read. */
static GCERT_Result run(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    GCERT_Revocation * out, GCERT_RevUnread * left, int * doubted) {
  Gather g;
  Point * points = NULL;
  size_t npoints = 0;
  const Row ** late = NULL;
  size_t nlate = 0;
  size_t i;
  size_t k;
  int delta;

  memset(&g, 0, sizeof g);
  g.fail = GCERT_REVOCATION_NONE;
  g.floor = INT64_MAX;
  g.said = INT64_MAX;
  g.held = INT64_MIN;
  c->error = points_of(c, cert, &g, &points, &npoints);
  if (c->error == GCERT_OK && c->count != 0) {
    late = (const Row **)c->alloc->calloc_fn(c->alloc->ctx, c->count, sizeof *late);
    if (late == NULL) {
      c->error = GCERT_ERR_OOM;
    }
  }
  if (about_subject(c->hook, cert) && c->hook->collect != NULL) {
    for (i = 0; i < c->count && c->error == GCERT_OK; i++) {
      if (c->rows[i].crl != c->hook->collect) {
        continue;
      }
      for (k = 0; k < npoints && c->error == GCERT_OK; k++) {
        consider_statement(c, cert, issuer, depth, &points[k], c->rows[i].i, &g);
      }
    }
  }
  for (delta = about_subject(c->hook, cert) && c->hook->collect != NULL ? 2 : 0; delta < 2;
      delta++) {
    for (i = 0; i < c->count && c->error == GCERT_OK; i++) {
      Row * r = &c->rows[i];
      int stale = list_fresh(c, r->i) == GCERT_REVOCATION_STALE;
      if ((r->crl->delta != 0) != delta) {
        continue;
      }
      if (stale) {
        late[nlate++] = r;
        if (delta || !rescuable(c, r->i, cert)) {
          continue;
        }
      }
      for (k = 0; k < npoints && c->error == GCERT_OK; k++) {
        if (delta) {
          consider_delta(c, cert, issuer, depth, &points[k], r->i, &g);
        } else {
          consider_list(c, cert, issuer, depth, &points[k], r->i, &g);
        }
      }
      if (!stale && c->opt->pool_count != 0 && c->memo[r->i].signer_cert == cert &&
          (c->memo[r->i].signer_why != GCERT_REVOCATION_NONE || c->memo[r->i].signer_fell)) {
        late[nlate++] = r;
      }
    }
  }
  if (c->error == GCERT_OK && (!g.revoked || g.weak) && nlate != 0) {
    qsort(late, nlate, sizeof *late, late_cmp);
    for (i = 0; i < nlate && (!g.revoked || g.weak); i++) {
      if (c->memo[late[i]->i].rescued_for == cert) {
        continue;
      }
      for (k = 0; k < npoints && c->error == GCERT_OK; k++) {
        consider_stale(c, cert, issuer, depth, &points[k], late[i]->i, &g);
      }
      if (c->error != GCERT_OK) {
        break;
      }
    }
  }
  if (late != NULL) {
    c->alloc->free_fn(c->alloc->ctx, late);
  }
  points_free(c, points, npoints);
  *left = g.unread;
  *doubted = g.doubted;
  /* An error ends the check, but never hides a revocation already found:
   * the result says revoked and the error is returned beside it. */
  if (c->error != GCERT_OK && !g.revoked) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
    return c->error;
  }
  if (g.revoked) {
    unusable(out, GCERT_REVOCATION_NONE);
    out->status = GCERT_REVOCATION_REVOKED;
    out->stale = g.stale;
    out->delta_only = g.delta_only;
    out->weak = g.weak;
    out->permanent = g.entry.permanent;
    out->revoked_at = g.entry.revoked_at;
    out->invalidity_date = g.entry.invalidity_date;
    out->reason_code = g.entry.reason_code;
    out->this_update = g.this_update;
    out->next_update = g.next_update;
    out->expires = g.expires;
    if (about_subject(c->hook, cert) && c->hook->issued != NULL) {
      *c->hook->issued = g.held;
    }
    return c->error;
  }
  if (g.mask == ALL_REASONS) {
    /* A CRL issuer is not good while a revocation of it is left unread: the
     * path check says so of a path certificate itself. */
    if (depth != 0 && g.unread.revocation) {
      unusable(out, GCERT_REVOCATION_LIMIT);
      return GCERT_OK;
    }
    unusable(out, GCERT_REVOCATION_NONE);
    out->status = GCERT_REVOCATION_GOOD;
    out->this_update = g.this_update;
    out->next_update = g.next_update;
    out->expires = g.expires < g.floor ? g.expires : g.floor;
    if (about_subject(c->hook, cert)) {
      if (g.has_later) {
        out->revoked_at = g.later.revoked_at;
        out->invalidity_date = g.later.invalidity_date;
        out->reason_code = g.later.reason_code;
      }
      if (c->hook->issued != NULL) {
        *c->hook->issued = g.said;
      }
    }
    return GCERT_OK;
  }
  if (g.mask != 0) {
    failed(&g, GCERT_REVOCATION_REASONS, NULL, &c->p, NULL, 0);
    if (g.fail == GCERT_REVOCATION_REASONS) {
      g.fail_times = 1;
      g.fail_this = g.this_update;
      g.fail_next = g.next_update;
      g.fail_expires = g.expires;
    }
  }
  if (g.fail == GCERT_REVOCATION_NONE) {
    g.fail = GCERT_REVOCATION_SCOPE;  /* nothing was offered */
  }
  unusable(out, g.fail);
  if (g.fail_times) {
    out->this_update = g.fail_this;
    out->next_update = g.fail_next;
    out->expires = g.fail_expires;
  }
  out->responder = g.responder;
  out->responder_len = g.responder != NULL ? g.responder_len : 0;
  if (g.responder != NULL && g.responder_issuer != NULL) {
    out->responder_issuer = g.responder_issuer->der;
    out->responder_issuer_len = g.responder_issuer->der_len;
  }
  return GCERT_OK;
}

/* Whatever limit stopped a single-evidence check, or memory running out, what
 * was not read may revoke: @p out says so, and gcert_revocation_verdict
 * refuses it even from a caller that ignored the result. A revocation already
 * found stands. */
static GCERT_Result limit_reason(GCERT_Result r, GCERT_Revocation * out) {
  if ((r == GCERT_ERR_LIMIT || r == GCERT_ERR_OOM) && out != NULL &&
      out->status != GCERT_REVOCATION_REVOKED) {
    unusable(out, GCERT_REVOCATION_LIMIT);
  }
  return r;
}

GCERT_Result gcert_crl_check(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, GCERT_Revocation * out) {
  return limit_reason(
      gcert_crl_check_hook(cert, issuer, crls, count, opt, now, NULL, out), out);
}

static void ctx_free(Ctx * c, void * p) {
  if (p != NULL) {
    c->alloc->free_fn(c->alloc->ctx, p);
  }
}

/* Allocate what one reading of the candidates needs, its other members set. */
static GCERT_Result ctx_open(Ctx * c) {
  GCERT_Result r = GCERT_OK;
  if (c->count != 0) {
    c->memo = (Memo *)c->alloc->calloc_fn(c->alloc->ctx, c->count, sizeof *c->memo);
    c->rows = (Row *)c->alloc->calloc_fn(c->alloc->ctx, c->count, sizeof *c->rows);
    c->places = (Place *)c->alloc->calloc_fn(c->alloc->ctx, c->count, sizeof *c->places);
    r = c->memo == NULL || c->rows == NULL || c->places == NULL ? GCERT_ERR_OOM : arrange(c);
  }
  if (r == GCERT_OK && c->opt->pool_count != 0) {
    c->pool = (PoolCert *)c->alloc->calloc_fn(c->alloc->ctx, c->opt->pool_count, sizeof *c->pool);
    if (c->pool == NULL) {
      r = GCERT_ERR_OOM;
    }
  }
  return r;
}

static void ctx_close(Ctx * c) {
  ctx_free(c, c->wins);
  ctx_free(c, c->clear);
  ctx_free(c, c->pool);
  ctx_free(c, c->places);
  ctx_free(c, c->rows);
  ctx_free(c, c->memo);
  gcert_trust_free(c->store);
}

/* GCERT_RevocationPolicy::refuse_p256_ca_keys, applied to @p out, which
 * @p first read as good: it stays good when the candidates still say so with no
 * refused CA key signing anything or standing on a path, and is otherwise
 * unusable for what that reading says. It is never made revoked, and the hook
 * is told nothing, so that the setting changes neither a revocation nor what
 * the caller records. @p left, as the first reading left it, gains what this
 * one left unread. */
static GCERT_Result strictly_good(Ctx * first, const GCERT_X509 * cert,
    const GCERT_X509 * issuer, GCERT_Revocation * out, GCERT_RevUnread * left) {
  Ctx c;
  GCERT_RevHook quiet;
  GCERT_Revocation again;
  GCERT_RevUnread of_again;
  GCERT_Result r;
  int doubted = 0;

  memset(&c, 0, sizeof c);
  c.crls = first->crls;
  c.count = first->count;
  c.opt = first->opt;
  c.p = first->p;
  c.lim = first->lim;
  c.alloc = first->alloc;
  c.now = first->now;
  c.vouch = first->vouch;
  c.strict = 1;
  c.base = first;
  c.error = GCERT_OK;
  if (first->hook != NULL) {
    quiet = *first->hook;
    quiet.crl_used = NULL;
    quiet.standing = NULL;
    quiet.issued = NULL;
    c.hook = &quiet;
  }
  memset(&of_again, 0, sizeof of_again);
  unusable(&again, GCERT_REVOCATION_MALFORMED);
  r = ctx_open(&c);
  if (r == GCERT_OK) {
    r = run(&c, cert, issuer, 0, &again, &of_again, &doubted);
  }
  ctx_close(&c);
  if (r == GCERT_OK) {
    r = first->error;
  }
  left->other |= of_again.other;
  left->revocation |= of_again.revocation;
  left->deferred |= of_again.deferred;
  if (r != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
  } else if (again.status == GCERT_REVOCATION_GOOD) {
    if (again.expires < out->expires) {
      out->expires = again.expires;
    }
  } else if (again.status == GCERT_REVOCATION_UNUSABLE) {
    *out = again;
  } else {
    unusable(out, GCERT_REVOCATION_SIGNER);
  }
  return r;
}

/* One reading of @p crls, with the rest of what @p in holds. */
static GCERT_Result reading(const Ctx * in, const GCERT_CrlCandidate * crls, size_t count,
    const GCERT_RevHook * hook, const GCERT_X509 * cert, const GCERT_X509 * issuer,
    GCERT_Revocation * out, GCERT_RevUnread * left) {
  Ctx c = *in;
  int doubted = 0;
  GCERT_Result r;
  c.crls = crls;
  c.count = count;
  c.hook = hook;
  memset(left, 0, sizeof *left);
  unusable(out, GCERT_REVOCATION_MALFORMED);
  r = ctx_open(&c);
  if (r == GCERT_OK) {
    r = run(&c, cert, issuer, 0, out, left, &doubted);
    if (r == GCERT_OK && c.p.refuse_p256_ca_keys && out->status == GCERT_REVOCATION_GOOD) {
      r = strictly_good(&c, cert, issuer, out, left);
    }
  }
  ctx_close(&c);
  return r;
}

/* Does @p x stand revoked by an entry of candidate @p w? */
static int lists(const GCERT_CrlCandidate * w, const GCERT_X509 * x) {
  GCERT_CrlLookup look;
  if (x->issuer == NULL || x->serial == NULL) {
    return 0;
  }
  if (gcert_crl_lookup(w->crl, w->index, x->issuer, x->issuer_len, x->serial, x->serial_len,
          &look) != GCERT_OK) {
    return 1;  /* the reading says what is wrong with it */
  }
  return look.found && look.entry.reason_code != REASON_REMOVE_FROM_CRL;
}

/* Which of two weak revocations is reported: no order the candidates came in
 * chooses. */
static int weak_before(const GCERT_Revocation * a, const GCERT_Revocation * b) {
  GCERT_RevocationFooting fa = {a->permanent, a->stale, a->delta_only};
  GCERT_RevocationFooting fb = {b->permanent, b->stale, b->delta_only};
  int c = gcert_revocation_order(fa, fb);
  if (c == 0) {
    c = cmp_i64(a->revoked_at, b->revoked_at);
  }
  if (c == 0) {
    c = a->reason_code < b->reason_code ? -1 : a->reason_code > b->reason_code;
  }
  if (c == 0) {
    c = cmp_i64(a->invalidity_date, b->invalidity_date);
  }
  if (c == 0) {
    c = cmp_i64(a->expires, b->expires);
  }
  if (c == 0) {
    c = cmp_i64(a->this_update, b->this_update);
  }
  return c < 0;
}

static void unread_add(GCERT_RevUnread * to, const GCERT_RevUnread * more) {
  to->other |= more->other;
  to->revocation |= more->revocation;
  to->deferred |= more->deferred;
}

/* The signature results of a check nobody else remembers them for, so that
 * each is verified once however many readings there are. Keyed by where the
 * signature and the signer's key lie, both in the caller's buffers. */
typedef struct Verified {
  const unsigned char * sig;  /* NULL: an empty slot */
  const unsigned char * key;
  GCERT_Result result;
} Verified;

typedef struct Memoized {
  const GCERT_Allocator * alloc;
  Verified * slots;
  size_t capacity;  /* a power of two, or 0 */
  size_t used;
} Memoized;

/* The slot of (@p sig, @p key), or the empty one it would take. */
static Verified * verified_slot(Verified * slots, size_t capacity, const unsigned char * sig,
    const unsigned char * key) {
  size_t h = (size_t)(((uintptr_t)sig >> 3) * 2654435761u ^ ((uintptr_t)key >> 3) * 40503u);
  Verified * v = &slots[h & (capacity - 1)];
  while (v->sig != NULL && (v->sig != sig || v->key != key)) {
    h++;
    v = &slots[h & (capacity - 1)];
  }
  return v;
}

/* Remember @p result. With no room for it, the next one is verified again. */
static void remember_verified(Memoized * m, const unsigned char * sig, const unsigned char * key,
    GCERT_Result result) {
  Verified * v;
  if (result == GCERT_ERR_OOM) {
    return;
  }
  if (2 * (m->used + 1) > m->capacity) {
    size_t capacity = m->capacity != 0 ? 2 * m->capacity : 64;
    size_t i;
    Verified * slots = (Verified *)m->alloc->calloc_fn(m->alloc->ctx, capacity, sizeof *slots);
    if (slots == NULL) {
      return;
    }
    for (i = 0; i < m->capacity; i++) {
      if (m->slots[i].sig != NULL) {
        *verified_slot(slots, capacity, m->slots[i].sig, m->slots[i].key) = m->slots[i];
      }
    }
    if (m->slots != NULL) {
      m->alloc->free_fn(m->alloc->ctx, m->slots);
    }
    m->slots = slots;
    m->capacity = capacity;
  }
  v = verified_slot(m->slots, m->capacity, sig, key);
  v->sig = sig;
  v->key = key;
  v->result = result;
  m->used++;
}

static GCERT_Result memoized_crl_sig(void * ctx, const GCERT_Crl * crl,
    const GCERT_X509 * signer) {
  Memoized * m = (Memoized *)ctx;
  GCERT_Result r;
  if (m->capacity != 0) {
    const Verified * v = verified_slot(m->slots, m->capacity, crl->sig, signer->spki);
    if (v->sig != NULL) {
      return v->result;
    }
  }
  r = gcert_crl_signed_by(crl, signer);
  remember_verified(m, crl->sig, signer->spki, r);
  return r;
}

static GCERT_Result memoized_cert_sig(void * ctx, const GCERT_X509 * cert,
    const GCERT_X509 * signer) {
  Memoized * m = (Memoized *)ctx;
  GCERT_Result r;
  if (m->capacity != 0) {
    const Verified * v = verified_slot(m->slots, m->capacity, cert->sig, signer->spki);
    if (v->sig != NULL) {
      return v->result;
    }
  }
  r = gcert_x509_signed_by(cert, signer);
  remember_verified(m, cert->sig, signer->spki, r);
  return r;
}

/* What the readings that take weak candidates in came to. */
typedef struct Terms {
  GCERT_Revocation best;   /* the revocation reported, when revoked */
  GCERT_Revocation worst;  /* why a good answer is withdrawn, when withdrawn */
  int revoked;
  int withdrawn;
} Terms;

/* Take one reading into @p t. @p may_withdraw: a result that is not good takes
 * a good answer away. */
static void term_take(Terms * t, const GCERT_Revocation * r, int may_withdraw) {
  if (r->status == GCERT_REVOCATION_REVOKED) {
    if (!t->revoked || weak_before(r, &t->best)) {
      t->best = *r;
      t->revoked = 1;
    }
  } else if (may_withdraw && r->status != GCERT_REVOCATION_GOOD &&
      (!t->withdrawn || rank(r->reason) > rank(t->worst.reason))) {
    t->worst = *r;
    t->withdrawn = 1;
  }
}

/* A weak candidate a direct check reads with the strong ones. */
typedef struct WeakRead {
  const GCERT_CrlCandidate * candidate;
  int names_cert;   /* it lists the certificate asked about */
  int names_other;  /* it lists a certificate of the pool */
} WeakRead;

/* Does @p x, a certificate of the pool or the issuer, verify @p w's signature
 * as the list's issuer? */
static int signs(const GCERT_RevHook * hook, const GCERT_CrlCandidate * w,
    const GCERT_X509 * x, GCERT_Result * result) {
  GCERT_Result r;
  if (x->subject == NULL ||
      !gcert_dn_same(x->subject, x->subject_len, w->crl->issuer, w->crl->issuer_len)) {
    return 0;
  }
  r = hook->crl_sig(hook->ctx, w->crl, x);
  if (r == GCERT_ERR_OOM) {
    *result = r;
  }
  return r == GCERT_OK;
}

/* Is what @p w lists of @p x something a reading could be refused for, not
 * an entry: an index of another list? Then it is read, to be reported. */
static int lookup_refused(const GCERT_CrlCandidate * w, const GCERT_X509 * x) {
  GCERT_CrlLookup look;
  return x->issuer != NULL && x->serial != NULL &&
      gcert_crl_lookup(w->crl, w->index, x->issuer, x->issuer_len, x->serial, x->serial_len,
          &look) == GCERT_ERR_INVALID;
}

/* In the order a direct check reads them when it may not read them all: those
 * that list the certificate first, then the latest, then by content, so that
 * the order they came in chooses nothing. */
static int weak_read_cmp(const void * x, const void * y) {
  const WeakRead * a = (const WeakRead *)x;
  const WeakRead * b = (const WeakRead *)y;
  const GCERT_Crl * l = a->candidate->crl;
  const GCERT_Crl * m = b->candidate->crl;
  int c = b->names_cert - a->names_cert;
  if (c == 0) {
    c = cmp_i64(m->this_update, l->this_update);
  }
  if (c == 0) {
    c = gcert_crl_bytes_cmp(l->tbs, l->tbs_len, m->tbs, m->tbs_len);
  }
  return c != 0 ? c : gcert_crl_bytes_cmp(l->sig, l->sig_len, m->sig, m->sig_len);
}

/* What one reading of @p lists lists holding @p bytes of signed content costs
 * against GCERT_Limits::max_crl_weak_work, with @p pool certificates to find
 * their signers among. A reading looks at each list, and for the deltas among
 * them at each list again; each certificate of the pool is one more that each
 * list is tried against. */
static uint64_t reading_cost(size_t lists, uint64_t bytes, size_t pool) {
  const uint64_t n = lists < (1u << 18) ? lists : (1u << 18);
  const uint64_t p = pool < (1u << 30) ? pool : (1u << 30);
  return (n + n * n / 256u) * (p + 1u) + bytes / 4096u;
}

/* The candidates weighed by their signatures (revocation.h, "Weak
 * signatures"; documentation/design.md gives the rule and why). Those signed

 * with nothing weak are "strong"; a weak one is one signed with SHA-1 that the
 * policy does not allow (MD5 is no evidence).
 *
 *   1. The strong ones are read alone, and a revocation found so is the answer,
 *      whatever else there is.
 *   2. Otherwise the strong ones are read with each weak one, one at a time,
 *      and a revocation any of these readings finds is reported.
 *   3. A good answer of step 1 stands only while every such reading with a
 *      weak one that revokes @p cert, or a certificate of the pool, says good
 *      too.
 *
 * Every reading that can change the answer is fixed by the strong candidates and
 * one weak one, so another weak one only adds readings: it takes no revocation
 * away and gives no good answer. Weak ones are never read together for that:
 * a newer one that lists nothing would undo what an older one does with a
 * strong delta.
 *
 * That is a reading of all the strong lists for each weak one, so a direct
 * check (no hook of the caller's) leaves out the readings that can change
 * nothing, and bounds the rest (GCERT_Limits::max_crl_weak_work). A reading
 * changes the answer only by stating a revocation of @p cert, which takes an
 * entry for it on the weak list or on a strong one, or by withdrawing a good
 * answer, which takes a weak list naming @p cert or a certificate of the
 * pool; and a list no certificate at hand signed is read by nothing. */
static GCERT_Result weighed(const Ctx * in, const GCERT_X509 * cert,
    const GCERT_X509 * issuer, GCERT_Revocation * out) {
  const GCERT_RevHook * hook = in->hook;
  GCERT_RevUnread spare;
  GCERT_RevUnread * left = hook != NULL && hook->unread != NULL ? hook->unread : &spare;
  GCERT_RevUnread more;
  GCERT_RevHook quiet;
  const GCERT_RevHook * q = NULL;
  GCERT_CrlCandidate * set = NULL;   /* the strong, then room for one */
  GCERT_X509 * pool = NULL;
  GCERT_Revocation term;
  GCERT_RevHook memo;
  Memoized verified = {in->alloc, NULL, 0, 0};
  Terms t;
  size_t pool_count = 0;
  size_t strong = 0;
  size_t weak = 0;
  size_t i;
  size_t k;
  size_t n;
  WeakRead * reads = NULL;           /* the weak ones to read, in order */
  size_t nreads = 0;
  size_t done_reads = 0;
  const int direct = in->hook == NULL;
  int strong_names = 0;              /* a strong one lists @p cert */
  int unread = 0;                    /* one that could matter was not read */
  int unread_revokes = 0;            /* one not read could state a revocation */
  uint64_t strong_bytes = 0;
  uint64_t spent = 0;
  GCERT_Result r = GCERT_OK;
  const uint32_t max_work = in->lim.max_crl_weak_work != 0 ? in->lim.max_crl_weak_work
                                                           : GCERT_CRL_WEAK_WORK_DEFAULT;

  for (i = 0; i < in->count; i++) {
    weak += crl_strength(in->crls[i].crl, &in->p) != SIG_FINE;
  }
  if (weak == 0) {
    return reading(in, in->crls, in->count, hook, cert, issuer, out, left);
  }
  if (hook == NULL) {
    memset(&memo, 0, sizeof memo);
    memo.ctx = &verified;
    memo.crl_sig = memoized_crl_sig;
    memo.cert_sig = memoized_cert_sig;
    hook = &memo;
  }
  memset(left, 0, sizeof *left);
  unusable(out, GCERT_REVOCATION_MALFORMED);
  set = (GCERT_CrlCandidate *)in->alloc->calloc_fn(in->alloc->ctx, in->count - weak + 1,
      sizeof *set);
  if (in->opt->pool_count != 0) {
    pool = (GCERT_X509 *)in->alloc->calloc_fn(in->alloc->ctx, in->opt->pool_count,
        sizeof *pool);
  }
  if (set == NULL || (in->opt->pool_count != 0 && pool == NULL)) {
    r = GCERT_ERR_OOM;
    goto done;
  }
  for (i = 0; i < in->count; i++) {
    if (crl_strength(in->crls[i].crl, &in->p) == SIG_FINE) {
      set[strong++] = in->crls[i];
    }
  }
  if (about_subject(hook, cert) && hook->collect != NULL) {
    /* One list's own statement: no other weak one has a say in it, since weak
     * evidence takes no revocation away. */
    int collected_weak = 0;
    for (i = 0; i < in->count; i++) {
      if (in->crls[i].crl == hook->collect && crl_strength(in->crls[i].crl, &in->p) != SIG_FINE) {
        set[strong] = in->crls[i];
        collected_weak = 1;
      }
    }
    r = reading(in, set, strong + (size_t)collected_weak, hook, cert, issuer, out, left);
    if (out->status == GCERT_REVOCATION_REVOKED) {
      out->weak |= collected_weak;
    }
    goto done;
  }
  r = reading(in, set, strong, hook, cert, issuer, out, left);
  if (r != GCERT_OK || out->status == GCERT_REVOCATION_REVOKED) {
    goto done;
  }
  for (k = 0; k < in->opt->pool_count; k++) {
    if (in->opt->pool[k] != NULL &&
        gcert_x509_parse(in->opt->pool[k], in->opt->pool_lens[k], &pool[pool_count]) == GCERT_OK) {
      pool_count++;
    }
  }
  if (hook != NULL) {
    quiet = *hook;
    quiet.standing = NULL;
    quiet.issued = NULL;
    q = &quiet;
    if (quiet.weighing != NULL) {
      quiet.weighing(quiet.ctx, 1);
    }
  }
  memset(&t, 0, sizeof t);
  reads = (WeakRead *)in->alloc->calloc_fn(in->alloc->ctx, weak, sizeof *reads);
  if (reads == NULL) {
    r = GCERT_ERR_OOM;
  }
  if (direct) {
    for (i = 0; i < strong && !strong_names; i++) {
      strong_names = lists(&set[i], cert);
    }
  }
  for (i = 0; i < in->count && r == GCERT_OK; i++) {
    const GCERT_CrlCandidate * w = &in->crls[i];
    WeakRead one = {w, 0, 0};
    if (crl_strength(w->crl, &in->p) != SIG_WEAK) {
      continue;
    }
    one.names_cert = lists(w, cert);
    for (k = 0; k < pool_count && !one.names_other; k++) {
      one.names_other = lists(w, &pool[k]);
    }
    /* Whose signature it is waits until the list is wanted: past the bound,
     * verifying each would be the cost. */
    if (direct && !one.names_cert && !one.names_other && !strong_names &&
        !lookup_refused(w, cert)) {
      continue;
    }
    reads[nreads++] = one;
  }
  if (direct && r == GCERT_OK && nreads > 1) {
    qsort(reads, nreads, sizeof *reads, weak_read_cmp);
  }
  for (i = 0; i < strong; i++) {
    strong_bytes += set[i].crl->tbs_len;
  }
  for (n = 0; n < nreads && r == GCERT_OK; n++) {
    const GCERT_CrlCandidate * w = reads[n].candidate;
    if (direct) {
      uint64_t cost;
      int signed_one = signs(hook, w, issuer, &r);
      for (k = 0; k < pool_count && !signed_one; k++) {
        signed_one = signs(hook, w, &pool[k], &r);
      }
      if (r != GCERT_OK) {
        break;
      }
      if (!signed_one && !lookup_refused(w, cert)) {
        continue;  /* no reading takes it for evidence */
      }
      cost = reading_cost(strong + 1, strong_bytes + w->crl->tbs_len, pool_count);
      if (done_reads != 0 && spent + cost > (uint64_t)max_work) {
        /* Those that name @p cert sort first, so the first left unread says
         * whether any of them does. */
        unread = 1;
        unread_revokes = strong_names || reads[n].names_cert;
        break;
      }
      spent += cost;
    }
    if (hook != NULL) {
      quiet.used_only = w->crl;
    }
    set[strong] = *w;
    r = reading(in, set, strong + 1, q, cert, issuer, &term, &more);
    done_reads++;
    unread_add(left, &more);
    if (about_subject(hook, cert) && term.status == GCERT_REVOCATION_REVOKED &&
        !gcert_revocation_by(term.revoked_at, term.invalidity_date, hook->at,
            in->p.clock_skew)) {
      continue;  /* what may only revoke, and only after the instant */
    }
    term_take(&t, &term, (reads[n].names_cert || reads[n].names_other) &&
        out->status == GCERT_REVOCATION_GOOD);
  }
  if (r == GCERT_OK && !t.revoked && unread &&
      (unread_revokes || (!t.withdrawn && out->status == GCERT_REVOCATION_GOOD))) {
    /* Not known either way: an error, as running out of memory is, so that
     * no caller takes it for an answer. */
    unusable(out, GCERT_REVOCATION_LIMIT);
    r = GCERT_ERR_LIMIT;
    goto weighed_out;
  }
  if (t.revoked) {
    /* A revocation found stands, whatever another reading ran into. */
    *out = t.best;
    out->weak = 1;
  } else if (r != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
  } else if (t.withdrawn) {
    *out = t.worst;
    left->withdrawn = 1;
  } else if (out->status != GCERT_REVOCATION_GOOD) {
    /* Why not: what everything together makes of it, and when that is an
     * answer, that only weak signatures would give it. */
    if (hook != NULL) {
      quiet.crl_used = NULL;
    }
    r = reading(in, in->crls, in->count, q, cert, issuer, &term, &more);
    unread_add(left, &more);
    if (r != GCERT_OK) {
      unusable(out, GCERT_REVOCATION_MALFORMED);
    } else if (term.status == GCERT_REVOCATION_UNUSABLE) {
      *out = term;
    } else {
      unusable(out, GCERT_REVOCATION_WEAK_SIGNATURE);
    }
  }
weighed_out:
  if (hook != NULL && hook->weighing != NULL) {
    hook->weighing(hook->ctx, -1);
  }
done:
  if (reads != NULL) {
    in->alloc->free_fn(in->alloc->ctx, reads);
  }
  if (verified.slots != NULL) {
    in->alloc->free_fn(in->alloc->ctx, verified.slots);
  }
  if (set != NULL) {
    in->alloc->free_fn(in->alloc->ctx, set);
  }
  if (pool != NULL) {
    in->alloc->free_fn(in->alloc->ctx, pool);
  }
  return r;
}

GCERT_Result gcert_crl_check_hook(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, const GCERT_RevHook * hook, GCERT_Revocation * out) {
  Ctx c;
  GCERT_CrlOptions none;
  size_t i;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  unusable(out, GCERT_REVOCATION_MALFORMED);
  if (cert == NULL || issuer == NULL || cert->serial == NULL || cert->issuer == NULL ||
      issuer->subject == NULL || (crls == NULL && count != 0)) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < count; i++) {
    if (crls[i].crl == NULL || crls[i].crl->issuer == NULL) {
      return GCERT_ERR_INVALID;
    }
  }
  if (opt == NULL) {
    memset(&none, 0, sizeof none);
    opt = &none;
  }
  if ((opt->pool == NULL && opt->pool_count != 0) ||
      (opt->pool_count != 0 && opt->pool_lens == NULL) ||
      (opt->anchor == NULL && opt->anchor_len != 0)) {
    return GCERT_ERR_INVALID;
  }
  memset(&c, 0, sizeof c);
  c.crls = crls;
  c.count = count;
  c.opt = opt;
  c.now = now;
  c.hook = hook;
  c.vouch = hook != NULL && hook->vouch != NULL && *hook->vouch < opt->pool_count ? *hook->vouch
                                                                                  : opt->pool_count;
  c.error = GCERT_OK;
  gcert_revocation_policy_resolve(opt->policy, &c.p);
  gcert_limits_default(&c.lim);
  if (opt->limits != NULL) {
    c.lim = *opt->limits;
  }
  c.alloc = opt->alloc != NULL ? opt->alloc : gcert_allocator_default();
  {
    uint32_t max_pool = c.lim.max_chain_pool;
    if (max_pool == 0) {
      GCERT_Limits def;
      gcert_limits_default(&def);
      max_pool = def.max_chain_pool;
    }
    if (opt->pool_count > max_pool) {
      return GCERT_ERR_LIMIT;  /* @p out says MALFORMED */
    }
  }
  if (!issued_by(cert, issuer)) {
    unusable(out, GCERT_REVOCATION_WRONG_ISSUER);
    return GCERT_OK;
  }
  return weighed(&c, cert, issuer, out);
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

/* Did @p signer's key sign @p ocsp, asked of @p hook when there is one. */
static GCERT_Result ocsp_sig(const GCERT_RevHook * hook, const GCERT_Ocsp * ocsp,
    const GCERT_X509 * signer) {
  return hook != NULL ? hook->ocsp_sig(hook->ctx, ocsp, signer)
                      : gcert_ocsp_signed_by(ocsp, signer);
}

/* RFC 6960 4.2.2.2, the third criterion: issued directly by the CA that
 * issued the certificate in question, for OCSP signing; and in force @p at.
 * ::GCERT_OK when it is such a certificate, ::GCERT_ERR_OOM when that could
 * not be found out. The signature is checked last, so that a certificate that
 * fails a cheaper test costs no verification. */
static GCERT_Result delegated_ok(const GCERT_X509 * r, const GCERT_X509 * issuer, int64_t at,
    const GCERT_RevocationPolicy * p, Strength want, int * broken,
    const GCERT_RevHook * hook) {
  const int64_t skew = p->clock_skew;
  Strength have;
  if (r->tbs == NULL || r->issuer == NULL ||
      !gcert_dn_same(r->issuer, r->issuer_len, issuer->subject, issuer->subject_len) ||
      !r->eku_set || (r->eku & GCERT_X509_EKU_OCSP_SIGNING) == 0 ||
      (r->key_usage_set && (r->key_usage & GCERT_X509_KU_DIGITAL_SIGNATURE) == 0) ||
      gcert_x509_usage_fits_key(r, 0) != GCERT_OK || !in_force(r, at, skew)) {
    return GCERT_ERR_MISMATCH;
  }
  have = strength(r->sig_hash, r->sig_pss.mgf_hash, p);
  if (have == SIG_BROKEN) {
    *broken = 1;
  }
  if (have != want) {
    return GCERT_ERR_MISMATCH;
  }
  return hook != NULL ? hook->cert_sig(hook->ctx, r, issuer)
                      : gcert_x509_signed_by(r, issuer);
}

static int same_tbs(const GCERT_X509 * a, const GCERT_X509 * b) {
  return a->tbs != NULL && b->tbs != NULL &&
      gcert_der_eq(a->tbs, a->tbs_len, b->tbs, b->tbs_len);
}

/* The signer, chosen by the ResponderID; see gcert_ocsp_check in
 * revocation.h for the order. A delegated one's certificate has to be in force
 * @p at. *why is the reason when none signs, and
 * GCERT_REVOCATION_NONE when one does. @p held receives a certificate from
 * `certs` when that is the signer, so @p *signer can point at it. */
static GCERT_Result choose_signer(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    int64_t at, const GCERT_OcspOptions * opt, const GCERT_RevocationPolicy * p,
    uint32_t max_certs, const GCERT_RevHook * hook, GCERT_X509 * held,
    const GCERT_X509 ** signer, GCERT_OcspSigner * kind, int * weak,
    GCERT_RevocationReason * why) {
  int broken = 0;
  Strength want;
  int qualified = 0;
  int cannot_sign = 0;
  int named;
  GCERT_Result made;
  size_t i;

  *signer = NULL;
  *kind = GCERT_OCSP_SIGNER_NONE;
  *weak = 0;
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
    made = ocsp_sig(hook, ocsp, lr->responder);
    if (made == GCERT_ERR_OOM) {
      return made;
    }
    if (made == GCERT_OK) {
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
    if (!may_be_ca(issuer)) {
      cannot_sign = 1;
    } else {
      qualified = 1;
      made = ocsp_sig(hook, ocsp, issuer);
      if (made == GCERT_ERR_OOM) {
        return made;
      }
      if (made == GCERT_OK) {
        *signer = issuer;
        *kind = GCERT_OCSP_SIGNER_ISSUER;
        return GCERT_OK;
      }
    }
  }
  /* A delegated responder certified with a signature that may do anything,
   * then one that may only revoke: the first is preferred, whatever order
   * they come in. */
  for (want = SIG_FINE; want <= SIG_WEAK; want++) {
    if (opt != NULL && opt->responder != NULL) {
      named = id_names(ocsp, opt->responder);
      if (named < 0) {
        return GCERT_ERR_INTERNAL;
      }
      made = named ? delegated_ok(opt->responder, issuer, at, p, want, &broken, hook)
                   : GCERT_ERR_MISMATCH;
      if (made == GCERT_OK) {
        qualified = 1;
        made = ocsp_sig(hook, ocsp, opt->responder);
        if (made == GCERT_OK) {
          *signer = opt->responder;
          *kind = GCERT_OCSP_SIGNER_DELEGATED;
          *weak = want == SIG_WEAK;
          return GCERT_OK;
        }
      }
      if (made == GCERT_ERR_OOM) {
        return made;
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
        const unsigned char * next = ocsp->certs + cursor;
        size_t left = ocsp->certs_len - cursor;
        if (gcert_der_next(&next, &left, &one) != GCERT_OK) {
          return GCERT_ERR_CORRUPT;
        }
        if (gcert_x509_parse(ocsp->certs + cursor, one.total_len, held) == GCERT_OK) {
          named = id_names(ocsp, held);
          if (named < 0) {
            return GCERT_ERR_INTERNAL;
          }
          made = named ? delegated_ok(held, issuer, at, p, want, &broken, hook)
                       : GCERT_ERR_MISMATCH;
          if (made == GCERT_OK) {
            qualified = 1;
            made = ocsp_sig(hook, ocsp, held);
            if (made == GCERT_OK) {
              *signer = held;
              *kind = GCERT_OCSP_SIGNER_DELEGATED;
              *weak = want == SIG_WEAK;
              return GCERT_OK;
            }
          }
          if (made == GCERT_ERR_OOM) {
            return made;
          }
        }
        cursor += one.total_len;
      }
    }
  }
  *why = qualified ? GCERT_REVOCATION_BAD_SIGNATURE
       : broken ? GCERT_REVOCATION_WEAK_SIGNATURE
       : cannot_sign ? GCERT_REVOCATION_CANNOT_SIGN : GCERT_REVOCATION_RESPONDER;
  return GCERT_OK;
}

/* Step 5 of gcert_ocsp_check: every entry for @p cert in @p ocsp, as one in
 * @p answer when *why is GCERT_REVOCATION_NONE; otherwise why there is none.
 * It looks at no signature, so that a check can know what a response would say
 * before it spends one on it. */
/* Of two revocations one response states for a certificate, is @p a the one
 * that says more? One that is no hold, then the earlier date, then the lesser
 * reason: whatever the order of the entries. */
static int says_more(const GCERT_Ocsp_Single * a, const GCERT_Ocsp_Single * b) {
  const int ha = a->reason_code == REASON_CERTIFICATE_HOLD;
  const int hb = b->reason_code == REASON_CERTIFICATE_HOLD;
  const int pa = gcert_crl_reason_permanent(a->reason_code);
  const int pb = gcert_crl_reason_permanent(b->reason_code);
  if (ha != hb) {
    return hb;
  }
  if (pa != pb) {
    return pa;
  }
  if (a->revoked_at != b->revoked_at) {
    return a->revoked_at < b->revoked_at;
  }
  return a->reason_code < b->reason_code;
}

static GCERT_Result find_answer(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, uint32_t max_singles, GCERT_Ocsp_Single * answer,
    GCERT_RevocationReason * why, int * keeps, int64_t * since, int64_t * invalidity,
    int * bad_date, const int64_t * at, int64_t skew) {
  const unsigned char * names[2];
  size_t name_lens[2];
  size_t name_count;
  unsigned char name_hash[4][2][64];
  unsigned char key_hash[4][64];
  int found = 0;
  int conflict = 0;
  GCERT_Ocsp_Single stated;   /* of the entries, a revocation in effect at *at */
  int have_stated = 0;
  int64_t latest = INT64_MIN; /* the latest thisUpdate of any entry */
  uint32_t walked = 0;
  const unsigned char * rp;
  size_t rleft;
  size_t i;
  size_t h;

  *why = GCERT_REVOCATION_MALFORMED;
  /* RFC 6960 4.1.1 hashes the issuer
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
  memset(answer, 0, sizeof *answer);
  if (keeps != NULL) {
    *keeps = 0;
    *since = 0;
  }
  rp = ocsp->responses;
  rleft = ocsp->responses_len;
  while (rleft != 0) {
    GCERT_OcspEntry e;
    int name_ok = 0;
    walked++;
    if (walked > max_singles) {
      return GCERT_ERR_LIMIT;
    }
    if (gcert_ocsp_entry_next(&rp, &rleft, &e) != GCERT_OK) {
      *why = GCERT_REVOCATION_MALFORMED;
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
      *why = GCERT_REVOCATION_MALFORMED;
      return GCERT_OK;
    }
    if (keeps != NULL && e.extensions != NULL) {
      /* Of several entries, the one that keeps the least. */
      int64_t cutoff = 0;
      int has = gcert_ocsp_archive_cutoff(e.extensions, e.extensions_len, &cutoff);
      *keeps = found ? *keeps && has : has;
      if (has && (!found || cutoff > *since)) {
        *since = cutoff;
      }
    } else if (keeps != NULL) {
      *keeps = 0;
    }
    if (invalidity != NULL && e.single.status == GCERT_OCSP_REVOKED && e.extensions != NULL) {
      /* The earliest of what the entries say: a CRL entry's extensions are
       * singleExtensions too (RFC 6960 4.4.5). */
      int64_t date = 0;
      const int has = gcert_ocsp_invalidity_date(e.extensions, e.extensions_len, &date);
      if (has < 0) {
        *bad_date = 1;
      } else if (has && (*invalidity == 0 || date < *invalidity)) {
        *invalidity = date;
      }
    }
    if (e.single.this_update > latest) {
      latest = e.single.this_update;
    }
    if (at != NULL && e.single.status == GCERT_OCSP_REVOKED) {
      int64_t date = 0;
      if (e.extensions == NULL ||
          gcert_ocsp_invalidity_date(e.extensions, e.extensions_len, &date) <= 0) {
        date = 0;
      }
      if (gcert_revocation_by(e.single.revoked_at, date, *at, skew) &&
          (!have_stated || says_more(&e.single, &stated))) {
        stated = e.single;
        have_stated = 1;
      }
    }
    if (!found) {
      *answer = e.single;
      found = 1;
      continue;
    }
    /* Two answers for one certificate. If they disagree, neither can be
     * believed: reading the first would make the order of entries decide
     * whether a revoked certificate is good. */
    if (e.single.status != answer->status ||
        e.single.revoked_at != answer->revoked_at ||
        e.single.reason_code != answer->reason_code) {
      conflict = 1;
      continue;
    }
    if (e.single.this_update > answer->this_update) {
      answer->this_update = e.single.this_update;
    }
    if (e.single.have_next_update &&
        (!answer->have_next_update || e.single.next_update < answer->next_update)) {
      answer->next_update = e.single.next_update;
      answer->have_next_update = 1;
    }
  }
  /* Agreeing entries merged from different SingleResponses can end before
   * they begin, an order gcert_ocsp_entry_next refuses within one entry. */
  if (conflict || (found && answer->have_next_update && answer->next_update < answer->this_update)) {
    /* A check of a past instant takes a revocation that stood then from a
     * response that contradicts itself: believing it can only refuse. */
    if (have_stated) {
      *answer = stated;
      answer->this_update = latest;
      if (answer->next_update < latest) {
        answer->have_next_update = 0;
      }
      *why = GCERT_REVOCATION_NONE;
      return GCERT_OK;
    }
    answer->this_update = latest;
    *why = GCERT_REVOCATION_CONFLICT;
    return GCERT_OK;
  }
  if (!found) {
    *why = GCERT_REVOCATION_UNKNOWN_CERT;
    return GCERT_OK;
  }
  *why = GCERT_REVOCATION_NONE;
  return GCERT_OK;
}

int gcert_ocsp_answer_time(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, uint32_t max_singles, int64_t * this_update) {
  GCERT_Ocsp_Single answer;
  GCERT_RevocationReason why;
  if (issuer->key_bits == NULL || issuer->subject == NULL || cert->serial == NULL ||
      !issued_by(cert, issuer) ||
      find_answer(ocsp, issuer, cert, max_singles, &answer, &why, NULL, NULL, NULL, NULL,
          NULL, 0) != GCERT_OK) {
    return 0;
  }
  if (why == GCERT_REVOCATION_UNKNOWN_CERT) {
    return -1;
  }
  /* Entries that disagree are still dated: the latest of them. */
  if (why != GCERT_REVOCATION_NONE && why != GCERT_REVOCATION_CONFLICT) {
    return 0;
  }
  *this_update = answer.this_update;
  return 1;
}

/* What @p answer amounts to by its times (step 6): GCERT_REVOCATION_NONE when
 * it is in force. */
static GCERT_RevocationReason answer_fresh(const GCERT_Ocsp_Single * answer, int64_t now,
    const GCERT_RevocationPolicy * p) {
  GCERT_RevocationReason why = fresh(answer->this_update, answer->have_next_update,
      answer->next_update, now, p);
  return why == GCERT_REVOCATION_NONE && !answer->have_next_update && p->require_next_update
      ? GCERT_REVOCATION_STALE : why;
}

/* A verification @p answer needed was refused: what that leaves unread. */
static void answer_unread(const GCERT_Ocsp_Single * answer, int64_t now,
    const GCERT_RevocationPolicy * p, GCERT_RevUnread * left) {
  GCERT_RevocationReason why;
  left->other = 1;
  if (answer->status != GCERT_OCSP_REVOKED) {
    return;
  }
  why = answer_fresh(answer, now, p);
  left->revocation = why == GCERT_REVOCATION_NONE ||
      (why == GCERT_REVOCATION_STALE && gcert_crl_reason_permanent(answer->reason_code));
}

GCERT_Result gcert_ocsp_check(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_OcspOptions * opt,
    GCERT_Revocation * out) {
  return limit_reason(gcert_ocsp_check_hook(ocsp, issuer, cert, now, opt, NULL, 0, NULL,
      NULL, out), out);
}

GCERT_Result gcert_ocsp_check_hook(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_OcspOptions * opt,
    const GCERT_CrlCandidate * responder_cands, size_t responder_cand_count,
    const GCERT_RevHook * hook, const GCERT_Allocator * alloc, GCERT_Revocation * out) {
  GCERT_RevocationPolicy p;
  GCERT_Limits lim;
  GCERT_RevocationReason why;
  GCERT_X509 held;
  const GCERT_X509 * signer = NULL;
  GCERT_OcspSigner kind = GCERT_OCSP_SIGNER_NONE;
  const unsigned char * nonce = NULL;
  size_t nonce_len = 0;
  int later_answer = 0;  /* revoked only after the instant asked about */
  int says_good = 0;
  int bad_date = 0;
  int64_t invalidity = 0;
  int responder_unchecked = 0;
  int own_answer = 0;
  int weak_cert = 0;
  int weak = 0;
  int stale = 0;
  int outlived = 0;
  int past_freshness = 0;
  int keeps = 0;
  int64_t since = 0;
  int64_t vouched_until = INT64_MAX;
  GCERT_Ocsp_Single answer;
  GCERT_RevocationReason says;
  GCERT_Result found;
  GCERT_RevUnread mine;
  GCERT_RevUnread * left = hook != NULL && hook->unread != NULL ? hook->unread : &mine;
  uint32_t before;
  GCERT_Result result;
  size_t i;

  memset(left, 0, sizeof *left);
  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  unusable(out, GCERT_REVOCATION_MALFORMED);
  if (ocsp == NULL || issuer == NULL || cert == NULL || cert->serial == NULL ||
      issuer->key_bits == NULL || issuer->subject == NULL || cert->issuer == NULL ||
      (responder_cands == NULL && responder_cand_count != 0)) {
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
  gcert_revocation_policy_resolve(opt != NULL ? opt->policy : NULL, &p);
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

  /* What it says, read before anything vouches for it: whether it is worth a
   * signature check, and what is left unread when none can be had. Nothing is
   * decided by it until step 5. */
  if (strength(ocsp->sig_hash, ocsp->sig_pss.mgf_hash, &p) == SIG_BROKEN) {
    unusable(out, GCERT_REVOCATION_WEAK_SIGNATURE);
    return GCERT_OK;
  }
  found = find_answer(ocsp, issuer, cert, lim.max_ocsp_singles, &answer, &says, &keeps,
      &since, &invalidity, &bad_date,
      hook != NULL && hook->at != 0 && hook->subject == cert ? &hook->at : NULL, p.clock_skew);
  if (found == GCERT_OK && says == GCERT_REVOCATION_NONE &&
      answer.status == GCERT_OCSP_REVOKED) {
    later_answer = about_subject(hook, cert) &&
        !gcert_revocation_by(answer.revoked_at, invalidity, hook->at, p.clock_skew);
  }
  if (hook != NULL && hook->defer_stale && found == GCERT_OK && says == GCERT_REVOCATION_NONE &&
      answer_fresh(&answer, now, &p) == GCERT_REVOCATION_STALE) {
    left->deferred = answer.status == GCERT_OCSP_REVOKED &&
        gcert_crl_reason_permanent(answer.reason_code);
    unusable(out, GCERT_REVOCATION_STALE);
    set_times(out, answer.this_update, answer.have_next_update, answer.next_update, &p);
    not_after(out, now);
    return GCERT_OK;
  }

  /* 2. Who signed it, and may they. */
  before = hook != NULL && hook->refused != NULL ? *hook->refused : 0;
  result = choose_signer(ocsp, issuer, now, opt, &p, lim.max_ocsp_certs, hook, &held,
      &signer, &kind, &weak_cert, &why);
  if (result == GCERT_OK && signer == NULL && found == GCERT_OK &&
      says == GCERT_REVOCATION_NONE && answer.status == GCERT_OCSP_REVOKED &&
      gcert_crl_reason_permanent(answer.reason_code) && hook != NULL && hook->known != NULL &&
      hook->known(hook->ctx, NULL, ocsp)) {
    /* A permanent revocation outlives the answer that states it (step 6), and
     * so the certificate of the responder that signed it, which had to be in
     * force when the answer was: RFC 6960 3.2 asks for a signer authorized now
     * as it asks for an answer that has not expired. Only one known before the
     * certificate ended: whoever has the key of an expired one can date an
     * answer back. It is read when what has expired is. */
    if (hook->defer_stale) {
      left->deferred = 1;
      unusable(out, GCERT_REVOCATION_STALE);
      set_times(out, answer.this_update, answer.have_next_update, answer.next_update, &p);
      not_after(out, now);
      return GCERT_OK;
    }
    result = choose_signer(ocsp, issuer, answer.this_update, opt, &p, lim.max_ocsp_certs, hook,
        &held, &signer, &kind, &weak_cert, &why);
    outlived = signer != NULL;
  }
  if (result != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
    return result == GCERT_ERR_LIMIT || result == GCERT_ERR_INTERNAL ||
        result == GCERT_ERR_OOM ? result : GCERT_OK;
  }
  if (signer == NULL) {
    if (hook != NULL && hook->refused != NULL && *hook->refused != before) {
      left->other = 1;
      if (found == GCERT_OK && says == GCERT_REVOCATION_NONE) {
        answer_unread(&answer, now, &p, left);
      }
    }
    unusable(out, why);
    return GCERT_OK;
  }

  weak = weak_cert || strength(ocsp->sig_hash, ocsp->sig_pss.mgf_hash, &p) != SIG_FINE;
  /* A revocation dated after the instant asked about says that the certificate
   * stood then. From a response that may say good it is read as that, and
   * passes everything a good answer does. */
  says_good = found == GCERT_OK && says == GCERT_REVOCATION_NONE &&
      (answer.status == GCERT_OCSP_GOOD || (later_answer && !weak));

  /* Whoever holds the certificate's key does not call it good: a delegated
   * responder with that key says nothing by a good answer, whatever its
   * certificate is for and whether or not it carries id-pkix-ocsp-nocheck. A
   * stale one is refused as any stale answer is. */
  own_answer = kind == GCERT_OCSP_SIGNER_DELEGATED && found == GCERT_OK &&
      says == GCERT_REVOCATION_NONE &&
      (answer.status == GCERT_OCSP_GOOD || (later_answer && !weak)) &&
      answer_fresh(&answer, now, &p) == GCERT_REVOCATION_NONE && same_key(signer, cert);

  /* 3. A delegated responder's own revocation. A local responder and the
   * issuer are not asked about: the first is the caller's statement, and
   * the second is the path's business. */
  if (kind == GCERT_OCSP_SIGNER_DELEGATED && !signer->ocsp_nocheck && !own_answer) {
    int good = 0;
    size_t ncands = responder_cands != NULL ? responder_cand_count
                  : opt != NULL ? opt->responder_crl_count : 0;
    if (ncands != 0) {
      const GCERT_Allocator * a = alloc != NULL ? alloc : gcert_allocator_default();
      GCERT_CrlCandidate * cands = NULL;
      GCERT_Revocation verdict;
      GCERT_CrlOptions copt;
      GCERT_RevUnread of_responder;
      GCERT_RevHook inner;
      /* One check over every list, so that a delta, or partitions by
       * reason, are read together as for any certificate. */
      if (responder_cands == NULL) {
        if (opt->responder_crl_count > ((size_t)-1) / sizeof *cands) {
          unusable(out, GCERT_REVOCATION_MALFORMED);
          return GCERT_ERR_LIMIT;
        }
        cands = (GCERT_CrlCandidate *)a->calloc_fn(a->ctx, opt->responder_crl_count,
            sizeof *cands);
        if (cands == NULL) {
          unusable(out, GCERT_REVOCATION_MALFORMED);
          return GCERT_ERR_OOM;
        }
        for (i = 0; i < opt->responder_crl_count; i++) {
          cands[i].crl = opt->responder_crls[i];
          cands[i].index = NULL;
        }
      }
      memset(&copt, 0, sizeof copt);
      copt.policy = &p;
      copt.alloc = a;
      copt.limits = opt != NULL ? opt->limits : NULL;
      memset(&of_responder, 0, sizeof of_responder);
      if (hook != NULL) {
        inner = *hook;
        inner.unread = &of_responder;
      }
      result = gcert_crl_check_hook(signer, issuer, cands != NULL ? cands : responder_cands,
          ncands, &copt, now, hook != NULL ? &inner : NULL, &verdict);
      if (cands != NULL) {
        a->free_fn(a->ctx, cands);
      }
      if (of_responder.deferred) {
        left->deferred = 1;  /* it could take this answer away */
      }
      if (of_responder.other) {
        left->other = 1;
      }
      left->withdrawn |= of_responder.withdrawn;
      /* A responder revoked by what may only revoke takes a good answer away,
       * and not a revocation: that would be the weak evidence undoing the
       * other. */
      if (verdict.status == GCERT_REVOCATION_REVOKED &&
          !(verdict.weak && found == GCERT_OK && says == GCERT_REVOCATION_NONE &&
              answer.status == GCERT_OCSP_REVOKED && !says_good)) {
        if (of_responder.other && !verdict.permanent && found == GCERT_OK &&
            says == GCERT_REVOCATION_NONE) {
          answer_unread(&answer, now, &p, left);  /* what was not read may have lifted it */
        }
        unusable(out, GCERT_REVOCATION_RESPONDER);
        out->responder = signer->der;
        out->responder_len = signer->der != NULL ? signer->der_len : 0;
        out->responder_issuer = issuer->der;
        out->responder_issuer_len = issuer->der != NULL ? issuer->der_len : 0;
        return result;
      }
      /* Past the bound on SHA-1 lists, the strong ones have been read and do
       * not revoke, and what the rest may say takes no revocation the response
       * states away: the response's stands, the responder unchecked. */
      if (result == GCERT_ERR_LIMIT && found == GCERT_OK && says == GCERT_REVOCATION_NONE &&
          answer.status == GCERT_OCSP_REVOKED && !says_good) {
        result = GCERT_OK;
      }
      if (result != GCERT_OK) {
        unusable(out, result == GCERT_ERR_LIMIT ? GCERT_REVOCATION_LIMIT
                                                : GCERT_REVOCATION_MALFORMED);
        return result;
      }
      /* Not good while a revocation of it is left unread. */
      if (verdict.status == GCERT_REVOCATION_GOOD && !of_responder.revocation) {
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

  /* 5. The entry for this certificate. */
  if (found != GCERT_OK) {
    unusable(out, GCERT_REVOCATION_MALFORMED);
    return found;
  }
  if (says != GCERT_REVOCATION_NONE) {
    unusable(out, says);
    return GCERT_OK;
  }

  if (own_answer) {
    unusable(out, GCERT_REVOCATION_OWN_KEY);
    return GCERT_OK;
  }

  /* From here the entry for the certificate was found and read: the times
   * and the signer are reported whatever the outcome. */
  if (answer.status == GCERT_OCSP_UNKNOWN) {
    why = GCERT_REVOCATION_UNKNOWN_CERT;
  } else {
    /* 6. Fresh at @p now. */
    why = answer_fresh(&answer, now, &p);
    if (why == GCERT_REVOCATION_STALE || (why == GCERT_REVOCATION_NONE && outlived)) {
      past_freshness = 1;
      /* A check of a past instant takes what a response states revoked
       * however old it is. */
      if (answer.status == GCERT_OCSP_REVOKED && !says_good &&
          (gcert_crl_reason_permanent(answer.reason_code) || about_subject(hook, cert))) {
        /* A revocation stated to be permanent does not expire with the answer
         * that states it. One without a reason, or for unspecified, which
         * says no more, does: a responder need not send the reason (RFC 6960
         * 4.2.1), so it may be a hold that has since been lifted. The same
         * goes once its responder's certificate has expired. */
        why = GCERT_REVOCATION_NONE;
        stale = 1;
      }
    }
    /* A weak signature and an unchecked responder hold back only a good
     * answer: believing a revocation from either can only refuse. */
    if (why == GCERT_REVOCATION_NONE && weak && answer.status == GCERT_OCSP_GOOD) {
      why = GCERT_REVOCATION_WEAK_SIGNATURE;
    }
    if (why == GCERT_REVOCATION_NONE && responder_unchecked && says_good) {
      why = GCERT_REVOCATION_RESPONDER_UNCHECKED;
    }
    if (why == GCERT_REVOCATION_NONE && says_good && hook != NULL &&
        hook->outdated != NULL && hook->outdated(hook->ctx, NULL, ocsp)) {
      why = GCERT_REVOCATION_STALE;
    }
  }
  if (why == GCERT_REVOCATION_NONE && hook != NULL && hook->at != 0) {
    /* A later revocation's date that cannot be read may be an earlier one. */
    if (bad_date && later_answer) {
      why = GCERT_REVOCATION_MALFORMED;
    } else if (says_good) {
      /* A local responder is the caller's word, and the issuer is the path's:
       * only a delegated responder's certificate is asked. */
      why = past_answer(hook, cert, answer.this_update, keeps, since, ocsp,
          kind == GCERT_OCSP_SIGNER_DELEGATED ? signer->not_after : INT64_MAX);
    }
  }
  /* The issuer's key signed the response, or certified the responder that did:
   * refused, it calls nothing good, whatever else would have been said of a
   * good answer. A locally trusted responder rests on the caller. */
  if (says_good && kind != GCERT_OCSP_SIGNER_LOCAL &&
      gcert_ca_key_refused(issuer, p.refuse_p256_ca_keys)) {
    why = GCERT_REVOCATION_KEY_REFUSED;
  }
  unusable(out, why);
  set_times(out, answer.this_update, answer.have_next_update, answer.next_update, &p);
  if (vouched_until < out->expires) {
    out->expires = vouched_until;
  }
  if (past_freshness) {
    not_after(out, now);
  }
  out->signer = kind;
  if (why == GCERT_REVOCATION_RESPONDER_UNCHECKED) {
    out->responder = signer->der;
    out->responder_len = signer->der != NULL ? signer->der_len : 0;
    out->responder_issuer = issuer->der;
    out->responder_issuer_len = issuer->der != NULL ? issuer->der_len : 0;
  }
  if (why != GCERT_REVOCATION_NONE) {
    return GCERT_OK;
  }
  if (says_good) {
    out->status = GCERT_REVOCATION_GOOD;
    if (answer.status == GCERT_OCSP_REVOKED) {
      out->revoked_at = answer.revoked_at;
      out->invalidity_date = invalidity;
      out->reason_code = answer.reason_code;
    }
  } else {
    out->status = GCERT_REVOCATION_REVOKED;
    out->weak = weak;
    out->stale = stale;
    out->permanent = gcert_crl_reason_permanent(answer.reason_code);
    out->revoked_at = answer.revoked_at;
    out->invalidity_date = invalidity;
    out->reason_code = answer.reason_code;
  }
  return GCERT_OK;
}

GCERT_Result gcert_revocation_verdict(const GCERT_Revocation * evidence, size_t count,
    const GCERT_RevocationPolicy * policy) {
  size_t i;
  int good = 0;
  int unread = 0;

  if (evidence == NULL && count != 0) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < count; i++) {
    if (evidence[i].status == GCERT_REVOCATION_REVOKED) {
      return GCERT_ERR_MISMATCH;
    }
    good |= evidence[i].status == GCERT_REVOCATION_GOOD;
    unread |= evidence[i].status == GCERT_REVOCATION_UNUSABLE &&
        evidence[i].reason == GCERT_REVOCATION_LIMIT;
  }
  /* A check stopped by a limit: what it did not read may revoke. */
  if (unread) {
    return GCERT_ERR_MISMATCH;
  }
  if (good) {
    return GCERT_OK;
  }
  return policy != NULL && policy->soft_fail ? GCERT_OK : GCERT_ERR_MISMATCH;
}
