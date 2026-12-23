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
#include "revocation_int.h"

#include <stdint.h>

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

static void resolve(const GCERT_RevocationPolicy * in, GCERT_RevocationPolicy * out) {
  gcert_revocation_policy_default(out);
  if (in == NULL) {
    return;
  }
  out->soft_fail = in->soft_fail;
  out->require_next_update = in->require_next_update;
  out->require_nonce = in->require_nonce;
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

/* --- CRLs: RFC 5280 6.3.3 -------------------------------------------------- */

static int same_tbs(const GCERT_X509 * a, const GCERT_X509 * b);


/* all-reasons: ReasonFlags bits 1 (keyCompromise) to 8 (aACompromise). Bit 0,
 * `unused`, names no reason, so a list need not cover it. */
#define ALL_REASONS 0x1feu
#define REASON_REMOVE_FROM_CRL 8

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
    case GCERT_REVOCATION_SIGNER:
      return 9;
    case GCERT_REVOCATION_SIGNER_UNCHECKED:
      return 10;
    default:
      return 0;
  }
}

/* A certificate from GCERT_CrlOptions::pool, parsed when first needed, and
 * what has been learned of it as a CRL issuer. */
typedef struct PoolCert {
  int parsed;                 /* 0 not yet, 1 parsed, -1 does not parse */
  GCERT_X509 x;
  int path;                   /* 0 not tried, 1 a path to the anchor, -1 none */
  int is_anchor;              /* it is the anchor itself */
  GCERT_X509 issuer;          /* the certificate its path ended at */
  int status_done;
  GCERT_Revocation status;    /* its own revocation, decided at depth 1 */
} PoolCert;

/* What has been learned of one candidate in this check, so that each costly
 * step is taken once per candidate rather than once per (point, list). */
typedef struct Memo {
  int fresh_done;
  GCERT_RevocationReason fresh;     /* step 5's answer for it */
  const GCERT_X509 * sig_by;        /* the last key its signature was tried with */
  int sig_ok;
  const GCERT_X509 * look_for;      /* the certificate last looked up in it */
  GCERT_Result look_r;
  GCERT_CrlLookup look;
  const GCERT_X509 * signer_issuer; /* the (issuer, certificate, self) step 4 last ran for */
  const GCERT_X509 * signer_cert;
  int signer_self;
  GCERT_RevocationReason signer_why;
  const GCERT_X509 * signer;
  long pool_at;
} Memo;

typedef struct Ctx {
  const GCERT_CrlCandidate * crls;
  size_t count;
  Memo * memo;                /* one per candidate */
  const GCERT_CrlOptions * opt;
  GCERT_RevocationPolicy p;
  GCERT_Limits lim;
  const GCERT_Allocator * alloc;
  int64_t now;
  GCERT_TrustStore * store;   /* the anchor, made when a path is first wanted */
  GCERT_X509 anchor;
  int anchor_parsed;          /* 0 not yet, 1 parsed, -1 does not parse */
  PoolCert * pool;
  const GCERT_RevHook * hook; /* every signature verification, or NULL */
  GCERT_Result error;         /* GCERT_ERR_OOM or _INVALID: ends the check */
} Ctx;

/* What one certificate's check has gathered so far. */
typedef struct Gather {
  unsigned mask;              /* reasons_mask */
  int revoked;
  int stale;                  /* the revoking entry is on a list past its freshness */
  int delta_only;             /* and on a delta with no complete list beside it */
  GCERT_CrlEntry entry;       /* the revoking entry */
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
  int c = gcert_crl_reason_permanent(b.reason_code) - gcert_crl_reason_permanent(a.reason_code);
  if (c == 0) {
    c = (a.stale != 0) - (b.stale != 0);
  }
  return c != 0 ? c : (a.delta_only != 0) - (b.delta_only != 0);
}

/* Order two revoking entries: by gcert_revocation_order, then the earlier
 * revocationDate decides, then the lesser reasonCode (none first), then the
 * earlier invalidityDate, so that which entry is reported does not depend on
 * the order of the lists. */
static int entry_cmp(const GCERT_CrlEntry * a, int stale_a, int alone_a,
    const GCERT_CrlEntry * b, int stale_b, int alone_b) {
  GCERT_RevocationFooting fa = {a->reason_code, stale_a, alone_a};
  GCERT_RevocationFooting fb = {b->reason_code, stale_b, alone_b};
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

/* A distribution point's names: a GeneralNames' contents, or one
 * directoryName (a relative name made full). */
typedef struct Names {
  const unsigned char * list;
  size_t list_len;
  const unsigned char * dn;
  size_t dn_len;
  unsigned char * owned;      /* @p dn, when allocated here */
} Names;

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

/* Has pool certificate @p k a path to the anchor? Remembered. */
static int pool_path(Ctx * c, size_t k) {
  PoolCert * pc = &c->pool[k];
  GCERT_Chain chain;
  GCERT_Result r;

  if (pc->path != 0) {
    return pc->path == 1;
  }
  pc->path = -1;
  if (c->opt->anchor == NULL) {
    return 0;
  }
  if (gcert_der_eq(c->opt->pool[k], c->opt->pool_lens[k], c->opt->anchor,
          c->opt->anchor_len)) {
    pc->path = 1;
    pc->is_anchor = 1;
    return 1;
  }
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
  /* Through the hook, so that the path's verifications count against the
   * caller's budget and are remembered with the others. */
  r = gcert_chain_build_sig(c->store, c->opt->pool[k], c->opt->pool_lens[k], c->opt->pool,
      c->opt->pool_lens, c->opt->pool_count, c->now, 0, &c->lim,
      c->hook != NULL ? c->hook->cert_sig : NULL, c->hook != NULL ? c->hook->ctx : NULL,
      &chain);
  /* A bound passed is this candidate refused, as gcert_chain_build treats a
   * refused issuer: the list it would sign fails, and the check goes on. */
  if (r == GCERT_ERR_OOM) {
    c->error = r;
    return 0;
  }
  if (r != GCERT_OK) {
    return 0;
  }
  if (chain.mid_count == 0) {
    pc->issuer = c->anchor;
  } else {
    PoolCert * up = pool_cert(c, chain.mid[chain.mid_count - 1]);
    if (up == NULL) {
      return 0;
    }
    pc->issuer = up->x;
  }
  pc->path = 1;
  return 1;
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

/* Did @p x's key sign candidate @p i? The last key tried is remembered. */
static int signed_by(Ctx * c, size_t i, const GCERT_X509 * x) {
  Memo * m = &c->memo[i];
  if (m->sig_by != x) {
    m->sig_by = x;
    m->sig_ok = c->hook != NULL ? c->hook->crl_sig(c->hook->ctx, c->crls[i].crl, x)
                                : gcert_crl_signed_by(c->crls[i].crl, x) == GCERT_OK;
  }
  return m->sig_ok;
}

/* Look @p cert up in candidate @p i. Only ever called once the list's
 * signature has verified, so that only its signer decides what a lookup
 * costs. The last certificate looked up is remembered. */
static GCERT_Result lookup(Ctx * c, size_t i, const GCERT_X509 * cert, GCERT_CrlLookup * out) {
  Memo * m = &c->memo[i];
  if (m->look_for != cert) {
    m->look_for = cert;
    m->look_r = gcert_crl_lookup(c->crls[i].crl, c->crls[i].index, cert->issuer,
        cert->issuer_len, cert->serial, cert->serial_len, &m->look);
  }
  *out = m->look;
  return m->look_r;
}

/* Step 4: who signed candidate @p i, a list about @p cert. *signer and
 * *pool_at (-1 for @p issuer) on GCERT_REVOCATION_NONE; otherwise why none
 * did. @p cert itself signs a list that decides its own status only when
 * @p self_ok: its own distribution point names a cRLIssuer, so its CA said
 * where its status is kept (PKITS 4.14.30). Through a point without one the
 * list's issuer stands for @p cert's issuer, and a key of that name that is
 * @p cert would vouch for itself (the shape of PKITS 4.4.19). */
static GCERT_RevocationReason find_signer(Ctx * c, size_t i, const GCERT_X509 * cert,
    int self_ok, const GCERT_X509 * issuer, const GCERT_X509 ** signer, long * pool_at) {
  const GCERT_Crl * l = c->crls[i].crl;
  Memo * m = &c->memo[i];
  GCERT_RevocationReason own = GCERT_REVOCATION_NONE;
  size_t k;

  if (m->signer_issuer == issuer && m->signer_cert == cert && m->signer_self == self_ok) {
    *signer = m->signer;
    *pool_at = m->pool_at;
    return m->signer_why;
  }
  *signer = NULL;
  *pool_at = -1;
  if (gcert_dn_same(l->issuer, l->issuer_len, issuer->subject, issuer->subject_len) &&
      aki_fits(l, issuer)) {
    if (!may_sign(issuer, 1)) {
      own = GCERT_REVOCATION_CANNOT_SIGN;
    } else if (signed_by(c, i, issuer)) {
      *signer = issuer;
      goto done;
    } else {
      own = GCERT_REVOCATION_BAD_SIGNATURE;
    }
  }
  for (k = 0; c->opt != NULL && k < c->opt->pool_count; k++) {
    PoolCert * pc = pool_cert(c, k);
    if (pc == NULL || pc->x.subject == NULL ||
        !gcert_dn_same(pc->x.subject, pc->x.subject_len, l->issuer, l->issuer_len) ||
        !aki_fits(l, &pc->x) || same_tbs(&pc->x, issuer) || (!self_ok && same_tbs(&pc->x, cert)) ||
        !may_sign(&pc->x, 1) || !signed_by(c, i, &pc->x)) {
      continue;
    }
    if (!pool_path(c, k)) {
      if (c->error != GCERT_OK) {
        return GCERT_REVOCATION_SIGNER;  /* not remembered: the check ends */
      }
      continue;
    }
    *signer = &pc->x;
    *pool_at = (long)k;
    goto done;
  }
  /* None found: the issuer's own failure, when it was a candidate, says
   * more than that no other certificate stood in for it. */
  m->signer_why = own != GCERT_REVOCATION_NONE ? own : GCERT_REVOCATION_SIGNER;
  m->signer_issuer = issuer;
  m->signer_cert = cert;
  m->signer_self = self_ok;
  m->signer = NULL;
  m->pool_at = -1;
  return m->signer_why;

done:
  m->signer_why = GCERT_REVOCATION_NONE;
  m->signer_issuer = issuer;
  m->signer_cert = cert;
  m->signer_self = self_ok;
  m->signer = *signer;
  m->pool_at = *pool_at;
  return GCERT_REVOCATION_NONE;
}

static GCERT_Result run(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    GCERT_Revocation * out);

/* Step 7: the CRL issuer's own revocation, decided once per check. */
static const GCERT_Revocation * signer_status(Ctx * c, size_t k) {
  PoolCert * pc = &c->pool[k];
  if (!pc->status_done) {
    pc->status_done = 1;
    if (pc->is_anchor) {
      unusable(&pc->status, GCERT_REVOCATION_NONE);
      pc->status.status = GCERT_REVOCATION_GOOD;
      pc->status.expires = INT64_MAX;
    } else {
      GCERT_Result r = run(c, &pc->x, &pc->issuer, 1, &pc->status);
      if (r != GCERT_OK && c->error == GCERT_OK) {
        c->error = r;
      }
    }
  }
  return &pc->status;
}

/* Is @p e's list usable as far as its entries go (step 6)? */
static int entries_usable(const GCERT_Crl * l, const GCERT_CrlLookup * look) {
  return !look->critical_unknown &&
      (!look->cert_issuer_seen || (l->idp_set && l->idp.indirect_crl));
}

/* Does the delta @p d update the complete list @p l (RFC 5280 6.3.3 (c)): the
 * same issuer, scope and key, built on a list no newer than @p l, and itself
 * newer? Its signature and its freshness are not looked at. */
static int delta_fits(const GCERT_Crl * d, const GCERT_Crl * l) {
  return !d->unusable_critical && gcert_crl_delta_fits(d, l) &&
      gcert_dn_same(d->issuer, d->issuer_len, l->issuer, l->issuer_len);
}

/* Step 8: the delta that applies to candidate @p i, if any, and what it
 * says about @p cert. */
static const GCERT_Crl * find_delta(Ctx * c, size_t i, const GCERT_X509 * signer,
    const GCERT_X509 * cert, GCERT_CrlLookup * dlook) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_Crl * best = NULL;
  GCERT_Result r;
  size_t j;

  if (c->p.use_deltas < 0 || !l->crl_number_set) {
    return NULL;
  }
  for (j = 0; j < c->count; j++) {
    const GCERT_Crl * d = c->crls[j].crl;
    GCERT_CrlLookup look;
    if (!delta_fits(d, l)) {
      continue;
    }
    if (best != NULL) {
      int cmp = gcert_crl_number_cmp(d->crl_number, d->crl_number_len, best->crl_number,
          best->crl_number_len);
      /* The greatest number; between two of one number, the lesser bytes,
       * so that the order of the candidates does not choose. */
      if (cmp < 0 ||
          (cmp == 0 && gcert_crl_bytes_cmp(d->tbs, d->tbs_len, best->tbs, best->tbs_len) >= 0)) {
        continue;
      }
    }
    if (list_fresh(c, j) != GCERT_REVOCATION_NONE || !signed_by(c, j, signer)) {
      continue;
    }
    r = lookup(c, j, cert, &look);
    if (r == GCERT_ERR_INVALID) {
      c->error = r;  /* an index built from another list */
      return NULL;
    }
    if (r != GCERT_OK || !entries_usable(d, &look)) {
      continue;
    }
    best = d;
    *dlook = look;
  }
  return best;
}

/* Could candidate @p j, signed by @p signer, decide for @p cert: usable as
 * a list (step 3), fresh or rescued by a delta (step 5), and its entries
 * usable (step 6)? */
static int could_decide(Ctx * c, size_t j, const GCERT_X509 * signer, const GCERT_X509 * cert) {
  const GCERT_Crl * n = c->crls[j].crl;
  GCERT_RevocationReason why;
  GCERT_CrlLookup look;
  GCERT_Result r;
  if (n->unusable_critical) {
    return 0;
  }
  why = list_fresh(c, j);
  if (why == GCERT_REVOCATION_STALE && c->p.use_deltas >= 0 &&
      (cert->freshest_crl != NULL || n->freshest_crl != NULL)) {
    memset(&look, 0, sizeof look);
    if (find_delta(c, j, signer, cert, &look) != NULL) {
      why = GCERT_REVOCATION_NONE;
    }
  }
  if (why != GCERT_REVOCATION_NONE || c->error != GCERT_OK) {
    return 0;
  }
  r = lookup(c, j, cert, &look);
  if (r == GCERT_ERR_INVALID) {
    c->error = r;
    return 0;
  }
  return r == GCERT_OK && entries_usable(n, &look);
}

/* The same issuer, issuingDistributionPoint and authorityKeyIdentifier. */
static int same_place(const GCERT_Crl * a, const GCERT_Crl * b) {
  return same_bytes(a->idp_value, a->idp_value_len, b->idp_value, b->idp_value_len) &&
      same_bytes(a->aki, a->aki_len, b->aki, b->aki_len) &&
      gcert_dn_same(a->issuer, a->issuer_len, b->issuer, b->issuer_len);
}

/* Is candidate @p i not the current list of its issuer and scope: is there a
 * complete list of the same issuer, issuingDistributionPoint and
 * authorityKeyIdentifier, later by gcert_crl_later, that @p signer's key
 * also signed and that could itself decide for @p cert? Then only that one
 * counts (RFC 5280 uses the current CRL): a hold the newer list lifted must
 * not revoke from the older. A list signed by another key, or one that
 * could not decide (stale, not yet valid, not usable), never displaces it,
 * or an entry on the older list would go unread with nothing in its place. */
static int superseded(Ctx * c, size_t i, const GCERT_X509 * signer, const GCERT_X509 * cert) {
  const GCERT_Crl * l = c->crls[i].crl;
  size_t j;
  for (j = 0; j < c->count; j++) {
    const GCERT_Crl * n = c->crls[j].crl;
    if (j == i || n->delta || !gcert_crl_later(n, l) || !same_place(n, l)) {
      continue;
    }
    if (signed_by(c, j, signer) && could_decide(c, j, signer, cert)) {
      return 1;
    }
    if (c->error != GCERT_OK) {
      return 0;
    }
  }
  return 0;
}

/* Take @p hit, an entry that revokes, into @p g with the times it stands on:
 * those of @p a, and of @p b when it is not NULL, bounded by @p floor.
 * @p alone: it is on a delta with no complete list beside it. */
static void revoke(Ctx * c, Gather * g, const GCERT_CrlEntry * hit, int stale, int alone,
    const GCERT_Crl * a, const GCERT_Crl * b, int64_t floor) {
  int cmp = g->revoked ? entry_cmp(hit, stale, alone, &g->entry, g->stale, g->delta_only) : -1;
  int k;
  if (cmp > 0) {
    return;
  }
  if (cmp < 0) {
    g->revoked = 1;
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

/* The stale deltas that update candidate @p i and name @p cert for a
 * permanent reason: a revocation that does not expire with the delta. One
 * that the fresh delta @p d (which may be NULL) is as new as is passed over,
 * as an older complete list is. Nothing else a stale delta says counts: its
 * removeFromCRL lifts nothing, and a certificate it does not name is not good
 * by it. @p take is 0 to ask only whether there is one. */
static int stale_deltas(Ctx * c, size_t i, const GCERT_X509 * signer, const GCERT_X509 * cert,
    const GCERT_Crl * d, int64_t floor, Gather * g, int take) {
  const GCERT_Crl * l = c->crls[i].crl;
  int any = 0;
  size_t j;

  if (c->p.use_deltas < 0) {
    return 0;
  }
  for (j = 0; j < c->count; j++) {
    const GCERT_Crl * s = c->crls[j].crl;
    GCERT_CrlLookup look;
    GCERT_Result r;
    if (!delta_fits(s, l) || list_fresh(c, j) != GCERT_REVOCATION_STALE ||
        (d != NULL && gcert_crl_number_cmp(s->crl_number, s->crl_number_len, d->crl_number,
                          d->crl_number_len) <= 0) ||
        !signed_by(c, j, signer)) {
      continue;
    }
    r = lookup(c, j, cert, &look);
    if (r == GCERT_ERR_INVALID) {
      c->error = r;
      return any;
    }
    if (r != GCERT_OK || !entries_usable(s, &look) || !look.found ||
        !gcert_crl_reason_permanent(look.entry.reason_code)) {
      continue;
    }
    any = 1;
    if (take) {
      if (c->hook != NULL && c->hook->crl_used != NULL) {
        c->hook->crl_used(c->hook->ctx, s);
      }
      revoke(c, g, &look.entry, 1, 0, s, NULL, floor);
    }
  }
  return any;
}

/* Step 9: the entry of a complete list, or of the fresh delta beside it
 * (@p dlook, NULL without one), that revokes the certificate; NULL when none
 * does. The delta is the later word: its removeFromCRL means not revoked,
 * whatever the complete list says. Of a @p stale list only a permanent
 * revocation is left, which a hold on the delta does not undo. */
static const GCERT_CrlEntry * revoking_entry(const GCERT_CrlLookup * look,
    const GCERT_CrlLookup * dlook, int stale) {
  if (dlook != NULL && dlook->found) {
    if (dlook->entry.reason_code == REASON_REMOVE_FROM_CRL) {
      return NULL;
    }
    if (!stale || gcert_crl_reason_permanent(dlook->entry.reason_code)) {
      return &dlook->entry;
    }
  }
  if (!look->found) {
    return NULL;
  }
  if (stale ? !gcert_crl_reason_permanent(look->entry.reason_code)
            : look->entry.reason_code == REASON_REMOVE_FROM_CRL) {
    return NULL;
  }
  return &look->entry;
}

/* Step 7: may the CRL issuer at @p pool_at (-1: the certificate's issuer) be
 * relied on for @p l, going by its own revocation, one level down and no
 * further? *floor becomes when that answer expires. 0 with the failure in
 * @p g, or with the error in @p c. */
static int signer_stands(Ctx * c, long pool_at, int depth, const GCERT_Crl * l, Gather * g,
    int64_t * floor) {
  const GCERT_Revocation * st;
  const PoolCert * pc;
  if (pool_at < 0 || depth != 0 || c->pool[pool_at].is_anchor) {
    return 1;
  }
  st = signer_status(c, (size_t)pool_at);
  pc = &c->pool[pool_at];
  if (c->error != GCERT_OK) {
    return 0;
  }
  if (st->status == GCERT_REVOCATION_REVOKED) {
    failed(g, GCERT_REVOCATION_SIGNER, l, &c->p, NULL, 0);
    return 0;
  }
  if (st->status != GCERT_REVOCATION_GOOD) {
    failed(g, GCERT_REVOCATION_SIGNER_UNCHECKED, l, &c->p, pc->x.der, pc->x.der_len);
    return 0;
  }
  *floor = st->expires;
  return 1;
}

/* Has the issuer spoken after the delta @p i, which @p signer signed, about
 * what it says of @p cert? Either a complete list of its scope that could
 * decide is at least as new, itself or with the delta that updates it (which
 * may be this one: it is then read beside that list); or a fresh delta with a
 * greater cRLNumber says removeFromCRL, or does not name the certificate
 * though its base is no later than this one's: it must list every change
 * since its base (RFC 5280 5.2.4), so its silence is an answer. With a later
 * base its silence is none, and a hold on it does not undo what is
 * permanent. */
static int delta_answered(Ctx * c, size_t i, const GCERT_X509 * signer,
    const GCERT_X509 * cert) {
  const GCERT_Crl * s = c->crls[i].crl;
  size_t j;
  for (j = 0; j < c->count; j++) {
    const GCERT_Crl * n = c->crls[j].crl;
    GCERT_CrlLookup look;
    const GCERT_Crl * d;
    int cmp;
    if (j == i || !n->crl_number_set || !same_place(n, s)) {
      continue;
    }
    cmp = gcert_crl_number_cmp(n->crl_number, n->crl_number_len, s->crl_number,
        s->crl_number_len);
    if ((n->delta && cmp <= 0) || !signed_by(c, j, signer) ||
        !could_decide(c, j, signer, cert)) {
      if (c->error != GCERT_OK) {
        return 0;
      }
      continue;
    }
    if (n->delta) {
      if (lookup(c, j, cert, &look) == GCERT_OK &&
          (look.found ? look.entry.reason_code == REASON_REMOVE_FROM_CRL
                      : gcert_crl_number_cmp(n->base_crl_number, n->base_crl_number_len,
                            s->base_crl_number, s->base_crl_number_len) <= 0)) {
        return 1;
      }
      continue;
    }
    if (cmp >= 0) {
      return 1;
    }
    d = find_delta(c, j, signer, cert, &look);
    if (c->error != GCERT_OK) {
      return 0;
    }
    if (d != NULL && gcert_crl_number_cmp(d->crl_number, d->crl_number_len, s->crl_number,
                         s->crl_number_len) >= 0) {
      return 1;
    }
  }
  return 0;
}

/* A delta read on its own, candidate @p i, once steps 1 to 4 have passed. RFC
 * 5280 6.3.3 looks for the certificate on the delta first (i), and on the
 * complete list only when it is not there (j): the complete list is needed to
 * say not revoked, and an entry on the delta is the issuer's own later word
 * whatever that list holds. So an entry for a permanent reason revokes, fresh
 * or stale. Nothing else on a lone delta counts: it covers no reason, and a
 * hold, which a list not seen may have lifted, is no evidence. */
static void consider_delta(Ctx * c, size_t i, const GCERT_X509 * cert,
    const GCERT_X509 * signer, long pool_at, int depth, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  GCERT_RevocationReason why = list_fresh(c, i);
  GCERT_CrlLookup look;
  int64_t floor = INT64_MAX;
  GCERT_Result r = GCERT_ERR_MISMATCH;

  if (why == GCERT_REVOCATION_NONE || why == GCERT_REVOCATION_STALE) {
    r = lookup(c, i, cert, &look);
    if (r == GCERT_ERR_INVALID) {
      c->error = r;
      return;
    }
  }
  if (r != GCERT_OK || !entries_usable(l, &look) || !look.found ||
      !gcert_crl_reason_permanent(look.entry.reason_code)) {
    failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    return;
  }
  if (delta_answered(c, i, signer, cert) || c->error != GCERT_OK ||
      !signer_stands(c, pool_at, depth, l, g, &floor)) {
    return;
  }
  if (c->hook != NULL && c->hook->crl_used != NULL) {
    c->hook->crl_used(c->hook->ctx, l);
  }
  revoke(c, g, &look.entry, why == GCERT_REVOCATION_STALE, 1, l, NULL, floor);
}

static int is_ca(const GCERT_X509 * x) {
  return x->basic_constraints && x->ca;
}

/* Take candidate @p i through steps 1 to 9 for one distribution point. The
 * numbering is revocation.h's, and documentation/design.md's. */
static void consider(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    const GCERT_DistPoint * dp, const Names * dp_names, size_t i, Gather * g) {
  const GCERT_Crl * l = c->crls[i].crl;
  const GCERT_X509 * signer = NULL;
  long pool_at = -1;
  GCERT_RevocationReason why;
  GCERT_CrlLookup look;
  GCERT_CrlLookup dlook;
  const GCERT_Crl * d = NULL;
  const GCERT_CrlEntry * hit = NULL;
  int rescued = 0;
  int stale = 0;
  int have_delta = 0;
  int by_stale_delta;
  unsigned interim;
  int64_t tu, nu, exp;
  int64_t floor = INT64_MAX;
  GCERT_Result r;

  /* 1. Issuer. */
  if (dp->crl_issuer != NULL) {
    if (!gcert_crl_names_hold_dn(dp->crl_issuer, dp->crl_issuer_len, l->issuer,
            l->issuer_len)) {
      failed(g, GCERT_REVOCATION_WRONG_ISSUER, NULL, &c->p, NULL, 0);
      return;
    }
    if (!(l->idp_set && l->idp.indirect_crl)) {
      failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
      return;
    }
  } else if (!gcert_dn_same(l->issuer, l->issuer_len, cert->issuer, cert->issuer_len)) {
    failed(g, GCERT_REVOCATION_WRONG_ISSUER, NULL, &c->p, NULL, 0);
    return;
  }
  /* A delta says that a certificate is not revoked only beside its complete
   * list (step 8). What it says on its own is consider_delta's; short of
   * that it is a list from the right issuer that does not answer, whatever
   * the step it fails. */
  if (l->delta && c->p.use_deltas < 0) {
    failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    return;
  }
  /* 2. Scope. */
  if (l->idp_set) {
    if (l->idp.name_kind != GCERT_DP_NAME_NONE) {
      Names mine;
      int ok;
      r = names_of(c, l->idp.name_kind, l->idp.name, l->idp.name_len, l->issuer,
          l->issuer_len, &mine);
      if (r != GCERT_OK) {
        names_free(c, &mine);
        if (r == GCERT_ERR_OOM) {
          c->error = r;
        }
        failed(g, l->delta ? GCERT_REVOCATION_SCOPE : GCERT_REVOCATION_MALFORMED, NULL, &c->p,
            NULL, 0);
        return;
      }
      if (dp->name_kind != GCERT_DP_NAME_NONE) {
        ok = names_match(&mine, dp_names);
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
        return;
      }
    }
    if ((l->idp.only_user_certs && is_ca(cert)) || (l->idp.only_ca_certs && !is_ca(cert)) ||
        l->idp.only_attribute_certs) {
      failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
      return;
    }
  }
  interim = (dp->reasons_set ? dp->reasons : ALL_REASONS) &
      (l->idp_set && l->idp.only_some_reasons_set ? l->idp.only_some_reasons : ALL_REASONS) &
      ALL_REASONS;
  if (interim == 0) {
    failed(g, GCERT_REVOCATION_SCOPE, NULL, &c->p, NULL, 0);
    return;
  }
  /* 3. Usable as a list. */
  if (l->unusable_critical) {
    failed(g, l->delta ? GCERT_REVOCATION_SCOPE : GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL,
        0);
    return;
  }
  /* 4. The CRL issuer. */
  why = find_signer(c, i, cert, dp->crl_issuer != NULL, issuer, &signer, &pool_at);
  if (c->error != GCERT_OK) {
    return;
  }
  if (why != GCERT_REVOCATION_NONE) {
    failed(g, l->delta ? GCERT_REVOCATION_SCOPE : why, NULL, &c->p, NULL, 0);
    return;
  }
  if (l->delta) {
    consider_delta(c, i, cert, signer, pool_at, depth, g);
    return;
  }
  /* Only the current list of this issuer, scope and key counts; an older
   * one is passed over, neither deciding nor failing. */
  if (superseded(c, i, signer, cert) || c->error != GCERT_OK) {
    return;
  }
  /* 5. Fresh. A stale complete list stands when a fresh delta updates it
   * and the certificate or the list points at deltas (6.3.3 (a)(1)(i)). One
   * that does not stand goes on only for a permanent revocation, which does
   * not expire with the list that states it: it covers no reason, and what
   * else it says is not evidence. */
  why = list_fresh(c, i);
  if (why == GCERT_REVOCATION_STALE && c->p.use_deltas >= 0 &&
      (cert->freshest_crl != NULL || l->freshest_crl != NULL)) {
    memset(&dlook, 0, sizeof dlook);
    d = find_delta(c, i, signer, cert, &dlook);
    if (c->error != GCERT_OK) {
      return;
    }
    if (d != NULL) {
      rescued = 1;
      have_delta = 1;
      why = GCERT_REVOCATION_NONE;
    }
  }
  stale = why == GCERT_REVOCATION_STALE;
  if (why != GCERT_REVOCATION_NONE && !stale) {
    failed(g, why, l, &c->p, NULL, 0);
    return;
  }
  /* 6. Usable as far as its entries go, read only now that the signature
   * has verified. */
  r = lookup(c, i, cert, &look);
  if (r == GCERT_ERR_INVALID) {
    c->error = r;
    return;
  }
  if (r != GCERT_OK || !entries_usable(l, &look)) {
    failed(g, stale ? GCERT_REVOCATION_STALE : GCERT_REVOCATION_MALFORMED, stale ? l : NULL,
        &c->p, NULL, 0);
    return;
  }
  if (stale) {
    /* What a fresh delta says of it is current whether or not the list is:
     * it may have lifted the entry, or hold the revocation itself. */
    memset(&dlook, 0, sizeof dlook);
    d = find_delta(c, i, signer, cert, &dlook);
    have_delta = 1;
    if (c->error != GCERT_OK) {
      return;
    }
    if (revoking_entry(&look, d != NULL ? &dlook : NULL, 1) == NULL &&
        !stale_deltas(c, i, signer, cert, d, floor, g, 0)) {
      if (c->error == GCERT_OK) {
        failed(g, GCERT_REVOCATION_STALE, l, &c->p, NULL, 0);
      }
      return;
    }
  }
  /* 7. The CRL issuer's own revocation, one level down and no further. */
  if (!signer_stands(c, pool_at, depth, l, g, &floor)) {
    return;
  }
  /* 8. A delta, unless it was looked for already. */
  if (!have_delta) {
    memset(&dlook, 0, sizeof dlook);
    d = find_delta(c, i, signer, cert, &dlook);
    if (c->error != GCERT_OK) {
      return;
    }
  }
  /* 9. The status. */
  hit = revoking_entry(&look, d != NULL ? &dlook : NULL, stale);
  by_stale_delta = stale_deltas(c, i, signer, cert, d, floor, g, 1);
  /* Every step before the status passed: the list, and its delta, decide. A
   * stale list does only when it, or a delta to it, revoked. */
  if (c->hook != NULL && c->hook->crl_used != NULL) {
    if ((!stale && !rescued) || hit != NULL || by_stale_delta) {
      c->hook->crl_used(c->hook->ctx, l);
    }
    if (d != NULL) {
      c->hook->crl_used(c->hook->ctx, d);
    }
  }
  if (hit != NULL) {
    /* The list that revoked binds; a complete list also with its delta,
     * which alone binds when the complete list was stale. A revocation that
     * rests on a stale list alone has that list's times. */
    if (hit == &look.entry && stale) {
      revoke(c, g, hit, 1, 0, l, NULL, floor);
    } else {
      revoke(c, g, hit, 0, 0, hit == &look.entry && !rescued ? l : NULL, d, floor);
    }
  }
  if (hit != NULL || stale || c->error != GCERT_OK) {
    return;
  }
  /* Not revoked on this list: its reasons are covered. */
  g->mask |= interim;
  if (!g->revoked) {
    /* A rescued list's own times bind nothing: the delta's do. */
    if (!rescued) {
      list_times(l, &c->p, &tu, &nu, &exp);
      decided_by(g, tu, nu, exp);
    }
    if (d != NULL) {
      int64_t dtu, dnu, dexp;
      list_times(d, &c->p, &dtu, &dnu, &dexp);
      decided_by(g, dtu, dnu, dexp);
    }
    if (floor < g->floor) {
      g->floor = floor;
    }
  }
}

static GCERT_Result run(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, int depth,
    GCERT_Revocation * out) {
  Gather g;
  GCERT_DistPoint dp;
  size_t cursor = 0;
  int implicit = cert->crl_dp == NULL;
  size_t i;

  memset(&g, 0, sizeof g);
  g.fail = GCERT_REVOCATION_NONE;
  g.floor = INT64_MAX;
  for (;;) {
    Names dp_names;
    GCERT_Result r;
    if (implicit) {
      memset(&dp, 0, sizeof dp);
      dp.name_kind = GCERT_DP_NAME_NONE;
    } else {
      r = gcert_x509_crl_dp_next(cert, GCERT_X509_CDP, &cursor, &dp);
      if (r == GCERT_ERR_FORMAT) {
        break;
      }
      if (r != GCERT_OK) {
        failed(&g, GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL, 0);
        break;
      }
    }
    {
      const unsigned char * base = cert->issuer;
      size_t base_len = cert->issuer_len;
      if (dp.crl_issuer != NULL) {
        base = first_dn(dp.crl_issuer, dp.crl_issuer_len, &base_len);
      }
      r = names_of(c, dp.name_kind, dp.name, dp.name_len, base, base_len, &dp_names);
    }
    if (r != GCERT_OK) {
      names_free(c, &dp_names);
      if (r == GCERT_ERR_OOM) {
        c->error = r;
        break;
      }
      failed(&g, GCERT_REVOCATION_MALFORMED, NULL, &c->p, NULL, 0);
    } else {
      /* The deltas last: a check that may verify only so many signatures
       * spends them on the lists that can say good first. */
      for (i = 0; i < 2 * c->count && c->error == GCERT_OK; i++) {
        if ((i >= c->count) == (c->crls[i % c->count].crl->delta != 0)) {
          consider(c, cert, issuer, depth, &dp, &dp_names, i % c->count, &g);
        }
      }
      names_free(c, &dp_names);
    }
    if (c->error != GCERT_OK || implicit) {
      break;
    }
  }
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
    out->revoked_at = g.entry.revoked_at;
    out->invalidity_date = g.entry.invalidity_date;
    out->reason_code = g.entry.reason_code;
    out->this_update = g.this_update;
    out->next_update = g.next_update;
    out->expires = g.expires;
    return c->error;
  }
  if (g.mask == ALL_REASONS) {
    unusable(out, GCERT_REVOCATION_NONE);
    out->status = GCERT_REVOCATION_GOOD;
    out->this_update = g.this_update;
    out->next_update = g.next_update;
    out->expires = g.expires < g.floor ? g.expires : g.floor;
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
  return GCERT_OK;
}

GCERT_Result gcert_crl_check(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, GCERT_Revocation * out) {
  return gcert_crl_check_hook(cert, issuer, crls, count, opt, now, NULL, out);
}

GCERT_Result gcert_crl_check_hook(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, const GCERT_RevHook * hook, GCERT_Revocation * out) {
  Ctx c;
  GCERT_CrlOptions none;
  GCERT_Result r;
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
  c.error = GCERT_OK;
  resolve(opt->policy, &c.p);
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
  if (count != 0) {
    c.memo = (Memo *)c.alloc->calloc_fn(c.alloc->ctx, count, sizeof *c.memo);
    if (c.memo == NULL) {
      return GCERT_ERR_OOM;
    }
  }
  if (opt->pool_count != 0) {
    c.pool = (PoolCert *)c.alloc->calloc_fn(c.alloc->ctx, opt->pool_count, sizeof *c.pool);
    if (c.pool == NULL) {
      if (c.memo != NULL) {
        c.alloc->free_fn(c.alloc->ctx, c.memo);
      }
      return GCERT_ERR_OOM;
    }
  }
  r = run(&c, cert, issuer, 0, out);
  if (c.pool != NULL) {
    c.alloc->free_fn(c.alloc->ctx, c.pool);
  }
  if (c.memo != NULL) {
    c.alloc->free_fn(c.alloc->ctx, c.memo);
  }
  gcert_trust_free(c.store);
  return r;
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
static int ocsp_sig(const GCERT_RevHook * hook, const GCERT_Ocsp * ocsp,
    const GCERT_X509 * signer) {
  return hook != NULL ? hook->ocsp_sig(hook->ctx, ocsp, signer)
                      : gcert_ocsp_signed_by(ocsp, signer) == GCERT_OK;
}

/* RFC 6960 4.2.2.2, the third criterion: issued directly by the CA that
 * issued the certificate in question, for OCSP signing. The signature is
 * checked last, so that a certificate that fails a cheaper test costs no
 * verification. */
static int delegated_ok(const GCERT_X509 * r, const GCERT_X509 * issuer, int64_t now,
    int64_t skew, const GCERT_RevHook * hook) {
  if (r->tbs == NULL || r->issuer == NULL ||
      !gcert_dn_same(r->issuer, r->issuer_len, issuer->subject, issuer->subject_len) ||
      !r->eku_set || (r->eku & GCERT_X509_EKU_OCSP_SIGNING) == 0 ||
      (r->key_usage_set && (r->key_usage & GCERT_X509_KU_DIGITAL_SIGNATURE) == 0) ||
      !in_force(r, now, skew)) {
    return 0;
  }
  return hook != NULL ? hook->cert_sig(hook->ctx, r, issuer)
                      : gcert_x509_signed_by(r, issuer) == GCERT_OK;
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
    uint32_t max_certs, const GCERT_RevHook * hook, GCERT_X509 * held,
    const GCERT_X509 ** signer, GCERT_OcspSigner * kind, GCERT_RevocationReason * why) {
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
    if (ocsp_sig(hook, ocsp, lr->responder)) {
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
      if (ocsp_sig(hook, ocsp, issuer)) {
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
    if (named && delegated_ok(opt->responder, issuer, now, p->clock_skew, hook)) {
      qualified = 1;
      if (ocsp_sig(hook, ocsp, opt->responder)) {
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
        if (named && delegated_ok(held, issuer, now, p->clock_skew, hook)) {
          qualified = 1;
          if (ocsp_sig(hook, ocsp, held)) {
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
  return gcert_ocsp_check_hook(ocsp, issuer, cert, now, opt, NULL, 0, NULL, NULL, out);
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
  int responder_unchecked = 0;
  int stale = 0;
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
  result = choose_signer(ocsp, issuer, now, opt, &p, lim.max_ocsp_certs, hook, &held,
      &signer, &kind, &why);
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
    size_t ncands = responder_cands != NULL ? responder_cand_count
                  : opt != NULL ? opt->responder_crl_count : 0;
    if (ncands != 0) {
      const GCERT_Allocator * a = alloc != NULL ? alloc : gcert_allocator_default();
      GCERT_CrlCandidate * cands = NULL;
      GCERT_Revocation verdict;
      GCERT_CrlOptions copt;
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
      result = gcert_crl_check_hook(signer, issuer, cands != NULL ? cands : responder_cands,
          ncands, &copt, now, hook, &verdict);
      if (cands != NULL) {
        a->free_fn(a->ctx, cands);
      }
      if (verdict.status == GCERT_REVOCATION_REVOKED) {
        unusable(out, GCERT_REVOCATION_RESPONDER);
        out->responder = signer->der;
        out->responder_len = signer->der != NULL ? signer->der_len : 0;
        return result;
      }
      if (result != GCERT_OK) {
        unusable(out, GCERT_REVOCATION_MALFORMED);
        return result;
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
    if (why == GCERT_REVOCATION_STALE && answer.status == GCERT_OCSP_REVOKED &&
        answer.reason_code != GCERT_REVOCATION_NO_REASON &&
        gcert_crl_reason_permanent(answer.reason_code)) {
      /* A revocation stated to be permanent does not expire with the answer
       * that states it. One without a reason does: a responder need not send
       * the reason, so it may be a hold that has since been lifted. */
      why = GCERT_REVOCATION_NONE;
      stale = 1;
    }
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
    out->stale = stale;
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
