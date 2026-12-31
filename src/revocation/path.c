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
 * gcert_revocation_check_path: every local source for every certificate of
 * a validated path, one outcome each, one verdict, and what to fetch. The
 * rules are in revocation.h.
 *
 * Every piece of evidence is held in a Rec while the check runs, and every
 * view handed to gcert_crl_check_hook or gcert_ocsp_check_hook is a Rec's own
 * GCERT_Crl or GCERT_Ocsp, so that the signature hook can find the Rec from
 * the view and remember its verification there (in the store entry, for
 * evidence from the store) and count it against the budget.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/security/sha256.h>

#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../x509/crl_int.h"
#include "../x509/ocsp_int.h"
#include "refuse_int.h"
#include "revocation_int.h"
#include "store_int.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define LOCAL_MEMO 8u

/* Whose word evidence is before its signature has verified, which is whose
 * verifications it spends (spend). What the caller loaded, and what has
 * verified, is TRUSTED. */
typedef enum Origin {
  ORIGIN_TRUSTED = 0,
  ORIGIN_STAPLE,                  /* the peer's */
  ORIGIN_FETCHED,                 /* whoever answered the fetch */
  ORIGIN_STORED,                  /* fetched, and put into the store unverified */
  ORIGIN_COUNT
} Origin;

typedef struct LocalMemo {
  unsigned char key[32];
  int ok;
} LocalMemo;

/* One piece of evidence. */
typedef struct Rec {
  unsigned kind;                  /* GCERT_EVIDENCE_* */
  Origin origin;
  int parsed;                     /* 1 when the view below is good */
  GCERT_Crl crl;
  GCERT_Ocsp ocsp;
  const GCERT_CrlIndex * index;   /* the store's, or own_index */
  GCERT_CrlIndex * own_index;
  GCERT_RevEntry * entry;         /* from the store, or NULL */
  const unsigned char * der;
  size_t len;
  size_t position;                /* a staple's or a fetched answer's */
  const unsigned char * nonce;
  size_t nonce_len;
  LocalMemo memo[LOCAL_MEMO];     /* when entry is NULL */
  size_t memo_count;
  int usable;                     /* its own check made it usable: a fetched answer
                                     may go into the store */
  int accepted;                   /* and its signer's own status was asked (accepted) */
  int acknowledged;               /* the same of one that may only revoke (acknowledged) */
  int outdated;                   /* what the store said of @p entry, for a Rec */
  int known;                      /* detached from it (refuse_keys) */
  int64_t proven_at;              /* a past check's evidence: existed by then */
  unsigned char * wrapped;        /* the response around a bare BasicOCSPResponse */
} Rec;

/* One answer for one certificate. */
typedef struct Item {
  GCERT_Revocation r;
  GCERT_EvidenceSource source;
  int staple;
  int limited;                    /* its evaluation needed a verification past the budget */
  GCERT_RevUnread unread;         /* what that left unread, and what was put off */
  int64_t issued;                 /* a past check: GCERT_RevHook::issued */
} Item;

typedef struct ResultImpl {
  GCERT_RevocationResult pub;     /* first, so the public pointer is this one */
  const GCERT_Allocator * alloc;
  void ** owned;
  size_t owned_count;
  size_t owned_cap;
  GCERT_RevocationOutcome * outcomes;
  GCERT_RevocationOutcome * unrefused;  /* or NULL: @p outcomes are those */
  GCERT_RevocationTarget * targets;
  size_t target_cap;
  GCERT_RevocationUnused * unused;
} ResultImpl;

/* A certificate's signature by a key, verified once per check: a delegated
 * responder's, or a CRL issuer's path, which several pieces of evidence may
 * each come back to. */
typedef struct CertMemo {
  unsigned char cert[32];         /* SHA-256 of the certificate */
  unsigned char key[32];          /* SHA-256 of the signer's SubjectPublicKeyInfo */
  int ok;
} CertMemo;

typedef struct Ctx {
  const GCERT_RevocationCheck * in;
  const GCERT_Allocator * alloc;
  GCERT_RevocationPolicy policy;
  GCERT_Limits lim;
  int64_t now;
  uint32_t budget;
  /* Verifications made, and by whose word, in two allowances of the same
   * size: [1] those of evidence signed with what is weak. */
  uint32_t spent[2];
  uint32_t spent_by[2][ORIGIN_COUNT];
  int weighing;                   /* inside a reading that takes weak evidence in */
  uint32_t refused_weak;          /* of @p refused, those of the second allowance */
  Origin reading;                 /* the response being read, for its certificates' signatures */
  uint32_t refused;               /* verifications refused, the budget spent */
  int no_spend;                   /* answer from what is remembered only */
  GCERT_RevHook hook;
  CertMemo * cmemo;
  size_t cmemo_count;
  size_t cmemo_cap;
  Rec * staples;                  /* one per GCERT_RevocationCheck::staples */
  Rec * fetched;                  /* one per GCERT_RevocationCheck::fetched */
  Rec ** fetched_sorted;          /* the fetched, in canonical order */
  Rec ** srecs;                   /* store entries made into Recs, kept to the end */
  size_t srec_count;
  size_t srec_cap;
  Rec ** srec_table;              /* the same, by entry: 2 * srec_cap slots, open addressing */
  GCERT_RevEntry ** held;         /* one reference to each, held to the end, so that */
  size_t held_count;              /* no Rec outlives its entry */
  GCERT_X509 * pool_x;            /* the caller's pool, parsed */
  int * pool_ok;
  const void ** pool;             /* the caller's pool and the path's non-anchor certificates */
  size_t * pool_lens;
  size_t pool_count;
  size_t vouch;                   /* GCERT_RevHook::vouch, for the certificate being checked */
  unsigned char * standings;      /* one per pool certificate: what every list together
                                     found of it as a CRL issuer (hook_standing) */
  ResultImpl * res;
  GCERT_RevocationCheck apart;    /* refuse_keys: @p in without its store; a past
                                     check: with its evidence as fetched answers */
  int64_t clock;                  /* the caller's: @p now moves in a past check */
  int64_t skew;                   /* the policy's clock skew */
  GCERT_RevocationAnswer * evidence;  /* a past check's, as @p apart takes them */
  size_t subject;                 /* the path position being checked */
} Ctx;

/* --- Memory ---------------------------------------------------------------- */

static void * zalloc(Ctx * c, size_t n, size_t size) {
  return c->alloc->calloc_fn(c->alloc->ctx, n == 0 ? 1 : n, size == 0 ? 1 : size);
}

static void zfree(Ctx * c, void * p) {
  if (p != NULL) {
    c->alloc->free_fn(c->alloc->ctx, p);
  }
}

/* Memory the result owns. */
static void * own(ResultImpl * r, size_t size) {
  void * p;
  if (r->owned_count == r->owned_cap) {
    size_t cap = r->owned_cap == 0 ? 16 : r->owned_cap * 2;
    void ** t = (void **)gcert_wiped_calloc(r->alloc, cap, sizeof *t);
    if (t == NULL) {
      return NULL;
    }
    if (r->owned_count != 0) {
      memcpy(t, r->owned, r->owned_count * sizeof *t);
      gcert_wiped_free(r->alloc, r->owned);
    }
    r->owned = t;
    r->owned_cap = cap;
  }
  p = gcert_wiped_calloc(r->alloc, 1, size);
  if (p != NULL) {
    r->owned[r->owned_count++] = p;
  }
  return p;
}

static const unsigned char * own_copy(ResultImpl * r, const unsigned char * src, size_t n) {
  unsigned char * p;
  if (src == NULL) {
    return NULL;
  }
  p = (unsigned char *)own(r, n);
  if (p != NULL) {
    memcpy(p, src, n);
  }
  return p;
}

void gcert_revocation_result_free(GCERT_RevocationResult * result) {
  void * v = result;  /* pub is ResultImpl's first member */
  ResultImpl * r = v;
  size_t i;
  if (r == NULL) {
    return;
  }
  /* Every block is wiped: the result holds copies of certificates. */
  for (i = 0; i < r->owned_count; i++) {
    gcert_wiped_free(r->alloc, r->owned[i]);
  }
  gcert_wiped_free(r->alloc, r->owned);
  gcert_wiped_free(r->alloc, r->outcomes);
  gcert_wiped_free(r->alloc, r->unrefused);
  gcert_wiped_free(r->alloc, r->targets);
  gcert_wiped_free(r->alloc, r->unused);
  gcert_wiped_free(r->alloc, r);
}

/* --- Signatures: remembered and counted ------------------------------------ */

/* The Rec whose member at @p offset is at @p p: every view the checks are
 * handed is a Rec's own. */
static Rec * rec_of(const void * p, size_t offset) {
  void * v = (unsigned char *)(uintptr_t)p - offset;
  return v;
}

/* May one more verification be spent on evidence from @p origin? Evidence
 * signed with what is weak, or a certificate so signed (@p weak), and whatever
 * is verified while such evidence is being weighed, spends an allowance of its
 * own: none of it uses up what the rest needs. In each, no unverified
 * source gets more than half of the budget, nor all of them together more than
 * three quarters, so that no amount of it uses up what evidence that has
 * verified still needs (a responder's certificate, a CRL issuer's path). Both
 * are rounded up. A refusal is counted, which tells the checks and the item
 * that what it was for was not read. */
static int spend(Ctx * c, Origin origin, int weak) {
  const int a = weak || c->weighing > 0;
  uint32_t unverified = c->spent[a] - c->spent_by[a][ORIGIN_TRUSTED];
  if (c->no_spend || c->spent[a] >= c->budget ||
      (origin != ORIGIN_TRUSTED && (c->spent_by[a][origin] >= c->budget - c->budget / 2 ||
          unverified >= c->budget - c->budget / 4))) {
    c->refused++;
    c->refused_weak += (uint32_t)a;
    return 0;
  }
  c->spent[a]++;
  c->spent_by[a][origin]++;
  return 1;
}

static void hook_weighing(void * ctx, int by) {
  ((Ctx *)ctx)->weighing += by;
}

static int memo_key(const GCERT_X509 * signer, unsigned char key[32]) {
  if (signer->spki == NULL) {
    return 0;
  }
  return gsec_sha256(signer->spki, signer->spki_len, key) == GSEC_OK;
}

/* @p verify is the verification itself, run only when nothing is remembered
 * and the budget allows. */
static GCERT_Result rec_sig(Ctx * c, Rec * rec, const GCERT_X509 * signer,
    GCERT_Result (*verify)(Rec *, const GCERT_X509 *)) {
  unsigned char key[32];
  int have_key = memo_key(signer, key);
  int ok = 0;
  GCERT_Result made;
  size_t i;
  if (have_key) {
    if (rec->entry != NULL) {
      if (gcert_revstore_memo_get(c->in->store, rec->entry, key, c->now, &ok)) {
        return ok ? GCERT_OK : GCERT_ERR_MISMATCH;
      }
    } else {
      for (i = 0; i < rec->memo_count; i++) {
        if (gcert_der_eq(rec->memo[i].key, 32, key, 32)) {
          return rec->memo[i].ok ? GCERT_OK : GCERT_ERR_MISMATCH;
        }
      }
    }
  }
  if (!spend(c, rec->origin, 0)) {
    return GCERT_ERR_MISMATCH;
  }
  made = verify(rec, signer);
  if (made == GCERT_ERR_OOM) {
    return made;  /* nothing was learned, so nothing is remembered */
  }
  ok = made == GCERT_OK;
  if (have_key) {
    if (rec->entry != NULL) {
      gcert_revstore_memo_put(c->in->store, rec->entry, key, ok, c->now);
      if (ok) {
        rec->origin = ORIGIN_TRUSTED;
      }
    } else if (rec->memo_count < LOCAL_MEMO) {
      memcpy(rec->memo[rec->memo_count].key, key, 32);
      rec->memo[rec->memo_count].ok = ok;
      rec->memo_count++;
    }
  }
  return ok ? GCERT_OK : GCERT_ERR_MISMATCH;
}

static GCERT_Result verify_crl(Rec * rec, const GCERT_X509 * signer) {
  return gcert_crl_signed_by(&rec->crl, signer);
}

static GCERT_Result verify_ocsp(Rec * rec, const GCERT_X509 * signer) {
  return gcert_ocsp_signed_by(&rec->ocsp, signer);
}

static GCERT_Result hook_crl(void * ctx, const GCERT_Crl * crl, const GCERT_X509 * signer) {
  return rec_sig((Ctx *)ctx, rec_of(crl, offsetof(Rec, crl)), signer, verify_crl);
}

static GCERT_Result hook_ocsp(void * ctx, const GCERT_Ocsp * ocsp, const GCERT_X509 * signer) {
  return rec_sig((Ctx *)ctx, rec_of(ocsp, offsetof(Rec, ocsp)), signer, verify_ocsp);
}

static GCERT_Result hook_cert(void * ctx, const GCERT_X509 * cert, const GCERT_X509 * signer) {
  Ctx * c = (Ctx *)ctx;
  GCERT_Result made;
  CertMemo m;
  int have = cert->der != NULL && memo_key(signer, m.key) &&
      gsec_sha256(cert->der, cert->der_len, m.cert) == GSEC_OK;
  size_t i;
  if (have) {
    for (i = 0; i < c->cmemo_count; i++) {
      if (gcert_der_eq(c->cmemo[i].cert, 32, m.cert, 32) &&
          gcert_der_eq(c->cmemo[i].key, 32, m.key, 32)) {
        return c->cmemo[i].ok ? GCERT_OK : GCERT_ERR_MISMATCH;
      }
    }
  }
  if (!spend(c, c->reading,
          gcert_revocation_weak(cert->sig_hash, cert->sig_pss.mgf_hash, &c->policy))) {
    return GCERT_ERR_MISMATCH;
  }
  made = gcert_x509_signed_by(cert, signer);
  if (made == GCERT_ERR_OOM) {
    return made;
  }
  m.ok = made == GCERT_OK;
  if (have) {
    /* Every new entry cost one verification, so the budget bounds the
     * table. Out of memory, the answer is only not remembered. */
    if (c->cmemo_count == c->cmemo_cap) {
      size_t cap = c->cmemo_cap == 0 ? 8 : c->cmemo_cap * 2;
      CertMemo * t = (CertMemo *)zalloc(c, cap, sizeof *t);
      if (t != NULL) {
        if (c->cmemo_count != 0) {
          memcpy(t, c->cmemo, c->cmemo_count * sizeof *t);
        }
        zfree(c, c->cmemo);
        c->cmemo = t;
        c->cmemo_cap = cap;
      }
    }
    if (c->cmemo_count < c->cmemo_cap) {
      c->cmemo[c->cmemo_count++] = m;
    }
  }
  return m.ok ? GCERT_OK : GCERT_ERR_MISMATCH;
}

/* Does the store know of newer evidence than this, which is its own? */
static int hook_outdated(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp) {
  const Ctx * c = (const Ctx *)ctx;
  const Rec * rec = crl != NULL ? rec_of(crl, offsetof(Rec, crl))
                                : rec_of(ocsp, offsetof(Rec, ocsp));
  return rec->entry != NULL ? gcert_revstore_outdated(c->in->store, rec->entry)
                            : rec->outdated;
}

/* Was this accepted while its signer was in force, or loaded? What is only in
 * hand, a staple or a fetched answer, was not. */
static int hook_known(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp) {
  const Ctx * c = (const Ctx *)ctx;
  const Rec * rec = crl != NULL ? rec_of(crl, offsetof(Rec, crl))
                                : rec_of(ocsp, offsetof(Rec, ocsp));
  return rec->entry != NULL ? gcert_revstore_known(c->in->store, rec->entry) : rec->known;
}

/* The checks accepted @p rec: its signer is in force, or it was known already
 * (hook_known). */
static void accepted(Ctx * c, Rec * rec) {
  rec->accepted = 1;
  if (rec->entry != NULL) {
    gcert_revstore_accept(c->in->store, rec->entry, c->now);
  }
}

/* The same of what may only revoke: it is known from now on, so that what it
 * revokes for good is read once its signer's certificate ends, and it takes no
 * other evidence's place. */
static void acknowledged(Ctx * c, Rec * rec) {
  rec->acknowledged = 1;
  if (rec->entry != NULL) {
    gcert_revstore_acknowledge(c->in->store, rec->entry);
  }
}

/* A CRL passed every step and decided: worth keeping, if it was fetched. It is
 * accepted unless its signer may only revoke (@p vouched is 0), or nothing asked
 * how that one stands: @p unasked, when it is no certificate of the path, whose
 * own status the check is about. */
static void hook_used(void * ctx, const GCERT_Crl * crl, const GCERT_X509 * unasked,
    GCERT_Vouched vouched) {
  Ctx * c = (Ctx *)ctx;
  Rec * rec = rec_of(crl, offsetof(Rec, crl));
  size_t i;
  rec->usable = 1;
  for (i = 0; unasked != NULL && i < c->in->path_len; i++) {
    if (gcert_der_eq(unasked->der, unasked->der_len, c->in->path[i].der, c->in->path[i].der_len)) {
      unasked = NULL;
    }
  }
  if (unasked == NULL && vouched == GCERT_VOUCHED) {
    accepted(c, rec);
  } else if (unasked == NULL && vouched == GCERT_VOUCHED_TO_REVOKE) {
    acknowledged(c, rec);
  }
}

#define STANDING_REVOKED 1u
#define STANDING_DOUBTED 2u

/* What the check of every list learns of a CRL issuer is remembered, and holds
 * for the check of the store's lists alone (evaluate), which is not handed the
 * fetched list that says it. */
static void hook_standing(void * ctx, const GCERT_X509 * signer, int * revoked, int * doubted) {
  Ctx * c = (Ctx *)ctx;
  size_t k;
  for (k = 0; k < c->pool_count; k++) {
    if (!gcert_der_eq(signer->der, signer->der_len, c->pool[k], c->pool_lens[k])) {
      continue;
    }
    if (c->no_spend) {
      *revoked |= (c->standings[k] & STANDING_REVOKED) != 0;
      *doubted |= (c->standings[k] & STANDING_DOUBTED) != 0;
    } else {
      c->standings[k] |= (unsigned char)((*revoked ? STANDING_REVOKED : 0u) |
          (*doubted ? STANDING_DOUBTED : 0u));
    }
  }
}

/* Is @p later after @p earlier by more than @p skew? */
static int beyond(int64_t later, int64_t earlier, int64_t skew) {
  return later > earlier && (uint64_t)later - (uint64_t)earlier > (uint64_t)skew;
}

/* Had the certificate of @p x ended by @p at? The anchor's end is not asked:
 * it is trusted as the caller holds it. */
static int ended_by(const Ctx * c, const GCERT_X509 * x, int64_t at) {
  const GCERT_X509 * anchor = &c->in->path[c->in->path_len - 1];
  return !gcert_der_eq(x->der, x->der_len, anchor->der, anchor->der_len) &&
      beyond(at, x->not_after, c->skew);
}

/* A past check: could whoever holds the key of the CA that issued the
 * certificate, or one that ends at @p signer_until, that of a CRL issuer or
 * responder or of a certificate on its path, have made this after that
 * certificate ended and dated it back? Not when the certificates were in force
 * at a time it is proven to have existed. */
static int hook_unproven(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp,
    int64_t signer_until) {
  const Ctx * c = (const Ctx *)ctx;
  const Rec * rec = crl != NULL ? rec_of(crl, offsetof(Rec, crl))
                                : rec_of(ocsp, offsetof(Rec, ocsp));
  const int64_t made = crl != NULL ? rec->crl.this_update : rec->ocsp.produced_at;
  int64_t by = c->clock;
  if (rec->proven_at != 0 && !beyond(made, rec->proven_at, c->skew)) {
    by = rec->proven_at;
  }
  return beyond(by, signer_until, c->skew) || ended_by(c, &c->in->path[c->subject + 1], by);
}

/* --- Evidence -------------------------------------------------------------- */

/* Parse @p rec. Evidence that does not parse is unusable, not an error;
 * only running out of memory is. */
static GCERT_Result rec_parse(Ctx * c, Rec * rec) {
  GCERT_Result r;
  if (rec->kind == GCERT_EVIDENCE_OCSP) {
    rec->parsed = rec->len != 0 && gcert_ocsp_parse(rec->der, rec->len, &rec->ocsp) == GCERT_OK;
    /* A past check's evidence may be a bare BasicOCSPResponse. */
    if (!rec->parsed && c->in->at != 0 && rec->len != 0 && rec->len <= GCERT_OCSP_DER_MAX) {
      const size_t n = gcert_ocsp_wrap_basic(rec->der, rec->len, NULL);
      rec->wrapped = (unsigned char *)zalloc(c, n, 1);
      if (rec->wrapped == NULL) {
        return GCERT_ERR_OOM;
      }
      (void)gcert_ocsp_wrap_basic(rec->der, rec->len, rec->wrapped);
      rec->parsed = gcert_ocsp_parse(rec->wrapped, n, &rec->ocsp) == GCERT_OK;
    }
    return GCERT_OK;
  }
  if (rec->len == 0 || gcert_crl_parse(rec->der, rec->len, &c->lim, &rec->crl) != GCERT_OK) {
    return GCERT_OK;
  }
  r = gcert_crl_index_build(&rec->crl, &c->lim, c->alloc, &rec->own_index);
  if (r == GCERT_ERR_OOM) {
    return r;
  }
  rec->parsed = r == GCERT_OK;
  rec->index = rec->own_index;
  return GCERT_OK;
}

static void rec_clear(Rec * rec) {
  gcert_crl_index_free(rec->own_index);
  rec->own_index = NULL;
}

/* Canonical order: by kind, then by bytes. */
static int rec_cmp(const void * a, const void * b) {
  const Rec * x = *(const Rec * const *)a;
  const Rec * y = *(const Rec * const *)b;
  if (x->kind != y->kind) {
    return x->kind < y->kind ? -1 : 1;
  }
  return gcert_crl_bytes_cmp(x->der, x->len, y->der, y->len);
}

/* The slot of @p table, which has @p slots (a power of two) and is never full,
 * that holds the Rec for @p e or is where it goes. */
static Rec ** srec_slot(Rec ** table, size_t slots, const GCERT_RevEntry * e) {
  uint64_t h = (uint64_t)(uintptr_t)e * UINT64_C(0x9e3779b97f4a7c15);
  size_t at = (size_t)(h >> 32) & (slots - 1);
  while (table[at] != NULL && table[at]->entry != e) {
    at = (at + 1) & (slots - 1);
  }
  return &table[at];
}

/* The Rec for store entry @p e, made once per check. */
static Rec * store_rec(Ctx * c, GCERT_RevEntry * e, int * taken) {
  size_t i;
  Rec * rec;
  if (c->srec_cap != 0) {
    rec = *srec_slot(c->srec_table, 2 * c->srec_cap, e);
    if (rec != NULL) {
      return rec;
    }
  }
  if (c->srec_count == c->srec_cap) {
    size_t cap = c->srec_cap == 0 ? 16 : c->srec_cap * 2;
    Rec ** t = (Rec **)zalloc(c, cap, sizeof *t);
    GCERT_RevEntry ** h = (GCERT_RevEntry **)zalloc(c, cap, sizeof *h);
    Rec ** table = (Rec **)zalloc(c, 2 * cap, sizeof *table);
    if (t == NULL || h == NULL || table == NULL) {
      zfree(c, t);
      zfree(c, h);
      zfree(c, table);
      return NULL;
    }
    for (i = 0; i < c->srec_count; i++) {
      *srec_slot(table, 2 * cap, c->srecs[i]->entry) = c->srecs[i];
    }
    if (c->srec_count != 0) {
      memcpy(t, c->srecs, c->srec_count * sizeof *t);
      memcpy(h, c->held, c->held_count * sizeof *h);
    }
    zfree(c, c->srecs);
    zfree(c, c->held);
    zfree(c, c->srec_table);
    c->srecs = t;
    c->held = h;
    c->srec_table = table;
    c->srec_cap = cap;
  }
  rec = (Rec *)zalloc(c, 1, sizeof *rec);
  if (rec == NULL) {
    return NULL;
  }
  /* The lookup's reference to @p e becomes the check's. */
  *taken = 1;
  c->held[c->held_count++] = e;
  rec->entry = e;
  rec->kind = gcert_reventry_kind(e);
  rec->origin = gcert_revstore_trusted(c->in->store, e) ? ORIGIN_TRUSTED : ORIGIN_STORED;
  rec->der = gcert_reventry_der(e, &rec->len);
  rec->parsed = 1;
  if (rec->kind == GCERT_EVIDENCE_CRL) {
    rec->crl = *gcert_reventry_crl(e);
    rec->index = gcert_reventry_index(e);
  } else {
    rec->ocsp = *gcert_reventry_ocsp(e);
  }
  c->srecs[c->srec_count++] = rec;
  *srec_slot(c->srec_table, 2 * c->srec_cap, e) = rec;
  return rec;
}

/* --- Ranking ---------------------------------------------------------------- */

static int cmp_i64(int64_t a, int64_t b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

static int cmp_bytes(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  return gcert_crl_bytes_cmp(a, a_len, b, b_len);
}

/* Which unusable reason to report: what a fetch can repair first. */
static int report_rank(GCERT_RevocationReason r) {
  switch (r) {
    case GCERT_REVOCATION_RESPONDER_UNCHECKED:
      return 20;
    case GCERT_REVOCATION_UNPROVEN:
      return 19;
    case GCERT_REVOCATION_EXPIRED_CERT:
      return 18;
    case GCERT_REVOCATION_SIGNER_UNCHECKED:
      return 17;
    case GCERT_REVOCATION_RESPONDER:
      return 16;
    case GCERT_REVOCATION_OWN_KEY:
      return 15;
    case GCERT_REVOCATION_SIGNER:
      return 14;
    case GCERT_REVOCATION_CONFLICT:
      return 13;
    case GCERT_REVOCATION_NONCE:
      return 12;
    case GCERT_REVOCATION_KEY_REFUSED:
      return 11;
    case GCERT_REVOCATION_WEAK_SIGNATURE:
      return 10;
    case GCERT_REVOCATION_BAD_SIGNATURE:
      return 9;
    case GCERT_REVOCATION_CANNOT_SIGN:
      return 8;
    case GCERT_REVOCATION_STALE:
      return 7;
    case GCERT_REVOCATION_NOT_YET_VALID:
      return 6;
    case GCERT_REVOCATION_UNKNOWN_CERT:
      return 5;
    case GCERT_REVOCATION_REASONS:
      return 4;
    case GCERT_REVOCATION_MALFORMED:
      return 3;
    case GCERT_REVOCATION_SCOPE:
      return 2;
    case GCERT_REVOCATION_WRONG_ISSUER:
      return 1;
    default:
      return 0;
  }
}

/* <0 when @p a should be reported over @p b. */
static int rev_cmp(const Item * a, const Item * b) {
  GCERT_RevocationFooting fa = {a->r.permanent, a->r.stale, a->r.delta_only};
  GCERT_RevocationFooting fb = {b->r.permanent, b->r.stale, b->r.delta_only};
  /* What may only revoke is reported when nothing else revokes. */
  int c = a->r.weak - b->r.weak;
  if (c == 0) {
    c = gcert_revocation_order(fa, fb);
  }
  if (c == 0) {
    c = cmp_i64(a->r.revoked_at, b->r.revoked_at);
  }
  if (c == 0) {
    c = a->r.reason_code < b->r.reason_code ? -1 : a->r.reason_code > b->r.reason_code ? 1 : 0;
  }
  if (c == 0) {
    c = cmp_i64(a->r.invalidity_date, b->r.invalidity_date);
  }
  if (c == 0) {
    c = (int)a->source - (int)b->source;
  }
  if (c == 0) {
    c = cmp_i64(a->r.expires, b->r.expires);
  }
  return c;
}

static int good_cmp(const Item * a, const Item * b) {
  int c = cmp_i64(b->r.expires, a->r.expires);
  if (c == 0) {
    c = (int)a->source - (int)b->source;
  }
  if (c == 0) {
    c = cmp_i64(b->r.this_update, a->r.this_update);
  }
  return c;
}

static int bad_cmp(const Item * a, const Item * b) {
  int c = report_rank(b->r.reason) - report_rank(a->r.reason);
  if (c == 0) {
    c = (int)a->source - (int)b->source;
  }
  if (c == 0) {
    c = cmp_bytes(a->r.responder, a->r.responder_len, b->r.responder, b->r.responder_len);
  }
  if (c == 0) {
    c = cmp_i64(a->r.expires, b->r.expires);
  }
  return c;
}

/* --- One certificate --------------------------------------------------------- */

typedef struct Items {
  Item * v;
  size_t n;
  size_t cap;
} Items;

static Item * item_add(Ctx * c, Items * items) {
  if (items->n == items->cap) {
    size_t cap = items->cap == 0 ? 8 : items->cap * 2;
    Item * t = (Item *)zalloc(c, cap, sizeof *t);
    if (t == NULL) {
      return NULL;
    }
    if (items->n != 0) {
      memcpy(t, items->v, items->n * sizeof *t);
    }
    zfree(c, items->v);
    items->v = t;
    items->cap = cap;
  }
  memset(&items->v[items->n], 0, sizeof items->v[items->n]);
  return &items->v[items->n++];
}

static void malformed(Item * it) {
  memset(&it->r, 0, sizeof it->r);
  it->r.status = GCERT_REVOCATION_UNUSABLE;
  it->r.reason = GCERT_REVOCATION_MALFORMED;
  it->r.reason_code = GCERT_REVOCATION_NO_REASON;
}

static GCERT_EvidenceSource source_of(const GCERT_Revocation * r, GCERT_EvidenceSource channel) {
  return r->signer == GCERT_OCSP_SIGNER_LOCAL ? GCERT_SOURCE_LOCAL_RESPONDER : channel;
}

/* Grow a list of names. */
typedef struct Names {
  const unsigned char ** v;
  size_t * lens;
  size_t n;
  size_t cap;
} Names;

static int name_add(Ctx * c, Names * names, const unsigned char * v, size_t len) {
  if (names->n == names->cap) {
    size_t cap = names->cap == 0 ? 8 : names->cap * 2;
    const unsigned char ** t = (const unsigned char **)zalloc(c, cap, sizeof *t);
    size_t * l = (size_t *)zalloc(c, cap, sizeof *l);
    if (t == NULL || l == NULL) {
      zfree(c, (void *)t);
      zfree(c, l);
      return 0;
    }
    if (names->n != 0) {
      memcpy((void *)t, (const void *)names->v, names->n * sizeof *t);
      memcpy(l, names->lens, names->n * sizeof *l);
    }
    zfree(c, (void *)names->v);
    zfree(c, names->lens);
    names->v = t;
    names->lens = l;
    names->cap = cap;
  }
  names->v[names->n] = v;
  names->lens[names->n] = len;
  names->n++;
  return 1;
}

/* @p v, the name of an issuer of lists, and the issuers of the certificates of
 * that name, in the pool or on the path (for a CRL issuer's own revocation).
 * Not that of @p issuer, the issuer of the certificate under check: how it
 * stands is not asked for a list it signed, and the lists of the CA above
 * it are no evidence about the certificate. */
static int name_add_signers(Ctx * c, Names * names, const GCERT_X509 * issuer,
    const unsigned char * v, size_t vlen) {
  size_t k;
  if (!name_add(c, names, v, vlen)) {
    return 0;
  }
  for (k = 0; k < c->in->pool_count + c->in->path_len - 1; k++) {
    const int pooled = k < c->in->pool_count;
    const GCERT_X509 * px = pooled ? &c->pool_x[k] : &c->in->path[k - c->in->pool_count];
    if ((!pooled || c->pool_ok[k]) && gcert_dn_same(px->subject, px->subject_len, v, vlen) &&
        !gcert_der_eq(px->tbs, px->tbs_len, issuer->tbs, issuer->tbs_len) &&
        !name_add(c, names, px->issuer, px->issuer_len)) {
      return 0;
    }
  }
  return 1;
}

/* The issuers whose CRLs may bear on @p cert: its issuer, whose lists another
 * key of that name may sign, and the cRLIssuer names of its distribution
 * points, each with the issuers of the certificates that have the name. */
static int crl_names(Ctx * c, const GCERT_X509 * cert, const GCERT_X509 * issuer, Names * names) {
  size_t cursor = 0;
  GCERT_DistPoint dp;
  if (!name_add_signers(c, names, issuer, cert->issuer, cert->issuer_len)) {
    return 0;
  }
  while (gcert_x509_crl_dp_next(cert, GCERT_X509_CDP, &cursor, &dp) == GCERT_OK) {
    size_t gc = 0;
    unsigned choice;
    const unsigned char * v;
    size_t vlen;
    if (dp.crl_issuer == NULL) {
      continue;
    }
    while (gcert_general_names_next(dp.crl_issuer, dp.crl_issuer_len, &gc, &choice, &v,
        &vlen) == GCERT_OK) {
      if (choice == GCERT_SAN_DIRECTORY && !name_add_signers(c, names, issuer, v, vlen)) {
        return 0;
      }
    }
  }
  return 1;
}

/* Around the evaluation of @p it: what it could not have verified, and where
 * the checks report what that left unread. */
typedef struct Refused {
  uint32_t all;
  uint32_t weak;
} Refused;

static Refused item_begin(Ctx * c, Item * it) {
  const Refused now = {c->refused, c->refused_weak};
  c->hook.unread = &it->unread;
  return now;
}

/* A refusal in the allowance for weak evidence does not cut a revocation
 * short: that evidence lifts nothing. */
static void item_end(Ctx * c, Item * it, Refused before) {
  const uint32_t weak = c->refused_weak - before.weak;
  c->hook.unread = NULL;
  it->limited = c->refused - before.all != weak ||
      (weak != 0 && it->r.status != GCERT_REVOCATION_REVOKED);
}

static GCERT_Result ocsp_item(Ctx * c, Items * items, Rec * rec, const GCERT_X509 * cert,
    const GCERT_X509 * issuer, const GCERT_CrlCandidate * cands, size_t ncands,
    GCERT_EvidenceSource channel, int staple, int with_nonce) {
  GCERT_OcspOptions opt;
  GCERT_Result r;
  Refused before;
  Item * it = item_add(c, items);
  if (it == NULL) {
    return GCERT_ERR_OOM;
  }
  it->staple = staple;
  it->source = channel;
  if (!rec->parsed) {
    malformed(it);
    return GCERT_OK;
  }
  memset(&opt, 0, sizeof opt);
  opt.policy = &c->policy;
  opt.limits = &c->lim;
  opt.local_responders = c->in->local_responders;
  opt.local_count = c->in->local_count;
  if (with_nonce && rec->nonce != NULL) {
    opt.nonce = rec->nonce;
    opt.nonce_len = rec->nonce_len;
  }
  before = item_begin(c, it);
  c->reading = rec->origin;
  {
    const int weak = gcert_revocation_weak(rec->ocsp.sig_hash, rec->ocsp.sig_pss.mgf_hash,
        &c->policy) || gcert_revocation_weak_certs(&rec->ocsp, &c->policy);
    c->weighing += weak;
    r = gcert_ocsp_check_hook(&rec->ocsp, issuer, cert, c->now, &opt, cands, ncands, &c->hook,
        c->alloc, &it->r);
    c->weighing -= weak;
  }
  c->reading = ORIGIN_TRUSTED;  /* a pool certificate's is the caller's */
  item_end(c, it, before);
  it->issued = it->r.this_update;
  it->source = source_of(&it->r, channel);
  /* Usable for this path, so worth keeping if it was fetched: a response
   * refused for its nonce, its signer or its times is not. */
  if (r == GCERT_OK && (it->r.status == GCERT_REVOCATION_GOOD ||
          it->r.status == GCERT_REVOCATION_REVOKED)) {
    rec->usable |= !it->limited;
    if (it->r.weak) {
      acknowledged(c, rec);
    } else {
      accepted(c, rec);
    }
  }
  if (r == GCERT_ERR_LIMIT) {
    return GCERT_OK;  /* the response is unusable: it->r says MALFORMED */
  }
  if (r == GCERT_ERR_OOM || r == GCERT_ERR_INTERNAL) {
    return r;
  }
  return r == GCERT_OK ? GCERT_OK : GCERT_ERR_INTERNAL;
}

static GCERT_Result crl_item(Ctx * c, Items * items, const GCERT_X509 * cert,
    const GCERT_X509 * issuer, const GCERT_CrlCandidate * cands, size_t ncands,
    GCERT_EvidenceSource channel) {
  GCERT_CrlOptions opt;
  GCERT_Result r;
  Refused before;
  Item * it = item_add(c, items);
  if (it == NULL) {
    return GCERT_ERR_OOM;
  }
  it->source = channel;
  memset(&opt, 0, sizeof opt);
  opt.policy = &c->policy;
  opt.limits = &c->lim;
  opt.alloc = c->alloc;
  opt.anchor = c->in->path[c->in->path_len - 1].der;
  opt.anchor_len = c->in->path[c->in->path_len - 1].der_len;
  opt.pool = c->pool;
  opt.pool_lens = c->pool_lens;
  opt.pool_count = c->pool_count;
  before = item_begin(c, it);
  it->issued = INT64_MIN;
  c->hook.issued = &it->issued;
  r = gcert_crl_check_hook(cert, issuer, cands, ncands, &opt, c->now, &c->hook, &it->r);
  c->hook.issued = NULL;
  item_end(c, it, before);
  if (r == GCERT_OK) {
    return GCERT_OK;
  }
  return r == GCERT_ERR_OOM ? r : GCERT_ERR_INTERNAL;
}

/* What is kept about one certificate from the first round to the last. */
typedef struct CertState {
  Rec ** crls;                    /* the store's CRLs, then the fetched CRLs */
  GCERT_CrlCandidate * cands;     /* the same, as the checks take them */
  size_t ns;                      /* of the store's */
  size_t nc;                      /* of all */
  Rec ** ocsps;                   /* the store's responses */
  size_t no;
  int put_off;                    /* stale evidence that could revoke was put off */
  const unsigned char * pending;  /* a pending staple's responder or CRL issuer, */
  size_t pending_len;             /* owned by the result, */
  const unsigned char * pending_issuer;  /* and who issued it, among the caller's bytes */
  size_t pending_issuer_len;
  const unsigned char * asked_issuer;    /* the same of the outcome's responder */
  size_t asked_issuer_len;
} CertState;

/* Fold the items into the outcome. A revocation stands, whatever else was said
 * or left unread. Then a revocation left unread: the check does not know, and
 * must not say that nothing was found. Then good, then why not. */
static GCERT_Result decide(Ctx * c, CertState * st, const Items * items,
    GCERT_RevocationOutcome * out) {
  const Item * rev = NULL;
  const Item * good = NULL;
  const Item * bad = NULL;
  const Item * staple = NULL;
  const Item * pick = NULL;
  int limited = 0;
  int naming = 0;
  size_t i;

  st->put_off = 0;
  st->asked_issuer = NULL;
  for (i = 0; i < items->n; i++) {
    const Item * it = &items->v[i];
    if (it->staple) {
      staple = it;
    }
    limited |= it->limited;
    naming |= it->unread.revocation;
    st->put_off |= it->unread.deferred;
    if (it->r.status == GCERT_REVOCATION_REVOKED) {
      if (it->limited && !it->r.permanent) {
        /* A hold, or what may be one: a delta, or the responder's own status,
         * that was not read may lift it. */
        naming = 1;
      } else if (rev == NULL || rev_cmp(it, rev) < 0) {
        rev = it;
      }
    } else if (it->r.status == GCERT_REVOCATION_GOOD) {
      if (good == NULL || good_cmp(it, good) < 0) {
        good = it;
      }
    } else if (!it->limited && (bad == NULL || bad_cmp(it, bad) < 0)) {
      bad = it;  /* one cut short failed for that, not for what it reports */
    }
  }
  memset(out, 0, sizeof *out);
  out->reason_code = GCERT_REVOCATION_NO_REASON;
  out->unread = naming ? GCERT_UNREAD_REVOCATION : limited ? GCERT_UNREAD_OTHER
                                                            : GCERT_UNREAD_NONE;
  if (rev != NULL) {
    out->status = GCERT_OUTCOME_REVOKED;
    pick = rev;
    out->weak = rev->r.weak;
    out->stale = rev->r.stale;
    out->delta_only = rev->r.delta_only;
    out->revoked_at = rev->r.revoked_at;
    out->reason_code = rev->r.reason_code;
    out->invalidity_date = rev->r.invalidity_date;
  } else if (naming || (good == NULL && limited)) {
    out->status = GCERT_OUTCOME_UNCHECKED;
    out->reason = GCERT_REVOCATION_LIMIT;
  } else if (good != NULL) {
    out->status = GCERT_OUTCOME_GOOD;
    pick = good;
  } else {
    out->status = GCERT_OUTCOME_UNCHECKED;
    pick = bad;
    if (bad != NULL) {
      out->reason = bad->r.reason;
    }
  }
  if (pick != NULL) {
    out->source = pick->source;
    out->expires = pick->r.expires;
    if (pick->r.responder != NULL) {
      out->responder = own_copy(c->res, pick->r.responder, pick->r.responder_len);
      if (out->responder == NULL) {
        return GCERT_ERR_OOM;
      }
      out->responder_len = pick->r.responder_len;
      st->asked_issuer = pick->r.responder_issuer;
      st->asked_issuer_len = pick->r.responder_issuer_len;
    }
  }
  /* A staple a fetch can still make usable (its responder's status, or a
   * CRL issuer's, unchecked) is not unsatisfactory yet: the targets say what
   * to fetch, and the check run again with it decides. */
  if (staple == NULL || (staple->r.status == GCERT_REVOCATION_UNUSABLE &&
          staple->r.reason == GCERT_REVOCATION_OWN_KEY)) {
    /* One that answers for its own key is no staple at all. */
    out->staple_status = GCERT_STAPLE_NONE;
  } else if (staple->limited && staple->r.status == GCERT_REVOCATION_UNUSABLE) {
    out->staple_status = GCERT_STAPLE_UNJUDGED;
  } else if (staple->r.status != GCERT_REVOCATION_UNUSABLE && !staple->r.stale) {
    out->staple_status = GCERT_STAPLE_USABLE;
  } else if (staple->r.reason == GCERT_REVOCATION_RESPONDER_UNCHECKED ||
      staple->r.reason == GCERT_REVOCATION_SIGNER_UNCHECKED) {
    out->staple_status = GCERT_STAPLE_PENDING;
    out->staple_reason = staple->r.reason;
    if (staple->r.responder != NULL) {
      st->pending = own_copy(c->res, staple->r.responder, staple->r.responder_len);
      if (st->pending == NULL) {
        return GCERT_ERR_OOM;
      }
      st->pending_len = staple->r.responder_len;
      st->pending_issuer = staple->r.responder_issuer;
      st->pending_issuer_len = staple->r.responder_issuer_len;
    }
  } else {
    /* A stale staple is unsatisfactory also when the revocation it states
     * still counts. */
    out->staple_status = GCERT_STAPLE_BAD;
  }
  if (out->staple_status == GCERT_STAPLE_BAD) {
    out->bad_staple = 1;
    out->staple_reason = staple->r.stale ? GCERT_REVOCATION_STALE : staple->r.reason;
    if (out->status == GCERT_OUTCOME_UNCHECKED && out->reason != GCERT_REVOCATION_LIMIT) {
      out->status = GCERT_OUTCOME_BAD_STAPLE;
    }
  }
  return GCERT_OK;
}

/* --- Fetch targets ------------------------------------------------------------ */

typedef struct Urls {
  GCERT_RevocationUrl * v;
  size_t n;
  size_t cap;
} Urls;

static int http_scheme(const unsigned char * u, size_t n) {
  static const char want[] = "http:";
  size_t i;
  if (n < 5) {
    return 0;
  }
  for (i = 0; i < 5; i++) {
    unsigned char ch = u[i];
    if (ch >= 'A' && ch <= 'Z') {
      ch = (unsigned char)(ch - 'A' + 'a');
    }
    if (ch != (unsigned char)want[i]) {
      return 0;
    }
  }
  return 1;
}

static int url_add(Ctx * c, Urls * urls, unsigned kind, const unsigned char * v, size_t len) {
  GCERT_RevocationUrl * u;
  if (urls->n == urls->cap) {
    size_t cap = urls->cap == 0 ? 8 : urls->cap * 2;
    GCERT_RevocationUrl * t = (GCERT_RevocationUrl *)zalloc(c, cap, sizeof *t);
    if (t == NULL) {
      return 0;
    }
    if (urls->n != 0) {
      memcpy(t, urls->v, urls->n * sizeof *t);
    }
    zfree(c, urls->v);
    urls->v = t;
    urls->cap = cap;
  }
  u = &urls->v[urls->n];
  u->kind = kind;
  u->url = (const char *)own_copy(c->res, v, len);
  if (u->url == NULL) {
    return 0;
  }
  u->len = len;
  u->fetchable = http_scheme(v, len);
  urls->n++;
  return 1;
}

/* The URIs of one distribution-point extension. */
static int dp_urls(Ctx * c, Urls * urls, const GCERT_X509 * x, unsigned which, unsigned kind) {
  size_t cursor = 0;
  GCERT_DistPoint dp;
  while (gcert_x509_crl_dp_next(x, which, &cursor, &dp) == GCERT_OK) {
    size_t gc = 0;
    unsigned choice;
    const unsigned char * v;
    size_t vlen;
    if (dp.name_kind != GCERT_DP_NAME_FULL) {
      continue;
    }
    while (gcert_general_names_next(dp.name, dp.name_len, &gc, &choice, &v, &vlen) == GCERT_OK) {
      if (choice == GCERT_SAN_URI && !url_add(c, urls, kind, v, vlen)) {
        return 0;
      }
    }
  }
  return 1;
}

static int wants_nonce(Ctx * c, const GCERT_X509 * issuer) {
  size_t i;
  if (c->in->at != 0) {
    return 0;  /* what is fetched comes back as evidence, which has no nonce */
  }
  if (c->in->nonce || c->policy.require_nonce) {
    return 1;
  }
  for (i = 0; i < c->in->local_count; i++) {
    const GCERT_X509 * ca = c->in->local_responders[i].for_ca;
    if (ca == NULL || (ca->tbs != NULL && issuer->tbs != NULL &&
            gcert_der_eq(ca->tbs, ca->tbs_len, issuer->tbs, issuer->tbs_len))) {
      return 1;
    }
  }
  return 0;
}

/* A target about @p about, which the certificate @p by issued. @p issuer is that
 * of the certificate at @p position, which a request is about. */
static GCERT_Result add_target(Ctx * c, size_t position, int depth, const GCERT_X509 * about,
    const GCERT_X509 * issuer, const unsigned char * by, size_t by_len) {
  ResultImpl * res = c->res;
  GCERT_RevocationTarget * t;
  Urls urls;
  GCERT_Result r = GCERT_OK;

  if (res->pub.target_count == res->target_cap) {
    return GCERT_ERR_INTERNAL;  /* the bound in revocation.h was miscounted */
  }
  t = &res->targets[res->pub.target_count];
  memset(t, 0, sizeof *t);
  memset(&urls, 0, sizeof urls);
  t->position = position;
  t->depth = depth;
  t->cert = own_copy(res, about->der, about->der_len);
  t->cert_len = about->der_len;
  t->issuer = own_copy(res, by, by_len);
  t->issuer_len = by_len;
  if (t->cert == NULL || t->issuer == NULL) {
    return GCERT_ERR_OOM;
  }
  if (depth == 0) {
    unsigned char nonce[GCERT_OCSP_NONCE_LEN] = {0};
    unsigned char req[GCERT_OCSP_REQUEST_MAX];
    size_t req_len = 0;
    int with = wants_nonce(c, issuer);
    if (with) {
      r = gcert_ocsp_nonce_generate(nonce);
      if (r != GCERT_OK) {
        return r;
      }
    }
    if (gcert_ocsp_request_build(about, issuer, 0, with ? nonce : NULL,
            with ? sizeof nonce : 0, req, sizeof req, &req_len) == GCERT_OK) {
      t->request = own_copy(res, req, req_len);
      t->request_len = req_len;
      if (t->request == NULL) {
        return GCERT_ERR_OOM;
      }
      if (with) {
        t->nonce = own_copy(res, nonce, sizeof nonce);
        t->nonce_len = sizeof nonce;
        if (t->nonce == NULL) {
          return GCERT_ERR_OOM;
        }
      }
    }
    {
      size_t cursor = 0;
      GCERT_AccessDescription ad;
      while (gcert_x509_aia_next(about, &cursor, &ad) == GCERT_OK) {
        if (ad.method == GCERT_AIA_OCSP && ad.location_choice == GCERT_SAN_URI &&
            !url_add(c, &urls, GCERT_URL_OCSP, ad.location, ad.location_len)) {
          r = GCERT_ERR_OOM;
          goto done;
        }
      }
    }
  }
  if (!dp_urls(c, &urls, about, GCERT_X509_CDP, GCERT_URL_CRL) ||
      (depth == 0 && !dp_urls(c, &urls, about, GCERT_X509_FRESHEST_CRL, GCERT_URL_DELTA_CRL))) {
    r = GCERT_ERR_OOM;
    goto done;
  }
  if (urls.n != 0) {
    GCERT_RevocationUrl * v = (GCERT_RevocationUrl *)own(res, urls.n * sizeof *v);
    if (v == NULL) {
      r = GCERT_ERR_OOM;
      goto done;
    }
    memcpy(v, urls.v, urls.n * sizeof *v);
    t->urls = v;
    t->url_count = urls.n;
  }
  res->pub.target_count++;
done:
  zfree(c, urls.v);
  return r;
}

/* The targets for certificate @p i: when it is undecided, or decided by
 * evidence that ought to be replaced, depth 0 and the reported responder's or
 * CRL issuer's depth 1; whatever decided it, the depth 1 of a pending staple's
 * responder, unless that is the one already added. So at most three per certificate. */
static GCERT_Result targets_for(Ctx * c, size_t i, const CertState * st,
    const GCERT_RevocationOutcome * out) {
  int decided = out->status == GCERT_OUTCOME_GOOD ||
      (out->status == GCERT_OUTCOME_REVOKED && !out->stale && !out->delta_only);
  const GCERT_X509 * cert = &c->in->path[i];
  const GCERT_X509 * issuer = &c->in->path[i + 1];
  const unsigned char * added = NULL;
  size_t added_len = 0;
  GCERT_X509 x;
  GCERT_Result r;
  if (!decided) {
    r = add_target(c, i, 0, cert, issuer, issuer->der, issuer->der_len);
    if (r != GCERT_OK) {
      return r;
    }
    if ((out->reason == GCERT_REVOCATION_RESPONDER_UNCHECKED ||
            out->reason == GCERT_REVOCATION_SIGNER_UNCHECKED) && out->responder != NULL &&
        gcert_x509_parse(out->responder, out->responder_len, &x) == GCERT_OK) {
      r = add_target(c, i, 1, &x, issuer, st->asked_issuer, st->asked_issuer_len);
      if (r != GCERT_OK) {
        return r;
      }
      added = out->responder;
      added_len = out->responder_len;
    }
  }
  if (st->pending != NULL && !(added != NULL && gcert_der_eq(added, added_len, st->pending,
          st->pending_len)) &&
      gcert_x509_parse(st->pending, st->pending_len, &x) == GCERT_OK) {
    return add_target(c, i, 1, &x, issuer, st->pending_issuer, st->pending_issuer_len);
  }
  return GCERT_OK;
}

/* --- The check -------------------------------------------------------------- */

static void states_free(Ctx * c, CertState * states, size_t n) {
  size_t i;
  for (i = 0; states != NULL && i < n; i++) {
    zfree(c, states[i].crls);
    zfree(c, states[i].cands);
    zfree(c, states[i].ocsps);
  }
  zfree(c, states);
}

/* Everything there is about certificate @p i: the store's CRLs for the issuers
 * that matter and its responses, and the fetched CRLs. */
static GCERT_Result collect(Ctx * c, size_t i, CertState * st) {
  const GCERT_RevocationCheck * in = c->in;
  const GCERT_X509 * cert = &in->path[i];
  Names names;
  GCERT_RevEntry ** crl_entries = NULL;
  size_t crl_entry_count = 0;
  GCERT_RevEntry ** ocsp_entries = NULL;
  size_t ocsp_entry_count = 0;
  size_t nf = 0;
  size_t k;
  GCERT_Result r = GCERT_OK;

  memset(&names, 0, sizeof names);
  if (in->store != NULL) {
    GCERT_RevCertId id;
    if (!crl_names(c, cert, &in->path[i + 1], &names)) {
      r = GCERT_ERR_OOM;
      goto done;
    }
    r = gcert_revstore_find_crls(in->store, names.v, names.lens, names.n, c->now, &crl_entries,
        &crl_entry_count);
    if (r != GCERT_OK) {
      goto done;
    }
    if (!gcert_revstore_cert_id(cert, &in->path[i + 1], &id)) {
      r = GCERT_ERR_INTERNAL;
      goto done;
    }
    r = gcert_revstore_find_ocsp(in->store, &id, c->now, &ocsp_entries, &ocsp_entry_count);
    if (r != GCERT_OK) {
      goto done;
    }
  }
  for (k = 0; k < in->fetched_count; k++) {
    if (c->fetched[k].kind == GCERT_EVIDENCE_CRL && c->fetched[k].parsed) {
      nf++;
    }
  }
  st->crls = (Rec **)zalloc(c, crl_entry_count + nf, sizeof *st->crls);
  st->cands = (GCERT_CrlCandidate *)zalloc(c, crl_entry_count + nf, sizeof *st->cands);
  st->ocsps = (Rec **)zalloc(c, ocsp_entry_count, sizeof *st->ocsps);
  if (st->crls == NULL || st->cands == NULL || st->ocsps == NULL) {
    r = GCERT_ERR_OOM;
    goto done;
  }
  for (k = 0; k < crl_entry_count; k++) {
    int taken = 0;
    st->crls[k] = store_rec(c, crl_entries[k], &taken);
    if (st->crls[k] == NULL) {
      r = GCERT_ERR_OOM;
      goto done;
    }
    if (taken) {
      crl_entries[k] = NULL;
    }
  }
  st->ns = crl_entry_count;
  st->nc = st->ns;
  qsort(st->crls, st->ns, sizeof *st->crls, rec_cmp);
  for (k = 0; k < in->fetched_count; k++) {
    Rec * f = c->fetched_sorted[k];
    if (f->kind == GCERT_EVIDENCE_CRL && f->parsed) {
      st->crls[st->nc++] = f;
    }
  }
  for (k = 0; k < st->nc; k++) {
    st->cands[k].crl = &st->crls[k]->crl;
    st->cands[k].index = st->crls[k]->index;
  }
  for (k = 0; k < ocsp_entry_count; k++) {
    int taken = 0;
    st->ocsps[k] = store_rec(c, ocsp_entries[k], &taken);
    if (st->ocsps[k] == NULL) {
      r = GCERT_ERR_OOM;
      goto done;
    }
    if (taken) {
      ocsp_entries[k] = NULL;
    }
  }
  st->no = ocsp_entry_count;
  qsort(st->ocsps, st->no, sizeof *st->ocsps, rec_cmp);

done:
  zfree(c, (void *)names.v);
  zfree(c, names.lens);
  if (in->store != NULL) {
    gcert_revstore_release(in->store, crl_entries, crl_entry_count);
    gcert_revstore_release(in->store, ocsp_entries, ocsp_entry_count);
  }
  return r;
}

/* Every piece of evidence about certificate @p i, and what they come to. With
 * the hook's defer_stale, what is past its freshness is only noted. */
static GCERT_Result evaluate(Ctx * c, size_t i, CertState * st, GCERT_RevocationOutcome * out) {
  const GCERT_RevocationCheck * in = c->in;
  const GCERT_X509 * cert = &in->path[i];
  const GCERT_X509 * issuer = &in->path[i + 1];
  Items items;
  size_t k;
  GCERT_Result r = GCERT_OK;

  memset(&items, 0, sizeof items);
  /* Whoever holds the key of this certificate can certify any name and hand over
   * what is below it, so what vouches for it is above it, or the caller's. */
  c->vouch = c->pool_count - i - 1;
  if (c->pool_count != 0) {
    memset(c->standings, 0, c->pool_count);
  }
  /* 1. The staple. */
  for (k = 0; k < in->staple_count; k++) {
    if (c->staples[k].position == i) {
      r = ocsp_item(c, &items, &c->staples[k], cert, issuer, st->cands, st->nc,
          GCERT_SOURCE_STAPLE, 1, 0);
      if (r != GCERT_OK) {
        goto done;
      }
    }
  }
  /* 2. The store's responses. */
  for (k = 0; k < st->no; k++) {
    r = ocsp_item(c, &items, st->ocsps[k], cert, issuer, st->cands, st->nc, GCERT_SOURCE_STORE,
        0, 0);
    if (r != GCERT_OK) {
      goto done;
    }
  }
  /* 3. The responses fetched for this position, and anything fetched for it
   * that did not parse. */
  for (k = 0; k < in->fetched_count; k++) {
    Rec * f = c->fetched_sorted[k];
    if (f->position != i) {
      continue;
    }
    if (f->kind == GCERT_EVIDENCE_OCSP) {
      r = ocsp_item(c, &items, f, cert, issuer, st->cands, st->nc, GCERT_SOURCE_FETCHED, 0, 1);
      if (r != GCERT_OK) {
        goto done;
      }
    } else if (!f->parsed) {
      Item * it = item_add(c, &items);
      if (it == NULL) {
        r = GCERT_ERR_OOM;
        goto done;
      }
      malformed(it);
      it->source = GCERT_SOURCE_FETCHED;
    }
  }
  /* 4. The CRLs, all of them together, since only the current list of an
   * issuer and scope counts and only together do they show which that is. Then
   * the store's alone, from what is remembered: when that comes to an answer,
   * the store had it, and the outcome says so. A CRL issuer that all of them
   * together found revoked stays so there, so a good answer through it goes,
   * and so does a revocation the store's lists state and a fetched one has
   * replaced. */
  if (st->nc != 0) {
    r = crl_item(c, &items, cert, issuer, st->cands, st->nc,
        st->nc == st->ns ? GCERT_SOURCE_STORE : GCERT_SOURCE_FETCHED);
    if (r != GCERT_OK) {
      goto done;
    }
    if (st->ns != 0 && st->nc != st->ns) {
      const Item * all;
      const Item * own_lists;
      int withdrawn = 0;
      for (k = 0; k < items.n; k++) {
        withdrawn |= items.v[k].unread.withdrawn;
      }
      c->no_spend = 1;
      r = crl_item(c, &items, cert, issuer, st->cands, st->ns, GCERT_SOURCE_STORE);
      c->no_spend = 0;
      if (r != GCERT_OK) {
        goto done;
      }
      all = &items.v[items.n - 2];
      own_lists = &items.v[items.n - 1];
      /* A revocation only weak evidence states is not one all of them state;
       * and a good answer a fetched weak list takes away stays away. */
      if (own_lists->limited ||
          (own_lists->r.status == GCERT_REVOCATION_REVOKED &&
              (all->r.status != GCERT_REVOCATION_REVOKED ||
                  (all->r.weak && !own_lists->r.weak))) ||
          (own_lists->r.status == GCERT_REVOCATION_GOOD && withdrawn)) {
        items.n--;
      }
    }
  }
  r = decide(c, st, &items, out);

done:
  zfree(c, items.v);
  return r;
}

/* --- A past instant ---------------------------------------------------------- */

/* Half of each kind's instants are the earliest and half the latest: the
 * first evidence after the instant is the likeliest to be good of it, and a
 * revocation is on the latest. */
#define STRONG_TIMES GCERT_REVOCATION_INSTANTS_MAX
#define WEAK_TIMES (GCERT_REVOCATION_INSTANTS_MAX / 2u)

static int time_cmp(const void * a, const void * b) {
  return cmp_i64(*(const int64_t *)a, *(const int64_t *)b);
}

/* Sort @p t, drop repeats, keep at most @p max: the first and the last. */
static size_t thin(int64_t * t, size_t n, size_t max) {
  size_t i;
  size_t m = 0;
  qsort(t, n, sizeof *t, time_cmp);
  for (i = 0; i < n; i++) {
    if (m == 0 || t[m - 1] != t[i]) {
      t[m++] = t[i];
    }
  }
  if (m > max) {
    memmove(t + max / 2, t + m - (max - max / 2), (max - max / 2) * sizeof *t);
    m = max;
  }
  return m;
}

/* The instant evidence issued at @p issued is read at: the one asked about, or
 * its own issue after that. What the clock says is yet to come is read at the
 * clock, to be refused for it. */
static int64_t read_at(const Ctx * c, int64_t issued) {
  if (issued <= c->in->at) {
    return c->in->at;
  }
  return beyond(issued, c->clock, c->skew) ? c->clock : issued;
}

/* The instants certificate @p i is read at, the one asked about first. */
static GCERT_Result instants_of(Ctx * c, size_t i, const CertState * st, int64_t ** out,
    size_t * count) {
  const size_t max = st->nc + c->in->fetched_count + 1;
  int64_t * strong = (int64_t *)zalloc(c, max, sizeof *strong);
  int64_t * weak = (int64_t *)zalloc(c, max, sizeof *weak);
  size_t ns = 0;
  size_t nw = 0;
  size_t n = 0;
  size_t k;
  int64_t * t = (int64_t *)zalloc(c, 1 + STRONG_TIMES + WEAK_TIMES, sizeof *t);

  if (strong == NULL || weak == NULL || t == NULL) {
    zfree(c, strong);
    zfree(c, weak);
    zfree(c, t);
    return GCERT_ERR_OOM;
  }
  for (k = 0; k < st->nc + c->in->fetched_count; k++) {
    const Rec * rec = k < st->nc ? st->crls[k] : c->fetched_sorted[k - st->nc];
    int64_t issued;
    uint32_t hash;
    uint32_t mgf;
    if (k < st->nc) {
      issued = rec->crl.this_update;
      hash = rec->crl.sig_hash;
      mgf = rec->crl.sig_pss.mgf_hash;
    } else {
      if (rec->kind != GCERT_EVIDENCE_OCSP || !rec->parsed ||
          gcert_ocsp_answer_time(&rec->ocsp, &c->in->path[i + 1], &c->in->path[i],
              c->lim.max_ocsp_singles, &issued) != 1) {
        continue;
      }
      hash = rec->ocsp.sig_hash;
      mgf = rec->ocsp.sig_pss.mgf_hash;
    }
    if (issued <= c->in->at || beyond(issued, c->clock, c->skew)) {
      continue;
    }
    if (gcert_revocation_weak(hash, mgf, &c->policy)) {
      weak[nw++] = issued;
    } else {
      strong[ns++] = issued;
    }
  }
  ns = thin(strong, ns, STRONG_TIMES);
  nw = thin(weak, nw, WEAK_TIMES);
  t[n++] = c->in->at;
  memcpy(t + n, strong, ns * sizeof *t);
  n += ns;
  memcpy(t + n, weak, nw * sizeof *t);
  n += nw;
  zfree(c, strong);
  zfree(c, weak);
  *out = t;
  *count = thin(t, n, 1 + STRONG_TIMES + WEAK_TIMES);
  return GCERT_OK;
}

static int before_instant(const Ctx * c, const Item * it) {
  return gcert_revocation_by(it->r.revoked_at, it->r.invalidity_date, c->in->at, c->skew);
}

/* Is @p it something to keep of one piece of evidence's own statement: a
 * revocation that stood at the instant, or one that was not read for want of a
 * verification? */
static int states(const Ctx * c, const Item * it) {
  return it->unread.revocation || it->limited ||
      (it->r.status == GCERT_REVOCATION_REVOKED && before_instant(c, it));
}

/* One OCSP response about certificate @p i, read at @p when, and again at each
 * later instant while only its responder's status is missing, which a list
 * issued after it can give. */
static GCERT_Result past_read(Ctx * c, size_t i, Items * items, Rec * rec,
    const CertState * st, int64_t when, const int64_t * times, size_t count) {
  const GCERT_X509 * cert = &c->in->path[i];
  const GCERT_X509 * issuer = &c->in->path[i + 1];
  size_t k;
  GCERT_Result r;

  c->now = when;
  r = ocsp_item(c, items, rec, cert, issuer, st->cands, st->nc, GCERT_SOURCE_EVIDENCE, 0, 0);
  for (k = 0; k < count && r == GCERT_OK &&
      items->v[items->n - 1].r.reason == GCERT_REVOCATION_RESPONDER_UNCHECKED; k++) {
    if (times[k] <= c->now) {
      continue;
    }
    c->now = times[k];
    items->n--;
    r = ocsp_item(c, items, rec, cert, issuer, st->cands, st->nc, GCERT_SOURCE_EVIDENCE, 0, 0);
  }
  return r;
}

/* The clock, for what says it was issued after that. */
static int64_t own_time(const Ctx * c, int64_t issued) {
  return beyond(issued, c->clock, c->skew) ? c->clock : issued;
}

static GCERT_Result past_ocsp(Ctx * c, size_t i, Items * items, Rec * rec,
    const CertState * st, const int64_t * times, size_t count) {
  int64_t issued = c->in->at;
  GCERT_Result r;

  if (!rec->parsed) {
    Item * it = item_add(c, items);
    if (it == NULL) {
      return GCERT_ERR_OOM;
    }
    malformed(it);
    it->source = GCERT_SOURCE_EVIDENCE;
    return GCERT_OK;
  }
  if (gcert_ocsp_answer_time(&rec->ocsp, &c->in->path[i + 1], &c->in->path[i],
          c->lim.max_ocsp_singles, &issued) < 0) {
    return GCERT_OK;  /* about other certificates */
  }
  /* What it states by itself, however old, read as of its own time; then what
   * it is worth as an answer at the instant, when that is another time. */
  if (own_time(c, issued) != read_at(c, issued)) {
    const size_t before = items->n;
    r = past_read(c, i, items, rec, st, own_time(c, issued), times, count);
    if (r != GCERT_OK) {
      return r;
    }
    if (!states(c, &items->v[before])) {
      items->n = before;
    }
  }
  return past_read(c, i, items, rec, st, read_at(c, issued), times, count);
}

/* What list @p k of @p st states of certificate @p i by itself, whether or not
 * it was in force at the instant, superseded, or a delta without its complete
 * list (GCERT_RevHook::collect). */
static GCERT_Result past_statement(Ctx * c, size_t i, Items * items, const CertState * st,
    size_t k, const int64_t * times, size_t count) {
  const GCERT_X509 * cert = &c->in->path[i];
  const GCERT_Crl * l = st->cands[k].crl;
  const size_t before = items->n;
  GCERT_CrlLookup look;
  size_t t;
  GCERT_Result r;

  if (gcert_crl_lookup(l, st->cands[k].index, cert->issuer, cert->issuer_len, cert->serial,
          cert->serial_len, &look) == GCERT_OK && !look.found) {
    return GCERT_OK;  /* it does not name the certificate */
  }
  c->hook.collect = l;
  c->now = own_time(c, l->this_update);
  r = crl_item(c, items, cert, &c->in->path[i + 1], st->cands, st->nc, GCERT_SOURCE_EVIDENCE);
  /* A list of its signer's own status may come later. */
  for (t = 0; t < count && r == GCERT_OK &&
      items->v[before].r.reason == GCERT_REVOCATION_SIGNER_UNCHECKED; t++) {
    if (times[t] <= c->now) {
      continue;
    }
    c->now = times[t];
    items->n = before;
    r = crl_item(c, items, cert, &c->in->path[i + 1], st->cands, st->nc,
        GCERT_SOURCE_EVIDENCE);
  }
  c->hook.collect = NULL;
  if (r == GCERT_OK && !states(c, &items->v[before])) {
    items->n = before;
  }
  return r;
}

/* Is @p it a hold that evidence issued since, the latest good at or before the
 * instant issued at @p released, had lifted by the instant? A release known only
 * from after it does not say that it had. A hold dated 1970-01-01 is how a
 * responder answers for a serial number never issued (RFC 6960 2.2), which no
 * list's silence says anything of. */
static int lifted(const Item * it, int64_t released) {
  /* The times an item reports are those of what expires first; a list read
   * with its delta says the hold as of the later of the two. */
  const int64_t said = it->issued > it->r.this_update ? it->issued : it->r.this_update;
  return it->r.reason_code == 6 && it->r.revoked_at != 0 && released > said;
}

/* Does the failure of @p a say more than that of @p b? Read at an instant
 * before it was issued, a list is not yet valid, which says nothing of it. */
static int informs(const Item * a, const Item * b) {
  const int early_a = a->r.reason == GCERT_REVOCATION_NOT_YET_VALID;
  const int early_b = b->r.reason == GCERT_REVOCATION_NOT_YET_VALID;
  return early_a != early_b ? early_b : bad_cmp(a, b) < 0;
}

/* What the answers read at every instant come to (revocation.h, "A past
 * instant"). */
static GCERT_Result decide_past(Ctx * c, CertState * st, const Items * items,
    GCERT_RevocationOutcome * out) {
  const Item * rev = NULL;
  const Item * good = NULL;
  const Item * bad = NULL;
  const Item * pick = NULL;
  int64_t released = INT64_MIN;
  int strong_revocation = 0;
  int limited = 0;
  int naming = 0;
  size_t i;

  st->put_off = 0;
  st->asked_issuer = NULL;
  for (i = 0; i < items->n; i++) {
    const Item * it = &items->v[i];
    limited |= it->limited;
    naming |= it->unread.revocation;
    if (it->r.status == GCERT_REVOCATION_REVOKED) {
      /* The status is read again below, once every good is known. */
    } else if (it->r.status == GCERT_REVOCATION_GOOD) {
      if (it->issued > released && !beyond(it->issued, c->in->at, c->skew)) {
        released = it->issued;
      }
      /* One that states a later revocation says more than one that does not. */
      if (good == NULL || (it->r.revoked_at != 0) > (good->r.revoked_at != 0) ||
          ((it->r.revoked_at != 0) == (good->r.revoked_at != 0) && good_cmp(it, good) < 0)) {
        good = it;
      }
    } else if (!it->limited && (bad == NULL || informs(it, bad))) {
      bad = it;
    }
  }
  for (i = 0; i < items->n; i++) {
    const Item * it = &items->v[i];
    /* Stronger evidence of a revocation: one in effect, or a later date for
     * it, which an answer called good states. */
    strong_revocation |= (it->r.status == GCERT_REVOCATION_REVOKED && !it->r.weak &&
                             before_instant(c, it) && !lifted(it, released)) ||
        (it->r.status == GCERT_REVOCATION_GOOD && it->r.revoked_at != 0);
  }
  for (i = 0; i < items->n; i++) {
    const Item * it = &items->v[i];
    /* One dated after the instant is here only from what may only revoke, or
     * stale: it changes nothing. */
    if (it->r.status != GCERT_REVOCATION_REVOKED || !before_instant(c, it)) {
      continue;
    }
    if (it->r.weak && strong_revocation) {
      /* What may only revoke changes nothing that stronger evidence says of a
       * revocation, its date included. */
    } else if (lifted(it, released)) {
      /* A hold lifted by the instant. */
    } else if (rev == NULL || rev_cmp(it, rev) < 0) {
      rev = it;
    }
  }
  memset(out, 0, sizeof *out);
  out->reason_code = GCERT_REVOCATION_NO_REASON;
  out->unread = naming ? GCERT_UNREAD_REVOCATION : limited ? GCERT_UNREAD_OTHER
                                                            : GCERT_UNREAD_NONE;
  if (rev != NULL) {
    out->status = GCERT_OUTCOME_REVOKED;
    pick = rev;
    out->weak = rev->r.weak;
  } else if (naming || (good == NULL && limited)) {
    out->status = GCERT_OUTCOME_UNCHECKED;
    out->reason = GCERT_REVOCATION_LIMIT;
  } else if (good != NULL) {
    out->status = GCERT_OUTCOME_GOOD;
    pick = good;
  } else {
    out->status = GCERT_OUTCOME_UNCHECKED;
    pick = bad;
    if (bad != NULL) {
      out->reason = bad->r.reason;
    }
  }
  if (pick != NULL) {
    if (pick == rev || pick->r.revoked_at != 0) {
      out->revoked_at = pick->r.revoked_at;
      out->reason_code = pick->r.reason_code;
      out->invalidity_date = pick->r.invalidity_date;
    }
    out->source = pick->source;
    out->expires = pick->r.expires;
    if (pick->r.responder != NULL) {
      out->responder = own_copy(c->res, pick->r.responder, pick->r.responder_len);
      if (out->responder == NULL) {
        return GCERT_ERR_OOM;
      }
      out->responder_len = pick->r.responder_len;
      st->asked_issuer = pick->r.responder_issuer;
      st->asked_issuer_len = pick->r.responder_issuer_len;
    }
  }
  return GCERT_OK;
}

/* Certificate @p i at the instant asked about: every list and response, read
 * at each time some evidence was issued. */
static GCERT_Result evaluate_past(Ctx * c, size_t i, CertState * st,
    GCERT_RevocationOutcome * out) {
  Items items;
  int64_t * times = NULL;
  size_t count = 0;
  size_t k;
  GCERT_Result r;

  memset(&items, 0, sizeof items);
  c->subject = i;
  c->hook.subject = &c->in->path[i];
  c->hook.after_for = c->in->evidence_after_at ? &c->in->path[i] : NULL;
  c->vouch = c->pool_count - i - 1;
  if (c->pool_count != 0) {
    memset(c->standings, 0, c->pool_count);
  }
  r = instants_of(c, i, st, &times, &count);
  /* Read together, a newer list takes an older one's place, and one past its
   * freshness is left out. What a list states revoked does not end that way,
   * so each is first asked by itself: the budget goes on what can refuse. */
  for (k = 0; k < st->nc && r == GCERT_OK; k++) {
    r = past_statement(c, i, &items, st, k, times, count);
  }
  for (k = 0; k < count && r == GCERT_OK && st->nc != 0; k++) {
    c->now = times[k];
    r = crl_item(c, &items, &c->in->path[i], &c->in->path[i + 1], st->cands, st->nc,
        GCERT_SOURCE_EVIDENCE);
  }
  for (k = 0; k < c->in->fetched_count && r == GCERT_OK; k++) {
    Rec * f = c->fetched_sorted[k];
    if (f->kind == GCERT_EVIDENCE_OCSP) {
      r = past_ocsp(c, i, &items, f, st, times, count);
    } else if (!f->parsed) {
      Item * it = item_add(c, &items);
      if (it == NULL) {
        r = GCERT_ERR_OOM;
      } else {
        malformed(it);
        it->source = GCERT_SOURCE_EVIDENCE;
      }
    }
  }
  if (r == GCERT_OK) {
    r = decide_past(c, st, &items, out);
  }
  c->now = c->clock;
  c->hook.subject = NULL;
  zfree(c, times);
  zfree(c, items.v);
  return r;
}

/* Why evidence @p rec, alone, does not settle certificate @p i. */
static GCERT_Result why_unused(Ctx * c, size_t i, const CertState * st, Rec * rec,
    Items * items, GCERT_RevocationReason * why) {
  const GCERT_X509 * cert = &c->in->path[i];
  const GCERT_X509 * issuer = &c->in->path[i + 1];
  GCERT_Result r;
  int64_t issued = c->in->at;

  *why = GCERT_REVOCATION_MALFORMED;
  if (!rec->parsed) {
    return GCERT_OK;
  }
  items->n = 0;
  c->subject = i;
  c->hook.subject = cert;
  c->hook.after_for = c->in->evidence_after_at ? cert : NULL;
  c->vouch = c->pool_count - i - 1;
  if (c->pool_count != 0) {
    memset(c->standings, 0, c->pool_count);
  }
  if (rec->kind == GCERT_EVIDENCE_OCSP) {
    (void)gcert_ocsp_answer_time(&rec->ocsp, issuer, cert, c->lim.max_ocsp_singles, &issued);
    c->now = read_at(c, issued);
    r = ocsp_item(c, items, rec, cert, issuer, st->cands, st->nc, GCERT_SOURCE_EVIDENCE, 0, 0);
  } else {
    GCERT_CrlCandidate one;
    one.crl = &rec->crl;
    one.index = rec->index;
    c->now = read_at(c, rec->crl.this_update);
    r = crl_item(c, items, cert, issuer, &one, 1, GCERT_SOURCE_EVIDENCE);
  }
  c->now = c->clock;
  c->hook.subject = NULL;
  if (r == GCERT_OK) {
    const Item * it = &items->v[0];
    *why = it->limited ? GCERT_REVOCATION_LIMIT
        : it->r.status == GCERT_REVOCATION_UNUSABLE ? it->r.reason : GCERT_REVOCATION_NONE;
  }
  return r;
}

/* GCERT_RevocationResult::unused, for what the outcomes leave unchecked. */
static GCERT_Result report_unused(Ctx * c, size_t checked, const CertState * states) {
  ResultImpl * res = c->res;
  const size_t evidence = c->in->fetched_count;
  Items items;
  size_t unchecked = 0;
  size_t n = 0;
  size_t i;
  size_t e;
  GCERT_Result r = GCERT_OK;

  for (i = 0; i < checked; i++) {
    unchecked += res->outcomes[i].status == GCERT_OUTCOME_UNCHECKED;
  }
  if (unchecked == 0 || evidence == 0) {
    return GCERT_OK;
  }
  res->unused = (GCERT_RevocationUnused *)gcert_wiped_calloc(c->alloc, unchecked * evidence,
      sizeof *res->unused);
  if (res->unused == NULL) {
    return GCERT_ERR_OOM;
  }
  memset(&items, 0, sizeof items);
  for (i = 0; i < checked && r == GCERT_OK; i++) {
    if (res->outcomes[i].status != GCERT_OUTCOME_UNCHECKED) {
      continue;
    }
    for (e = 0; e < evidence && r == GCERT_OK; e++) {
      res->unused[n].position = i;
      res->unused[n].evidence = e;
      r = why_unused(c, i, &states[i], &c->fetched[e], &items, &res->unused[n].reason);
      n++;
    }
  }
  zfree(c, items.v);
  res->pub.unused = res->unused;
  res->pub.unused_count = n;
  return r;
}

static GCERT_Result validate(const GCERT_RevocationCheck * in, const GCERT_Limits * lim) {
  size_t i;
  size_t j;
  if (in->path == NULL || in->path_len == 0 ||
      (in->staples == NULL && in->staple_count != 0) ||
      (in->fetched == NULL && in->fetched_count != 0) ||
      (in->local_responders == NULL && in->local_count != 0) ||
      (in->pool == NULL && in->pool_count != 0) ||
      (in->pool_lens == NULL && in->pool_count != 0) ||
      (in->scope != GCERT_SCOPE_PATH && in->scope != GCERT_SCOPE_LEAF)) {
    return GCERT_ERR_INVALID;
  }
  /* Every count before any element is read, and without a sum that can
   * wrap: the pool and the non-anchor certificates share max_chain_pool,
   * and one more slot than that is allocated. */
  if (in->path_len > GCERT_X509_CHAIN_MAX + 2 || in->staple_count > GCERT_REVOCATION_ANSWERS_MAX ||
      in->fetched_count > GCERT_REVOCATION_ANSWERS_MAX ||
      in->pool_count > lim->max_chain_pool ||
      in->path_len - 1 > lim->max_chain_pool - in->pool_count) {
    return GCERT_ERR_LIMIT;
  }
  for (i = 0; i < in->path_len; i++) {
    const GCERT_X509 * x = &in->path[i];
    if (x->der == NULL || x->tbs == NULL || x->subject == NULL || x->issuer == NULL ||
        x->serial == NULL || x->key_bits == NULL) {
      return GCERT_ERR_INVALID;
    }
  }
  for (i = 0; i < in->local_count; i++) {
    if (in->local_responders[i].responder == NULL) {
      return GCERT_ERR_INVALID;
    }
  }
  for (i = 0; i < in->staple_count; i++) {
    const GCERT_RevocationAnswer * a = &in->staples[i];
    if (a->position >= in->path_len || a->kind != GCERT_EVIDENCE_OCSP ||
        (a->der == NULL && a->len != 0)) {
      return GCERT_ERR_INVALID;
    }
    for (j = 0; j < i; j++) {
      if (in->staples[j].position == a->position) {
        return GCERT_ERR_INVALID;
      }
    }
  }
  for (i = 0; i < in->fetched_count; i++) {
    const GCERT_RevocationAnswer * a = &in->fetched[i];
    if (a->position >= in->path_len ||
        (a->kind != GCERT_EVIDENCE_OCSP && a->kind != GCERT_EVIDENCE_CRL) ||
        (a->der == NULL && a->len != 0) ||
        (a->nonce == NULL ? a->nonce_len != 0
                          : a->nonce_len == 0 || a->nonce_len > GCERT_OCSP_NONCE_MAX)) {
      return GCERT_ERR_INVALID;
    }
  }
  for (i = 0; i < in->pool_count; i++) {
    if (in->pool[i] == NULL) {
      return GCERT_ERR_INVALID;
    }
  }
  return GCERT_OK;
}

/* What a check of a past instant asks of its input, and a check of the present
 * of its. */
static GCERT_Result validate_past(const GCERT_RevocationCheck * in, int64_t now,
    int64_t skew) {
  size_t i;
  if (in->at == 0) {
    return in->evidence_count == 0 ? GCERT_OK : GCERT_ERR_INVALID;
  }
  if (in->store != NULL || in->staple_count != 0 || in->fetched_count != 0 ||
      (in->evidence == NULL && in->evidence_count != 0) || beyond(in->at, now, skew)) {
    return GCERT_ERR_INVALID;
  }
  if (in->evidence_count > GCERT_REVOCATION_ANSWERS_MAX) {
    return GCERT_ERR_LIMIT;
  }
  for (i = 0; i < in->evidence_count; i++) {
    const GCERT_RevocationEvidence * e = &in->evidence[i];
    if ((e->kind != GCERT_EVIDENCE_OCSP && e->kind != GCERT_EVIDENCE_CRL) ||
        (e->der == NULL && e->len != 0) || beyond(e->proven_at, now, skew)) {
      return GCERT_ERR_INVALID;
    }
  }
  return GCERT_OK;
}

static void ctx_free(Ctx * c) {
  size_t i;
  if (c->staples != NULL) {
    for (i = 0; i < c->in->staple_count; i++) {
      rec_clear(&c->staples[i]);
    }
  }
  if (c->fetched != NULL) {
    for (i = 0; i < c->in->fetched_count; i++) {
      rec_clear(&c->fetched[i]);
      zfree(c, c->fetched[i].wrapped);
    }
  }
  zfree(c, c->evidence);
  zfree(c, c->cmemo);
  zfree(c, c->staples);
  zfree(c, c->fetched);
  zfree(c, c->fetched_sorted);
  for (i = 0; i < c->srec_count; i++) {
    zfree(c, c->srecs[i]);
  }
  zfree(c, c->srecs);
  if (c->held_count != 0) {
    gcert_revstore_unref(c->in->store, c->held, c->held_count);
  }
  zfree(c, c->held);
  zfree(c, c->srec_table);
  zfree(c, c->standings);
  zfree(c, c->pool_x);
  zfree(c, c->pool_ok);
  zfree(c, (void *)c->pool);
  zfree(c, c->pool_lens);
}

/* What became of the fetched answers. */
typedef struct Kept {
  size_t held;                    /* passed, and the store holds them */
  size_t refused;                 /* passed, and the store does not: it had no room */
  GCERT_Result why;               /* its refusal */
} Kept;

/* Add to the store what was fetched and made usable by its own check for
 * this path (a signer accepted, in scope, fresh or a permanent revocation,
 * a nonce that matched), with
 * what was learned of its signature, in the canonical order so that the
 * store's contents do not depend on the order of the answers. */
static void store_fetched(Ctx * c, Kept * kept) {
  size_t i;
  for (i = 0; i < c->in->fetched_count; i++) {
    Rec * f = c->fetched_sorted[i];
    GCERT_RevEntry * e = NULL;
    GCERT_Result r;
    size_t m;
    if (!f->parsed || !f->usable) {
      continue;
    }
    if (!f->accepted && !f->acknowledged) {
      /* As an application adds one: a check that reads it there verifies it. */
      r = gcert_revstore_add(c->in->store, f->kind, f->der, f->len, GCERT_STORE_FETCHED, c->now,
          NULL, NULL, 0, NULL);
      kept->held += r == GCERT_OK;
      kept->refused += r != GCERT_OK;
      if (r != GCERT_OK) {
        kept->why = r;
      }
      continue;
    }
    for (m = 0; m < f->memo_count && !f->memo[m].ok; m++) {
    }
    r = gcert_revstore_add(c->in->store, f->kind, f->der, f->len, GCERT_STORE_FETCHED, c->now,
        NULL, m < f->memo_count ? f->memo[m].key : NULL, !f->accepted, &e);
    if (r != GCERT_OK) {
      kept->why = r;
      kept->refused++;
    }
    if (e == NULL) {
      continue;
    }
    kept->held++;
    for (m = 0; m < f->memo_count; m++) {
      gcert_revstore_memo_put(c->in->store, e, f->memo[m].key, f->memo[m].ok, c->now);
    }
    gcert_revstore_unref(c->in->store, &e, 1);
  }
}

static GCERT_PathVerdict verdict_of(const GCERT_RevocationOutcome * outcomes, size_t checked,
    int soft_fail) {
  int any_revoked = 0;
  int any_bad = 0;
  int any_unchecked = 0;
  int any_unread = 0;
  size_t i;
  for (i = 0; i < checked; i++) {
    const GCERT_RevocationOutcome * o = &outcomes[i];
    if (o->status == GCERT_OUTCOME_REVOKED) {
      any_revoked = 1;
    } else if (o->status != GCERT_OUTCOME_GOOD) {
      any_unchecked = 1;
      any_unread |= o->unread == GCERT_UNREAD_REVOCATION;
    }
    any_bad |= o->bad_staple;
  }
  return any_revoked ? GCERT_PATH_REVOKED
       : any_bad ? GCERT_PATH_BAD_STAPLE
       : any_unread ? GCERT_PATH_UNREAD_REVOCATION
       : !any_unchecked ? GCERT_PATH_CHECKED
       : soft_fail ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD;
}

/* The second reading must not touch the store: what it says of each entry is
 * copied out, and the Rec is cut loose from it. The references are still the
 * check's (Ctx::held), so the views stay good. */
static void detach(Ctx * c) {
  size_t i;
  size_t m;
  for (i = 0; i < c->srec_count; i++) {
    Rec * rec = c->srecs[i];
    unsigned char keys[LOCAL_MEMO][32];
    int ok[LOCAL_MEMO];
    rec->outdated = gcert_revstore_outdated(c->in->store, rec->entry);
    rec->known = gcert_revstore_known(c->in->store, rec->entry);
    rec->memo_count = gcert_revstore_memo_copy(c->in->store, rec->entry, keys, ok, LOCAL_MEMO);
    for (m = 0; m < rec->memo_count; m++) {
      memcpy(rec->memo[m].key, keys[m], 32);
      rec->memo[m].ok = ok[m];
    }
    rec->entry = NULL;
  }
}

/* GCERT_RevocationPolicy::refuse_p256_ca_keys, over a check that is complete
 * without it: its outcomes, targets, verdict, count and what it put into the
 * store are all decided, and stay as the result's unrefused view. Each
 * certificate that came out good, or rests partly on a good staple, is then
 * evaluated again with the setting, with a signature budget of its own and no
 * way to the store, and the outcome and verdict are made worse where that says
 * less (gcert_refuse_merge). */
static GCERT_Result refuse_keys(Ctx * c, size_t checked, CertState * states) {
  ResultImpl * res = c->res;
  const GCERT_RevocationCheck * in = c->in;
  GCERT_Result r = GCERT_OK;
  size_t i;

  res->unrefused = (GCERT_RevocationOutcome *)gcert_wiped_calloc(c->alloc,
      res->pub.outcome_count, sizeof *res->unrefused);
  if (res->unrefused == NULL) {
    return GCERT_ERR_OOM;
  }
  memcpy(res->unrefused, res->outcomes, res->pub.outcome_count * sizeof *res->unrefused);
  res->pub.unrefused_outcomes = res->unrefused;

  if (in->store != NULL) {
    detach(c);
  }
  c->apart = *in;
  c->apart.store = NULL;
  c->in = &c->apart;
  c->policy.refuse_p256_ca_keys = 1;
  c->hook.crl_used = NULL;
  c->hook.defer_stale = 1;  /* what is stale calls nothing good */
  memset(c->spent, 0, sizeof c->spent);
  memset(c->spent_by, 0, sizeof c->spent_by);
  for (i = 0; i < checked && r == GCERT_OK; i++) {
    const GCERT_RevocationOutcome * was = &res->unrefused[i];
    GCERT_RevocationOutcome now;
    if (was->status == GCERT_OUTCOME_REVOKED ||
        (was->status != GCERT_OUTCOME_GOOD && was->staple_status == GCERT_STAPLE_NONE)) {
      continue;
    }
    r = in->at != 0 ? evaluate_past(c, i, &states[i], &now) : evaluate(c, i, &states[i], &now);
    if (r == GCERT_OK) {
      gcert_refuse_merge(was, &now, &res->outcomes[i]);
    }
  }
  c->in = in;
  res->pub.verdict = verdict_of(res->outcomes, checked, c->policy.soft_fail);
  return r;
}

/* @p refuse: whether to apply refuse_p256_ca_keys, for a caller that reads
 * the outcomes. */
static GCERT_Result check_path(const GCERT_RevocationCheck * in, int64_t now,
    GCERT_RevocationResult ** out, Kept * kept, int refuse) {
  Ctx c;
  ResultImpl * res = NULL;
  GCERT_Result r;
  size_t n;
  size_t checked = 0;
  CertState * states = NULL;
  size_t i;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (in == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(&c, 0, sizeof c);
  c.in = in;
  c.alloc = in->alloc != NULL ? in->alloc : gcert_allocator_default();
  c.now = now;
  gcert_revocation_limits(in->limits, &c.lim);
  r = validate(in, &c.lim);
  if (r != GCERT_OK) {
    return r;
  }
  gcert_revocation_policy_default(&c.policy);
  if (in->policy != NULL) {
    c.policy = *in->policy;
  }
  c.policy.refuse_p256_ca_keys = 0;  /* refuse_keys, once everything is done */
  c.clock = now;
  {
    GCERT_RevocationPolicy resolved;
    gcert_revocation_policy_resolve(&c.policy, &resolved);
    c.skew = resolved.clock_skew;
  }
  r = validate_past(in, now, c.skew);
  if (r != GCERT_OK) {
    return r;
  }
  if (in->at != 0) {
    /* The evidence is read as fetched answers are, whatever position. */
    c.evidence = (GCERT_RevocationAnswer *)zalloc(&c, in->evidence_count, sizeof *c.evidence);
    if (c.evidence == NULL) {
      return GCERT_ERR_OOM;
    }
    for (i = 0; i < in->evidence_count; i++) {
      c.evidence[i].kind = in->evidence[i].kind;
      c.evidence[i].der = in->evidence[i].der;
      c.evidence[i].len = in->evidence[i].len;
    }
    c.apart = *in;
    c.apart.fetched = c.evidence;
    c.apart.fetched_count = in->evidence_count;
    in = &c.apart;
    c.in = in;
  }
  if (in->store != NULL) {
    (void)gcert_revstore_serve(in->store, &c.policy);  /* fails only without a store */
  }
  c.budget = in->max_revocation_checks != 0 ? in->max_revocation_checks
                                            : GCERT_REVOCATION_CHECKS_DEFAULT;
  c.hook.ctx = &c;
  c.hook.crl_sig = hook_crl;
  c.hook.ocsp_sig = hook_ocsp;
  c.hook.cert_sig = hook_cert;
  c.hook.crl_used = hook_used;
  c.hook.outdated = hook_outdated;
  c.hook.known = hook_known;
  c.hook.standing = hook_standing;
  c.hook.vouch = &c.vouch;
  c.hook.refused = &c.refused;
  c.hook.weighing = hook_weighing;
  c.hook.at = in->at;
  c.hook.unproven = hook_unproven;
  n = in->path_len;
  checked = in->scope == GCERT_SCOPE_LEAF ? (n > 1 ? 1 : 0) : n - 1;

  res = (ResultImpl *)gcert_wiped_calloc(c.alloc, 1, sizeof *res);
  if (res == NULL) {
    zfree(&c, c.evidence);
    return GCERT_ERR_OOM;
  }
  res->alloc = c.alloc;
  c.res = res;
  res->outcomes = (GCERT_RevocationOutcome *)gcert_wiped_calloc(c.alloc, n,
      sizeof *res->outcomes);
  res->target_cap = 3 * (n - 1);
  res->targets = (GCERT_RevocationTarget *)gcert_wiped_calloc(c.alloc, res->target_cap,
      sizeof *res->targets);
  c.staples = (Rec *)zalloc(&c, in->staple_count, sizeof *c.staples);
  c.fetched = (Rec *)zalloc(&c, in->fetched_count, sizeof *c.fetched);
  c.fetched_sorted = (Rec **)zalloc(&c, in->fetched_count, sizeof *c.fetched_sorted);
  c.pool_x = (GCERT_X509 *)zalloc(&c, in->pool_count, sizeof *c.pool_x);
  c.pool_ok = (int *)zalloc(&c, in->pool_count, sizeof *c.pool_ok);
  c.pool = (const void **)zalloc(&c, in->pool_count + n, sizeof *c.pool);
  c.pool_lens = (size_t *)zalloc(&c, in->pool_count + n, sizeof *c.pool_lens);
  c.standings = (unsigned char *)zalloc(&c, in->pool_count + n, 1);
  if (res->outcomes == NULL || res->targets == NULL || c.staples == NULL || c.fetched == NULL ||
      c.fetched_sorted == NULL || c.pool_x == NULL || c.pool_ok == NULL || c.pool == NULL ||
      c.pool_lens == NULL || c.standings == NULL) {
    r = GCERT_ERR_OOM;
    goto fail;
  }
  res->pub.outcomes = res->outcomes;
  res->pub.outcome_count = n;
  res->pub.targets = res->targets;

  for (i = 0; i < in->pool_count; i++) {
    c.pool[c.pool_count] = in->pool[i];
    c.pool_lens[c.pool_count] = in->pool_lens[i];
    c.pool_count++;
    c.pool_ok[i] = gcert_x509_parse(in->pool[i], in->pool_lens[i], &c.pool_x[i]) == GCERT_OK &&
        c.pool_x[i].subject != NULL && c.pool_x[i].issuer != NULL;
  }
  /* From the anchor's side down, so that those above any one of them come before
   * it (evaluate). */
  for (i = n - 1; i-- > 0;) {
    c.pool[c.pool_count] = in->path[i].der;
    c.pool_lens[c.pool_count] = in->path[i].der_len;
    c.pool_count++;
  }
  for (i = 0; i < in->staple_count; i++) {
    Rec * s = &c.staples[i];
    s->kind = GCERT_EVIDENCE_OCSP;
    s->origin = ORIGIN_STAPLE;
    s->der = in->staples[i].der;
    s->len = in->staples[i].len;
    s->position = in->staples[i].position;
    r = rec_parse(&c, s);
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  for (i = 0; i < in->fetched_count; i++) {
    Rec * f = &c.fetched[i];
    f->kind = in->fetched[i].kind;
    f->origin = ORIGIN_FETCHED;
    f->der = in->fetched[i].der;
    f->len = in->fetched[i].len;
    f->position = in->fetched[i].position;
    f->nonce = in->fetched[i].nonce;
    f->nonce_len = in->fetched[i].nonce_len;
    f->proven_at = in->at != 0 ? in->evidence[i].proven_at : 0;
    r = rec_parse(&c, f);
    if (r != GCERT_OK) {
      goto fail;
    }
    c.fetched_sorted[i] = f;
  }
  qsort(c.fetched_sorted, in->fetched_count, sizeof *c.fetched_sorted, rec_cmp);

  states = (CertState *)zalloc(&c, checked, sizeof *states);
  if (states == NULL) {
    r = GCERT_ERR_OOM;
    goto fail;
  }
  /* What is in force for every certificate, before what is stale for any: the
   * budget is one, and stale evidence, of which there may be any amount, must
   * not spend what answers in force need. */
  c.hook.defer_stale = in->at == 0;
  for (i = 0; i < checked; i++) {
    r = collect(&c, i, &states[i]);
    if (r == GCERT_OK) {
      r = in->at != 0 ? evaluate_past(&c, i, &states[i], &res->outcomes[i])
                      : evaluate(&c, i, &states[i], &res->outcomes[i]);
    }
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  c.hook.defer_stale = 0;
  for (i = 0; i < checked; i++) {
    const CertState * st = &states[i];
    if (!st->put_off || (res->outcomes[i].status == GCERT_OUTCOME_REVOKED &&
            !res->outcomes[i].weak)) {
      continue;  /* none, or it could change nothing */
    }
    r = evaluate(&c, i, &states[i], &res->outcomes[i]);
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  for (i = 0; i < n; i++) {
    GCERT_RevocationOutcome * o = &res->outcomes[i];
    if (i >= checked) {
      /* Never read: a staple offered for it is unjudged. */
      size_t k;
      o->status = GCERT_OUTCOME_NOT_CHECKED;
      o->reason_code = GCERT_REVOCATION_NO_REASON;
      for (k = 0; k < in->staple_count; k++) {
        if (in->staples[k].position == i) {
          o->staple_status = GCERT_STAPLE_UNJUDGED;
        }
      }
      continue;
    }
    r = targets_for(&c, i, &states[i], o);
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  res->pub.verdict = verdict_of(res->outcomes, checked, c.policy.soft_fail);
  refuse = refuse && in->policy != NULL && in->policy->refuse_p256_ca_keys;
  if (in->at != 0 && !refuse) {
    r = report_unused(&c, checked, states);
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  res->pub.unrefused_verdict = res->pub.verdict;
  res->pub.unrefused_outcomes = res->outcomes;
  res->pub.checks = c.spent[0] + c.spent[1];
  if (res->pub.target_count == 0) {
    res->pub.targets = NULL;
  }
  if (in->store != NULL) {
    store_fetched(&c, kept);
    res->pub.not_stored = kept->refused;
  }
  if (refuse) {
    r = refuse_keys(&c, checked, states);
    if (r == GCERT_OK && in->at != 0) {
      r = report_unused(&c, checked, states);
    }
    if (r != GCERT_OK) {
      goto fail;
    }
  }
  states_free(&c, states, checked);
  ctx_free(&c);
  *out = &res->pub;
  return GCERT_OK;

fail:
  states_free(&c, states, checked);
  ctx_free(&c);
  gcert_revocation_result_free(&res->pub);
  return r;
}

GCERT_Result gcert_revocation_check_path(const GCERT_RevocationCheck * in, int64_t now,
    GCERT_RevocationResult ** out) {
  Kept kept = {0, 0, GCERT_OK};
  return check_path(in, now, out, &kept, 1);
}

GCERT_Result gcert_revstore_add_fetched(const GCERT_RevocationCheck * in, int64_t now,
    size_t * held) {
  Kept kept = {0, 0, GCERT_OK};
  GCERT_RevocationResult * result = NULL;
  GCERT_Result r;
  if (held != NULL) {
    *held = 0;
  }
  if (in == NULL || in->store == NULL) {
    return GCERT_ERR_INVALID;
  }
  /* It hands no outcome back, so there is nothing to refuse. */
  r = check_path(in, now, &result, &kept, 0);
  gcert_revocation_result_free(result);
  if (held != NULL) {
    *held = kept.held;
  }
  return r != GCERT_OK ? r : kept.why;
}
