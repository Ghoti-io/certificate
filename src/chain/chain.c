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
 * Path building. The search is in this file; the verdict is
 * gcert_x509_path's, which is called on every candidate that reaches an
 * anchor.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/chain.h>

#include "chain_int.h"
#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../trust/trust_int.h"
#include "../x509/policy_int.h"

#include <stdint.h>
#include <string.h>

typedef struct Node {
  GCERT_X509 x;  /* points into the caller's bytes, and into itself (ECDSA) */
  const unsigned char * der;
  size_t len;
  int ok;        /* parsed */
} Node;

/* What one certificate's issuer name matched among the anchors, worked out
 * the first time the search reaches that certificate. */
typedef struct Anchors {
  int done;
  size_t count;
  size_t cand[64];
} Anchors;

/* One signature already checked: the certificate by where its bytes are (the
 * pool holds no certificate twice), the signer's key by what it is, since a
 * pool of different certificates carrying one key is the cheap way to ask for
 * the same work again. */
typedef struct Checked {
  const unsigned char * cert;
  const unsigned char * spki;
  size_t spki_len;
  GCERT_Result result;
} Checked;

/* Most signatures remembered by one build. Every one the search asks for costs
 * an attempt, so the default budget never fills this; past it, under a larger
 * budget, a signature is checked again rather than remembered. */
#define CHECKED_MAX 512u

typedef struct Search {
  const GCERT_TrustStore * store;
  Node * pool;
  size_t n;
  /* Each name comparison is made at most once per build. Comparing two
   * names prepares their strings (RFC 4518), and a hostile pool can make
   * that cost milliseconds a pair while the search revisits the same
   * certificates by many paths; remembering the answers bounds the name
   * work by the number of certificates rather than the number of attempts.
   * issued[c * n + i]: 0 not yet asked, 1 pool[i]'s subject is node c's
   * issuer name, 2 it is not; node c is pool[c], and c == n is the leaf.
   * anchors[c]: the same, against the trust store. */
  unsigned char * issued;
  Anchors * anchors;
  const GCERT_X509 * leaf;
  const unsigned char * leaf_der;
  size_t leaf_len;
  int64_t t;
  unsigned purpose;
  const GCERT_PolicyInputs * policy;
  const GCERT_Limits * limits;
  GCERT_PolicySet * policies;
  int limited;   /* a candidate was refused with GCERT_ERR_LIMIT */
  int refusable; /* the path found holds a P-256 CA key */
  uint32_t budget;
  uint32_t used;
  size_t path[GCERT_X509_CHAIN_MAX];
  GCERT_ChainFailure best;
  GCERT_Result hard;   /* GCERT_OK, or the error that stopped the search */
  GCERT_Chain * out;
  GCERT_ChainSigFn sig; /* every signature, or NULL to verify directly */
  void * sig_ctx;
  Checked * checked;
  size_t checked_count;
  size_t checked_cap;
} Search;

/* Priorities: a path that reached an anchor and was refused says the most. */
static int weight(GCERT_ChainFailure f) {
  switch (f) {
    case GCERT_CHAIN_UNKNOWN_ISSUER:
      return 1;
    case GCERT_CHAIN_BAD_SIGNATURE:
      return 2;
    case GCERT_CHAIN_EXPIRED:
    case GCERT_CHAIN_NOT_YET_VALID:
      return 3;
    case GCERT_CHAIN_REJECTED:
      return 4;
    case GCERT_CHAIN_NONE:
      break;
  }
  return 0;
}

static void note(Search * s, GCERT_ChainFailure f) {
  if (weight(f) > weight(s->best)) {
    s->best = f;
  }
}

/* GCERT_CHAIN_NONE when @p x is in force at @p t. */
static GCERT_ChainFailure window(const GCERT_X509 * x, int64_t t) {
  if (t < x->not_before) {
    return GCERT_CHAIN_NOT_YET_VALID;
  }
  if (t > x->not_after) {
    return GCERT_CHAIN_EXPIRED;
  }
  return GCERT_CHAIN_NONE;
}

static int spend(Search * s) {
  if (s->used >= s->budget) {
    s->hard = GCERT_ERR_LIMIT;
    return 0;
  }
  s->used++;
  return 1;
}

/* Every signature of one build, the search's and the path validation's, asked
 * once. What is remembered is the result itself, so a signature that was
 * refused is refused again with the same code. */
static GCERT_Result checked_sig(void * ctx, const GCERT_X509 * cert, const GCERT_X509 * signer) {
  Search * s = ctx;
  GCERT_Result r;
  size_t i;
  for (i = 0; i < s->checked_count; i++) {
    const Checked * k = &s->checked[i];
    if (k->cert == cert->der &&
        gcert_der_eq(k->spki, k->spki_len, signer->spki, signer->spki_len)) {
      return k->result;
    }
  }
  r = s->sig != NULL ? s->sig(s->sig_ctx, cert, signer) : gcert_x509_signed_by(cert, signer);
  /* Out of memory is not an answer about the signature. */
  if (r != GCERT_ERR_OOM && s->checked_count < s->checked_cap) {
    Checked * k = &s->checked[s->checked_count++];
    k->cert = cert->der;
    k->spki = signer->spki;
    k->spki_len = signer->spki_len;
    k->result = r;
  }
  return r;
}

/* 1 when the signature verified. Running out of memory is not "it did not":
 * it is set aside as what ends the search. */
static int sig_ok(Search * s, const GCERT_X509 * cert, const GCERT_X509 * signer) {
  GCERT_Result r = checked_sig(s, cert, signer);
  if (r == GCERT_ERR_OOM) {
    s->hard = r;
  }
  return r == GCERT_OK;
}

static int rank_of(const GCERT_X509 * child, const GCERT_X509 * issuer) {
  if (child->aki == NULL || issuer->ski == NULL) {
    return 1;
  }
  return gcert_der_eq(child->aki, child->aki_len, issuer->ski, issuer->ski_len) ? 0 : 2;
}

static int in_path(const Search * s, size_t depth, size_t index) {
  size_t i;
  for (i = 0; i < depth; i++) {
    if (s->path[i] == index) {
      return 1;
    }
  }
  return 0;
}

/* A candidate issuer the search for a path without a refused key passes over,
 * before its signature is verified. It is charged the one attempt that
 * verification would have been. */
static int key_refused(const Search * s, const GCERT_X509 * ca) {
  return gcert_ca_key_refused(ca, s->policy != NULL && s->policy->refuse_p256_ca_keys);
}

/* The path is complete up to an anchor: ask gcert_x509_path, and on a
 * refusal say why as well as the times let us. */
static int try_anchor(Search * s, size_t depth, size_t anchor_index) {
  const Anchor * a = s->store->v[anchor_index];
  const void * mids[GCERT_X509_CHAIN_MAX];
  size_t lens[GCERT_X509_CHAIN_MAX];
  size_t i;
  GCERT_Result result;

  /* path[] was filled from the leaf upward; gcert_x509_path wants the
   * anchor's side first. */
  for (i = 0; i < depth; i++) {
    mids[i] = s->pool[s->path[depth - 1u - i]].der;
    lens[i] = s->pool[s->path[depth - 1u - i]].len;
  }
  if (!spend(s)) {
    return 0;
  }
  /* The validation asks for every link's signature again, and gets the answers
   * the search was given. */
  result = gcert_x509_path_sig(s->leaf_der, s->leaf_len, mids, lens, depth, a->der,
      a->len, s->t, s->purpose, s->policy, s->limits, s->store->alloc, s->policies,
      checked_sig, s);
  if (result == GCERT_OK) {
    /* Said of every path found, whatever was asked: see build. */
    s->refusable = gcert_ca_key_refused(&a->x, 1);
    for (i = 0; i < depth; i++) {
      s->refusable |= gcert_ca_key_refused(&s->pool[s->path[i]].x, 1);
    }
    if (s->out != NULL) {
      memset(s->out, 0, sizeof *s->out);
      for (i = 0; i < depth; i++) {
        s->out->mid[i] = s->path[depth - 1u - i];
      }
      s->out->mid_count = depth;
      s->out->anchor = anchor_index;
      s->out->failure = GCERT_CHAIN_NONE;
    }
    return 1;
  }
  if (result == GCERT_ERR_OOM || result == GCERT_ERR_INTERNAL ||
      result == GCERT_ERR_INVALID) {
    s->hard = result;
    return 0;
  }
  /* Undecided, not refused: another candidate may still be accepted, and
   * if none is the answer says a bound was passed. */
  if (result == GCERT_ERR_LIMIT) {
    s->limited = 1;
  }
  {
    GCERT_ChainFailure f = GCERT_CHAIN_REJECTED;
    GCERT_ChainFailure w = window(&a->x, s->t);
    if (w == GCERT_CHAIN_NONE) {
      w = window(s->leaf, s->t);
    }
    for (i = 0; w == GCERT_CHAIN_NONE && i < depth; i++) {
      w = window(&s->pool[s->path[i]].x, s->t);
    }
    if (w != GCERT_CHAIN_NONE) {
      f = w;
    }
    note(s, f);
  }
  return 0;
}

static int issued_by(Search * s, size_t cur_index, const GCERT_X509 * cur, size_t i) {
  unsigned char * known = &s->issued[cur_index * s->n + i];
  if (*known == 0) {
    *known = gcert_dn_same(s->pool[i].x.subject, s->pool[i].x.subject_len, cur->issuer,
        cur->issuer_len) ? 1 : 2;
  }
  return *known == 1;
}

/* cur is pool[cur_index], or the leaf when cur_index is s->n. */
static int search(Search * s, const GCERT_X509 * cur, size_t cur_index, size_t depth) {
  Anchors * found = &s->anchors[cur_index];
  size_t i;
  int rank;
  int considered = 0;

  /* Anchors first: a path that ends sooner has fewer links to be wrong. */
  if (!found->done) {
    if (gcert_trust_find_issuers(s->store, cur, found->cand,
        sizeof found->cand / sizeof found->cand[0], &found->count) != GCERT_OK) {
      s->hard = GCERT_ERR_INTERNAL;
      return 0;
    }
    if (found->count > sizeof found->cand / sizeof found->cand[0]) {
      found->count = sizeof found->cand / sizeof found->cand[0];
    }
    found->done = 1;
  }
  for (i = 0; i < found->count; i++) {
    const GCERT_X509 * a = &s->store->v[found->cand[i]]->x;
    GCERT_ChainFailure w = window(a, s->t);
    considered = 1;
    if (w != GCERT_CHAIN_NONE) {
      note(s, w);
      continue;
    }
    if (!spend(s)) {
      return 0;
    }
    if (key_refused(s, a)) {
      note(s, GCERT_CHAIN_REJECTED);
      continue;
    }
    if (!sig_ok(s, cur, a)) {
      if (s->hard != GCERT_OK) {
        return 0;
      }
      note(s, GCERT_CHAIN_BAD_SIGNATURE);
      continue;
    }
    if (try_anchor(s, depth, found->cand[i])) {
      return 1;
    }
    if (s->hard != GCERT_OK) {
      return 0;
    }
  }
  if (depth >= GCERT_X509_CHAIN_MAX) {
    return 0;
  }
  for (rank = 0; rank < 3; rank++) {
    for (i = 0; i < s->n; i++) {
      Node * c = &s->pool[i];
      GCERT_ChainFailure w;
      if (!c->ok || in_path(s, depth, i) || &c->x == cur ||
          rank_of(cur, &c->x) != rank || !issued_by(s, cur_index, cur, i)) {
        continue;
      }
      considered = 1;
      w = window(&c->x, s->t);
      if (w != GCERT_CHAIN_NONE) {
        note(s, w);
        continue;
      }
      if (!spend(s)) {
        return 0;
      }
      if (key_refused(s, &c->x)) {
        note(s, GCERT_CHAIN_REJECTED);
        continue;
      }
      if (!sig_ok(s, cur, &c->x)) {
        if (s->hard != GCERT_OK) {
          return 0;
        }
        note(s, GCERT_CHAIN_BAD_SIGNATURE);
        continue;
      }
      s->path[depth] = i;
      if (search(s, &c->x, i, depth + 1u)) {
        return 1;
      }
      if (s->hard != GCERT_OK) {
        return 0;
      }
    }
  }
  if (!considered) {
    note(s, GCERT_CHAIN_UNKNOWN_ISSUER);
  }
  return 0;
}

GCERT_Result gcert_chain_build(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens,
    size_t pool_count, int64_t unix_time, unsigned purpose,
    const GCERT_Limits * limits, GCERT_Chain * out) {
  return gcert_chain_build_policy(store, leaf, leaf_len, pool, pool_lens, pool_count,
      unix_time, purpose, NULL, limits, out, NULL);
}

static GCERT_Result build(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens,
    size_t pool_count, int64_t unix_time, unsigned purpose,
    const GCERT_PolicyInputs * policy, const GCERT_Limits * limits, GCERT_Chain * out,
    GCERT_PolicySet * policies, GCERT_ChainSigFn sig, void * sig_ctx);

GCERT_Result gcert_chain_build_policy(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens,
    size_t pool_count, int64_t unix_time, unsigned purpose,
    const GCERT_PolicyInputs * policy, const GCERT_Limits * limits, GCERT_Chain * out,
    GCERT_PolicySet * policies) {
  return build(store, leaf, leaf_len, pool, pool_lens, pool_count, unix_time, purpose, policy,
      limits, out, policies, NULL, NULL);
}

GCERT_Result gcert_chain_build_sig(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens, size_t pool_count,
    int64_t unix_time, unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, GCERT_ChainSigFn sig, void * sig_ctx, GCERT_Chain * out) {
  return build(store, leaf, leaf_len, pool, pool_lens, pool_count, unix_time, purpose, policy,
      limits, out, NULL, sig, sig_ctx);
}

static GCERT_Result build_once(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens,
    size_t pool_count, int64_t unix_time, unsigned purpose,
    const GCERT_PolicyInputs * policy, const GCERT_Limits * limits, GCERT_Chain * out,
    GCERT_PolicySet * policies, GCERT_ChainSigFn sig, void * sig_ctx, int * refusable) {
  Search s;
  GCERT_X509 leaf_x;
  GCERT_Limits lim;
  size_t i;
  GCERT_Result result;
  int found;

  if (out != NULL) {
    memset(out, 0, sizeof *out);
    out->failure = GCERT_CHAIN_UNKNOWN_ISSUER;
  }
  if (policies != NULL) {
    memset(policies, 0, sizeof *policies);
  }
  if (store == NULL || leaf == NULL || leaf_len == 0 ||
      (pool_count != 0 && (pool == NULL || pool_lens == NULL)) ||
      gcert_policy_inputs_ok(policy) != GCERT_OK) {
    return GCERT_ERR_INVALID;
  }
  if (limits != NULL) {
    lim = *limits;
  } else {
    gcert_limits_default(&lim);
  }
  if (lim.max_chain_pool == 0 || lim.max_chain_attempts == 0) {
    GCERT_Limits def;
    gcert_limits_default(&def);
    if (lim.max_chain_pool == 0) {
      lim.max_chain_pool = def.max_chain_pool;
    }
    if (lim.max_chain_attempts == 0) {
      lim.max_chain_attempts = def.max_chain_attempts;
    }
  }
  if (pool_count > lim.max_chain_pool) {
    return GCERT_ERR_LIMIT;
  }
  result = gcert_x509_parse(leaf, leaf_len, &leaf_x);
  if (result != GCERT_OK) {
    return result;
  }
  memset(&s, 0, sizeof s);
  s.store = store;
  s.leaf = &leaf_x;
  s.leaf_der = leaf;
  s.leaf_len = leaf_len;
  s.t = unix_time;
  s.purpose = purpose;
  s.policy = policy;
  s.limits = &lim;
  s.policies = policies;
  s.budget = lim.max_chain_attempts;
  s.out = out;
  s.sig = sig;
  s.sig_ctx = sig_ctx;
  s.best = GCERT_CHAIN_NONE;
  {
    GCERT_ChainFailure w = window(&leaf_x, unix_time);
    if (w != GCERT_CHAIN_NONE) {
      if (out != NULL) {
        out->failure = w;
      }
      return GCERT_ERR_MISMATCH;
    }
  }
  if (pool_count == SIZE_MAX) {
    return GCERT_ERR_LIMIT;
  }
  s.anchors = store->alloc->calloc_fn(store->alloc->ctx, pool_count + 1u, sizeof *s.anchors);
  if (s.anchors == NULL) {
    return GCERT_ERR_OOM;
  }
  s.checked_cap = lim.max_chain_attempts < CHECKED_MAX ? lim.max_chain_attempts : CHECKED_MAX;
  s.checked = store->alloc->calloc_fn(store->alloc->ctx, s.checked_cap, sizeof *s.checked);
  if (s.checked == NULL) {
    store->alloc->free_fn(store->alloc->ctx, s.anchors);
    return GCERT_ERR_OOM;
  }
  if (pool_count != 0) {
    s.pool = store->alloc->calloc_fn(store->alloc->ctx, pool_count, sizeof *s.pool);
    s.issued = store->alloc->calloc_fn(store->alloc->ctx, pool_count + 1u, pool_count);
    if (s.pool == NULL || s.issued == NULL) {
      if (s.pool != NULL) {
        store->alloc->free_fn(store->alloc->ctx, s.pool);
      }
      if (s.issued != NULL) {
        store->alloc->free_fn(store->alloc->ctx, s.issued);
      }
      store->alloc->free_fn(store->alloc->ctx, s.checked);
      store->alloc->free_fn(store->alloc->ctx, s.anchors);
      return GCERT_ERR_OOM;
    }
    s.n = pool_count;
    for (i = 0; i < pool_count; i++) {
      s.pool[i].der = pool[i];
      s.pool[i].len = pool_lens[i];
      s.pool[i].ok = pool[i] != NULL && pool_lens[i] != 0 &&
          gcert_x509_parse(pool[i], pool_lens[i], &s.pool[i].x) == GCERT_OK;
      /* A certificate sent twice is one certificate: the copies could only
       * repeat the first one's paths, and its signature checks. */
      for (size_t j = 0; s.pool[i].ok && j < i; j++) {
        if (s.pool[j].ok &&
            gcert_der_eq(s.pool[j].der, s.pool[j].len, s.pool[i].der, s.pool[i].len)) {
          s.pool[i].ok = 0;
        }
      }
    }
  }
  found = search(&s, &leaf_x, s.n, 0);
  if (found && refusable != NULL) {
    *refusable = s.refusable;
  }
  if (s.pool != NULL) {
    store->alloc->free_fn(store->alloc->ctx, s.pool);
    store->alloc->free_fn(store->alloc->ctx, s.issued);
  }
  store->alloc->free_fn(store->alloc->ctx, s.checked);
  store->alloc->free_fn(store->alloc->ctx, s.anchors);
  if (found) {
    return GCERT_OK;
  }
  if (s.hard != GCERT_OK) {
    if (out != NULL) {
      memset(out, 0, sizeof *out);
      out->failure = s.best != GCERT_CHAIN_NONE ? s.best : GCERT_CHAIN_UNKNOWN_ISSUER;
    }
    return s.hard;
  }
  if (s.limited) {
    if (out != NULL) {
      out->failure = GCERT_CHAIN_REJECTED;
    }
    return GCERT_ERR_LIMIT;
  }
  if (out != NULL) {
    out->failure = s.best != GCERT_CHAIN_NONE ? s.best : GCERT_CHAIN_UNKNOWN_ISSUER;
  }
  return GCERT_ERR_MISMATCH;
}

/* GCERT_PolicyInputs::refuse_p256_ca_keys and ::avoid_p256_ca_keys, by
 * construction: the search is first made exactly as without either, with the
 * same attempts, and when it finds no path that is the answer. So neither
 * setting finds anything where that search fails. When the path it found has a
 * P-256 CA key, avoid_p256_ca_keys looks for one without, on attempts of its
 * own, and keeps the first when there is none; refuse_p256_ca_keys then only
 * judges the path there is. */
static GCERT_Result build(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens,
    size_t pool_count, int64_t unix_time, unsigned purpose,
    const GCERT_PolicyInputs * policy, const GCERT_Limits * limits, GCERT_Chain * out,
    GCERT_PolicySet * policies, GCERT_ChainSigFn sig, void * sig_ctx) {
  GCERT_PolicyInputs plain;
  GCERT_Result r;
  int refusable = 0;

  if (policy == NULL || (!policy->refuse_p256_ca_keys && !policy->avoid_p256_ca_keys)) {
    return build_once(store, leaf, leaf_len, pool, pool_lens, pool_count, unix_time, purpose,
        policy, limits, out, policies, sig, sig_ctx, NULL);
  }
  plain = *policy;
  plain.refuse_p256_ca_keys = 0;
  plain.avoid_p256_ca_keys = 0;
  r = build_once(store, leaf, leaf_len, pool, pool_lens, pool_count, unix_time, purpose,
      &plain, limits, out, policies, sig, sig_ctx, &refusable);
  if (r != GCERT_OK || !refusable) {
    return r;
  }
  if (policy->avoid_p256_ca_keys) {
    GCERT_PolicyInputs other = plain;
    GCERT_Chain chain;
    GCERT_PolicySet set;

    other.refuse_p256_ca_keys = 1;
    r = build_once(store, leaf, leaf_len, pool, pool_lens, pool_count, unix_time, purpose,
        &other, limits, &chain, policies != NULL ? &set : NULL, sig, sig_ctx, NULL);
    if (r == GCERT_OK) {
      if (out != NULL) {
        *out = chain;
      }
      if (policies != NULL) {
        *policies = set;
      }
      return r;
    }
    /* What this search ran into, its bound included, is not the answer's. */
    if (r != GCERT_ERR_OOM && !policy->refuse_p256_ca_keys) {
      return GCERT_OK;
    }
  } else {
    r = GCERT_ERR_MISMATCH;
  }
  if (out != NULL) {
    memset(out, 0, sizeof *out);
    out->failure = GCERT_CHAIN_REJECTED;
  }
  if (policies != NULL) {
    memset(policies, 0, sizeof *policies);
  }
  return r == GCERT_ERR_OOM ? r : GCERT_ERR_MISMATCH;
}
