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
 * The evidence store (revocation.h, GCERT_RevocationStore).
 *
 * One mutex guards everything that changes: the lists, the tables, each
 * entry's reference count, place in the recency order and remembered
 * verifications. What does not change once an entry is made (its bytes, its
 * parsed views, its index, its keys) is written before the entry is
 * published under the mutex, and only read after, so a reader holding a
 * reference reads it without the lock. An entry leaves the store (superseded,
 * expired, evicted) under the mutex, and is freed when it has left and its
 * last reference is dropped, whichever comes second.
 *
 * CRLs are grouped by issuer. Each group is one name as RFC 5280 7.1 compares
 * names, and every encoding of it seen so far is a key of a hash table, so a
 * lookup by a name encoded as a held list's issuer is a hash probe. A name
 * encoded some other way is compared with one name per group: that is linear
 * in the number of distinct CRL issuers held, never in the number of lists.
 * Joining a group costs the same comparison once, at insertion.
 *
 * Nothing is superseded on insertion, because insertion does not
 * authenticate: a list superseded by bytes nobody had verified would let a
 * forgery push a genuine list out. A list is superseded when a newer list of
 * its issuer and scope that is in force has verified against a key it
 * verified against (supersede_locked), and a fetched list never displaces a
 * loaded one that has not expired.
 *
 * An entry that states a permanent revocation ("lasting") stays past its
 * expiry, because the check still reads it (keeps). It is the first to go when
 * room is wanted, so what has expired never costs the store more than the
 * bounds it had.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/hmac.h>

#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../x509/crl_int.h"
#include "../x509/ocsp_int.h"
#include "store_int.h"

#include <stdint.h>
#include <string.h>

/* Signature verifications remembered per entry: one per issuer key that has
 * been tried. A list is signed by one key, so more than a few means keys
 * that do not verify, and the oldest is forgotten first. */
#define MEMO_MAX 8u

/* Initial size of each hash table; a power of two. */
#define TABLE_MIN 64u

typedef struct Memo {
  unsigned char key[32];
  int ok;
} Memo;

struct Issuer;

/* One encoding of a CRL issuer's name, the key a group is found by. */
typedef struct Alias {
  unsigned char * name;           /* own copy */
  size_t len;
  uint64_t h;
  struct Issuer * issuer;
  struct Alias * hnext;           /* bucket chain */
  struct Alias * inext;           /* the group's other encodings */
} Alias;

/* The CRLs of one issuer name. */
typedef struct Issuer {
  Alias * aliases;                /* never empty while the group lives */
  struct GCERT_RevEntry * crls;   /* chained through gnext */
  struct Issuer * prev;
  struct Issuer * next;
} Issuer;

/* One SingleResponse's CertID, the key an OCSP response is found by. */
typedef struct OcspKey {
  GCERT_RevEntry * entry;
  uint32_t hash;                  /* GSEC_HMAC_* of the CertID, or 0 for a hash no request names */
  const unsigned char * name_hash;
  size_t name_hash_len;
  const unsigned char * key_hash;
  size_t key_hash_len;
  const unsigned char * serial;   /* magnitude, leading zeros stripped */
  size_t serial_len;
  int64_t expires;
  int revoked;                    /* its status is revoked */
  int lasting;                    /* ... for a stated permanent reason: it outlives expires */
  uint64_t h;                     /* hash of the serial */
  struct OcspKey * next;          /* bucket chain */
} OcspKey;

struct GCERT_RevEntry {
  /* Fixed once published. */
  unsigned kind;
  unsigned char * der;
  size_t len;
  unsigned char digest[32];       /* SHA-256 of der */
  uint64_t h;                     /* hash of digest, for the table */
  GCERT_Crl crl;
  GCERT_CrlIndex * index;
  unsigned char name_digest[32];  /* a CRL issuer's gcert_dn_digest */
  int name_digest_ok;
  GCERT_Ocsp ocsp;
  OcspKey * keys;
  size_t key_count;
  int64_t expires;                /* the latest expiry among its answers */
  int lasting;                    /* it states a permanent revocation, which outlives expires */
  size_t bytes;                   /* counted against max_store_bytes */
  /* Under the store's mutex. */
  unsigned origin;
  size_t refs;
  int in_store;
  struct GCERT_RevEntry * prev;   /* recency order, least recent first */
  struct GCERT_RevEntry * next;
  Issuer * issuer;                /* a CRL's group */
  struct GCERT_RevEntry * gprev;  /* the group's CRLs */
  struct GCERT_RevEntry * gnext;
  struct GCERT_RevEntry * dnext;  /* bucket chain, by digest */
  Memo memo[MEMO_MAX];
  size_t memo_count;
  size_t memo_next;
};

struct GCERT_RevocationStore {
  GCU_MUTEX_T lock;
  const GCERT_Allocator * alloc;
  GCERT_Limits lim;               /* resolved: no field is 0 */
  /* Under the mutex. */
  GCERT_RevEntry * head;          /* least recently used */
  GCERT_RevEntry * tail;
  Issuer * issuers;
  Alias ** by_name;
  size_t name_cap;
  size_t name_count;
  size_t count;
  size_t loaded;
  size_t bytes;
  size_t evicted;
  GCERT_RevEntry ** by_digest;
  size_t digest_cap;
  OcspKey ** by_serial;
  size_t serial_cap;
  size_t serial_count;
};

static int64_t add_sat(int64_t a, int64_t b) {
  if (b > 0 && a > INT64_MAX - b) {
    return INT64_MAX;
  }
  return a + b;
}

/* When an answer stops being kept: nextUpdate plus the default skew, or
 * thisUpdate plus the default age. */
static int64_t expiry(int64_t this_update, int have_next, int64_t next_update) {
  return have_next ? add_sat(next_update, GCERT_REVOCATION_SKEW_DEFAULT)
                   : add_sat(this_update, GCERT_REVOCATION_MAX_AGE_DEFAULT);
}

static int expired(int64_t expires, int64_t now) {
  return now > expires;
}

/* FNV-1a, 64-bit: a table hash, not a security property. */
static uint64_t fnv(const unsigned char * p, size_t n) {
  uint64_t h = 0xcbf29ce484222325ull;
  size_t i;
  for (i = 0; i < n; i++) {
    h ^= p[i];
    h *= 0x100000001b3ull;
  }
  return h;
}

static void strip(const unsigned char ** p, size_t * n) {
  while (*n > 1 && (*p)[0] == 0) {
    (*p)++;
    (*n)--;
  }
}

/* --- Tables ---------------------------------------------------------------- */

static int grow_digest(GCERT_RevocationStore * s) {
  size_t cap = s->digest_cap * 2;
  GCERT_RevEntry ** t;
  GCERT_RevEntry * e;
  size_t i;
  if (cap < s->digest_cap) {
    return 1;
  }
  t = (GCERT_RevEntry **)gcert_wiped_calloc(s->alloc, cap, sizeof *t);
  if (t == NULL) {
    return 0;  /* keep the smaller table: only lookups get longer */
  }
  for (i = 0; i < s->digest_cap; i++) {
    while ((e = s->by_digest[i]) != NULL) {
      s->by_digest[i] = e->dnext;
      e->dnext = t[e->h & (cap - 1)];
      t[e->h & (cap - 1)] = e;
    }
  }
  gcert_wiped_free(s->alloc, s->by_digest);
  s->by_digest = t;
  s->digest_cap = cap;
  return 1;
}

static int grow_serial(GCERT_RevocationStore * s) {
  size_t cap = s->serial_cap * 2;
  OcspKey ** t;
  OcspKey * k;
  size_t i;
  if (cap < s->serial_cap) {
    return 1;
  }
  t = (OcspKey **)gcert_wiped_calloc(s->alloc, cap, sizeof *t);
  if (t == NULL) {
    return 0;
  }
  for (i = 0; i < s->serial_cap; i++) {
    while ((k = s->by_serial[i]) != NULL) {
      s->by_serial[i] = k->next;
      k->next = t[k->h & (cap - 1)];
      t[k->h & (cap - 1)] = k;
    }
  }
  gcert_wiped_free(s->alloc, s->by_serial);
  s->by_serial = t;
  s->serial_cap = cap;
  return 1;
}

static int grow_name(GCERT_RevocationStore * s) {
  size_t cap = s->name_cap * 2;
  Alias ** t;
  Alias * a;
  size_t i;
  if (cap < s->name_cap) {
    return 1;
  }
  t = (Alias **)gcert_wiped_calloc(s->alloc, cap, sizeof *t);
  if (t == NULL) {
    return 0;
  }
  for (i = 0; i < s->name_cap; i++) {
    while ((a = s->by_name[i]) != NULL) {
      s->by_name[i] = a->hnext;
      a->hnext = t[a->h & (cap - 1)];
      t[a->h & (cap - 1)] = a;
    }
  }
  gcert_wiped_free(s->alloc, s->by_name);
  s->by_name = t;
  s->name_cap = cap;
  return 1;
}

static void alias_free(GCERT_RevocationStore * s, Alias * a) {
  if (a == NULL) {
    return;
  }
  if (a->name != NULL) {
    gcert_wiped_free(s->alloc, a->name);
  }
  gcert_wiped_free(s->alloc, a);
}

/* The group a name encoded as these bytes was filed under. Under the mutex. */
static Alias * alias_find(GCERT_RevocationStore * s, const unsigned char * name, size_t len) {
  uint64_t h = fnv(name, len);
  Alias * a;
  for (a = s->by_name[h & (s->name_cap - 1)]; a != NULL; a = a->hnext) {
    if (a->h == h && gcert_der_eq(a->name, a->len, name, len)) {
      return a;
    }
  }
  return NULL;
}

/* The group for @p name: by its bytes, then by comparing it with one name of
 * each group. NULL when none. Under the mutex. */
static Issuer * issuer_find(GCERT_RevocationStore * s, const unsigned char * name, size_t len) {
  Alias * a = alias_find(s, name, len);
  Issuer * g;
  if (a != NULL) {
    return a->issuer;
  }
  for (g = s->issuers; g != NULL; g = g->next) {
    if (gcert_dn_same(g->aliases->name, g->aliases->len, name, len)) {
      return g;
    }
  }
  return NULL;
}

/* A group with no CRLs left goes, with its names. Under the mutex. */
static void issuer_drop(GCERT_RevocationStore * s, Issuer * g) {
  Alias * a;
  while ((a = g->aliases) != NULL) {
    Alias ** pp;
    g->aliases = a->inext;
    for (pp = &s->by_name[a->h & (s->name_cap - 1)]; *pp != NULL; pp = &(*pp)->hnext) {
      if (*pp == a) {
        *pp = a->hnext;
        break;
      }
    }
    s->name_count--;
    alias_free(s, a);
  }
  if (g->prev != NULL) {
    g->prev->next = g->next;
  } else {
    s->issuers = g->next;
  }
  if (g->next != NULL) {
    g->next->prev = g->prev;
  }
  gcert_wiped_free(s->alloc, g);
}

/* --- Entries --------------------------------------------------------------- */

static void entry_free(GCERT_RevocationStore * s, GCERT_RevEntry * e) {
  if (e == NULL) {
    return;
  }
  gcert_crl_index_free(e->index);
  if (e->keys != NULL) {
    gcert_wiped_free(s->alloc, e->keys);
  }
  if (e->der != NULL) {
    gcert_wiped_free(s->alloc, e->der);
  }
  gcert_wiped_free(s->alloc, e);
}

/* Unlink @p e from every list and table. Under the mutex. Returns 1 when it
 * should be freed now (no reader holds it). */
static int leave(GCERT_RevocationStore * s, GCERT_RevEntry * e) {
  GCERT_RevEntry ** pp;
  size_t i;
  if (e->prev != NULL) {
    e->prev->next = e->next;
  } else {
    s->head = e->next;
  }
  if (e->next != NULL) {
    e->next->prev = e->prev;
  } else {
    s->tail = e->prev;
  }
  e->prev = e->next = NULL;
  if (e->kind == GCERT_EVIDENCE_CRL && e->issuer != NULL) {
    Issuer * g = e->issuer;
    if (e->gprev != NULL) {
      e->gprev->gnext = e->gnext;
    } else {
      g->crls = e->gnext;
    }
    if (e->gnext != NULL) {
      e->gnext->gprev = e->gprev;
    }
    e->gprev = e->gnext = NULL;
    e->issuer = NULL;
    if (g->crls == NULL) {
      issuer_drop(s, g);
    }
  }
  for (pp = &s->by_digest[e->h & (s->digest_cap - 1)]; *pp != NULL; pp = &(*pp)->dnext) {
    if (*pp == e) {
      *pp = e->dnext;
      break;
    }
  }
  e->dnext = NULL;
  for (i = 0; i < e->key_count; i++) {
    OcspKey * k = &e->keys[i];
    OcspKey ** kp;
    for (kp = &s->by_serial[k->h & (s->serial_cap - 1)]; *kp != NULL; kp = &(*kp)->next) {
      if (*kp == k) {
        *kp = k->next;
        break;
      }
    }
    k->next = NULL;
    s->serial_count--;
  }
  s->count--;
  s->bytes -= e->bytes;
  if (e->origin == GCERT_STORE_LOADED) {
    s->loaded--;
  }
  e->in_store = 0;
  return e->refs == 0;
}

static void touch(GCERT_RevocationStore * s, GCERT_RevEntry * e) {
  if (s->tail == e) {
    return;
  }
  if (e->prev != NULL) {
    e->prev->next = e->next;
  } else {
    s->head = e->next;
  }
  e->next->prev = e->prev;
  e->prev = s->tail;
  e->next = NULL;
  s->tail->next = e;
  s->tail = e;
}

/* Add @p e to the store. A CRL joins its issuer's group, made from
 * @p *spare_issuer, or given the name from @p *spare_alias as a new
 * encoding, when it needs them; one taken is set to NULL. */
static void join(GCERT_RevocationStore * s, GCERT_RevEntry * e, Alias ** spare_alias,
    Issuer ** spare_issuer) {
  size_t i;
  if (e->kind == GCERT_EVIDENCE_CRL) {
    Alias * a = alias_find(s, e->crl.issuer, e->crl.issuer_len);
    Issuer * g = a != NULL ? a->issuer : NULL;
    if (g == NULL) {
      for (g = s->issuers; g != NULL; g = g->next) {
        if (gcert_dn_same(g->aliases->name, g->aliases->len, e->crl.issuer,
                e->crl.issuer_len)) {
          break;
        }
      }
      if (g == NULL) {
        g = *spare_issuer;
        *spare_issuer = NULL;
        g->prev = NULL;
        g->next = s->issuers;
        if (s->issuers != NULL) {
          s->issuers->prev = g;
        }
        s->issuers = g;
      }
      a = *spare_alias;
      *spare_alias = NULL;
      a->issuer = g;
      a->inext = g->aliases;
      g->aliases = a;
      if (s->name_count >= s->name_cap) {
        (void)grow_name(s);
      }
      a->hnext = s->by_name[a->h & (s->name_cap - 1)];
      s->by_name[a->h & (s->name_cap - 1)] = a;
      s->name_count++;
    }
    e->issuer = g;
    e->gprev = NULL;
    e->gnext = g->crls;
    if (g->crls != NULL) {
      g->crls->gprev = e;
    }
    g->crls = e;
  }
  e->prev = s->tail;
  e->next = NULL;
  if (s->tail != NULL) {
    s->tail->next = e;
  } else {
    s->head = e;
  }
  s->tail = e;
  if (s->count >= s->digest_cap) {
    (void)grow_digest(s);
  }
  e->dnext = s->by_digest[e->h & (s->digest_cap - 1)];
  s->by_digest[e->h & (s->digest_cap - 1)] = e;
  if (s->serial_count + e->key_count > s->serial_cap) {
    (void)grow_serial(s);
  }
  for (i = 0; i < e->key_count; i++) {
    OcspKey * k = &e->keys[i];
    k->next = s->by_serial[k->h & (s->serial_cap - 1)];
    s->by_serial[k->h & (s->serial_cap - 1)] = k;
    s->serial_count++;
  }
  s->count++;
  s->bytes += e->bytes;
  if (e->origin == GCERT_STORE_LOADED) {
    s->loaded++;
  }
  e->in_store = 1;
}

static int bytes_same(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  if (a == NULL || b == NULL) {
    return a == NULL && b == NULL;
  }
  return gcert_der_eq(a, a_len, b, b_len);
}

/* A list's scope, for superseding: the issuer, the issuingDistributionPoint,
 * the authorityKeyIdentifier, and whether (and on what base) it is a delta. */
static int same_scope(const GCERT_Crl * a, const GCERT_Crl * b) {
  if (a->delta != b->delta) {
    return 0;
  }
  if (a->delta && gcert_crl_number_cmp(a->base_crl_number, a->base_crl_number_len,
          b->base_crl_number, b->base_crl_number_len) != 0) {
    return 0;
  }
  return bytes_same(a->idp_value, a->idp_value_len, b->idp_value, b->idp_value_len) &&
      bytes_same(a->aki, a->aki_len, b->aki, b->aki_len) &&
      gcert_dn_same(a->issuer, a->issuer_len, b->issuer, b->issuer_len);
}

/* Is there a delta in the store that states a permanent revocation and
 * updates @p e, a complete list? A delta is read only beside its complete
 * list, so the revocation needs both. Under the mutex. */
static int needed_by_delta(GCERT_RevocationStore * s, const GCERT_RevEntry * e) {
  const Issuer * g;
  const GCERT_RevEntry * d;
  if (e->kind != GCERT_EVIDENCE_CRL || e->crl.delta || !e->crl.crl_number_set) {
    return 0;
  }
  g = e->issuer != NULL ? e->issuer : issuer_find(s, e->crl.issuer, e->crl.issuer_len);
  for (d = g != NULL ? g->crls : NULL; d != NULL; d = d->gnext) {
    if (d->lasting && gcert_crl_delta_fits(&d->crl, &e->crl)) {
      return 1;
    }
  }
  return 0;
}

/* May @p e be used at @p now: it has not expired, or what it states outlives
 * its expiry? Under the mutex. */
static int keeps(GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now) {
  return !expired(e->expires, now) || e->lasting || needed_by_delta(s, e);
}

/* The order entries make room in: expired with nothing left to say, expired,
 * then, when what comes in is @p fresh, fetched. 3 for one that stays. Under
 * the mutex. */
static int room_class(GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now,
    int fresh) {
  if (expired(e->expires, now)) {
    return keeps(s, e, now) ? 1 : 0;
  }
  return fresh && e->origin == GCERT_STORE_FETCHED ? 2 : 3;
}

/* Parse @p e's bytes (already copied in), and fill in its keys, expiry and
 * size. */
static GCERT_Result prepare(GCERT_RevocationStore * s, GCERT_RevEntry * e, int64_t now,
    int * keep) {
  GCERT_Result r;
  *keep = 1;
  if (gsec_sha256(e->der, e->len, e->digest) != GSEC_OK) {
    return GCERT_ERR_INTERNAL;
  }
  e->h = fnv(e->digest, sizeof e->digest);
  if (e->kind == GCERT_EVIDENCE_CRL) {
    r = gcert_crl_parse(e->der, e->len, &s->lim, &e->crl);
    if (r != GCERT_OK) {
      return r;
    }
    e->expires = expiry(e->crl.this_update, e->crl.next_set, e->crl.next_update);
    /* An expired list with no entries can state nothing: its index, and the
     * rest of the work, are not worth it, unless a delta may need it. */
    if (expired(e->expires, now) && e->crl.revoked_len == 0 &&
        (e->crl.delta || !e->crl.crl_number_set)) {
      *keep = 0;
      return GCERT_OK;
    }
    r = gcert_crl_index_build(&e->crl, &s->lim, s->alloc, &e->index);
    if (r != GCERT_OK) {
      return r;
    }
    e->lasting = !e->crl.unusable_critical && gcert_crl_index_has_permanent(e->index);
    e->name_digest_ok = gcert_dn_digest(e->crl.issuer, e->crl.issuer_len, e->name_digest) ==
        GCERT_OK;
    e->bytes = e->len + gcert_crl_index_bytes(e->index);
    return GCERT_OK;
  }
  r = gcert_ocsp_parse(e->der, e->len, &e->ocsp);
  if (r != GCERT_OK) {
    return r;
  }
  {
    const unsigned char * p = e->ocsp.responses;
    size_t left = e->ocsp.responses_len;
    size_t n = 0;
    size_t i;
    int any = 0;
    /* Count, bounded, before anything is allocated. */
    while (left != 0) {
      GCERT_OcspEntry one;
      if (++n > s->lim.max_ocsp_singles) {
        return GCERT_ERR_LIMIT;
      }
      if (gcert_ocsp_entry_next(&p, &left, &one) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
    if (n != 0) {
      e->keys = (OcspKey *)gcert_wiped_calloc(s->alloc, n, sizeof *e->keys);
      if (e->keys == NULL) {
        return GCERT_ERR_OOM;
      }
    }
    p = e->ocsp.responses;
    left = e->ocsp.responses_len;
    e->expires = INT64_MIN;
    for (i = 0; i < n; i++) {
      GCERT_OcspEntry one;
      OcspKey * k = &e->keys[i];
      if (gcert_ocsp_entry_next(&p, &left, &one) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      k->entry = e;
      k->hash = one.hash;
      k->name_hash = one.name_hash;
      k->name_hash_len = one.name_hash_len;
      k->key_hash = one.key_hash;
      k->key_hash_len = one.key_hash_len;
      k->serial = one.serial;
      k->serial_len = one.serial_len;
      strip(&k->serial, &k->serial_len);
      k->h = fnv(k->serial, k->serial_len);
      k->expires = expiry(one.single.this_update, one.single.have_next_update,
          one.single.next_update);
      k->revoked = one.single.status == GCERT_OCSP_REVOKED;
      k->lasting = k->revoked && one.single.reason_code != GCERT_REVOCATION_NO_REASON &&
          gcert_crl_reason_permanent(one.single.reason_code);
      e->lasting |= k->lasting;
      if (k->expires > e->expires) {
        e->expires = k->expires;
      }
      if (!expired(k->expires, now)) {
        any = 1;
      }
    }
    e->key_count = n;
    if (!any && !e->lasting) {
      *keep = 0;
      return GCERT_OK;
    }
    e->bytes = e->len + n * sizeof *e->keys;
  }
  return GCERT_OK;
}

/* --- Public ---------------------------------------------------------------- */

void gcert_revocation_limits(const GCERT_Limits * in, GCERT_Limits * out) {
  GCERT_Limits def;
  gcert_limits_default(&def);
  *out = def;
  if (in == NULL) {
    return;
  }
#define TAKE(f) out->f = in->f != 0 ? in->f : def.f
  TAKE(max_pbe_iterations);
  TAKE(max_trust_anchors);
  TAKE(max_trust_file_bytes);
  TAKE(max_chain_pool);
  TAKE(max_chain_attempts);
  TAKE(max_policy_nodes);
  TAKE(max_ocsp_singles);
  TAKE(max_ocsp_certs);
  TAKE(max_crl_bytes);
  TAKE(max_crl_entries);
  TAKE(max_store_bytes);
  TAKE(max_store_entries);
#undef TAKE
}

GCERT_Result gcert_revstore_new(const GCERT_Limits * limits, const GCERT_Allocator * alloc,
    GCERT_RevocationStore ** out) {
  GCERT_RevocationStore * s;
  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (alloc == NULL) {
    alloc = gcert_allocator_default();
  }
  s = (GCERT_RevocationStore *)gcert_wiped_calloc(alloc, 1, sizeof *s);
  if (s == NULL) {
    return GCERT_ERR_OOM;
  }
  s->alloc = alloc;
  gcert_revocation_limits(limits, &s->lim);
  s->digest_cap = TABLE_MIN;
  s->serial_cap = TABLE_MIN;
  s->name_cap = TABLE_MIN;
  s->by_digest = (GCERT_RevEntry **)gcert_wiped_calloc(alloc, s->digest_cap,
      sizeof *s->by_digest);
  s->by_serial = (OcspKey **)gcert_wiped_calloc(alloc, s->serial_cap, sizeof *s->by_serial);
  s->by_name = (Alias **)gcert_wiped_calloc(alloc, s->name_cap, sizeof *s->by_name);
  if (s->by_digest == NULL || s->by_serial == NULL || s->by_name == NULL ||
      GCU_MUTEX_CREATE(s->lock) != 0) {
    int oom = s->by_digest == NULL || s->by_serial == NULL || s->by_name == NULL;
    if (s->by_digest != NULL) {
      gcert_wiped_free(alloc, s->by_digest);
    }
    if (s->by_serial != NULL) {
      gcert_wiped_free(alloc, s->by_serial);
    }
    if (s->by_name != NULL) {
      gcert_wiped_free(alloc, s->by_name);
    }
    gcert_wiped_free(alloc, s);
    return oom ? GCERT_ERR_OOM : GCERT_ERR_INTERNAL;
  }
  *out = s;
  return GCERT_OK;
}

void gcert_revstore_free(GCERT_RevocationStore * s) {
  GCERT_RevEntry * e;
  if (s == NULL) {
    return;
  }
  while ((e = s->head) != NULL) {
    (void)leave(s, e);
    entry_free(s, e);
  }
  GCU_MUTEX_DESTROY(s->lock);
  gcert_wiped_free(s->alloc, s->by_digest);
  gcert_wiped_free(s->alloc, s->by_serial);
  gcert_wiped_free(s->alloc, s->by_name);
  gcert_wiped_free(s->alloc, s);
}

GCERT_Result gcert_revstore_add(GCERT_RevocationStore * s, unsigned kind, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored, GCERT_RevEntry ** held) {
  GCERT_RevEntry * e;
  GCERT_RevEntry * dead = NULL;  /* chained through dnext, freed after the unlock */
  Alias * spare_alias = NULL;    /* a CRL's issuer, should it be a new name */
  Issuer * spare_issuer = NULL;
  GCERT_Result r;
  int keep = 0;

  if (stored != NULL) {
    *stored = 0;
  }
  if (held != NULL) {
    *held = NULL;
  }
  if (s == NULL || (der == NULL && len != 0) || len == 0 ||
      (origin != GCERT_STORE_LOADED && origin != GCERT_STORE_FETCHED) ||
      (kind != GCERT_EVIDENCE_CRL && kind != GCERT_EVIDENCE_OCSP)) {
    return GCERT_ERR_INVALID;
  }
  /* The parser's bound first, so an oversized input is not copied. */
  if (kind == GCERT_EVIDENCE_CRL ? len > s->lim.max_crl_bytes : len > GCERT_X509_DER_MAX) {
    return GCERT_ERR_LIMIT;
  }
  e = (GCERT_RevEntry *)gcert_wiped_calloc(s->alloc, 1, sizeof *e);
  if (e == NULL) {
    return GCERT_ERR_OOM;
  }
  e->kind = kind;
  e->origin = origin;
  e->der = (unsigned char *)gcert_wiped_calloc(s->alloc, 1, len);
  if (e->der == NULL) {
    entry_free(s, e);
    return GCERT_ERR_OOM;
  }
  memcpy(e->der, der, len);
  e->len = len;
  r = prepare(s, e, now, &keep);
  if (r != GCERT_OK || !keep) {
    entry_free(s, e);
    return r;
  }
  if (kind == GCERT_EVIDENCE_CRL) {
    spare_alias = (Alias *)gcert_wiped_calloc(s->alloc, 1, sizeof *spare_alias);
    spare_issuer = (Issuer *)gcert_wiped_calloc(s->alloc, 1, sizeof *spare_issuer);
    if (spare_alias != NULL) {
      spare_alias->name = (unsigned char *)gcert_wiped_calloc(s->alloc, 1,
          e->crl.issuer_len);
    }
    if (spare_alias == NULL || spare_issuer == NULL || spare_alias->name == NULL) {
      r = GCERT_ERR_OOM;
      goto out;
    }
    memcpy(spare_alias->name, e->crl.issuer, e->crl.issuer_len);
    spare_alias->len = e->crl.issuer_len;
    spare_alias->h = fnv(spare_alias->name, spare_alias->len);
  }

  GCU_MUTEX_LOCK(s->lock);
  {
    /* The same bytes: one entry. */
    GCERT_RevEntry * d;
    for (d = s->by_digest[e->h & (s->digest_cap - 1)]; d != NULL; d = d->dnext) {
      if (d->kind == kind && gcert_der_eq(d->digest, sizeof d->digest, e->digest,
              sizeof e->digest) && gcert_der_eq(d->der, d->len, e->der, e->len)) {
        if (origin == GCERT_STORE_LOADED && d->origin != GCERT_STORE_LOADED) {
          d->origin = GCERT_STORE_LOADED;
          s->loaded++;
        }
        if (held != NULL) {
          d->refs++;
          *held = d;
        }
        GCU_MUTEX_UNLOCK(s->lock);
        r = GCERT_OK;
        goto out;
      }
    }
  }
  if (!keeps(s, e, now)) {
    GCU_MUTEX_UNLOCK(s->lock);
    goto out;
  }
  {
    /* Room: evict expired entries, then fetched ones, least recently used
     * first, but only when evicting all of them would be enough. An expired
     * entry makes room only among the expired, so that no old list pushes
     * out one in force. */
    int fresh = !expired(e->expires, now);
    int class;
    size_t count_after = s->count + 1;
    size_t bytes_after = s->bytes + e->bytes;
    size_t free_count = 0;
    size_t free_bytes = 0;
    GCERT_RevEntry * c;
    if (e->bytes > s->lim.max_store_bytes) {
      GCU_MUTEX_UNLOCK(s->lock);
      r = GCERT_ERR_LIMIT;
      goto out;
    }
    if (count_after > s->lim.max_store_entries || bytes_after > s->lim.max_store_bytes) {
      for (c = s->head; c != NULL; c = c->next) {
        if (room_class(s, c, now, fresh) < 3) {
          free_count++;
          free_bytes += c->bytes;
        }
      }
      if (count_after - free_count > s->lim.max_store_entries ||
          bytes_after - free_bytes > s->lim.max_store_bytes) {
        GCU_MUTEX_UNLOCK(s->lock);
        r = GCERT_ERR_LIMIT;
        goto out;
      }
      /* A list's class only falls as others leave (the delta that needed
       * it), so the passes in order reach every entry counted above. */
      for (class = 0; class < 3; class++) {
        for (c = s->head; c != NULL && (count_after > s->lim.max_store_entries ||
                 bytes_after > s->lim.max_store_bytes);) {
          GCERT_RevEntry * next = c->next;
          if (room_class(s, c, now, fresh) <= class) {
            count_after--;
            bytes_after -= c->bytes;
            s->evicted++;
            if (leave(s, c)) {
              c->dnext = dead;
              dead = c;
            }
          }
          c = next;
        }
      }
    }
  }
  join(s, e, &spare_alias, &spare_issuer);
  if (held != NULL) {
    e->refs++;
    *held = e;
  }
  GCU_MUTEX_UNLOCK(s->lock);
  if (stored != NULL) {
    *stored = 1;
  }
  e = NULL;
  r = GCERT_OK;
out:
  entry_free(s, e);
  alias_free(s, spare_alias);
  if (spare_issuer != NULL) {
    gcert_wiped_free(s->alloc, spare_issuer);
  }
  while (dead != NULL) {
    GCERT_RevEntry * next = dead->dnext;
    entry_free(s, dead);
    dead = next;
  }
  return r;
}

GCERT_Result gcert_revstore_add_crl(GCERT_RevocationStore * store, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored) {
  return gcert_revstore_add(store, GCERT_EVIDENCE_CRL, der, len, origin, now, stored, NULL);
}

GCERT_Result gcert_revstore_add_ocsp(GCERT_RevocationStore * store, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored) {
  return gcert_revstore_add(store, GCERT_EVIDENCE_OCSP, der, len, origin, now, stored, NULL);
}

size_t gcert_revstore_expire(GCERT_RevocationStore * s, int64_t now) {
  GCERT_RevEntry * e;
  GCERT_RevEntry * dead = NULL;
  size_t n = 0;
  if (s == NULL) {
    return 0;
  }
  GCU_MUTEX_LOCK(s->lock);
  e = s->head;
  while (e != NULL) {
    GCERT_RevEntry * next = e->next;
    if (!keeps(s, e, now)) {
      n++;
      if (leave(s, e)) {
        e->dnext = dead;
        dead = e;
      }
    }
    e = next;
  }
  GCU_MUTEX_UNLOCK(s->lock);
  while (dead != NULL) {
    GCERT_RevEntry * next = dead->dnext;
    entry_free(s, dead);
    dead = next;
  }
  return n;
}

GCERT_Result gcert_revstore_stats(GCERT_RevocationStore * s, GCERT_RevocationStoreStats * out) {
  if (s == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  GCU_MUTEX_LOCK(s->lock);
  out->entries = s->count;
  out->bytes = s->bytes;
  out->loaded = s->loaded;
  out->evicted = s->evicted;
  GCU_MUTEX_UNLOCK(s->lock);
  return GCERT_OK;
}

/* --- Internal -------------------------------------------------------------- */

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
    default:
      r = gsec_sha512(p, n, out);
      break;
  }
  return r == GSEC_OK;
}

static const uint32_t HASHES[4] = {
  GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384, GSEC_HMAC_SHA512
};
static const size_t DIGEST_LEN[4] = {20, 32, 48, 64};

int gcert_revstore_cert_id(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    GCERT_RevCertId * id) {
  size_t h;
  size_t i;
  const unsigned char * names[2];
  size_t lens[2];
  memset(id, 0, sizeof *id);
  names[0] = cert->issuer;
  lens[0] = cert->issuer_len;
  names[1] = issuer->subject;
  lens[1] = issuer->subject_len;
  id->name_count = gcert_der_eq(names[0], lens[0], names[1], lens[1]) ? 1 : 2;
  for (h = 0; h < 4; h++) {
    if (!digest(HASHES[h], issuer->key_bits, issuer->key_bits_len, id->key[h])) {
      return 0;
    }
    for (i = 0; i < id->name_count; i++) {
      if (!digest(HASHES[h], names[i], lens[i], id->name[h][i])) {
        return 0;
      }
    }
  }
  id->serial = cert->serial;
  id->serial_len = cert->serial_len;
  strip(&id->serial, &id->serial_len);
  return 1;
}

GCERT_Result gcert_revocation_id(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    GCERT_RevocationId * out) {
  const unsigned char * serial;
  size_t serial_len;
  GCERT_Result r;
  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (cert == NULL || issuer == NULL || cert->issuer == NULL || cert->serial == NULL ||
      cert->serial_len == 0 || issuer->key_bits == NULL) {
    return GCERT_ERR_INVALID;
  }
  serial = cert->serial;
  serial_len = cert->serial_len;
  strip(&serial, &serial_len);
  if (serial_len > GCERT_REVOCATION_ID_SERIAL_MAX) {
    return GCERT_ERR_LIMIT;
  }
  r = gcert_dn_digest(cert->issuer, cert->issuer_len, out->name_hash);
  if (r == GCERT_OK && (gsec_sha256(issuer->key_bits, issuer->key_bits_len,
          out->key_sha256) != GSEC_OK ||
      gsec_sha1(issuer->key_bits, issuer->key_bits_len, out->key_sha1) != GSEC_OK)) {
    r = GCERT_ERR_INTERNAL;
  }
  if (r != GCERT_OK) {
    memset(out, 0, sizeof *out);
    return r;
  }
  memcpy(out->serial, serial, serial_len);
  out->serial_len = (unsigned char)serial_len;
  return GCERT_OK;
}

GCERT_Result gcert_revstore_may_be_revoked(GCERT_RevocationStore * s,
    const GCERT_RevocationId * id, int64_t now, int * hit) {
  OcspKey * k;
  Issuer * g;
  uint64_t h;
  int found = 0;
  if (hit == NULL) {
    return GCERT_ERR_INVALID;
  }
  *hit = 1;  /* until answered */
  if (s == NULL || id == NULL || id->serial_len == 0 ||
      id->serial_len > GCERT_REVOCATION_ID_SERIAL_MAX) {
    return GCERT_ERR_INVALID;
  }
  h = fnv(id->serial, id->serial_len);
  GCU_MUTEX_LOCK(s->lock);
  /* OCSP: the SingleResponses for this serial, one bucket. */
  for (k = s->by_serial[h & (s->serial_cap - 1)]; k != NULL && !found; k = k->next) {
    if (k->h != h || !k->revoked || (expired(k->expires, now) && !k->lasting) ||
        !gcert_der_eq(k->serial, k->serial_len, id->serial, id->serial_len)) {
      continue;
    }
    if (k->hash == GSEC_HMAC_SHA1) {
      found = gcert_der_eq(k->key_hash, k->key_hash_len, id->key_sha1, sizeof id->key_sha1);
    } else if (k->hash == GSEC_HMAC_SHA256) {
      found = gcert_der_eq(k->key_hash, k->key_hash_len, id->key_sha256,
          sizeof id->key_sha256);
    } else {
      found = 1;  /* a key hash this id cannot compare: the serial decides */
    }
  }
  /* CRLs: every stored list, by its issuer's digest or its indirect groups. */
  for (g = s->issuers; g != NULL && !found; g = g->next) {
    GCERT_RevEntry * e;
    for (e = g->crls; e != NULL && !found; e = e->gnext) {
      int own = !e->name_digest_ok ||
          gcert_der_eq(e->name_digest, sizeof e->name_digest, id->name_hash,
              sizeof id->name_hash);
      int stale = expired(e->expires, now);
      if (stale && !e->lasting) {
        continue;
      }
      /* Of an expired list only a permanent revocation is left. */
      found = gcert_crl_index_may_list(&e->crl, e->index, own, stale, id->serial,
          id->serial_len);
    }
  }
  GCU_MUTEX_UNLOCK(s->lock);
  *hit = found;
  return GCERT_OK;
}

/* Append @p e to the growing result, referenced, unless it is there. */
static int collect(GCERT_RevocationStore * s, GCERT_RevEntry *** arr, size_t * n,
    size_t * cap, GCERT_RevEntry * e) {
  size_t i;
  for (i = 0; i < *n; i++) {
    if ((*arr)[i] == e) {
      return 1;
    }
  }
  if (*n == *cap) {
    size_t c = *cap == 0 ? 8 : *cap * 2;
    GCERT_RevEntry ** t = (GCERT_RevEntry **)gcert_wiped_calloc(s->alloc, c, sizeof *t);
    if (t == NULL) {
      return 0;
    }
    if (*n != 0) {
      memcpy(t, *arr, *n * sizeof *t);
      gcert_wiped_free(s->alloc, *arr);
    }
    *arr = t;
    *cap = c;
  }
  (*arr)[(*n)++] = e;
  e->refs++;
  touch(s, e);
  return 1;
}

/* Drop references taken under the lock already held. */
static void drop_locked(GCERT_RevEntry ** arr, size_t n,
    GCERT_RevEntry ** dead) {
  size_t i;
  for (i = 0; i < n; i++) {
    GCERT_RevEntry * e = arr[i];
    if (e == NULL) {
      continue;
    }
    if (--e->refs == 0 && !e->in_store) {
      e->dnext = *dead;
      *dead = e;
    }
  }
}

GCERT_Result gcert_revstore_find_crls(GCERT_RevocationStore * s,
    const unsigned char * const * names, const size_t * name_lens, size_t n, int64_t now,
    GCERT_RevEntry *** out, size_t * count) {
  GCERT_RevEntry ** arr = NULL;
  size_t got = 0;
  size_t cap = 0;
  size_t i;
  *out = NULL;
  *count = 0;
  GCU_MUTEX_LOCK(s->lock);
  for (i = 0; i < n; i++) {
    Issuer * g = issuer_find(s, names[i], name_lens[i]);
    GCERT_RevEntry * e;
    for (e = g != NULL ? g->crls : NULL; e != NULL; e = e->gnext) {
      if (!keeps(s, e, now)) {
        continue;
      }
      if (!collect(s, &arr, &got, &cap, e)) {
        GCERT_RevEntry * dead = NULL;
        drop_locked(arr, got, &dead);
        GCU_MUTEX_UNLOCK(s->lock);
        if (arr != NULL) {
          gcert_wiped_free(s->alloc, arr);
        }
        /* nothing in @p dead: every entry collected is still in the store */
        return GCERT_ERR_OOM;
      }
    }
  }
  GCU_MUTEX_UNLOCK(s->lock);
  *out = arr;
  *count = got;
  return GCERT_OK;
}

GCERT_Result gcert_revstore_find_ocsp(GCERT_RevocationStore * s, const GCERT_RevCertId * id,
    int64_t now, GCERT_RevEntry *** out, size_t * count) {
  GCERT_RevEntry ** arr = NULL;
  size_t got = 0;
  size_t cap = 0;
  OcspKey * k;
  uint64_t h = fnv(id->serial, id->serial_len);
  *out = NULL;
  *count = 0;
  GCU_MUTEX_LOCK(s->lock);
  for (k = s->by_serial[h & (s->serial_cap - 1)]; k != NULL; k = k->next) {
    size_t a;
    size_t i;
    int name_ok = 0;
    if (k->h != h || (expired(k->expires, now) && !k->lasting) ||
        !gcert_der_eq(k->serial, k->serial_len, id->serial, id->serial_len)) {
      continue;
    }
    for (a = 0; a < 4 && HASHES[a] != k->hash; a++) {
    }
    if (a == 4 || !gcert_der_eq(k->key_hash, k->key_hash_len, id->key[a], DIGEST_LEN[a])) {
      continue;
    }
    for (i = 0; i < id->name_count; i++) {
      if (gcert_der_eq(k->name_hash, k->name_hash_len, id->name[a][i], DIGEST_LEN[a])) {
        name_ok = 1;
      }
    }
    if (!name_ok) {
      continue;
    }
    if (!collect(s, &arr, &got, &cap, k->entry)) {
      GCERT_RevEntry * dead = NULL;
      drop_locked(arr, got, &dead);
      GCU_MUTEX_UNLOCK(s->lock);
      if (arr != NULL) {
        gcert_wiped_free(s->alloc, arr);
      }
      return GCERT_ERR_OOM;
    }
  }
  GCU_MUTEX_UNLOCK(s->lock);
  *out = arr;
  *count = got;
  return GCERT_OK;
}

void gcert_revstore_release(GCERT_RevocationStore * s, GCERT_RevEntry ** entries,
    size_t count) {
  if (s == NULL || entries == NULL) {
    return;
  }
  gcert_revstore_unref(s, entries, count);
  gcert_wiped_free(s->alloc, entries);
}

void gcert_revstore_unref(GCERT_RevocationStore * s, GCERT_RevEntry ** entries,
    size_t count) {
  GCERT_RevEntry * dead = NULL;
  if (s == NULL || entries == NULL) {
    return;
  }
  GCU_MUTEX_LOCK(s->lock);
  drop_locked(entries, count, &dead);
  GCU_MUTEX_UNLOCK(s->lock);
  while (dead != NULL) {
    GCERT_RevEntry * next = dead->dnext;
    entry_free(s, dead);
    dead = next;
  }
}

unsigned gcert_reventry_kind(const GCERT_RevEntry * e) {
  return e->kind;
}

const unsigned char * gcert_reventry_der(const GCERT_RevEntry * e, size_t * len) {
  *len = e->len;
  return e->der;
}

const GCERT_Crl * gcert_reventry_crl(const GCERT_RevEntry * e) {
  return e->kind == GCERT_EVIDENCE_CRL ? &e->crl : NULL;
}

const GCERT_CrlIndex * gcert_reventry_index(const GCERT_RevEntry * e) {
  return e->index;
}

const GCERT_Ocsp * gcert_reventry_ocsp(const GCERT_RevEntry * e) {
  return e->kind == GCERT_EVIDENCE_OCSP ? &e->ocsp : NULL;
}

/* Has @p e verified against @p key? Under the mutex. */
static int memo_ok_locked(const GCERT_RevEntry * e, const unsigned char key[32]) {
  size_t i;
  for (i = 0; i < e->memo_count; i++) {
    if (gcert_der_eq(e->memo[i].key, 32, key, 32)) {
      return e->memo[i].ok;
    }
  }
  return 0;
}

/* May @p e replace an older list at @p now: it verified, is in force, and has
 * no critical extension that makes it unusable? The path check asks the same
 * of the list it takes for the current one. */
static int replaces(const GCERT_RevEntry * e, int64_t now) {
  return !e->crl.unusable_critical && !expired(e->expires, now) &&
      e->crl.this_update <= add_sat(now, GCERT_REVOCATION_SKEW_DEFAULT);
}

/* Does @p w, which verified against the key @p l verified against, take
 * @p l's place at @p now: a newer list of the same scope, or, when @p l is an
 * expired delta, a complete list at least as new? A fetched list never takes
 * the place of a loaded one that has not expired. */
static int displaces(const GCERT_RevEntry * w, const GCERT_RevEntry * l, int64_t now) {
  int stale = expired(l->expires, now);
  int cmp;
  if (!w->crl.crl_number_set || !l->crl.crl_number_set || !replaces(w, now) ||
      (l->origin == GCERT_STORE_LOADED && w->origin == GCERT_STORE_FETCHED && !stale)) {
    return 0;
  }
  cmp = gcert_crl_number_cmp(w->crl.crl_number, w->crl.crl_number_len, l->crl.crl_number,
      l->crl.crl_number_len);
  if (same_scope(&l->crl, &w->crl)) {
    return cmp > 0;
  }
  return stale && l->crl.delta && !w->crl.delta && cmp >= 0 &&
      bytes_same(l->crl.idp_value, l->crl.idp_value_len, w->crl.idp_value,
          w->crl.idp_value_len) &&
      bytes_same(l->crl.aki, l->crl.aki_len, w->crl.aki, w->crl.aki_len);
}

/* @p e verified against @p key: of it and each list of its issuer that
 * verified against the same key, the one the other displaces leaves the
 * store. Under the mutex. */
static void supersede_locked(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, GCERT_RevEntry ** dead) {
  GCERT_RevEntry * c;
  if (e->kind != GCERT_EVIDENCE_CRL || !e->in_store || e->issuer == NULL) {
    return;
  }
  c = e->issuer->crls;
  while (c != NULL) {
    GCERT_RevEntry * next = c->gnext;
    if (c != e && memo_ok_locked(c, key)) {
      GCERT_RevEntry * loser = displaces(e, c, now) ? c : displaces(c, e, now) ? e : NULL;
      if (loser != NULL && leave(s, loser)) {
        loser->dnext = *dead;
        *dead = loser;
      }
      if (loser == e) {
        return;
      }
    }
    c = next;
  }
}

static void free_dead(GCERT_RevocationStore * s, GCERT_RevEntry * dead) {
  while (dead != NULL) {
    GCERT_RevEntry * next = dead->dnext;
    entry_free(s, dead);
    dead = next;
  }
}

int gcert_revstore_memo_get(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, int * ok) {
  GCERT_RevEntry * dead = NULL;
  size_t i;
  int found = 0;
  GCU_MUTEX_LOCK(s->lock);
  for (i = 0; i < e->memo_count; i++) {
    if (gcert_der_eq(e->memo[i].key, 32, key, 32)) {
      *ok = e->memo[i].ok;
      found = 1;
      break;
    }
  }
  if (found && *ok) {
    supersede_locked(s, e, key, now, &dead);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
  return found;
}

void gcert_revstore_memo_put(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int ok, int64_t now) {
  GCERT_RevEntry * dead = NULL;
  size_t i;
  GCU_MUTEX_LOCK(s->lock);
  for (i = 0; i < e->memo_count; i++) {
    if (gcert_der_eq(e->memo[i].key, 32, key, 32)) {
      break;
    }
  }
  if (i == e->memo_count) {
    i = e->memo_count < MEMO_MAX ? e->memo_count++ : e->memo_next++ % MEMO_MAX;
    memcpy(e->memo[i].key, key, 32);
  }
  e->memo[i].ok = ok;
  if (ok) {
    supersede_locked(s, e, key, now, &dead);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
}
