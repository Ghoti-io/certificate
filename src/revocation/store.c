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
 * forgery push a genuine list out. Nor does a signature alone: the key may be
 * that of a signer its CA has revoked. A list is superseded when a check has
 * accepted (GCERT_RevEntry::accepted) a newer list of its issuer and scope that
 * is in force and that verified against a key it verified against
 * (supersede_locked), and a fetched list never displaces a loaded one that has
 * not expired. Whatever takes the place of another entry, makes it outdated or
 * repeats it has to have been accepted: displaces, repeats_answer, outdate and
 * drop_repeated ask.
 *
 * The store judges no freshness: a check does, by its policy. What the store
 * drops for its age is what no check it serves could read, so it goes by the
 * longest clock skew and age limit among the policies it has been told of,
 * which every check tells it (gcert_revstore_serve). Told of none, it drops
 * nothing for its age.
 *
 * An entry that states a permanent revocation ("lasting") stays past its
 * expiry, because the check still reads it (keeps). Once its signature has
 * verified it is never evicted: with no room left, the newcomer is refused.
 * What the store could not keep of that kind is counted (lost).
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
#include "revocation_int.h"
#include "store_int.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Signature verifications remembered per entry: one per issuer key that has
 * been tried. A list is signed by one key, so more than a few means keys
 * that do not verify, and the oldest is forgotten first. */
#define MEMO_MAX 8u

/* Keys of newer evidence remembered on an entry no key has verified yet. */
#define NEWER_MAX 4u

/* Initial size of each hash table; a power of two. */
#define TABLE_MIN 64u

typedef struct Memo {
  unsigned char key[32];
  int ok;
  int swept;                      /* time_state when supersede_locked last ran for it */
} Memo;

struct Issuer;

/* When answers stop being fresh, short of a policy's skew and age limit: the
 * latest nextUpdate, and the latest thisUpdate among those without one.
 * INT64_MIN: there is none. */
typedef struct Life {
  int64_t next;
  int64_t aged;
} Life;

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
  int64_t this_update;
  Life life;
  int revoked;                    /* its status is revoked */
  int lasting;                    /* ... for a stated permanent reason: it outlives life */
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
  Life life;
  int lasting;                    /* it states a permanent revocation, which outlives life */
  size_t bytes;                   /* counted against max_store_bytes */
  /* Under the store's mutex. */
  unsigned origin;
  size_t refs;
  int in_store;
  int verified;                   /* some key verified its signature, remembered or not */
  unsigned weak;                  /* WEAK_* bits */
  int accepted;                   /* a check took it, its signer in force (gcert_revstore_accept) */
  int acknowledged;               /* a check took a revocation from it, on what may only revoke:
                                   * known once stale, and nothing gives way to it
                                   * (gcert_revstore_acknowledge) */
  int outdated;                   /* newer evidence was accepted that is not held (outdate) */
  unsigned char newer[NEWER_MAX][32];  /* the keys that verified such, while none has this entry */
  size_t newer_count;
  int leaving;                    /* counted as room, on a list of those that are, */
  struct GCERT_RevEntry * lnext;  /* while an entry that takes its place is added */
  uint64_t visit;                 /* the last lookup that returned it */
  struct GCERT_RevEntry * prev;   /* recency order, least recent first */
  struct GCERT_RevEntry * next;
  Issuer * issuer;                /* a CRL's group */
  struct GCERT_RevEntry * gprev;  /* the group's CRLs */
  struct GCERT_RevEntry * gnext;
  struct GCERT_RevEntry * dnext;  /* bucket chain, by digest */
  uint64_t place;                 /* hash of a CRL's group, issuingDistributionPoint and */
  struct GCERT_RevEntry * pnext;  /* authorityKeyIdentifier; and the bucket chain by it */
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
  size_t lost;                    /* what there was no room for (GCERT_RevocationStoreStats) */
  int sha1_refused;               /* some policy told of does not allow SHA-1 */
  int served;                     /* some policy has been told of: */
  int64_t skew;                   /* the longest clock_skew, */
  int64_t age;                    /* and the longest max_age */
  uint64_t visit;
  GCERT_RevEntry ** by_place;     /* digest_cap buckets too */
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

static Life life_of(int64_t this_update, int have_next, int64_t next_update) {
  Life life = {INT64_MIN, INT64_MIN};
  if (have_next) {
    life.next = next_update;
  } else {
    life.aged = this_update;
  }
  return life;
}

/* The last moment some policy told of finds it fresh. Under the mutex. */
static int64_t until(const GCERT_RevocationStore * s, Life life) {
  int64_t next = add_sat(life.next, s->skew);
  int64_t aged = add_sat(life.aged, s->age);
  if (!s->served) {
    return INT64_MAX;
  }
  return next > aged ? next : aged;
}

/* Is it past use at @p now by every policy told of? Under the mutex. */
static int expired(const GCERT_RevocationStore * s, Life life, int64_t now) {
  return now > until(s, life);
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
  GCERT_RevEntry ** pt;
  GCERT_RevEntry * e;
  size_t i;
  if (cap < s->digest_cap) {
    return 1;
  }
  t = (GCERT_RevEntry **)gcert_wiped_calloc(s->alloc, cap, sizeof *t);
  if (t == NULL) {
    return 0;  /* keep the smaller tables: only lookups get longer */
  }
  pt = (GCERT_RevEntry **)gcert_wiped_calloc(s->alloc, cap, sizeof *pt);
  if (pt == NULL) {
    gcert_wiped_free(s->alloc, t);
    return 0;
  }
  for (i = 0; i < s->digest_cap; i++) {
    while ((e = s->by_digest[i]) != NULL) {
      s->by_digest[i] = e->dnext;
      e->dnext = t[e->h & (cap - 1)];
      t[e->h & (cap - 1)] = e;
    }
    while ((e = s->by_place[i]) != NULL) {
      s->by_place[i] = e->pnext;
      e->pnext = pt[e->place & (cap - 1)];
      pt[e->place & (cap - 1)] = e;
    }
  }
  gcert_wiped_free(s->alloc, s->by_digest);
  gcert_wiped_free(s->alloc, s->by_place);
  s->by_digest = t;
  s->by_place = pt;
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

/* Free a chain of entries that have left, outside the mutex. */
static void free_dead(GCERT_RevocationStore * s, GCERT_RevEntry * dead) {
  while (dead != NULL) {
    GCERT_RevEntry * next = dead->dnext;
    entry_free(s, dead);
    dead = next;
  }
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
    for (pp = &s->by_place[e->place & (s->digest_cap - 1)]; *pp != NULL; pp = &(*pp)->pnext) {
      if (*pp == e) {
        *pp = e->pnext;
        break;
      }
    }
    e->pnext = NULL;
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

/* Where a CRL's scope is filed: the group is the issuer, whatever its name's
 * encoding, so the pointer stands for it. A hash only: same_scope decides. */
static uint64_t place_hash(const GCERT_RevEntry * e, const Issuer * issuer) {
  uint64_t h = (uint64_t)(uintptr_t)issuer;
  h = (h ^ fnv(e->crl.idp_value, e->crl.idp_value != NULL ? e->crl.idp_value_len : 0)) *
      UINT64_C(0x9e3779b97f4a7c15);
  h = (h ^ fnv(e->crl.aki, e->crl.aki != NULL ? e->crl.aki_len : 0)) *
      UINT64_C(0x9e3779b97f4a7c15);
  return h ^ (h >> 32);
}

/* Add @p e to the store. A CRL joins its issuer's group, made from
 * @p *spare_issuer, or given the name from @p *spare_alias as a new
 * encoding, when it needs them; one taken is set to NULL. */
static void join(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    Alias ** spare_alias, Issuer ** spare_issuer) {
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
  if (e->kind == GCERT_EVIDENCE_CRL) {
    e->place = place_hash(e, e->issuer);
    e->pnext = s->by_place[e->place & (s->digest_cap - 1)];
    s->by_place[e->place & (s->digest_cap - 1)] = e;
  }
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

/* A list's place: the issuer, the issuingDistributionPoint and the
 * authorityKeyIdentifier. */
static int same_place(const GCERT_Crl * a, const GCERT_Crl * b) {
  return bytes_same(a->idp_value, a->idp_value_len, b->idp_value, b->idp_value_len) &&
      bytes_same(a->aki, a->aki_len, b->aki, b->aki_len) &&
      gcert_dn_same(a->issuer, a->issuer_len, b->issuer, b->issuer_len);
}

/* A list's scope, for superseding: its place, and whether (and on what base)
 * it is a delta. */
static int same_scope(const GCERT_Crl * a, const GCERT_Crl * b) {
  if (a->delta != b->delta) {
    return 0;
  }
  if (a->delta && gcert_crl_number_cmp(a->base_crl_number, a->base_crl_number_len,
          b->base_crl_number, b->base_crl_number_len) != 0) {
    return 0;
  }
  return same_place(a, b);
}

/* May @p e be used at @p now: it has not expired, or what it states outlives
 * its expiry? */
static int keeps(const GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now) {
  return e->lasting || !expired(s, e->life, now);
}

/* The order entries make room in (revocation.h, "Bounds"). */
#define WEAK_SIGNED 1u            /* signed with what is weak */
#define WEAK_SIGNED_ALWAYS 2u     /* ... even to a policy that allows SHA-1 */
#define WEAK_CERTS 4u             /* a response's certificates all are */
#define WEAK_CERTS_ALWAYS 8u
#define RANK_USELESS 0
#define RANK_WEAK 1               /* signed with what is weak */
#define RANK_WEAK_KEPT 2          /* ... and loaded, or verified and lasting */
#define RANK_OLD_FETCHED 3        /* expired, stating a permanent revocation, unverified */
#define RANK_NEW_FETCHED 4        /* in force, unverified */
#define RANK_OLD_LOADED 5         /* as RANK_OLD_FETCHED */
#define RANK_NEW_VERIFIED 6       /* in force, fetched, stating no permanent revocation */
#define RANK_COUNT 7
#define RANK_STAYS 7

/* May @p e not say all it says, by the policies the store serves (SHA-1 unless
 * every one allows it), or because a check took it on no more than that? Such
 * an entry takes no room from one that may. */
static int is_weak(const GCERT_RevocationStore * s, const GCERT_RevEntry * e) {
  const int allowed = s->served && !s->sha1_refused;
  if ((e->weak & (allowed ? WEAK_SIGNED_ALWAYS : WEAK_SIGNED)) != 0) {
    return 1;
  }
  /* A delegated responder's certificate: what a check found says more than
   * what the response carries. */
  return !e->accepted &&
      (e->acknowledged || (e->weak & (allowed ? WEAK_CERTS_ALWAYS : WEAK_CERTS)) != 0);
}

static unsigned rank(const GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now) {
  int old = expired(s, e->life, now);
  if (old && !e->lasting) {
    return RANK_USELESS;
  }
  if (is_weak(s, e)) {
    return e->origin == GCERT_STORE_LOADED || (e->verified && e->lasting) ? RANK_WEAK_KEPT
                                                                         : RANK_WEAK;
  }
  if (e->verified && e->lasting) {
    return RANK_STAYS;
  }
  if (e->origin == GCERT_STORE_LOADED) {
    return old ? RANK_OLD_LOADED : RANK_STAYS;
  }
  return e->verified ? RANK_NEW_VERIFIED : old ? RANK_OLD_FETCHED : RANK_NEW_FETCHED;
}

/* The ranks that may make room for the new entry @p e, as a mask. What has not
 * verified (@p sure: this one has) never pushes out what has, nor what was
 * only fetched what was loaded, nor what has expired what is in force. */
static unsigned pushes_out(const GCERT_RevocationStore * s, const GCERT_RevEntry * e, int sure,
    int64_t now) {
  int old = expired(s, e->life, now);
  unsigned may = 1u << RANK_USELESS | 1u << RANK_OLD_FETCHED;
  if (is_weak(s, e)) {
    return 1u << RANK_USELESS | 1u << RANK_WEAK;
  }
  may |= 1u << RANK_WEAK | 1u << RANK_WEAK_KEPT;
  if (sure || !old) {
    may |= 1u << RANK_NEW_FETCHED;
  }
  if (sure || e->origin == GCERT_STORE_LOADED) {
    may |= 1u << RANK_OLD_LOADED;
  }
  if (sure && !old) {
    may |= 1u << RANK_NEW_VERIFIED;
  }
  return may;
}

/* Room wanted: entries and bytes to be rid of. */
typedef struct Need {
  size_t entries;
  size_t bytes;
} Need;

static void need_less(Need * n, size_t bytes) {
  n->entries -= n->entries != 0;
  n->bytes = n->bytes > bytes ? n->bytes - bytes : 0;
}

static int needed(const Need * n) {
  return n->entries != 0 || n->bytes != 0;
}

static void outdate(GCERT_RevocationStore * s, const GCERT_RevEntry * w);

/* Evict entries of the ranks in @p may, in order, until @p need is met; or
 * nothing, and 0, when all of them would not do. Those leaving anyway are in
 * @p need already. Under the mutex. */
static int make_room(GCERT_RevocationStore * s, int64_t now, unsigned may, Need need,
    GCERT_RevEntry ** dead) {
  GCERT_RevEntry * c;
  Need all = need;
  unsigned r;
  for (c = s->head; c != NULL && needed(&all); c = c->next) {
    if (!c->leaving && (may >> rank(s, c, now) & 1u) != 0) {
      need_less(&all, c->bytes);
    }
  }
  if (needed(&all)) {
    return 0;
  }
  for (r = 0; r < RANK_COUNT; r++) {
    for (c = (may >> r & 1u) != 0 ? s->head : NULL; c != NULL && needed(&need);) {
      GCERT_RevEntry * next = c->next;
      if (!c->leaving && rank(s, c, now) == r) {
        need_less(&need, c->bytes);
        s->evicted++;
        s->lost += r == RANK_OLD_LOADED || r == RANK_WEAK_KEPT;
        if (r == RANK_NEW_VERIFIED) {
          outdate(s, c);
        }
        if (leave(s, c)) {
          c->dnext = *dead;
          *dead = c;
        }
      }
      c = next;
    }
  }
  return 1;
}

/* What is wanted for @p bytes more in one more entry, once @p gone has left. */
static Need need_for(const GCERT_RevocationStore * s, size_t bytes, Need gone) {
  Need need = {0, 0};
  size_t count = s->count - gone.entries + 1;
  size_t total = s->bytes - gone.bytes + bytes;
  if (count > s->lim.max_store_entries) {
    need.entries = count - s->lim.max_store_entries;
  }
  if (total > s->lim.max_store_bytes) {
    need.bytes = total - s->lim.max_store_bytes;
  }
  return need;
}

/* @p k: what @p one, a SingleResponse of @p e's, answers for and says. */
static void key_of(OcspKey * k, GCERT_RevEntry * e, const GCERT_OcspEntry * one) {
  k->entry = e;
  k->hash = one->hash;
  k->name_hash = one->name_hash;
  k->name_hash_len = one->name_hash_len;
  k->key_hash = one->key_hash;
  k->key_hash_len = one->key_hash_len;
  k->serial = one->serial;
  k->serial_len = one->serial_len;
  strip(&k->serial, &k->serial_len);
  k->h = fnv(k->serial, k->serial_len);
  k->this_update = one->single.this_update;
  k->life = life_of(one->single.this_update, one->single.have_next_update,
      one->single.next_update);
  k->revoked = one->single.status == GCERT_OCSP_REVOKED;
  k->lasting = k->revoked && gcert_crl_reason_permanent(one->single.reason_code);
}

/* Parse @p e's bytes (already copied in), and fill in its keys, times and
 * size. */
static GCERT_Result prepare(const GCERT_RevocationStore * s, GCERT_RevEntry * e) {
  GCERT_Result r;
  if (gsec_sha256(e->der, e->len, e->digest) != GSEC_OK) {
    return GCERT_ERR_INTERNAL;
  }
  e->h = fnv(e->digest, sizeof e->digest);
  if (e->kind == GCERT_EVIDENCE_CRL) {
    r = gcert_crl_parse(e->der, e->len, &s->lim, &e->crl);
    if (r != GCERT_OK) {
      return r;
    }
    e->life = life_of(e->crl.this_update, e->crl.next_set, e->crl.next_update);
    for (int allow = 0; allow < 2; allow++) {
      GCERT_RevocationPolicy p;
      memset(&p, 0, sizeof p);
      p.allow_sha1 = allow;
      if (gcert_revocation_weak(e->crl.sig_hash, e->crl.sig_pss.mgf_hash, &p)) {
        e->weak |= WEAK_SIGNED << allow;
      }
    }
    r = gcert_crl_index_build(&e->crl, &s->lim, s->alloc, &e->index);
    if (r != GCERT_OK) {
      return r;
    }
    e->lasting = gcert_crl_index_states_permanent(&e->crl, e->index);
    e->name_digest_ok = gcert_dn_digest(e->crl.issuer, e->crl.issuer_len, e->name_digest) ==
        GCERT_OK;
    e->bytes = e->len + gcert_crl_index_bytes(e->index);
    return GCERT_OK;
  }
  r = gcert_ocsp_parse(e->der, e->len, &e->ocsp);
  if (r != GCERT_OK) {
    return r;
  }
  for (int allow = 0; allow < 2; allow++) {
    GCERT_RevocationPolicy p;
    memset(&p, 0, sizeof p);
    p.allow_sha1 = allow;
    if (gcert_revocation_weak(e->ocsp.sig_hash, e->ocsp.sig_pss.mgf_hash, &p)) {
      e->weak |= WEAK_SIGNED << allow;
    }
    if (gcert_revocation_weak_certs(&e->ocsp, &p)) {
      e->weak |= WEAK_CERTS << allow;
    }
  }
  {
    const unsigned char * p = e->ocsp.responses;
    size_t left = e->ocsp.responses_len;
    size_t n = 0;
    size_t i;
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
    e->life.next = INT64_MIN;
    e->life.aged = INT64_MIN;
    for (i = 0; i < n; i++) {
      GCERT_OcspEntry one;
      OcspKey * k = &e->keys[i];
      if (gcert_ocsp_entry_next(&p, &left, &one) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      key_of(k, e, &one);
      e->lasting |= k->lasting;
      if (k->life.next > e->life.next) {
        e->life.next = k->life.next;
      }
      if (k->life.aged > e->life.aged) {
        e->life.aged = k->life.aged;
      }
    }
    e->key_count = n;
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
  TAKE(max_crl_weak_work);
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
  s->by_place = (GCERT_RevEntry **)gcert_wiped_calloc(alloc, s->digest_cap,
      sizeof *s->by_place);
  s->by_serial = (OcspKey **)gcert_wiped_calloc(alloc, s->serial_cap, sizeof *s->by_serial);
  s->by_name = (Alias **)gcert_wiped_calloc(alloc, s->name_cap, sizeof *s->by_name);
  if (s->by_digest == NULL || s->by_place == NULL || s->by_serial == NULL ||
      s->by_name == NULL || GCU_MUTEX_CREATE(s->lock) != 0) {
    int oom = s->by_digest == NULL || s->by_place == NULL || s->by_serial == NULL ||
        s->by_name == NULL;
    if (s->by_place != NULL) {
      gcert_wiped_free(alloc, s->by_place);
    }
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
  gcert_wiped_free(s->alloc, s->by_place);
  gcert_wiped_free(s->alloc, s->by_serial);
  gcert_wiped_free(s->alloc, s->by_name);
  gcert_wiped_free(s->alloc, s);
}

GCERT_Result gcert_revstore_serve(GCERT_RevocationStore * s,
    const GCERT_RevocationPolicy * policy) {
  GCERT_RevocationPolicy p;
  if (s == NULL) {
    return GCERT_ERR_INVALID;
  }
  gcert_revocation_policy_resolve(policy, &p);
  GCU_MUTEX_LOCK(s->lock);
  if (!s->served || p.clock_skew > s->skew) {
    s->skew = p.clock_skew;
  }
  if (!s->served || p.max_age > s->age) {
    s->age = p.max_age;
  }
  s->sha1_refused |= !p.allow_sha1;
  s->served = 1;
  GCU_MUTEX_UNLOCK(s->lock);
  return GCERT_OK;
}

static size_t drop_repeated(GCERT_RevocationStore * s, int64_t now, GCERT_RevEntry ** dead);
static GCERT_RevEntry * replaced_by(GCERT_RevocationStore * s, const GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, Need * gone, int * superseded);
static void remember(GCERT_RevEntry * e, const unsigned char key[32], int ok, int swept);
static int time_state(const GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now);
static void outdate_refused(GCERT_RevocationStore * s, unsigned kind, const void * der, size_t len,
    const unsigned char * key);

/* Make room for @p e, which @p key (or NULL) verified. What it takes the place
 * of is room, and leaves in this same step, or not at all: the store never has
 * neither. 0, and nothing has left, when there is not enough; *superseded: it
 * holds what takes the place of @p e. Under the mutex. */
static int take_place(GCERT_RevocationStore * s, const GCERT_RevEntry * e,
    const unsigned char * key, int64_t now, unsigned may, int * superseded,
    GCERT_RevEntry ** dead) {
  Need gone = {0, 0};
  GCERT_RevEntry * v = key != NULL ? replaced_by(s, e, key, now, &gone, superseded) : NULL;
  int ok = !*superseded && make_room(s, now, may, need_for(s, e->bytes, gone), dead);
  while (v != NULL) {
    GCERT_RevEntry * next = v->lnext;
    v->leaving = 0;
    v->lnext = NULL;
    if (ok && leave(s, v)) {
      v->dnext = *dead;
      *dead = v;
    }
    v = next;
  }
  return ok;
}

/* gcert_revstore_add, its arguments checked. */
static GCERT_Result add(GCERT_RevocationStore * s, unsigned kind, const void * der, size_t len,
    unsigned origin, int64_t now, int * stored, const unsigned char * key, int to_revoke,
    GCERT_RevEntry ** held) {
  GCERT_RevEntry * e;
  GCERT_RevEntry * dead = NULL;  /* chained through dnext, freed after the unlock */
  Alias * spare_alias = NULL;    /* a CRL's issuer, should it be a new name */
  Issuer * spare_issuer = NULL;
  GCERT_Result r;

  /* The parser's bound first, so an oversized input is not copied. */
  if (kind == GCERT_EVIDENCE_CRL ? len > s->lim.max_crl_bytes : len > GCERT_OCSP_DER_MAX) {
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
  r = prepare(s, e);
  if (r != GCERT_OK) {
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
          d->accepted |= !to_revoke;
          d->acknowledged |= to_revoke;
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
    unsigned may;
    int superseded = 0;
    e->accepted = held != NULL && !to_revoke;
    e->acknowledged = held != NULL && to_revoke;
    /* What may only revoke pushes out what it may, held or not. */
    may = pushes_out(s, e, held != NULL && !to_revoke, now);
    if (key != NULL) {
      remember(e, key, 1, time_state(s, e, now));
    }
    if (!take_place(s, e, key, now, may, &superseded, &dead) &&
        (superseded || drop_repeated(s, now, &dead) == 0 ||
            !take_place(s, e, key, now, may, &superseded, &dead))) {
      if (!superseded) {
        s->lost += held != NULL || origin == GCERT_STORE_LOADED;
        r = GCERT_ERR_LIMIT;
      }
      GCU_MUTEX_UNLOCK(s->lock);
      goto out;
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
  free_dead(s, dead);
  return r;
}

GCERT_Result gcert_revstore_add(GCERT_RevocationStore * s, unsigned kind, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored, const unsigned char * key,
    int to_revoke, GCERT_RevEntry ** held) {
  GCERT_Result r;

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
  r = add(s, kind, der, len, origin, now, stored, key, to_revoke, held);
  if (r != GCERT_OK && held != NULL && !to_revoke) {
    outdate_refused(s, kind, der, len, key);
  }
  return r;
}

GCERT_Result gcert_revstore_add_crl(GCERT_RevocationStore * store, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored) {
  return gcert_revstore_add(store, GCERT_EVIDENCE_CRL, der, len, origin, now, stored, NULL,
      0, NULL);
}

GCERT_Result gcert_revstore_add_ocsp(GCERT_RevocationStore * store, const void * der,
    size_t len, unsigned origin, int64_t now, int * stored) {
  return gcert_revstore_add(store, GCERT_EVIDENCE_OCSP, der, len, origin, now, stored, NULL,
      0, NULL);
}

/* The key that verified @p e, the first remembered; NULL when none has. */
static const unsigned char * verified_by(const GCERT_RevEntry * e) {
  size_t i;
  for (i = 0; i < e->memo_count; i++) {
    if (e->memo[i].ok) {
      return e->memo[i].key;
    }
  }
  return NULL;
}

/* By scope and key, then the earlier list first. */
static int series_cmp(const void * x, const void * y) {
  const GCERT_RevEntry * a = *(GCERT_RevEntry * const *)x;
  const GCERT_RevEntry * b = *(GCERT_RevEntry * const *)y;
  int c = a->place < b->place ? -1 : a->place > b->place ? 1 : 0;
  if (c == 0) {
    c = gcert_crl_bytes_cmp(verified_by(a), 32, verified_by(b), 32);
  }
  if (c == 0) {
    c = (a->crl.delta != 0) - (b->crl.delta != 0);
  }
  if (c == 0 && a->crl.delta) {
    c = gcert_crl_number_cmp(a->crl.base_crl_number, a->crl.base_crl_number_len,
        b->crl.base_crl_number, b->crl.base_crl_number_len);
  }
  if (c == 0) {
    c = (a->crl.crl_number_set != 0) - (b->crl.crl_number_set != 0);
  }
  if (c == 0 && a->crl.crl_number_set) {
    c = gcert_crl_number_cmp(a->crl.crl_number, a->crl.crl_number_len, b->crl.crl_number,
        b->crl.crl_number_len);
  }
  if (c == 0) {
    c = a->crl.this_update < b->crl.this_update ? -1 : a->crl.this_update > b->crl.this_update;
  }
  return c != 0 ? c : gcert_crl_bytes_cmp(a->digest, sizeof a->digest, b->digest, sizeof b->digest);
}

/* Drop each expired list whose permanent revocations are all on the next later
 * list of its scope and key that was accepted: a check that reads both learns
 * nothing from it. Out of memory, they stay. Under the mutex. */
static size_t drop_repeated(GCERT_RevocationStore * s, int64_t now, GCERT_RevEntry ** dead) {
  GCERT_RevEntry ** v;
  GCERT_RevEntry * e;
  const GCERT_RevEntry * b = NULL;
  size_t n = 0;
  size_t i;
  size_t dropped = 0;
  v = (GCERT_RevEntry **)gcert_wiped_calloc(s->alloc, s->count, sizeof *v);
  if (v == NULL) {
    return 0;
  }
  for (e = s->head; e != NULL; e = e->next) {
    if (e->kind == GCERT_EVIDENCE_CRL && e->lasting && verified_by(e) != NULL &&
        e->crl.this_update <= now) {
      v[n++] = e;
    }
  }
  if (n > 1) {
    qsort(v, n, sizeof *v, series_cmp);
  }
  for (i = n; i > 0; i--) {
    GCERT_RevEntry * a = v[i - 1];
    const GCERT_RevEntry * later = b;
    if (a->accepted) {
      b = a;
    }
    if (later != NULL && expired(s, a->life, now) && a->place == later->place &&
        same_scope(&a->crl, &later->crl) &&
        gcert_crl_bytes_cmp(verified_by(a), 32, verified_by(later), 32) == 0 &&
        gcert_crl_later(&later->crl, &a->crl) &&
        gcert_crl_index_repeats(a->index, later->index)) {
      dropped++;
      if (leave(s, a)) {
        a->dnext = *dead;
        *dead = a;
      }
    }
  }
  gcert_wiped_free(s->alloc, v);
  return dropped;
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
  n += drop_repeated(s, now, &dead);
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
  return n;
}

GCERT_Result gcert_revstore_stats(GCERT_RevocationStore * s, GCERT_RevocationStoreStats * out) {
  const GCERT_RevEntry * e;
  if (s == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  GCU_MUTEX_LOCK(s->lock);
  out->entries = s->count;
  out->bytes = s->bytes;
  out->loaded = s->loaded;
  out->evicted = s->evicted;
  out->lost = s->lost;
  out->permanent = 0;
  for (e = s->head; e != NULL; e = e->next) {
    out->permanent += e->lasting && (e->verified || e->origin == GCERT_STORE_LOADED);
  }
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
    if (k->h != h || !k->revoked || (expired(s, k->life, now) && !k->lasting) ||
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
      int stale = expired(s, e->life, now);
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

/* Append @p e to the growing result, referenced, unless it is there: it was
 * met since s->visit last changed. */
static int collect(GCERT_RevocationStore * s, GCERT_RevEntry *** arr, size_t * n,
    size_t * cap, GCERT_RevEntry * e) {
  if (e->visit == s->visit) {
    return 1;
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
  e->visit = s->visit;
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
  s->visit++;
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
  s->visit++;
  for (k = s->by_serial[h & (s->serial_cap - 1)]; k != NULL; k = k->next) {
    size_t a;
    size_t i;
    int name_ok = 0;
    if (k->h != h || (expired(s, k->life, now) && !k->lasting) ||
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
  free_dead(s, dead);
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

/* May @p e, which verified, replace an older list at @p now? The path check
 * asks the same of the list it takes for the current one, but about one
 * certificate and by its caller's policy. The store knows neither, and what it
 * removes is gone for every check, so it asks for what holds of all of them:
 * in force with no skew at all, by a nextUpdate and not by an age limit, and
 * usable whoever is asked about. */
static int replaces(const GCERT_RevEntry * e, int64_t now) {
  return e->crl.this_update <= now && e->crl.next_set && now <= e->crl.next_update &&
      gcert_crl_index_could_decide(&e->crl, e->index);
}

/* What of @p e's times supersede_locked goes by. While it is the same, and
 * every list's own verification is met by a sweep of its own, sweeping again
 * finds nothing. Never 0. */
static int time_state(const GCERT_RevocationStore * s, const GCERT_RevEntry * e, int64_t now) {
  return 1 | (e->crl.this_update <= now && now <= e->crl.next_update) << 1 |
      expired(s, e->life, now) << 2;
}

/* Does @p w, which verified against the key @p l verified against, take
 * @p l's place at @p now? Not before a check has accepted it: until then its
 * signer may be one that does not stand. Then when it is a later list of the
 * same scope, or, when @p l is an expired delta, a complete list at least as
 * new. A fetched list never takes
 * the place of a loaded one that has not expired, and a delta never that of
 * one with a permanent revocation it does not repeat: a delta alone answers
 * no other, so the check reads both. */
static int displaces(const GCERT_RevocationStore * s, const GCERT_RevEntry * w,
    const GCERT_RevEntry * l, int64_t now) {
  int stale = expired(s, l->life, now);
  if (!w->accepted || !replaces(w, now) ||
      (l->origin == GCERT_STORE_LOADED && w->origin == GCERT_STORE_FETCHED && !stale)) {
    return 0;
  }
  if (same_scope(&l->crl, &w->crl)) {
    return gcert_crl_later(&w->crl, &l->crl) &&
        (!l->crl.delta || !l->lasting || gcert_crl_index_repeats(l->index, w->index));
  }
  return stale && l->crl.delta && !w->crl.delta && l->crl.crl_number_set &&
      w->crl.crl_number_set &&
      gcert_crl_number_cmp(w->crl.crl_number, w->crl.crl_number_len, l->crl.crl_number,
          l->crl.crl_number_len) >= 0 &&
      same_place(&l->crl, &w->crl);
}

/* @p e verified against @p key: of it and each list of its place that
 * verified against the same key, the one the other displaces leaves the
 * store. Under the mutex. */
static void supersede_locked(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, GCERT_RevEntry ** dead) {
  GCERT_RevEntry * c;
  if (e->kind != GCERT_EVIDENCE_CRL || !e->in_store || e->issuer == NULL) {
    return;
  }
  c = s->by_place[e->place & (s->digest_cap - 1)];
  while (c != NULL) {
    GCERT_RevEntry * next = c->pnext;
    if (c != e && c->place == e->place && memo_ok_locked(c, key)) {
      GCERT_RevEntry * loser = displaces(s, e, c, now) ? c : displaces(s, c, e, now) ? e : NULL;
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

/* Do @p a and @p b answer for one certificate? */
static int same_id(const OcspKey * a, const OcspKey * b) {
  return a->hash == b->hash &&
      gcert_der_eq(a->serial, a->serial_len, b->serial, b->serial_len) &&
      gcert_der_eq(a->name_hash, a->name_hash_len, b->name_hash, b->name_hash_len) &&
      gcert_der_eq(a->key_hash, a->key_hash_len, b->key_hash, b->key_hash_len);
}

/* Is there nothing in the response of @p k that @p e, which @p key verified and
 * a check accepted, does not say for longer? Both about one certificate, which
 * both revoke for good, by one key, and that of @p k expired. Without this,
 * each response fetched to replace an expired one would stay beside it for
 * good. */
static int repeats_answer(const GCERT_RevocationStore * s, const GCERT_RevEntry * e,
    const OcspKey * k, const unsigned char key[32], int64_t now) {
  const GCERT_RevEntry * c = k->entry;
  return c != e && e->accepted && e->key_count == 1 && e->lasting &&
      c->key_count == 1 && c->lasting &&
      expired(s, c->life, now) && until(s, c->life) < until(s, e->life) &&
      same_id(k, e->keys) && memo_ok_locked(c, key);
}

/* The response @p e verified against @p key: what it repeats leaves the
 * store. Under the mutex. */
static void repeated_answer(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, GCERT_RevEntry ** dead) {
  OcspKey * k;
  if (!e->in_store || e->key_count != 1) {
    return;
  }
  k = s->by_serial[e->keys->h & (s->serial_cap - 1)];
  while (k != NULL) {
    OcspKey * next = k->next;
    GCERT_RevEntry * c = k->entry;
    if (repeats_answer(s, e, k, key, now) && leave(s, c)) {
      c->dnext = *dead;
      *dead = c;
    }
    k = next;
  }
}

/* @p e verified against @p key: whichever of it and what the store holds by
 * that key has lost its place leaves. Asked when it verifies, and again when a
 * check accepts it. Under the mutex. */
static void settle(GCERT_RevocationStore * s, GCERT_RevEntry * e, const unsigned char key[32],
    int64_t now, GCERT_RevEntry ** dead) {
  if (e->kind == GCERT_EVIDENCE_CRL) {
    supersede_locked(s, e, key, now, dead);
  } else {
    repeated_answer(s, e, key, now, dead);
  }
}

/* Where @p e is filed, or would be; 0 when the store has no list of its issuer. */
static int place_of(GCERT_RevocationStore * s, const GCERT_RevEntry * e, uint64_t * place) {
  const Issuer * g = e->in_store ? e->issuer : issuer_find(s, e->crl.issuer, e->crl.issuer_len);
  if (g == NULL) {
    return 0;
  }
  *place = place_hash(e, g);
  return 1;
}

/* The entries that @p e, not in the store yet and verified by @p key, takes
 * the place of, marked as leaving and chained through lnext, with their number
 * and size in @p gone. *superseded, and none, when one there takes the place
 * of @p e. Under the mutex. */
static GCERT_RevEntry * replaced_by(GCERT_RevocationStore * s, const GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, Need * gone, int * superseded) {
  GCERT_RevEntry * v = NULL;
  GCERT_RevEntry * c;
  OcspKey * k;
  uint64_t place;
  if (e->kind == GCERT_EVIDENCE_OCSP) {
    k = e->key_count == 1 ? s->by_serial[e->keys->h & (s->serial_cap - 1)] : NULL;
    for (; k != NULL; k = k->next) {
      if (repeats_answer(s, e, k, key, now)) {
        k->entry->leaving = 1;
        k->entry->lnext = v;
        v = k->entry;
      }
    }
  } else if (place_of(s, e, &place)) {
    for (c = s->by_place[place & (s->digest_cap - 1)]; c != NULL; c = c->pnext) {
      if (c->place == place && memo_ok_locked(c, key)) {
        if (displaces(s, c, e, now)) {
          *superseded = 1;
        } else if (displaces(s, e, c, now)) {
          c->leaving = 1;
          c->lnext = v;
          v = c;
        }
      }
    }
  }
  for (c = v; c != NULL; c = c->lnext) {
    gone->entries++;
    gone->bytes += c->bytes;
  }
  return v;
}

/* @p key verified evidence newer than @p c, which no key has verified yet: it
 * counts if @p key turns out to verify @p c too (remember), since another CA's
 * says nothing about it. With no slot left it counts at once, so that filling
 * them hides nothing. */
static void newer_by(GCERT_RevEntry * c, const unsigned char key[32]) {
  size_t i;
  for (i = 0; i < c->newer_count; i++) {
    if (gcert_der_eq(c->newer[i], 32, key, 32)) {
      return;
    }
  }
  if (c->newer_count == NEWER_MAX) {
    c->outdated = 1;
    return;
  }
  memcpy(c->newer[c->newer_count++], key, 32);
}

/* @p w, which a check accepted, makes @p c old if one key signed both. When the
 * key of @p w is not at hand (a signer the caller gave without its
 * SubjectPublicKeyInfo) and none has verified @p c, it does. */
static void outdated_by(const GCERT_RevEntry * w, GCERT_RevEntry * c) {
  int have_key = 0;
  size_t i;
  for (i = 0; i < w->memo_count; i++) {
    if (!w->memo[i].ok) {
      continue;
    }
    have_key = 1;
    if (!c->verified) {
      newer_by(c, w->memo[i].key);
    } else if (memo_ok_locked(c, w->memo[i].key)) {
      c->outdated = 1;
    }
  }
  if (!have_key && !c->verified) {
    c->outdated = 1;
  }
}

/* Mark the answers that @p mine, of the response @p w, makes old: see outdate.
 * Never one with the same bytes as @p w. Under the mutex. */
static void outdate_answers(GCERT_RevocationStore * s, const GCERT_RevEntry * w,
    const OcspKey * mine) {
  OcspKey * k = mine->revoked ? s->by_serial[mine->h & (s->serial_cap - 1)] : NULL;
  for (; k != NULL; k = k->next) {
    if (k->entry != w && (mine->lasting || k->this_update < mine->this_update) && same_id(k, mine) &&
        !gcert_der_eq(k->entry->der, k->entry->len, w->der, w->len)) {
      outdated_by(w, k->entry);
    }
  }
}

/* The store does without @p w, for want of room or of memory. When a check
 * accepted @p w, it knows that what is older is no longer the last word: that
 * may go on revoking, and no longer says good (gcert_revstore_outdated). Of
 * lists, those of its place, deltas too; of responses, those about a
 * certificate @p w revokes, whatever their dates when it does so for good.
 * Under the mutex. */
static void outdate(GCERT_RevocationStore * s, const GCERT_RevEntry * w) {
  uint64_t place;
  size_t i;
  if (!w->accepted) {
    return;
  }
  if (w->kind == GCERT_EVIDENCE_CRL && place_of(s, w, &place)) {
    GCERT_RevEntry * c;
    for (c = s->by_place[place & (s->digest_cap - 1)]; c != NULL; c = c->pnext) {
      if (c != w && c->place == place && gcert_crl_later(&w->crl, &c->crl) &&
          same_place(&w->crl, &c->crl)) {
        outdated_by(w, c);
      }
    }
  }
  for (i = 0; i < w->key_count; i++) {
    outdate_answers(s, w, &w->keys[i]);
  }
}

/* The same for @p len bytes at @p der that a check accepted, verified by @p key
 * if that is known (not NULL), and that the store could not take, whatever it ran out of:
 * so this allocates nothing. The caller parsed them to verify them, under
 * bounds of its own, and the store's are not asked. */
static void outdate_refused(GCERT_RevocationStore * s, unsigned kind, const void * der, size_t len,
    const unsigned char * key) {
  GCERT_RevEntry w;
  memset(&w, 0, sizeof w);
  w.kind = kind;
  w.der = (unsigned char *)(uintptr_t)der;  /* only read */
  w.len = len;
  w.accepted = 1;
  if (key != NULL) {
    memcpy(w.memo[0].key, key, sizeof w.memo[0].key);
    w.memo[0].ok = 1;
    w.memo_count = 1;
  }
  if (kind == GCERT_EVIDENCE_CRL) {
    GCERT_Limits lim = s->lim;
    lim.max_crl_bytes = UINT32_MAX;
    lim.max_crl_entries = UINT32_MAX;
    if (gcert_crl_parse(der, len, &lim, &w.crl) != GCERT_OK) {
      return;
    }
    GCU_MUTEX_LOCK(s->lock);
    outdate(s, &w);
    GCU_MUTEX_UNLOCK(s->lock);
    return;
  }
  if (gcert_ocsp_parse(der, len, &w.ocsp) == GCERT_OK) {
    const unsigned char * p = w.ocsp.responses;
    size_t left = w.ocsp.responses_len;
    GCERT_OcspEntry one;
    GCU_MUTEX_LOCK(s->lock);
    while (left != 0 && gcert_ocsp_entry_next(&p, &left, &one) == GCERT_OK) {
      OcspKey k;
      memset(&k, 0, sizeof k);
      key_of(&k, &w, &one);
      outdate_answers(s, &w, &k);
    }
    GCU_MUTEX_UNLOCK(s->lock);
  }
}

int gcert_revstore_outdated(GCERT_RevocationStore * s, const GCERT_RevEntry * e) {
  int outdated;
  GCU_MUTEX_LOCK(s->lock);
  outdated = e->outdated;
  GCU_MUTEX_UNLOCK(s->lock);
  return outdated;
}

void gcert_revstore_accept(GCERT_RevocationStore * s, GCERT_RevEntry * e, int64_t now) {
  GCERT_RevEntry * dead = NULL;
  size_t i;
  GCU_MUTEX_LOCK(s->lock);
  if (!e->accepted) {
    e->accepted = 1;
    for (i = 0; i < e->memo_count; i++) {
      if (e->memo[i].ok) {
        settle(s, e, e->memo[i].key, now, &dead);
      }
    }
  }
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
}

void gcert_revstore_acknowledge(GCERT_RevocationStore * s, GCERT_RevEntry * e) {
  GCU_MUTEX_LOCK(s->lock);
  e->acknowledged = 1;
  GCU_MUTEX_UNLOCK(s->lock);
}

int gcert_revstore_known(GCERT_RevocationStore * s, const GCERT_RevEntry * e) {
  int known;
  GCU_MUTEX_LOCK(s->lock);
  known = e->accepted || e->acknowledged || e->origin == GCERT_STORE_LOADED;
  GCU_MUTEX_UNLOCK(s->lock);
  return known;
}

int gcert_revstore_trusted(GCERT_RevocationStore * s, const GCERT_RevEntry * e) {
  int trusted;
  GCU_MUTEX_LOCK(s->lock);
  trusted = e->verified || e->origin == GCERT_STORE_LOADED;
  GCU_MUTEX_UNLOCK(s->lock);
  return trusted;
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
  if (found && *ok && e->kind == GCERT_EVIDENCE_CRL &&
      e->memo[i].swept != time_state(s, e, now)) {
    e->memo[i].swept = time_state(s, e, now);
    supersede_locked(s, e, key, now, &dead);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
  return found;
}

size_t gcert_revstore_memo_copy(GCERT_RevocationStore * s, const GCERT_RevEntry * e,
    unsigned char (*keys)[32], int * ok, size_t max) {
  size_t i;
  GCU_MUTEX_LOCK(s->lock);
  for (i = 0; i < e->memo_count && i < max; i++) {
    memcpy(keys[i], e->memo[i].key, 32);
    ok[i] = e->memo[i].ok;
  }
  GCU_MUTEX_UNLOCK(s->lock);
  return i;
}

/* Note in @p e, which no other thread sees or under the mutex, what @p key
 * found. */
static void remember(GCERT_RevEntry * e, const unsigned char key[32], int ok, int swept) {
  size_t i;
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
  e->memo[i].swept = ok ? swept : 0;
  if (ok) {
    e->verified = 1;
    /* The newer evidence noted before is this signer's, or it is not. */
    for (i = 0; i < e->newer_count; i++) {
      e->outdated |= gcert_der_eq(e->newer[i], 32, key, 32);
    }
    e->newer_count = 0;
  }
}

void gcert_revstore_memo_put(GCERT_RevocationStore * s, GCERT_RevEntry * e,
    const unsigned char key[32], int ok, int64_t now) {
  GCERT_RevEntry * dead = NULL;
  GCU_MUTEX_LOCK(s->lock);
  remember(e, key, ok, time_state(s, e, now));
  if (ok) {
    settle(s, e, key, now, &dead);
  }
  GCU_MUTEX_UNLOCK(s->lock);
  free_dead(s, dead);
}
