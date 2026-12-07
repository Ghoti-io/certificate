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
 * Certificate policies, RFC 5280 sections 4.2.1.4, 4.2.1.5, 4.2.1.11,
 * 4.2.1.14 and 6.1.
 *
 * The parser half checks the four extensions against the profile. The path
 * half is the valid_policy_tree of sections 6.1.2 to 6.1.5. Two choices
 * keep its cost linear in what it builds:
 *
 * - Every policy OID the path's certificates and the caller name is
 *   interned to a small integer by one sort, so set membership is an array
 *   lookup rather than a byte comparison against a list. anyPolicy is
 *   id 0.
 * - A node's expected_policy_set is never stored. At any depth it is a
 *   function of the node's valid_policy alone: the subjectDomainPolicy
 *   values that certificate's policyMappings gives for it, when mapping was
 *   applied there, and otherwise the policy itself. So the work section
 *   6.1.3 (d)(1) does for every node is done once per distinct policy at a
 *   depth.
 *
 * Every node created counts against the caller's bound, so an exponential
 * tree is refused rather than built.
 */

#include <ghoti.io/certificate/macros.h>

#include "policy_int.h"

#include "../der/der_int.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* 2.5.29.32.0 anyPolicy. */
static const unsigned char OID_ANY_POLICY[] = {0x55, 0x1d, 0x20, 0x00};
/* 1.3.6.1.5.5.7.2.1 id-qt-cps and 1.3.6.1.5.5.7.2.2 id-qt-unotice. */
static const unsigned char OID_QT_CPS[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01};
static const unsigned char OID_QT_UNOTICE[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02};

/* One value that fills p..p+n exactly. */
static GCERT_Result whole(const unsigned char * p, size_t n, GCERT_Der * out) {
  GCERT_Result result = gcert_der_next(&p, &n, out);
  if (result != GCERT_OK) {
    return result;
  }
  return n == 0 ? GCERT_OK : GCERT_ERR_CORRUPT;
}

static int is_seq(const GCERT_Der * v) {
  return gcert_der_is(v, GCERT_DER_UNIVERSAL, 1, 16);
}

/* An INTEGER's contents are DER: present, and not padded with a byte that
 * only repeats the next one's sign. The value is not read. */
static int integer_minimal(const GCERT_Der * v) {
  if (v->value_len == 0) {
    return 0;
  }
  if (v->value_len >= 2 && ((v->value[0] == 0x00 && (v->value[1] & 0x80u) == 0) ||
      (v->value[0] == 0xff && (v->value[1] & 0x80u) != 0))) {
    return 0;
  }
  return 1;
}

static int is_any_policy(const GCERT_Der * oid) {
  return gcert_der_eq(oid->value, oid->value_len, OID_ANY_POLICY, sizeof OID_ANY_POLICY);
}

/* DisplayText ::= CHOICE { ia5String, visibleString, bmpString, utf8String }.
 * The SIZE (1..200) is not enforced: RFC 5280 4.2.1.4 asks a certificate
 * user to cope with longer explicitText, and the text is never read here. */
static int is_display_text(const GCERT_Der * v) {
  return v->tag_class == GCERT_DER_UNIVERSAL && v->constructed == 0 &&
      (v->number == 22 || v->number == 26 || v->number == 30 || v->number == 12);
}

/* UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL,
 *   explicitText DisplayText OPTIONAL }
 * NoticeReference ::= SEQUENCE { organization DisplayText,
 *   noticeNumbers SEQUENCE OF INTEGER } */
static GCERT_Result check_user_notice(const GCERT_Der * notice) {
  const unsigned char * p;
  size_t left;
  GCERT_Der field;
  GCERT_Result result;

  if (!is_seq(notice)) {
    return GCERT_ERR_CORRUPT;
  }
  p = notice->value;
  left = notice->value_len;
  if (left == 0) {
    return GCERT_OK;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (is_seq(&field)) {
    const unsigned char * rp = field.value;
    size_t rleft = field.value_len;
    GCERT_Der org;
    GCERT_Der numbers;
    if (gcert_der_next(&rp, &rleft, &org) != GCERT_OK || !is_display_text(&org) ||
        gcert_der_next(&rp, &rleft, &numbers) != GCERT_OK || rleft != 0 ||
        !is_seq(&numbers)) {
      return GCERT_ERR_CORRUPT;
    }
    rp = numbers.value;
    rleft = numbers.value_len;
    while (rleft != 0) {
      GCERT_Der number;
      if (gcert_der_next(&rp, &rleft, &number) != GCERT_OK ||
          !gcert_der_is(&number, GCERT_DER_UNIVERSAL, 0, 2) || !integer_minimal(&number)) {
        return GCERT_ERR_CORRUPT;
      }
    }
    if (left == 0) {
      return GCERT_OK;
    }
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  if (!is_display_text(&field) || left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo, where
 * PolicyQualifierInfo ::= SEQUENCE { policyQualifierId OID,
 *   qualifier ANY DEFINED BY policyQualifierId }. */
static GCERT_Result check_qualifiers(const GCERT_Der * quals) {
  const unsigned char * p;
  size_t left;

  if (!is_seq(quals) || quals->value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  p = quals->value;
  left = quals->value_len;
  while (left != 0) {
    GCERT_Der info;
    GCERT_Der id;
    GCERT_Der value;
    const unsigned char * ip;
    size_t ileft;
    if (gcert_der_next(&p, &left, &info) != GCERT_OK || !is_seq(&info)) {
      return GCERT_ERR_CORRUPT;
    }
    ip = info.value;
    ileft = info.value_len;
    if (gcert_der_next(&ip, &ileft, &id) != GCERT_OK || gcert_der_oid_ok(&id) != GCERT_OK ||
        gcert_der_next(&ip, &ileft, &value) != GCERT_OK || ileft != 0) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_oid_is(&id, OID_QT_CPS, sizeof OID_QT_CPS)) {
      if (!gcert_der_is(&value, GCERT_DER_UNIVERSAL, 0, 22)) {
        return GCERT_ERR_CORRUPT;
      }
    } else if (gcert_der_oid_is(&id, OID_QT_UNOTICE, sizeof OID_QT_UNOTICE)) {
      if (check_user_notice(&value) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_policy_check_policies(const unsigned char * p, size_t n) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;

  if (whole(p, n, &seq) != GCERT_OK || !is_seq(&seq) || seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der info;
    GCERT_Der oid;
    const unsigned char * ip;
    size_t ileft;
    if (gcert_der_next(&cursor, &left, &info) != GCERT_OK || !is_seq(&info)) {
      return GCERT_ERR_CORRUPT;
    }
    ip = info.value;
    ileft = info.value_len;
    if (gcert_der_next(&ip, &ileft, &oid) != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (ileft != 0) {
      GCERT_Der quals;
      if (gcert_der_next(&ip, &ileft, &quals) != GCERT_OK || ileft != 0 ||
          check_qualifiers(&quals) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_policy_check_mappings(const unsigned char * p, size_t n) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;

  if (whole(p, n, &seq) != GCERT_OK || !is_seq(&seq) || seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der pair;
    GCERT_Der issuer;
    GCERT_Der subject;
    const unsigned char * pp;
    size_t pleft;
    if (gcert_der_next(&cursor, &left, &pair) != GCERT_OK || !is_seq(&pair)) {
      return GCERT_ERR_CORRUPT;
    }
    pp = pair.value;
    pleft = pair.value_len;
    if (gcert_der_next(&pp, &pleft, &issuer) != GCERT_OK ||
        gcert_der_oid_ok(&issuer) != GCERT_OK ||
        gcert_der_next(&pp, &pleft, &subject) != GCERT_OK ||
        gcert_der_oid_ok(&subject) != GCERT_OK || pleft != 0) {
      return GCERT_ERR_CORRUPT;
    }
    /* RFC 5280 4.2.1.5: policies are not mapped to or from anyPolicy, and
     * section 6.1.4 (a) refuses the path that does. */
    if (is_any_policy(&issuer) || is_any_policy(&subject)) {
      return GCERT_ERR_CORRUPT;
    }
  }
  return GCERT_OK;
}

/* SkipCerts ::= INTEGER (0..MAX), from the contents of a value whose tag the
 * caller checked. Minimal and non-negative; above 2^32 - 1 is held as that,
 * which is longer than any path. */
static GCERT_Result skip_certs(const GCERT_Der * v, uint32_t * out) {
  const unsigned char * b = v->value;
  size_t n = v->value_len;
  uint32_t value = 0;
  size_t i;

  if (n == 0 || (b[0] & 0x80u) != 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (n >= 2 && b[0] == 0x00 && (b[1] & 0x80u) == 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (b[0] == 0x00) {
    b++;
    n--;
  }
  if (n > 4) {
    *out = UINT32_MAX;
    return GCERT_OK;
  }
  for (i = 0; i < n; i++) {
    value = (value << 8) | b[i];
  }
  *out = value;
  return GCERT_OK;
}

GCERT_Result gcert_policy_parse_constraints(const unsigned char * p, size_t n,
    GCERT_X509 * out) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;
  unsigned next_tag = 0;

  if (whole(p, n, &seq) != GCERT_OK || !is_seq(&seq)) {
    return GCERT_ERR_CORRUPT;
  }
  /* RFC 5280 4.2.1.11: "Conforming CAs MUST NOT issue certificates where
   * policy constraints is an empty sequence." */
  if (seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der field;
    uint32_t value;
    if (gcert_der_next(&cursor, &left, &field) != GCERT_OK ||
        field.tag_class != GCERT_DER_CONTEXT || field.constructed != 0 ||
        field.number > 1 || field.number < next_tag ||
        skip_certs(&field, &value) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (field.number == 0) {
      out->require_explicit_policy_set = 1;
      out->require_explicit_policy = value;
    } else {
      out->inhibit_policy_mapping_set = 1;
      out->inhibit_policy_mapping = value;
    }
    next_tag = field.number + 1u;
  }
  return GCERT_OK;
}

GCERT_Result gcert_policy_parse_inhibit_any(const unsigned char * p, size_t n,
    GCERT_X509 * out) {
  GCERT_Der v;
  uint32_t value;

  if (whole(p, n, &v) != GCERT_OK || !gcert_der_is(&v, GCERT_DER_UNIVERSAL, 0, 2) ||
      skip_certs(&v, &value) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  out->inhibit_any_policy_set = 1;
  out->inhibit_any_policy = value;
  return GCERT_OK;
}

static int oid_content_ok(const unsigned char * p, size_t n) {
  GCERT_Der v;
  memset(&v, 0, sizeof v);
  v.tag_class = GCERT_DER_UNIVERSAL;
  v.number = 6;
  v.value = p;
  v.value_len = n;
  return p != NULL && gcert_der_oid_ok(&v) == GCERT_OK;
}

GCERT_Result gcert_policy_inputs_ok(const GCERT_PolicyInputs * in) {
  size_t i;

  if (in == NULL || in->initial_policy_count == 0) {
    return GCERT_OK;
  }
  if (in->initial_policies == NULL || in->initial_policy_lens == NULL) {
    return GCERT_ERR_INVALID;
  }
  for (i = 0; i < in->initial_policy_count; i++) {
    if (!oid_content_ok(in->initial_policies[i], in->initial_policy_lens[i])) {
      return GCERT_ERR_INVALID;
    }
  }
  return GCERT_OK;
}

/* ------------------------------------------------------------------------
 * The valid_policy_tree.
 * ------------------------------------------------------------------------ */

#define ANY 0u
#define NONE UINT32_MAX
#define DEPTHS (GCERT_X509_CHAIN_MAX + 3u)

/* An OID somewhere in the path, and the id slot it is to be written to. */
typedef struct Ref {
  const unsigned char * p;
  size_t len;
  uint32_t * slot;
} Ref;

typedef struct Pair {
  uint32_t issuer;
  uint32_t subject;
} Pair;

/* One certificate's policies (ids, sorted, anyPolicy apart) and mappings
 * (sorted by issuer, then subject, duplicates dropped). */
typedef struct Level {
  uint32_t * pol;
  size_t pol_n;
  int any;
  Pair * map;
  size_t map_n;
} Level;

typedef struct Node {
  uint32_t valid;
  uint32_t parent;
  uint32_t children;  /* live children */
  uint32_t alive;
} Node;

typedef struct Tree {
  const GCERT_Allocator * alloc;
  Node * v;
  uint32_t count;
  uint32_t cap;
  uint32_t max;
  int null;                    /* RFC 5280's "valid_policy_tree is NULL" */
  uint32_t start[DEPTHS + 1u]; /* depth d is v[start[d] .. start[d + 1]) */
  uint32_t any_node[DEPTHS];   /* the anyPolicy node at each depth, or NONE */
  int mapped[DEPTHS];          /* mapping applied to depth d's expected sets */
  const Level * lv;            /* lv[d - 1] is the certificate at depth d */
  /* Per id, stamped rather than cleared. */
  uint32_t * in_cert;          /* == depth: asserted by that certificate */
  uint32_t * matched;          /* == depth: (d)(1)(i) made a node for it */
  uint32_t * mark;             /* scratch marks with their own stamps */
  uint32_t * memo_at;          /* == depth: memo_off and memo_n are for it */
  uint32_t * memo_off;
  uint32_t * memo_n;
  uint32_t * scratch;
  size_t scratch_cap;
  size_t scratch_used;
} Tree;

static int add_size(size_t * total, size_t count, size_t size);

static GCERT_Result new_node(Tree * t, uint32_t valid, uint32_t parent, uint32_t depth,
    uint32_t * index) {
  if (t->count >= t->max) {
    return GCERT_ERR_LIMIT;
  }
  if (t->count == t->cap) {
    uint32_t cap = t->cap == 0 ? 64u : t->cap * 2u;
    size_t bytes = 0;
    Node * grown;
    if (cap > t->max || cap < t->cap) {
      cap = t->max;
    }
    /* Only a 32-bit size_t can fail this, with a raised bound. */
    if (!add_size(&bytes, cap, sizeof *t->v)) {
      return GCERT_ERR_OOM;
    }
    grown = t->alloc->realloc_fn(t->alloc->ctx, t->v, bytes);
    if (grown == NULL) {
      return GCERT_ERR_OOM;
    }
    t->v = grown;
    t->cap = cap;
  }
  t->v[t->count].valid = valid;
  t->v[t->count].parent = parent;
  t->v[t->count].children = 0;
  t->v[t->count].alive = 1;
  if (parent != NONE) {
    t->v[parent].children++;
  }
  if (index != NULL) {
    *index = t->count;
  }
  t->count++;
  t->start[depth + 1u] = t->count;
  return GCERT_OK;
}

static void drop(Tree * t, uint32_t u) {
  t->v[u].alive = 0;
  if (t->v[u].parent != NONE) {
    t->v[t->v[u].parent].children--;
  }
}

static int live(const Tree * t, uint32_t u) {
  return u != NONE && t->v[u].alive;
}

/* Delete every node of depth @p deepest or less that has no children, from
 * the bottom up (6.1.3 (d)(3), 6.1.4 (b)(2), 6.1.5 (g)(iii)(4)). Deleting
 * the root makes the tree NULL. */
static void prune(Tree * t, uint32_t deepest) {
  uint32_t d = deepest + 1u;
  while (d-- > 0) {
    uint32_t u;
    for (u = t->start[d]; u < t->start[d + 1u]; u++) {
      if (t->v[u].alive && t->v[u].children == 0) {
        drop(t, u);
      }
    }
  }
  if (!t->v[0].alive) {
    t->null = 1;
  }
}

/* The expected_policy_set of a node at @p depth whose valid_policy is @p x:
 * a range of the certificate's mappings, or x alone. */
static void expected(const Tree * t, uint32_t depth, uint32_t x, const Pair ** map,
    size_t * n, uint32_t * single) {
  *map = NULL;
  *n = 1;
  *single = x;
  if (depth >= 1u && depth < DEPTHS && x != ANY && t->mapped[depth]) {
    const Level * l = &t->lv[depth - 1u];
    size_t lo = 0;
    size_t hi = l->map_n;
    while (lo < hi) {
      size_t mid = lo + (hi - lo) / 2u;
      if (l->map[mid].issuer < x) {
        lo = mid + 1u;
      } else {
        hi = mid;
      }
    }
    if (lo < l->map_n && l->map[lo].issuer == x) {
      size_t end = lo;
      while (end < l->map_n && l->map[end].issuer == x) {
        end++;
      }
      *map = &l->map[lo];
      *n = end - lo;
    }
  }
}

static uint32_t expected_at(const Pair * map, uint32_t single, size_t i) {
  return map != NULL ? map[i].subject : single;
}

/* Section 6.1.3 (d) (1) and (2) for the certificate at depth @p i.
 * @p any_ok is "inhibit_anyPolicy > 0, or i < n and the certificate is
 * self-issued". */
static GCERT_Result grow(Tree * t, uint32_t i, int any_ok) {
  const Level * l = &t->lv[i - 1u];
  uint32_t lo = t->start[i - 1u];
  uint32_t hi = t->start[i];
  uint32_t a = t->any_node[i - 1u];
  uint32_t u;
  size_t k;
  GCERT_Result result;

  t->start[i + 1u] = t->start[i];
  t->scratch_used = 0;
  for (k = 0; k < l->pol_n; k++) {
    t->in_cert[l->pol[k]] = i;
  }
  /* (1)(i): a child for every policy the certificate asserts that a node
   * at depth i - 1 expects. Nodes with one valid_policy expect the same
   * set, so the intersection is worked out once per policy. */
  for (u = lo; u < hi; u++) {
    uint32_t x = t->v[u].valid;
    if (!t->v[u].alive || x == ANY) {
      continue;
    }
    if (t->memo_at[x] != i) {
      const Pair * map;
      size_t n;
      uint32_t single;
      size_t e;
      expected(t, i - 1u, x, &map, &n, &single);
      if (t->scratch_used + n > t->scratch_cap) {
        return GCERT_ERR_INTERNAL;
      }
      t->memo_at[x] = i;
      t->memo_off[x] = (uint32_t)t->scratch_used;
      t->memo_n[x] = 0;
      for (e = 0; e < n; e++) {
        uint32_t p = expected_at(map, single, e);
        if (t->in_cert[p] == i) {
          t->scratch[t->scratch_used++] = p;
          t->memo_n[x]++;
        }
      }
    }
    for (k = 0; k < t->memo_n[x]; k++) {
      uint32_t p = t->scratch[t->memo_off[x] + k];
      result = new_node(t, p, u, i, NULL);
      if (result != GCERT_OK) {
        return result;
      }
      t->matched[p] = i;
    }
  }
  /* (1)(ii): what nothing expected hangs from the anyPolicy node. */
  if (live(t, a)) {
    for (k = 0; k < l->pol_n; k++) {
      if (t->matched[l->pol[k]] != i) {
        result = new_node(t, l->pol[k], a, i, NULL);
        if (result != GCERT_OK) {
          return result;
        }
      }
    }
  }
  /* (2): anyPolicy in the certificate matches every expected policy that
   * did not get a child above. */
  if (l->any && any_ok) {
    for (u = lo; u < hi; u++) {
      uint32_t x = t->v[u].valid;
      if (!t->v[u].alive) {
        continue;
      }
      if (x == ANY) {
        result = new_node(t, ANY, u, i, &t->any_node[i]);
        if (result != GCERT_OK) {
          return result;
        }
      } else {
        const Pair * map;
        size_t n;
        uint32_t single;
        size_t e;
        expected(t, i - 1u, x, &map, &n, &single);
        for (e = 0; e < n; e++) {
          uint32_t p = expected_at(map, single, e);
          if (t->in_cert[p] != i) {
            result = new_node(t, p, u, i, NULL);
            if (result != GCERT_OK) {
              return result;
            }
          }
        }
      }
    }
  }
  return GCERT_OK;
}

/* Section 6.1.4 (b) for the certificate at depth @p i, which has mappings
 * and is not the leaf. */
static GCERT_Result map_level(Tree * t, uint32_t i, int policy_mapping) {
  const Level * l = &t->lv[i - 1u];
  uint32_t u;
  size_t k;
  /* Stamps on mark[]: 2i is "present at depth i", 2i + 1 "mapped from". */
  uint32_t present = 2u * i;
  uint32_t mapped_from = 2u * i + 1u;

  if (policy_mapping > 0) {
    uint32_t a = t->any_node[i];
    t->mapped[i] = 1;
    if (!live(t, a)) {
      return GCERT_OK;
    }
    for (u = t->start[i]; u < t->start[i + 1u]; u++) {
      if (t->v[u].alive) {
        t->mark[t->v[u].valid] = present;
      }
    }
    /* (1): a mapped policy no node at depth i has, when there is an
     * anyPolicy node at depth i, becomes a sibling of it. */
    for (k = 0; k < l->map_n; k++) {
      uint32_t x = l->map[k].issuer;
      if (t->mark[x] != present) {
        GCERT_Result result = new_node(t, x, t->v[a].parent, i, NULL);
        if (result != GCERT_OK) {
          return result;
        }
        t->mark[x] = present;
      }
    }
    return GCERT_OK;
  }
  /* (2): mapping is inhibited, so the mapped policies go. */
  t->mapped[i] = 0;
  for (k = 0; k < l->map_n; k++) {
    t->mark[l->map[k].issuer] = mapped_from;
  }
  for (u = t->start[i]; u < t->start[i + 1u]; u++) {
    if (t->v[u].alive && t->mark[t->v[u].valid] == mapped_from) {
      drop(t, u);
    }
  }
  prune(t, i - 1u);
  return GCERT_OK;
}

/* Section 6.1.5 (g)(iii): intersect the tree with the caller's set. */
static GCERT_Result intersect(Tree * t, uint32_t n, const uint32_t * user, size_t user_n,
    uint32_t stamp_user, uint32_t stamp_set) {
  uint32_t u;
  uint32_t first_dead = NONE;
  size_t k;

  for (k = 0; k < user_n; k++) {
    t->mark[user[k]] = stamp_user;
  }
  /* (1) and (2): of the nodes whose parent is anyPolicy, delete those the
   * caller did not name, with their subtrees. A node in the set is never
   * below a deleted one: only anyPolicy nodes have anyPolicy children. */
  for (u = 1; u < t->count; u++) {
    uint32_t x = t->v[u].valid;
    if (!t->v[u].alive || t->v[t->v[u].parent].valid != ANY) {
      continue;
    }
    /* in_cert[] is done with once the leaf is processed; stamp_set is above
     * every depth. */
    t->in_cert[x] = stamp_set;
    if (x != ANY && t->mark[x] != stamp_user) {
      drop(t, u);
      if (first_dead == NONE) {
        first_dead = u;
      }
    }
  }
  if (first_dead != NONE) {
    for (u = first_dead + 1u; u < t->count; u++) {
      if (t->v[u].alive && !t->v[t->v[u].parent].alive) {
        drop(t, u);
      }
    }
  }
  /* (3): an anyPolicy leaf stands for every policy; replace it with the
   * caller's policies that are not already in the set. */
  if (live(t, t->any_node[n])) {
    uint32_t a = t->any_node[n];
    uint32_t parent = t->v[a].parent;
    for (k = 0; k < user_n; k++) {
      if (t->in_cert[user[k]] != stamp_set) {
        GCERT_Result result = new_node(t, user[k], parent, n, NULL);
        if (result != GCERT_OK) {
          return result;
        }
      }
    }
    drop(t, a);
  }
  /* (4) */
  prune(t, n - 1u);
  return GCERT_OK;
}

/* ------------------------------------------------------------------------
 * Interning.
 * ------------------------------------------------------------------------ */

static int ref_order(const void * a, const void * b) {
  const Ref * x = a;
  const Ref * y = b;
  size_t i;
  if (x->len != y->len) {
    return x->len < y->len ? -1 : 1;
  }
  for (i = 0; i < x->len; i++) {
    if (x->p[i] != y->p[i]) {
      return x->p[i] < y->p[i] ? -1 : 1;
    }
  }
  return 0;
}

static int id_order(const void * a, const void * b) {
  uint32_t x = *(const uint32_t *)a;
  uint32_t y = *(const uint32_t *)b;
  return x < y ? -1 : (x > y ? 1 : 0);
}

static int pair_order(const void * a, const void * b) {
  const Pair * x = a;
  const Pair * y = b;
  if (x->issuer != y->issuer) {
    return x->issuer < y->issuer ? -1 : 1;
  }
  return x->subject < y->subject ? -1 : (x->subject > y->subject ? 1 : 0);
}

/* The OIDs a certificate's certificatePolicies names: the first value of
 * each PolicyInformation. With @p refs NULL only counts. */
static GCERT_Result walk_policies(const GCERT_X509 * x, size_t * count, int * any_count,
    Ref * refs, size_t * ref_n, uint32_t * slots) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;

  *count = 0;
  *any_count = 0;
  if (x->policies == NULL) {
    return GCERT_OK;
  }
  if (whole(x->policies, x->policies_len, &seq) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der info;
    GCERT_Der oid;
    const unsigned char * ip;
    size_t ileft;
    if (gcert_der_next(&cursor, &left, &info) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    ip = info.value;
    ileft = info.value_len;
    if (gcert_der_next(&ip, &ileft, &oid) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (is_any_policy(&oid)) {
      (*any_count)++;
      continue;
    }
    if (refs != NULL) {
      refs[*ref_n].p = oid.value;
      refs[*ref_n].len = oid.value_len;
      refs[*ref_n].slot = &slots[*count];
      (*ref_n)++;
    }
    (*count)++;
  }
  return GCERT_OK;
}

static GCERT_Result walk_mappings(const GCERT_X509 * x, size_t * count, Ref * refs,
    size_t * ref_n, Pair * pairs) {
  GCERT_Der seq;
  const unsigned char * cursor;
  size_t left;

  *count = 0;
  if (x->policy_mappings == NULL) {
    return GCERT_OK;
  }
  if (whole(x->policy_mappings, x->policy_mappings_len, &seq) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der pair;
    GCERT_Der a;
    GCERT_Der b;
    const unsigned char * pp;
    size_t pleft;
    if (gcert_der_next(&cursor, &left, &pair) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    pp = pair.value;
    pleft = pair.value_len;
    if (gcert_der_next(&pp, &pleft, &a) != GCERT_OK ||
        gcert_der_next(&pp, &pleft, &b) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (refs != NULL) {
      refs[*ref_n].p = a.value;
      refs[*ref_n].len = a.value_len;
      refs[*ref_n].slot = &pairs[*count].issuer;
      refs[*ref_n + 1u].p = b.value;
      refs[*ref_n + 1u].len = b.value_len;
      refs[*ref_n + 1u].slot = &pairs[*count].subject;
      *ref_n += 2u;
    }
    (*count)++;
  }
  return GCERT_OK;
}

static int add_size(size_t * total, size_t count, size_t size) {
  if (size != 0 && count > (SIZE_MAX - *total) / size) {
    return 0;
  }
  *total += count * size;
  return 1;
}

static void * carve(unsigned char ** at, size_t count, size_t size) {
  void * here = *at;
  *at += count * size;
  return here;
}

/* Round a byte offset up so the next array is aligned for anything. */
static int align_size(size_t * total) {
  size_t a = sizeof(void *) > sizeof(size_t) ? sizeof(void *) : sizeof(size_t);
  size_t r = *total % a;
  if (r != 0) {
    if (*total > SIZE_MAX - (a - r)) {
      return 0;
    }
    *total += a - r;
  }
  return 1;
}

static void * carve_aligned(unsigned char ** at, unsigned char * base, size_t count,
    size_t size) {
  size_t a = sizeof(void *) > sizeof(size_t) ? sizeof(void *) : sizeof(size_t);
  size_t off = (size_t)(*at - base);
  if (off % a != 0) {
    *at += a - off % a;
  }
  return carve(at, count, size);
}

GCERT_Result gcert_policy_process(const GCERT_X509 * const * certs,
    const int * self_issued, size_t n, const GCERT_PolicyInputs * in,
    uint32_t max_nodes, const GCERT_Allocator * alloc, GCERT_PolicySet * out) {
  Level lv[DEPTHS];
  Tree t;
  size_t pol_total = 0;
  size_t map_total = 0;
  size_t user_n = 0;
  size_t ref_total;
  size_t ref_n = 0;
  size_t k;
  size_t bytes = 0;
  unsigned char * block = NULL;
  unsigned char * at;
  Ref * refs = NULL;
  uint32_t * pol_ids = NULL;
  Pair * pairs = NULL;
  uint32_t * user_ids = NULL;
  uint32_t * rep = NULL;
  int user_any;
  int have_policies = 0;
  uint32_t explicit_policy;
  uint32_t policy_mapping;
  uint32_t inhibit_any;
  uint32_t i;
  GCERT_Result result = GCERT_OK;

  if (out != NULL) {
    memset(out, 0, sizeof *out);
  }
  if (n == 0 || n > GCERT_X509_CHAIN_MAX + 1u || certs == NULL || self_issued == NULL ||
      alloc == NULL) {
    return GCERT_ERR_INTERNAL;
  }
  memset(&t, 0, sizeof t);
  memset(lv, 0, sizeof lv);
  t.alloc = alloc;
  t.max = max_nodes;
  t.lv = lv;
  for (k = 0; k < DEPTHS; k++) {
    t.any_node[k] = NONE;
  }
  user_any = 1;
  if (in != NULL && in->initial_policy_count != 0) {
    user_any = 0;
    user_n = in->initial_policy_count;
    for (k = 0; k < user_n; k++) {
      if (gcert_der_eq(in->initial_policies[k], in->initial_policy_lens[k], OID_ANY_POLICY,
          sizeof OID_ANY_POLICY)) {
        user_any = 1;
      }
    }
    if (user_any) {
      user_n = 0;
    }
  }

  /* Count, so that one block holds everything but the nodes. */
  for (k = 0; k < n; k++) {
    size_t count;
    int any_count;
    result = walk_policies(certs[k], &count, &any_count, NULL, NULL, NULL);
    if (result != GCERT_OK) {
      return result;
    }
    /* RFC 5280 4.2.1.4: a policy OID appears once. */
    if (any_count > 1) {
      return GCERT_ERR_CORRUPT;
    }
    if (certs[k]->policies != NULL) {
      have_policies = 1;
    }
    lv[k].pol_n = count;
    lv[k].any = any_count;
    pol_total += count;
    if (k + 1u < n) {
      result = walk_mappings(certs[k], &count, NULL, NULL, NULL);
      if (result != GCERT_OK) {
        return result;
      }
      lv[k].map_n = count;
      map_total += count;
    }
  }

  /* Initialization, 6.1.2. */
  explicit_policy = (in != NULL && in->initial_explicit_policy) ? 0u : (uint32_t)n + 1u;
  inhibit_any = (in != NULL && in->initial_any_policy_inhibit) ? 0u : (uint32_t)n + 1u;
  policy_mapping = (in != NULL && in->initial_policy_mapping_inhibit) ? 0u : (uint32_t)n + 1u;

  if (!have_policies) {
    /* No certificate asserts a policy, so the tree is NULL from the first
     * certificate on, as 6.1.3 (e) makes it, and only the counters matter.
     * Nothing to allocate. */
    t.null = 1;
  } else {
    ref_total = pol_total;
    if (!add_size(&ref_total, map_total, 2u) || !add_size(&ref_total, user_n, 1u) ||
        ref_total > UINT32_MAX - 2u) {
      return GCERT_ERR_LIMIT;
    }
    if (!add_size(&bytes, ref_total, sizeof(Ref)) || !align_size(&bytes) ||
        !add_size(&bytes, map_total, sizeof(Pair)) || !align_size(&bytes) ||
        !add_size(&bytes, pol_total + user_n, sizeof(uint32_t)) ||
        /* rep, in_cert, matched, mark, memo_at, memo_off, memo_n: per id */
        !add_size(&bytes, ref_total + 1u, 7u * sizeof(uint32_t)) ||
        /* scratch: the memo lists of one depth */
        !add_size(&bytes, map_total, sizeof(uint32_t)) ||
        !add_size(&bytes, ref_total + 1u, sizeof(uint32_t)) ||
        !align_size(&bytes)) {
      return GCERT_ERR_LIMIT;
    }
    block = alloc->calloc_fn(alloc->ctx, 1, bytes);
    if (block == NULL) {
      return GCERT_ERR_OOM;
    }
    at = block;
    refs = carve_aligned(&at, block, ref_total, sizeof(Ref));
    pairs = carve_aligned(&at, block, map_total, sizeof(Pair));
    pol_ids = carve_aligned(&at, block, pol_total, sizeof(uint32_t));
    user_ids = carve(&at, user_n, sizeof(uint32_t));
    rep = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.in_cert = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.matched = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.mark = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.memo_at = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.memo_off = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.memo_n = carve(&at, ref_total + 1u, sizeof(uint32_t));
    t.scratch = carve(&at, map_total + ref_total + 1u, sizeof(uint32_t));
    t.scratch_cap = map_total + ref_total + 1u;

    {
      size_t pol_at = 0;
      size_t map_at = 0;
      for (k = 0; k < n; k++) {
        size_t count;
        int any_count;
        lv[k].pol = &pol_ids[pol_at];
        result = walk_policies(certs[k], &count, &any_count, refs, &ref_n, lv[k].pol);
        if (result != GCERT_OK) {
          goto done;
        }
        pol_at += count;
        if (k + 1u < n) {
          lv[k].map = &pairs[map_at];
          result = walk_mappings(certs[k], &count, refs, &ref_n, lv[k].map);
          if (result != GCERT_OK) {
            goto done;
          }
          map_at += count;
        }
      }
      for (k = 0; k < user_n; k++) {
        refs[ref_n].p = in->initial_policies[k];
        refs[ref_n].len = in->initial_policy_lens[k];
        refs[ref_n].slot = &user_ids[k];
        ref_n++;
      }
      if (ref_n != ref_total) {
        result = GCERT_ERR_INTERNAL;
        goto done;
      }
    }
    /* One sort names every OID: ids from 1, equal OIDs one id. */
    if (ref_total != 0) {
      uint32_t id = 0;
      qsort(refs, ref_total, sizeof *refs, ref_order);
      for (k = 0; k < ref_total; k++) {
        if (k == 0 || ref_order(&refs[k - 1u], &refs[k]) != 0) {
          id++;
          rep[id] = (uint32_t)k;
        }
        *refs[k].slot = id;
      }
    }
    for (k = 0; k < n; k++) {
      size_t j;
      if (lv[k].pol_n > 1u) {
        qsort(lv[k].pol, lv[k].pol_n, sizeof *lv[k].pol, id_order);
        for (j = 1; j < lv[k].pol_n; j++) {
          if (lv[k].pol[j] == lv[k].pol[j - 1u]) {
            result = GCERT_ERR_CORRUPT;
            goto done;
          }
        }
      }
      if (lv[k].map_n > 1u) {
        size_t w = 1;
        qsort(lv[k].map, lv[k].map_n, sizeof *lv[k].map, pair_order);
        for (j = 1; j < lv[k].map_n; j++) {
          if (pair_order(&lv[k].map[j], &lv[k].map[w - 1u]) != 0) {
            lv[k].map[w++] = lv[k].map[j];
          }
        }
        lv[k].map_n = w;
      }
    }
    if (user_n > 1u) {
      size_t w = 1;
      size_t j;
      qsort(user_ids, user_n, sizeof *user_ids, id_order);
      for (j = 1; j < user_n; j++) {
        if (user_ids[j] != user_ids[w - 1u]) {
          user_ids[w++] = user_ids[j];
        }
      }
      user_n = w;
    }
    /* The root: anyPolicy at depth 0. */
    t.start[0] = 0;
    result = new_node(&t, ANY, NONE, 0, &t.any_node[0]);
    if (result != GCERT_OK) {
      goto done;
    }
  }

  /* Sections 6.1.3 and 6.1.4, certificate i at depth i. Section 6.1.3 (f)
   * is not tested here: explicit_policy never grows and a NULL tree stays
   * NULL, so a path that would fail (f) at some certificate also fails the
   * test at the end, and one that passes the end passed every (f). */
  for (i = 1; i <= (uint32_t)n; i++) {
    const GCERT_X509 * x = certs[i - 1u];
    int last = i == (uint32_t)n;
    int si = !last && self_issued[i - 1u];
    if (!t.null) {
      if (x->policies == NULL) {
        t.null = 1;       /* (e) */
      } else {
        result = grow(&t, i, inhibit_any > 0 || si);
        if (result != GCERT_OK) {
          goto done;
        }
        prune(&t, i - 1u);
      }
    }
    if (last) {
      break;
    }
    if (!t.null && lv[i - 1u].map_n != 0) {
      result = map_level(&t, i, policy_mapping > 0);
      if (result != GCERT_OK) {
        goto done;
      }
    }
    /* (h) */
    if (!si) {
      if (explicit_policy != 0) {
        explicit_policy--;
      }
      if (policy_mapping != 0) {
        policy_mapping--;
      }
      if (inhibit_any != 0) {
        inhibit_any--;
      }
    }
    /* (i) and (j) */
    if (x->require_explicit_policy_set && x->require_explicit_policy < explicit_policy) {
      explicit_policy = x->require_explicit_policy;
    }
    if (x->inhibit_policy_mapping_set && x->inhibit_policy_mapping < policy_mapping) {
      policy_mapping = x->inhibit_policy_mapping;
    }
    if (x->inhibit_any_policy_set && x->inhibit_any_policy < inhibit_any) {
      inhibit_any = x->inhibit_any_policy;
    }
  }
  /* Wrap-up, 6.1.5 (a) and (b). */
  if (explicit_policy != 0) {
    explicit_policy--;
  }
  if (certs[n - 1u]->require_explicit_policy_set && certs[n - 1u]->require_explicit_policy == 0) {
    explicit_policy = 0;
  }
  /* (g) */
  if (!t.null && !user_any) {
    result = intersect(&t, (uint32_t)n, user_ids, user_n, 1u, (uint32_t)n + 1u);
    if (result != GCERT_OK) {
      goto done;
    }
  }
  if (explicit_policy == 0 && t.null) {
    result = GCERT_ERR_MISMATCH;
    goto done;
  }
  if (out != NULL) {
    out->explicit_policy = explicit_policy == 0;
    if (!t.null) {
      if (live(&t, t.any_node[n])) {
        out->any_policy = 1;
      } else {
        /* The policies of the nodes whose parent is anyPolicy, once each;
         * matched[] stamps above every depth. */
        uint32_t stamp = (uint32_t)n + 2u;
        uint32_t u;
        for (u = 1; u < t.count; u++) {
          uint32_t x = t.v[u].valid;
          if (!t.v[u].alive || x == ANY || t.v[t.v[u].parent].valid != ANY ||
              t.matched[x] == stamp) {
            continue;
          }
          t.matched[x] = stamp;
          if (out->count == GCERT_X509_POLICY_SET_MAX) {
            result = GCERT_ERR_LIMIT;
            goto done;
          }
          out->oid[out->count] = refs[rep[x]].p;
          out->oid_len[out->count] = refs[rep[x]].len;
          out->count++;
        }
      }
    }
  }
  result = GCERT_OK;

done:
  if (result != GCERT_OK && out != NULL) {
    memset(out, 0, sizeof *out);
  }
  if (t.v != NULL) {
    alloc->free_fn(alloc->ctx, t.v);
  }
  if (block != NULL) {
    alloc->free_fn(alloc->ctx, block);
  }
  return result;
}
