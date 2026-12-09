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
 * Distinguished-name comparison: RFC 5280 section 7.1, which prepares
 * DirectoryString values by RFC 4518 (LDAP StringPrep) with case folding and
 * insignificant-space handling, and compares names RDN by RDN in order.
 * Every place this library asks whether two names are the same name, or
 * whether one is inside another's subtree, comes here. The rules are in
 * x509.h at gcert_x509_name_equal and in design.md, "How names are compared".
 *
 * Nothing here allocates. Byte-identical names and values are settled before
 * any preparation; values that are ASCII on both sides are compared as they
 * are read; only the rest go through the unicode library, in fixed buffers of
 * GCERT_X509_NAME_VALUE_MAX code points.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/x509.h>

#include "../der/der_int.h"
#include "dn_int.h"

#include <ghoti.io/unicode/case.h>
#include <ghoti.io/unicode/char.h>
#include <ghoti.io/unicode/norm.h>
#include <ghoti.io/unicode/utf.h>
#include <ghoti.io/security/sha256.h>

#include <stdbool.h>
#include <string.h>

/* The string types this library prepares, by universal tag number. Any
 * other value type is compared by its encoding alone. */
enum {
  TAG_UTF8 = 12,
  TAG_PRINTABLE = 19,
  TAG_TELETEX = 20,
  TAG_IA5 = 22,
  TAG_UNIVERSAL = 28,
  TAG_BMP = 30
};

static int prepared_type(const GCERT_Der * v) {
  if (v->tag_class != GCERT_DER_UNIVERSAL || v->constructed) {
    return 0;
  }
  switch (v->number) {
    case TAG_UTF8:
    case TAG_PRINTABLE:
    case TAG_TELETEX:
    case TAG_IA5:
    case TAG_UNIVERSAL:
    case TAG_BMP:
      return 1;
    default:
      return 0;
  }
}

/* X.680's PrintableString repertoire. A byte outside it is a bad encoding,
 * not a character to guess at. */
static int printable_char(unsigned char c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
    return 1;
  }
  switch (c) {
    case ' ': case '\'': case '(': case ')': case '+': case ',': case '-':
    case '.': case '/': case ':': case '=': case '?':
      return 1;
    default:
      return 0;
  }
}

/* The next code point of a prepared-type value. 1 with *cp set, 0 at the
 * end, -1 for a bad encoding. TeletexString is taken only where it is ASCII:
 * T.61 is not Latin-1, and a byte above 0x7F is refused rather than read as
 * if it were. */
static int next_cp(const GCERT_Der * v, size_t * pos, uint32_t * cp) {
  const unsigned char * p = v->value;
  size_t n = v->value_len;
  size_t i = *pos;

  if (i >= n) {
    return 0;
  }
  switch (v->number) {
    case TAG_UTF8: {
      bool valid = false;
      size_t used = guni_utf8_decode((const char *)(p + i), n - i, cp, &valid);
      if (!valid || used == 0) {
        return -1;
      }
      *pos = i + used;
      return 1;
    }
    case TAG_PRINTABLE:
      if (!printable_char(p[i])) {
        return -1;
      }
      *cp = p[i];
      *pos = i + 1;
      return 1;
    case TAG_IA5:
    case TAG_TELETEX:
      if (p[i] > 0x7f) {
        return -1;
      }
      *cp = p[i];
      *pos = i + 1;
      return 1;
    case TAG_BMP:
      if (n % 2 != 0) {
        return -1;
      }
      *cp = ((uint32_t)p[i] << 8) | p[i + 1];
      if (*cp >= 0xd800 && *cp <= 0xdfff) {
        return -1;
      }
      *pos = i + 2;
      return 1;
    case TAG_UNIVERSAL:
      if (n % 4 != 0) {
        return -1;
      }
      *cp = ((uint32_t)p[i] << 24) | ((uint32_t)p[i + 1] << 16) |
          ((uint32_t)p[i + 2] << 8) | p[i + 3];
      if (*cp > 0x10ffff || (*cp >= 0xd800 && *cp <= 0xdfff)) {
        return -1;
      }
      *pos = i + 4;
      return 1;
    default:
      return -1;
  }
}

/* 1 when every code point is ASCII, 0 when one is not, -1 for a bad
 * encoding. */
static int all_ascii(const GCERT_Der * v) {
  size_t pos = 0;
  uint32_t cp;
  int r;
  while ((r = next_cp(v, &pos, &cp)) == 1) {
    if (cp > 0x7f) {
      return 0;
    }
  }
  return r == 0 ? 1 : -1;
}

/* RFC 4518 section 2.2, Map: what goes to nothing and what goes to SPACE.
 * The RFC's lists are complete and are used as written (U+FE00 to U+FE0F is
 * the range its text misprints as FF00-FE0F). */
enum { MAP_KEEP, MAP_NOTHING, MAP_SPACE };

static int map_class(uint32_t c) {
  if (c == 0x09 || c == 0x0a || c == 0x0b || c == 0x0c || c == 0x0d || c == 0x85) {
    return MAP_SPACE;
  }
  if (c <= 0x08 || (c >= 0x0e && c <= 0x1f) || (c >= 0x7f && c <= 0x84) ||
      (c >= 0x86 && c <= 0x9f)) {
    return MAP_NOTHING;
  }
  if (c < 0xa0) {
    return c == 0x20 ? MAP_SPACE : MAP_KEEP;
  }
  switch (c) {
    case 0x00ad: case 0x034f: case 0x06dd: case 0x070f: case 0x1806: case 0x180b:
    case 0x180c: case 0x180d: case 0x180e: case 0x200b: case 0xfeff: case 0xfffc:
    case 0xe0001:
      return MAP_NOTHING;
    case 0x00a0: case 0x1680: case 0x2028: case 0x2029: case 0x202f: case 0x205f:
    case 0x3000:
      return MAP_SPACE;
    default:
      break;
  }
  if ((c >= 0x200c && c <= 0x200f) || (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2060 && c <= 0x2063) || (c >= 0x206a && c <= 0x206f) ||
      (c >= 0xfe00 && c <= 0xfe0f) || (c >= 0xfff9 && c <= 0xfffb) ||
      (c >= 0x1d173 && c <= 0x1d17a) || (c >= 0xe0020 && c <= 0xe007f)) {
    return MAP_NOTHING;
  }
  if (c >= 0x2000 && c <= 0x200a) {
    return MAP_SPACE;
  }
  return MAP_KEEP;
}

/* RFC 4518 section 2.4, Prohibit, applied to the normalized string. */
static int prohibited(uint32_t c) {
  if (c == 0xfffd || c == 0x0340 || c == 0x0341 || c == 0x200e || c == 0x200f ||
      (c >= 0x202a && c <= 0x202e) || (c >= 0x206a && c <= 0x206f) ||
      c == 0xe0001 || (c >= 0xe0020 && c <= 0xe007f)) {
    return 1;  /* RFC 3454 C.8 and C.9 */
  }
  if ((c >= 0xe000 && c <= 0xf8ff) || (c >= 0xf0000 && c <= 0xffffd) ||
      (c >= 0x100000 && c <= 0x10fffd)) {
    return 1;  /* private use, C.3 */
  }
  if (guni_is_noncharacter(c) || guni_is_surrogate(c)) {
    return 1;  /* C.4, C.5 */
  }
  /* Unassigned, A.1, read as the Unicode version the unicode library implements. */
  return guni_general_category(c) == GUNI_GC_UNASSIGNED;
}

static int is_mark(uint32_t c) {
  return (GUNI_GC_MASK(guni_general_category(c)) & GUNI_GC_MASK_M) != 0;
}

/* A bound is a limit; anything else the unicode library refuses is a value
 * that cannot be prepared, which is undecided rather than an internal
 * failure, so that it ranks with the other undecided results. */
static GCERT_Result from_guni(GUNI_Result r) {
  if (r == GUNI_OK) {
    return GCERT_OK;
  }
  return r == GUNI_ERR_LIMIT ? GCERT_ERR_LIMIT : GCERT_ERR_UNSUPPORTED;
}

GCERT_Result gcert_dn_prepare(const GCERT_Der * value, uint32_t * out, uint32_t * tmp,
    size_t cap, size_t * out_len) {
  size_t pos = 0;
  size_t k = 0;
  size_t m = 0;
  size_t i;
  size_t w;
  int pending;
  uint32_t cp;
  int r;
  GCERT_Result result;

  if (!prepared_type(value)) {
    return GCERT_ERR_FORMAT;
  }
  /* 1 and 2: transcode and map. */
  while ((r = next_cp(value, &pos, &cp)) == 1) {
    int cls = map_class(cp);
    if (cls == MAP_NOTHING) {
      continue;
    }
    if (k == cap) {
      return GCERT_ERR_LIMIT;
    }
    tmp[k++] = cls == MAP_SPACE ? 0x20u : cp;
  }
  if (r < 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  /* The case folding RFC 5280 7.1 adds to step 2 is RFC 3454 B.2, which is
   * folding chosen to be closed under NFKC; NFKC, full folding and NFKC
   * again is the same closure computed from today's tables. */
  result = from_guni(guni_normalize(GUNI_NFKC, tmp, k, NULL, out, cap, &m));
  if (result != GCERT_OK) {
    return result;
  }
  result = from_guni(guni_case_fold(out, m, false, NULL, tmp, cap, &k));
  if (result != GCERT_OK) {
    return result;
  }
  result = from_guni(guni_normalize(GUNI_NFKC, tmp, k, NULL, out, cap, &m));
  if (result != GCERT_OK) {
    return result;
  }
  /* 4: prohibit. */
  for (i = 0; i < m; i++) {
    if (prohibited(out[i])) {
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  /* 6: insignificant space handling (2.6.1). A space is U+0020 with no
   * combining mark after it; leading and trailing spaces go, and an inner run
   * becomes one, which compares the same as the RFC's doubled form. A string
   * of spaces and an empty one both become empty, as both become two spaces
   * in the RFC. */
  w = 0;
  pending = 0;
  for (i = 0; i < m; i++) {
    if (out[i] == 0x20 && !(i + 1 < m && is_mark(out[i + 1]))) {
      pending = w != 0;
      continue;
    }
    if (pending) {
      out[w++] = 0x20;
      pending = 0;
    }
    out[w++] = out[i];
  }
  *out_len = w;
  return GCERT_OK;
}

/* The ASCII case of the same preparation, read one character at a time:
 * controls mapped to nothing or to SPACE, letters folded, spaces handled as
 * above. It must agree with gcert_dn_prepare on every ASCII value, and the
 * tests hold it to that. */
typedef struct {
  const GCERT_Der * v;
  size_t pos;
  int started;
  int pending;
  uint32_t held;
  int have_held;
} AsciiReader;

static int ascii_next(AsciiReader * a, uint32_t * out) {
  uint32_t c;
  if (a->have_held) {
    a->have_held = 0;
    *out = a->held;
    return 1;
  }
  while (next_cp(a->v, &a->pos, &c) == 1) {
    int cls = map_class(c);
    if (cls == MAP_NOTHING) {
      continue;
    }
    if (cls == MAP_SPACE) {
      a->pending = a->started;
      continue;
    }
    if (c >= 'A' && c <= 'Z') {
      c = c - 'A' + 'a';
    }
    a->started = 1;
    if (a->pending) {
      a->pending = 0;
      a->held = c;
      a->have_held = 1;
      *out = 0x20;
      return 1;
    }
    *out = c;
    return 1;
  }
  return 0;
}

static GCERT_Result ascii_equal(const GCERT_Der * a, const GCERT_Der * b) {
  AsciiReader ra = {a, 0, 0, 0, 0, 0};
  AsciiReader rb = {b, 0, 0, 0, 0, 0};
  for (;;) {
    uint32_t ca = 0;
    uint32_t cb = 0;
    int ha = ascii_next(&ra, &ca);
    int hb = ascii_next(&rb, &cb);
    if (ha != hb || ca != cb) {
      return GCERT_ERR_MISMATCH;
    }
    if (!ha) {
      return GCERT_OK;
    }
  }
}

/* The more serious of two results that are not answers, in a fixed order
 * (GCERT_ERR_CORRUPT, then GCERT_ERR_UNSUPPORTED, then GCERT_ERR_LIMIT), so
 * that which one is reported depends on the names and not on the order they
 * were compared in. GCERT_OK is the least serious. */
static int undecided_rank(GCERT_Result r) {
  switch (r) {
    case GCERT_OK:
      return 0;
    case GCERT_ERR_LIMIT:
      return 1;
    case GCERT_ERR_UNSUPPORTED:
      return 2;
    default:
      return 3;
  }
}

static GCERT_Result undecided_of(GCERT_Result a, GCERT_Result b) {
  return undecided_rank(a) >= undecided_rank(b) ? a : b;
}

GCERT_Result gcert_dn_values(const GCERT_Der * a, const GCERT_Der * b, int force_full) {
  uint32_t pa[GCERT_X509_NAME_VALUE_MAX];
  uint32_t pb[GCERT_X509_NAME_VALUE_MAX];
  uint32_t scratch[GCERT_X509_NAME_VALUE_MAX];
  size_t na = 0;
  size_t nb = 0;
  size_t i;
  int asc_a;
  int asc_b;
  GCERT_Result result;

  if (a->tag_class == b->tag_class && a->constructed == b->constructed &&
      a->number == b->number &&
      gcert_der_eq(a->value, a->value_len, b->value, b->value_len)) {
    return GCERT_OK;
  }
  if (!prepared_type(a) || !prepared_type(b)) {
    return GCERT_ERR_MISMATCH;
  }
  asc_a = all_ascii(a);
  asc_b = all_ascii(b);
  if (asc_a < 0 || asc_b < 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (asc_a && asc_b && !force_full) {
    return ascii_equal(a, b);
  }
  /* Both sides are prepared before either failure is reported, so that the
   * answer does not depend on which side was asked first. */
  result = undecided_of(gcert_dn_prepare(a, pa, scratch, GCERT_X509_NAME_VALUE_MAX, &na),
      gcert_dn_prepare(b, pb, scratch, GCERT_X509_NAME_VALUE_MAX, &nb));
  if (result != GCERT_OK) {
    return result;
  }
  if (na != nb) {
    return GCERT_ERR_MISMATCH;
  }
  for (i = 0; i < na; i++) {
    if (pa[i] != pb[i]) {
      return GCERT_ERR_MISMATCH;
    }
  }
  return GCERT_OK;
}

/* One AttributeTypeAndValue: its type's OID and its value. The shape was
 * checked by gcert_dn_check. */
static void atv_parts(const unsigned char * atv, size_t len, GCERT_Der * type,
    GCERT_Der * value) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  (void)gcert_der_tlv(atv, len, &seq);
  p = seq.value;
  left = seq.value_len;
  (void)gcert_der_next(&p, &left, type);
  (void)gcert_der_next(&p, &left, value);
}

static GCERT_Result atv_equal(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len) {
  GCERT_Der ta;
  GCERT_Der va;
  GCERT_Der tb;
  GCERT_Der vb;
  if (gcert_der_eq(a, a_len, b, b_len)) {
    return GCERT_OK;
  }
  atv_parts(a, a_len, &ta, &va);
  atv_parts(b, b_len, &tb, &vb);
  if (!gcert_der_eq(ta.value, ta.value_len, tb.value, tb.value_len)) {
    return GCERT_ERR_MISMATCH;
  }
  return gcert_dn_values(&va, &vb, 0);
}

/* Whether the bipartite graph @p adj (row i's bit j: attribute i of one RDN
 * may pair with attribute j of the other) has a perfect matching, by
 * augmenting paths. @p n is at most GCERT_X509_NAME_RDN_ATTRS_MAX, so this is
 * at most n^3 steps of bit arithmetic, and the recursion at most n deep. */
static int augment(const uint32_t * adj, size_t i, uint32_t * seen, int * owner) {
  size_t j;
  for (j = 0; j < GCERT_X509_NAME_RDN_ATTRS_MAX; j++) {
    if ((adj[i] & (UINT32_C(1) << j)) != 0 && (*seen & (UINT32_C(1) << j)) == 0) {
      *seen |= UINT32_C(1) << j;
      if (owner[j] < 0 || augment(adj, (size_t)owner[j], seen, owner)) {
        owner[j] = (int)i;
        return 1;
      }
    }
  }
  return 0;
}

static int perfect_matching(const uint32_t * adj, size_t n) {
  int owner[GCERT_X509_NAME_RDN_ATTRS_MAX];
  size_t i;
  for (i = 0; i < GCERT_X509_NAME_RDN_ATTRS_MAX; i++) {
    owner[i] = -1;
  }
  for (i = 0; i < n; i++) {
    uint32_t seen = 0;
    if (!augment(adj, i, &seen, owner)) {
      return 0;
    }
  }
  return 1;
}

/* Two RDNs match when they hold as many attributes and each of one matches a
 * different one of the other (RFC 5280 7.1): a perfect matching between them.
 * Every pair is compared once. A matching over pairs that are equal is
 * GCERT_OK. Failing that, a matching that needs some pair that could not be
 * decided is that undecided result, the most serious one among all the pairs
 * (so the answer is the same whichever RDN is asked first). When not even
 * that exists, some attribute certainly matches nothing and the answer is
 * GCERT_ERR_MISMATCH, whatever else could not be decided. */
static GCERT_Result rdn_equal(const GCERT_Der * ra, const GCERT_Der * rb) {
  const unsigned char * ea[GCERT_X509_NAME_RDN_ATTRS_MAX];
  const unsigned char * eb[GCERT_X509_NAME_RDN_ATTRS_MAX];
  size_t la[GCERT_X509_NAME_RDN_ATTRS_MAX];
  size_t lb[GCERT_X509_NAME_RDN_ATTRS_MAX];
  uint32_t equal[GCERT_X509_NAME_RDN_ATTRS_MAX] = {0};
  uint32_t possible[GCERT_X509_NAME_RDN_ATTRS_MAX] = {0};
  size_t na = 0;
  size_t nb = 0;
  size_t i;
  size_t j;
  GCERT_Result worst = GCERT_OK;
  const unsigned char * p;
  size_t left;
  GCERT_Der x;

  if (gcert_der_eq(ra->value, ra->value_len, rb->value, rb->value_len)) {
    return GCERT_OK;
  }
  for (p = ra->value, left = ra->value_len; left != 0; na++) {
    (void)gcert_der_next(&p, &left, &x);
    if (na < GCERT_X509_NAME_RDN_ATTRS_MAX) {
      ea[na] = p - x.total_len;
      la[na] = x.total_len;
    }
  }
  for (p = rb->value, left = rb->value_len; left != 0; nb++) {
    (void)gcert_der_next(&p, &left, &x);
    if (nb < GCERT_X509_NAME_RDN_ATTRS_MAX) {
      eb[nb] = p - x.total_len;
      lb[nb] = x.total_len;
    }
  }
  if (na != nb) {
    return GCERT_ERR_MISMATCH;
  }
  if (na > GCERT_X509_NAME_RDN_ATTRS_MAX) {
    return GCERT_ERR_LIMIT;
  }
  for (i = 0; i < na; i++) {
    for (j = 0; j < na; j++) {
      GCERT_Result r = atv_equal(ea[i], la[i], eb[j], lb[j]);
      if (r == GCERT_OK) {
        equal[i] |= UINT32_C(1) << j;
        possible[i] |= UINT32_C(1) << j;
      } else if (r != GCERT_ERR_MISMATCH) {
        possible[i] |= UINT32_C(1) << j;
        worst = undecided_of(worst, r);
      }
    }
  }
  if (perfect_matching(equal, na)) {
    return GCERT_OK;
  }
  if (perfect_matching(possible, na)) {
    return worst;
  }
  return GCERT_ERR_MISMATCH;
}

GCERT_Result gcert_dn_check(const unsigned char * name, size_t name_len, size_t * rdns) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  size_t count = 0;

  if (name == NULL || gcert_der_tlv(name, name_len, &seq) != GCERT_OK ||
      seq.total_len != name_len || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der rdn;
    const unsigned char * ip;
    size_t ileft;
    if (gcert_der_next(&p, &left, &rdn) != GCERT_OK ||
        !gcert_der_is(&rdn, GCERT_DER_UNIVERSAL, 1, 17) || rdn.value_len == 0) {
      return GCERT_ERR_CORRUPT;
    }
    ip = rdn.value;
    ileft = rdn.value_len;
    while (ileft != 0) {
      GCERT_Der atv;
      GCERT_Der type;
      GCERT_Der value;
      const unsigned char * vp;
      size_t vleft;
      if (gcert_der_next(&ip, &ileft, &atv) != GCERT_OK ||
          !gcert_der_is(&atv, GCERT_DER_UNIVERSAL, 1, 16)) {
        return GCERT_ERR_CORRUPT;
      }
      vp = atv.value;
      vleft = atv.value_len;
      if (gcert_der_next(&vp, &vleft, &type) != GCERT_OK ||
          !gcert_der_is(&type, GCERT_DER_UNIVERSAL, 0, 6) ||
          gcert_der_oid_ok(&type) != GCERT_OK ||
          gcert_der_next(&vp, &vleft, &value) != GCERT_OK || vleft != 0) {
        return GCERT_ERR_CORRUPT;
      }
    }
    count++;
  }
  if (rdns != NULL) {
    *rdns = count;
  }
  return GCERT_OK;
}

/* Compare the first @p n RDNs of two checked Names. */
static GCERT_Result rdns_equal(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len, size_t n) {
  GCERT_Der sa;
  GCERT_Der sb;
  const unsigned char * pa;
  const unsigned char * pb;
  size_t la;
  size_t lb;
  size_t i;
  GCERT_Result undecided = GCERT_OK;

  (void)gcert_der_tlv(a, a_len, &sa);
  (void)gcert_der_tlv(b, b_len, &sb);
  pa = sa.value;
  la = sa.value_len;
  pb = sb.value;
  lb = sb.value_len;
  for (i = 0; i < n; i++) {
    GCERT_Der ra;
    GCERT_Der rb;
    GCERT_Result r;
    (void)gcert_der_next(&pa, &la, &ra);
    (void)gcert_der_next(&pb, &lb, &rb);
    r = rdn_equal(&ra, &rb);
    if (r == GCERT_ERR_MISMATCH) {
      return r;
    }
    undecided = undecided_of(undecided, r);
  }
  return undecided;
}

GCERT_Result gcert_dn_equal(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len) {
  size_t na = 0;
  size_t nb = 0;
  if (gcert_dn_check(a, a_len, &na) != GCERT_OK ||
      gcert_dn_check(b, b_len, &nb) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (gcert_der_eq(a, a_len, b, b_len)) {
    return GCERT_OK;
  }
  if (na != nb) {
    return GCERT_ERR_MISMATCH;
  }
  return rdns_equal(a, a_len, b, b_len, na);
}

int gcert_dn_same(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len) {
  return gcert_dn_equal(a, a_len, b, b_len) == GCERT_OK;
}

GCERT_Result gcert_dn_within(const unsigned char * name, size_t name_len,
    const unsigned char * base, size_t base_len) {
  size_t nn = 0;
  size_t nb = 0;
  if (gcert_dn_check(name, name_len, &nn) != GCERT_OK ||
      gcert_dn_check(base, base_len, &nb) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  if (nb > nn) {
    return GCERT_ERR_MISMATCH;
  }
  return rdns_equal(name, name_len, base, base_len, nb);
}

GCERT_Result gcert_x509_name_equal(const void * a, size_t a_len, const void * b,
    size_t b_len) {
  if (a == NULL || b == NULL) {
    return GCERT_ERR_INVALID;
  }
  return gcert_dn_equal((const unsigned char *)a, a_len, (const unsigned char *)b, b_len);
}

/* --- A digest equal names share --------------------------------------------- */

/* The canonical form is built so that two names gcert_dn_equal calls equal
 * always give the same digest; names it does not call equal may share one,
 * which costs a caller only a false match. Every way gcert_dn_equal finds
 * equality is reproduced by the form:
 *
 * - A value of a prepared type whose encoding is sound is its prepared code
 *   points: the streaming ASCII reading for an ASCII value (which agrees with
 *   gcert_dn_prepare wherever that succeeds, and has no length cap, as
 *   ascii_equal has none), gcert_dn_prepare's output otherwise. Any other
 *   value, or one whose preparation fails, is its type tag and bytes: such a
 *   value equals only an identical encoding.
 * - An attribute is its type's OID and its value's form, as one digest.
 * - An RDN is its attributes' digests sorted, so the order a multi-valued RDN
 *   lists them in does not matter, as a perfect matching ignores it. An RDN
 *   of more than GCERT_X509_NAME_RDN_ATTRS_MAX attributes is never compared
 *   but byte for byte, and is its bytes.
 * - A name is its RDNs in order. */

static void put32(GSEC_Sha256 * h, uint32_t v) {
  unsigned char b[4];
  b[0] = (unsigned char)(v >> 24);
  b[1] = (unsigned char)(v >> 16);
  b[2] = (unsigned char)(v >> 8);
  b[3] = (unsigned char)v;
  (void)gsec_sha256_update(h, b, sizeof b);
}

static void put_bytes(GSEC_Sha256 * h, const unsigned char * p, size_t n) {
  put32(h, (uint32_t)n);
  if (n != 0) {
    (void)gsec_sha256_update(h, p, n);
  }
}

/* Byte order of two digests, for sorting public data. */
static int digest_after(const unsigned char * a, const unsigned char * b) {
  size_t i;
  for (i = 0; i < 32; i++) {
    if (a[i] != b[i]) {
      return a[i] > b[i];
    }
  }
  return 0;
}

static GCERT_Result atv_digest(const unsigned char * atv, size_t len, unsigned char out[32]) {
  GCERT_Der type;
  GCERT_Der value;
  GSEC_Sha256 h;
  int asc;
  atv_parts(atv, len, &type, &value);
  if (gsec_sha256_init(&h) != GSEC_OK) {
    return GCERT_ERR_INTERNAL;
  }
  put_bytes(&h, type.value, type.value_len);
  asc = prepared_type(&value) ? all_ascii(&value) : -1;
  if (asc == 1) {
    AsciiReader r = {&value, 0, 0, 0, 0, 0};
    uint32_t c;
    (void)gsec_sha256_update(&h, "P", 1);
    while (ascii_next(&r, &c)) {
      put32(&h, c);
    }
  } else {
    uint32_t prep[GCERT_X509_NAME_VALUE_MAX];
    uint32_t scratch[GCERT_X509_NAME_VALUE_MAX];
    size_t n = 0;
    size_t i;
    if (asc == 0 &&
        gcert_dn_prepare(&value, prep, scratch, GCERT_X509_NAME_VALUE_MAX, &n) == GCERT_OK) {
      (void)gsec_sha256_update(&h, "P", 1);
      for (i = 0; i < n; i++) {
        put32(&h, prep[i]);
      }
    } else {
      (void)gsec_sha256_update(&h, "R", 1);
      put32(&h, (uint32_t)value.tag_class);
      put32(&h, (uint32_t)value.constructed);
      put32(&h, (uint32_t)value.number);
      put_bytes(&h, value.value, value.value_len);
    }
  }
  return gsec_sha256_final(&h, out) == GSEC_OK ? GCERT_OK : GCERT_ERR_INTERNAL;
}

GCERT_Result gcert_dn_digest(const unsigned char * name, size_t name_len,
    unsigned char out[32]) {
  GCERT_Der seq;
  const unsigned char * p;
  size_t left;
  GSEC_Sha256 h;
  GCERT_Result r = gcert_dn_check(name, name_len, NULL);
  if (r != GCERT_OK) {
    return r;
  }
  (void)gcert_der_tlv(name, name_len, &seq);
  if (gsec_sha256_init(&h) != GSEC_OK) {
    return GCERT_ERR_INTERNAL;
  }
  (void)gsec_sha256_update(&h, "gcert-dn-1", 10);
  for (p = seq.value, left = seq.value_len; left != 0;) {
    GCERT_Der rdn;
    unsigned char d[GCERT_X509_NAME_RDN_ATTRS_MAX][32];
    unsigned char rd[32];
    size_t n = 0;
    const unsigned char * ip;
    size_t ileft;
    GSEC_Sha256 rh;
    (void)gcert_der_next(&p, &left, &rdn);
    if (gsec_sha256_init(&rh) != GSEC_OK) {
      return GCERT_ERR_INTERNAL;
    }
    for (ip = rdn.value, ileft = rdn.value_len; ileft != 0; n++) {
      GCERT_Der atv;
      (void)gcert_der_next(&ip, &ileft, &atv);
      if (n < GCERT_X509_NAME_RDN_ATTRS_MAX) {
        r = atv_digest(ip - atv.total_len, atv.total_len, d[n]);
        if (r != GCERT_OK) {
          return r;
        }
      }
    }
    if (n > GCERT_X509_NAME_RDN_ATTRS_MAX) {
      (void)gsec_sha256_update(&rh, "X", 1);
      put_bytes(&rh, rdn.value, rdn.value_len);
    } else {
      size_t i;
      size_t j;
      for (i = 1; i < n; i++) {     /* insertion sort: at most 16 */
        for (j = i; j > 0 && digest_after(d[j - 1], d[j]); j--) {
          unsigned char t[32];
          memcpy(t, d[j], 32);
          memcpy(d[j], d[j - 1], 32);
          memcpy(d[j - 1], t, 32);
        }
      }
      (void)gsec_sha256_update(&rh, "S", 1);
      put32(&rh, (uint32_t)n);
      for (i = 0; i < n; i++) {
        (void)gsec_sha256_update(&rh, d[i], 32);
      }
    }
    if (gsec_sha256_final(&rh, rd) != GSEC_OK) {
      return GCERT_ERR_INTERNAL;
    }
    (void)gsec_sha256_update(&h, rd, sizeof rd);
  }
  return gsec_sha256_final(&h, out) == GSEC_OK ? GCERT_OK : GCERT_ERR_INTERNAL;
}
