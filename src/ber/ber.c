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
 * The bounded BER reader. See ber_int.h. Nothing here is a secret.
 */

#include <ghoti.io/certificate/macros.h>

#include "ber_int.h"

#include "../core/allocator_int.h"
#include "../der/der_int.h"

#include <stdlib.h>
#include <string.h>

#define UNIVERSAL_BOOLEAN 1u
#define UNIVERSAL_INTEGER 2u
#define UNIVERSAL_BIT_STRING 3u
#define UNIVERSAL_OCTET_STRING 4u
#define UNIVERSAL_NULL 5u
#define UNIVERSAL_SET 17u

/* The header of one value: its tag, and its length or that it is indefinite. */
typedef struct {
  unsigned tag_class;
  unsigned constructed;
  unsigned number;
  int indefinite;
  size_t header_len;
  size_t length; /* 0 when indefinite */
} Header;

/* Whether a universal type may be encoded in this form (X.690 8). */
static int form_allowed(unsigned number, unsigned constructed) {
  switch (number) {
    case 0:  /* end-of-contents, which is never a value */
    case 15: /* reserved */
      return 0;
    case 1: case 2: case 5: case 6: case 9: case 10: case 13: case 14:
    case 31: case 32: case 33: case 34: case 35: case 36:
      return !constructed;
    case 8: case 11: case 16: case 17: case 29:
      return constructed != 0;
    default:
      return 1;
  }
}

static GCERT_Result header_read(GCERT_BerContext * context,
    const unsigned char * p, size_t n, Header * h) {
  unsigned used;
  unsigned b;
  unsigned i;
  size_t at;
  size_t value;
  GCERT_Result result;

  if (context->elements == 0) {
    return GCERT_ERR_LIMIT;
  }
  context->elements--;
  result = gcert_der_read_tag(p, n, &used, &h->tag_class, &h->constructed,
      &h->number);
  if (result != GCERT_OK) {
    return result;
  }
  if (h->tag_class == GCERT_DER_UNIVERSAL &&
      !form_allowed(h->number, h->constructed)) {
    return GCERT_ERR_CORRUPT;
  }
  at = used;
  if (at == n) {
    return GCERT_ERR_CORRUPT;
  }
  b = p[at++];
  h->indefinite = 0;
  value = 0;
  if (b == 0x80u) {
    /* 8.1.3.2: only a constructed encoding may leave its length open. */
    if (!h->constructed) {
      return GCERT_ERR_CORRUPT;
    }
    h->indefinite = 1;
  } else if ((b & 0x80u) == 0) {
    value = b;
  } else {
    /* The long form. BER allows more octets than the number needs. */
    unsigned count = b & 0x7fu;
    if (count == 0x7fu || count > n - at) {
      return GCERT_ERR_CORRUPT;
    }
    for (i = 0; i < count; i++) {
      if (value > (SIZE_MAX >> 8)) {
        return GCERT_ERR_CORRUPT;
      }
      value = (value << 8) | p[at + i];
    }
    at += count;
  }
  h->header_len = at;
  h->length = value;
  if (value > n - at) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

GCERT_Result gcert_ber_read(GCERT_BerContext * context, const unsigned char * p,
    size_t len, uint32_t depth, GCERT_Ber * out) {
  Header h;
  size_t at;
  uint32_t open;
  GCERT_Result result;

  if (depth > context->max_depth) {
    return GCERT_ERR_LIMIT;
  }
  result = header_read(context, p, len, &h);
  if (result != GCERT_OK) {
    return result;
  }
  out->tag_class = h.tag_class;
  out->constructed = h.constructed;
  out->number = h.number;
  out->indefinite = h.indefinite;
  out->start = p;
  out->value = p + h.header_len;
  out->depth = depth;
  if (!h.indefinite) {
    out->value_len = h.length;
    out->total_len = h.header_len + h.length;
    return GCERT_OK;
  }
  /* Find the matching end-of-contents. A value of definite length is stepped
   * over whole, so only the indefinite ones nest here, and a count of the
   * open ones is all the state there is. */
  at = h.header_len;
  open = 1;
  for (;;) {
    Header inner;
    if (len - at < 2) {
      return GCERT_ERR_CORRUPT;
    }
    if (p[at] == 0) {
      if (p[at + 1] != 0) {
        return GCERT_ERR_CORRUPT;
      }
      if (context->elements == 0) {
        return GCERT_ERR_LIMIT;
      }
      context->elements--;
      at += 2;
      if (--open == 0) {
        break;
      }
      continue;
    }
    result = header_read(context, p + at, len - at, &inner);
    if (result != GCERT_OK) {
      return result;
    }
    if (inner.indefinite) {
      if (open >= context->max_depth - depth + 1u) {
        return GCERT_ERR_LIMIT;
      }
      open++;
    }
    at += inner.header_len + inner.length;
  }
  out->value_len = at - h.header_len - 2u;
  out->total_len = at;
  return GCERT_OK;
}

GCERT_Result gcert_ber_check(GCERT_BerContext * context,
    const GCERT_Ber * value) {
  GCERT_BerCursor cursor;

  if (!value->constructed) {
    return GCERT_OK;
  }
  gcert_ber_enter(value, &cursor);
  while (cursor.left != 0) {
    GCERT_Ber member;
    GCERT_Result result = gcert_ber_next(context, &cursor, &member);
    if (result == GCERT_OK) {
      result = gcert_ber_check(context, &member);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

void gcert_ber_enter(const GCERT_Ber * value, GCERT_BerCursor * cursor) {
  cursor->p = value->value;
  cursor->left = value->value_len;
  cursor->depth = value->depth + 1u;
}

GCERT_Result gcert_ber_next(GCERT_BerContext * context, GCERT_BerCursor * cursor,
    GCERT_Ber * out) {
  GCERT_Result result;

  result = gcert_ber_read(context, cursor->p, cursor->left, cursor->depth, out);
  if (result != GCERT_OK) {
    return result;
  }
  cursor->p += out->total_len;
  cursor->left -= out->total_len;
  return GCERT_OK;
}

/* Append the string's octets at *at of out, when out is not NULL. */
static GCERT_Result string_walk(GCERT_BerContext * context,
    const GCERT_Ber * value, unsigned char * out, size_t cap, size_t * at) {
  GCERT_BerCursor cursor;

  if (!value->constructed) {
    if (out != NULL) {
      if (value->value_len > cap - *at) {
        return GCERT_ERR_INTERNAL;
      }
      if (value->value_len != 0) {
        memcpy(out + *at, value->value, value->value_len);
      }
    }
    *at += value->value_len;
    return GCERT_OK;
  }
  gcert_ber_enter(value, &cursor);
  while (cursor.left != 0) {
    GCERT_Ber segment;
    GCERT_Result result = gcert_ber_next(context, &cursor, &segment);
    if (result != GCERT_OK) {
      return result;
    }
    if (segment.tag_class != GCERT_DER_UNIVERSAL ||
        segment.number != UNIVERSAL_OCTET_STRING) {
      return GCERT_ERR_CORRUPT;
    }
    result = string_walk(context, &segment, out, cap, at);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_ber_string(GCERT_BerContext * context, const GCERT_Ber * value,
    unsigned char * out, size_t cap, size_t * out_len) {
  size_t at = 0;
  GCERT_Result result = string_walk(context, value, out, cap, &at);

  if (result == GCERT_OK) {
    *out_len = at;
  }
  return result;
}

/* ---- DER ----------------------------------------------------------------- */

typedef struct {
  GCERT_BerContext * context;
  const GCERT_Allocator * allocator;
  unsigned char * out;
  size_t cap;
  size_t at;
} Writer;

static GCERT_Result put(Writer * w, const unsigned char * p, size_t n) {
  if (n > w->cap - w->at) {
    return GCERT_ERR_INTERNAL;
  }
  if (n != 0) {
    memcpy(w->out + w->at, p, n);
  }
  w->at += n;
  return GCERT_OK;
}

/* Insert the length octets before the contents that start at `from`. */
static GCERT_Result put_length_before(Writer * w, size_t from) {
  unsigned char head[1u + sizeof(size_t)];
  size_t n = w->at - from;
  size_t octets = 0;
  size_t used;
  size_t i;

  if (n < 128u) {
    head[0] = (unsigned char)n;
    used = 1;
  } else {
    size_t left = n;
    while (left != 0) {
      octets++;
      left >>= 8;
    }
    head[0] = (unsigned char)(0x80u | octets);
    for (i = 0; i < octets; i++) {
      head[1u + i] = (unsigned char)(n >> (8u * (octets - 1u - i)));
    }
    used = 1u + octets;
  }
  if (used > w->cap - w->at) {
    return GCERT_ERR_INTERNAL;
  }
  memmove(w->out + from + used, w->out + from, n);
  memcpy(w->out + from, head, used);
  w->at += used;
  return GCERT_OK;
}

typedef struct {
  const unsigned char * p;
  size_t len;
} Member;

/* X.690 11.6: as octet strings, the shorter padded with zeros. Two complete
 * encodings that differ do so before either ends, so length decides only
 * between equal ones. */
static int member_order(const void * a, const void * b) {
  const Member * x = (const Member *)a;
  const Member * y = (const Member *)b;
  size_t n = x->len < y->len ? x->len : y->len;
  size_t i;

  for (i = 0; i < n; i++) {
    if (x->p[i] != y->p[i]) {
      return x->p[i] < y->p[i] ? -1 : 1;
    }
  }
  return x->len < y->len ? -1 : x->len > y->len ? 1 : 0;
}

/* The next of the DER values written between `p` and `end`. */
static size_t written_length(const unsigned char * p, size_t n) {
  unsigned used;
  unsigned tag_class;
  unsigned constructed;
  unsigned number;
  size_t at;
  size_t length;
  unsigned i;

  (void)gcert_der_read_tag(p, n, &used, &tag_class, &constructed, &number);
  at = used;
  length = p[at++];
  if (length >= 128u) {
    unsigned count = (unsigned)length & 0x7fu;
    length = 0;
    for (i = 0; i < count; i++) {
      length = (length << 8) | p[at++];
    }
  }
  return at + length;
}

/* Put the members written from `from` on into the order of a SET OF. */
static GCERT_Result sort_members(Writer * w, size_t from) {
  size_t end = w->at;
  size_t count = 0;
  size_t at;
  size_t i;
  int sorted = 1;
  Member previous = {NULL, 0};
  Member * members;
  unsigned char * copy;

  for (at = from; at < end; at += previous.len) {
    Member m = {w->out + at, written_length(w->out + at, end - at)};
    if (count != 0 && member_order(&previous, &m) > 0) {
      sorted = 0;
    }
    previous = m;
    count++;
  }
  if (sorted) {
    return GCERT_OK;
  }
  members = (Member *)gcert_wiped_calloc(w->allocator, count, sizeof *members);
  copy = (unsigned char *)gcert_wiped_calloc(w->allocator, end - from, 1);
  if (members == NULL || copy == NULL) {
    gcert_wiped_free(w->allocator, members);
    gcert_wiped_free(w->allocator, copy);
    return GCERT_ERR_OOM;
  }
  memcpy(copy, w->out + from, end - from);
  for (at = 0, i = 0; i < count; i++) {
    members[i].p = copy + at;
    members[i].len = written_length(copy + at, end - from - at);
    at += members[i].len;
  }
  qsort(members, count, sizeof *members, member_order);
  for (at = from, i = 0; i < count; i++) {
    memcpy(w->out + at, members[i].p, members[i].len);
    at += members[i].len;
  }
  gcert_wiped_free(w->allocator, members);
  gcert_wiped_free(w->allocator, copy);
  return GCERT_OK;
}

/* The contents of a constructed BIT STRING (X.690 8.6.4): each segment's
 * whole octets, with the unused bits of the last only. */
static GCERT_Result bit_segments(Writer * w, const GCERT_Ber * value,
    unsigned * unused) {
  GCERT_BerCursor cursor;

  gcert_ber_enter(value, &cursor);
  while (cursor.left != 0) {
    GCERT_Ber segment;
    GCERT_Result result = gcert_ber_next(w->context, &cursor, &segment);
    if (result != GCERT_OK) {
      return result;
    }
    if (segment.tag_class != GCERT_DER_UNIVERSAL ||
        segment.number != UNIVERSAL_BIT_STRING || *unused != 0) {
      return GCERT_ERR_CORRUPT;
    }
    if (segment.constructed) {
      result = bit_segments(w, &segment, unused);
    } else if (segment.value_len == 0 || segment.value[0] > 7 ||
        (segment.value_len == 1 && segment.value[0] != 0)) {
      return GCERT_ERR_CORRUPT;
    } else {
      *unused = segment.value[0];
      result = put(w, segment.value + 1, segment.value_len - 1u);
    }
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

static int string_type(unsigned number) {
  return number == UNIVERSAL_OCTET_STRING || number == 7 || number == 12 ||
      (number >= 18 && number <= 28) || number == 30;
}

static GCERT_Result encode(Writer * w, const GCERT_Ber * value, unsigned flags) {
  unsigned used;
  unsigned tag_class;
  unsigned constructed;
  unsigned number;
  unsigned char identifier[8];
  size_t from;
  int universal = value->tag_class == GCERT_DER_UNIVERSAL;
  int as_set = (flags & GCERT_BER_AS_SET) != 0;
  GCERT_Result result;

  result = gcert_der_read_tag(value->start,
      (size_t)(value->value - value->start), &used, &tag_class, &constructed,
      &number);
  if (result != GCERT_OK || used > sizeof identifier) {
    return GCERT_ERR_INTERNAL;
  }
  memcpy(identifier, value->start, used);
  if (as_set) {
    identifier[0] = 0x31;
    used = 1;
  } else if (universal &&
      (string_type(number) || number == UNIVERSAL_BIT_STRING)) {
    identifier[0] &= (unsigned char)~0x20u;
  }
  result = put(w, identifier, used);
  if (result != GCERT_OK) {
    return result;
  }
  from = w->at;
  if (universal && !as_set && number == UNIVERSAL_BIT_STRING) {
    unsigned unused = 0;
    unsigned char first = 0;
    result = put(w, &first, 1);
    if (result != GCERT_OK) {
      return result;
    }
    if (value->constructed) {
      result = bit_segments(w, value, &unused);
    } else if (value->value_len == 0 || value->value[0] > 7 ||
        (value->value_len == 1 && value->value[0] != 0)) {
      return GCERT_ERR_CORRUPT;
    } else {
      unused = value->value[0];
      result = put(w, value->value + 1, value->value_len - 1u);
    }
    if (result != GCERT_OK) {
      return result;
    }
    if (unused != 0 && w->at == from + 1u) {
      return GCERT_ERR_CORRUPT;
    }
    w->out[from] = (unsigned char)unused;
    if (unused != 0) {
      w->out[w->at - 1u] &= (unsigned char)(0xffu << unused);
    }
  } else if (universal && !as_set && string_type(number)) {
    size_t n = 0;
    result = gcert_ber_string(w->context, value, w->out + w->at,
        w->cap - w->at, &n);
    if (result != GCERT_OK) {
      return result;
    }
    w->at += n;
  } else if (value->constructed) {
    GCERT_BerCursor cursor;
    gcert_ber_enter(value, &cursor);
    while (cursor.left != 0) {
      GCERT_Ber inner;
      result = gcert_ber_next(w->context, &cursor, &inner);
      if (result == GCERT_OK) {
        result = encode(w, &inner, 0);
      }
      if (result != GCERT_OK) {
        return result;
      }
    }
    if (as_set || (universal && number == UNIVERSAL_SET)) {
      result = sort_members(w, from);
      if (result != GCERT_OK) {
        return result;
      }
    }
  } else if (universal && number == UNIVERSAL_BOOLEAN) {
    unsigned char truth;
    if (value->value_len != 1) {
      return GCERT_ERR_CORRUPT;
    }
    truth = value->value[0] != 0 ? 0xff : 0x00;
    result = put(w, &truth, 1);
    if (result != GCERT_OK) {
      return result;
    }
  } else {
    /* 8.3.2 holds in BER too: an INTEGER is in the fewest octets. */
    if (universal && number == UNIVERSAL_INTEGER &&
        (value->value_len == 0 || (value->value_len > 1 &&
            ((value->value[0] == 0x00 && (value->value[1] & 0x80u) == 0) ||
                (value->value[0] == 0xff && (value->value[1] & 0x80u) != 0))))) {
      return GCERT_ERR_CORRUPT;
    }
    if (universal && number == UNIVERSAL_NULL && value->value_len != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = put(w, value->value, value->value_len);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return put_length_before(w, from);
}

GCERT_Result gcert_ber_to_der(GCERT_BerContext * context,
    const GCERT_Allocator * allocator, const GCERT_Ber * value, unsigned flags,
    unsigned char ** out, size_t * out_len) {
  Writer w;
  GCERT_Result result;

  *out = NULL;
  *out_len = 0;
  if ((flags & GCERT_BER_AS_SET) != 0 && !value->constructed) {
    return GCERT_ERR_INTERNAL;
  }
  /* A definite length is never longer than the one it replaces by more than
   * the content it counts, and the one value that grows otherwise is an empty
   * constructed BIT STRING, by an octet in two. Twice the input holds it all. */
  if (value->total_len > (SIZE_MAX - 16u) / 2u) {
    return GCERT_ERR_LIMIT;
  }
  w.cap = value->total_len * 2u + 16u;
  w.context = context;
  w.allocator = allocator;
  w.at = 0;
  w.out = (unsigned char *)gcert_wiped_calloc(allocator, w.cap, 1);
  if (w.out == NULL) {
    return GCERT_ERR_OOM;
  }
  result = encode(&w, value, flags);
  if (result != GCERT_OK) {
    gcert_wiped_free(allocator, w.out);
    return result;
  }
  *out = w.out;
  *out_len = w.at;
  return GCERT_OK;
}
