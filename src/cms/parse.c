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
 * What the readers of CMS messages share: the arena a message's view lives in,
 * and the steps over its BER.
 */

#include <ghoti.io/certificate/macros.h>

#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "parse_int.h"

#include <string.h>

/* One block of the arena: everything a view points at. */
typedef struct Block {
  struct Block * next;
} Block;

typedef union {
  Block block;
  max_align_t align;
} BlockHead;

void * gcert_cms_arena(Parse * p, size_t n, size_t size) {
  BlockHead * head;

  if (size != 0 && n > (SIZE_MAX - sizeof *head) / size) {
    return NULL;
  }
  head = (BlockHead *)gcert_wiped_calloc(&p->arena->alloc, 1,
      sizeof *head + n * size);
  if (head == NULL) {
    return NULL;
  }
  head->block.next = p->arena->blocks;
  p->arena->blocks = &head->block;
  return head + 1;
}

/* Keep a block that ::gcert_ber_to_der made: copy it into the arena. */
GCERT_Result gcert_cms_der_of(Parse * p, const GCERT_Ber * value, unsigned flags,
    const unsigned char ** out, size_t * out_len) {
  unsigned char * der = NULL;
  unsigned char * kept;
  size_t n = 0;
  GCERT_Result result = gcert_ber_to_der(&p->ber, &p->arena->alloc, value, flags,
      &der, &n);

  if (result != GCERT_OK) {
    return result;
  }
  kept = (unsigned char *)gcert_cms_arena(p, n, 1);
  if (kept != NULL) {
    memcpy(kept, der, n);
    *out = kept;
    *out_len = n;
  }
  gcert_wiped_free(&p->arena->alloc, der);
  return kept != NULL ? GCERT_OK : GCERT_ERR_OOM;
}

/* The next member, which has to be there. */
GCERT_Result gcert_cms_next(Parse * p, GCERT_BerCursor * c, GCERT_Ber * v) {
  if (c->left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  return gcert_ber_next(&p->ber, c, v);
}

/* The next member, which has to be a universal value of this type. */
GCERT_Result gcert_cms_expect(Parse * p, GCERT_BerCursor * c, unsigned number,
    GCERT_Ber * v) {
  GCERT_Result result = gcert_cms_next(p, c, v);

  if (result != GCERT_OK) {
    return result;
  }
  return is_universal(v, number) ? GCERT_OK : GCERT_ERR_CORRUPT;
}

GCERT_Result gcert_cms_end(const GCERT_BerCursor * c) {
  return c->left == 0 ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* Count the members of a constructed value, against the bound on entries. */
GCERT_Result gcert_cms_count_members(Parse * p, const GCERT_Ber * list,
    size_t * count) {
  GCERT_BerCursor c;
  size_t n = 0;

  if (!list->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(list, &c);
  while (c.left != 0) {
    GCERT_Ber v;
    GCERT_Result result = gcert_ber_next(&p->ber, &c, &v);
    if (result != GCERT_OK) {
      return result;
    }
    if (p->entries == 0) {
      return GCERT_ERR_LIMIT;
    }
    p->entries--;
    n++;
  }
  *count = n;
  return GCERT_OK;
}

GCERT_Result gcert_cms_oid_read(const GCERT_Ber * v, const unsigned char ** oid,
    size_t * oid_len) {
  GCERT_Der view;

  if (!is(v, GCERT_DER_UNIVERSAL, 0, OID)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&view, 0, sizeof view);
  view.number = OID;
  view.value = v->value;
  view.value_len = v->value_len;
  if (gcert_der_oid_ok(&view) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  *oid = v->value;
  *oid_len = v->value_len;
  return GCERT_OK;
}

/* A small non-negative INTEGER. One past 32 bits reads as UINT32_MAX, which is
 * no version this reads. */
GCERT_Result gcert_cms_version_read(Parse * p, GCERT_BerCursor * c, uint32_t * out) {
  GCERT_Ber v;
  GCERT_Result result = gcert_cms_expect(p, c, INTEGER, &v);
  uint32_t value = 0;
  size_t i;

  if (result != GCERT_OK) {
    return result;
  }
  if (v.value_len == 0 || (v.value[0] & 0x80u) != 0 ||
      (v.value_len > 1 && v.value[0] == 0 && (v.value[1] & 0x80u) == 0)) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = 0; i < v.value_len; i++) {
    if (value > (UINT32_MAX >> 8)) {
      value = UINT32_MAX;
      break;
    }
    value = (value << 8) | v.value[i];
  }
  *out = value;
  return GCERT_OK;
}

/* An OCTET STRING's octets, pointing into the message when it came in one
 * piece and joined in the arena when it came in segments. */
GCERT_Result gcert_cms_octets(Parse * p, const GCERT_Ber * v,
    const unsigned char ** out, size_t * out_len) {
  unsigned char * joined;
  size_t n = 0;
  GCERT_Result result;

  if (!v->constructed) {
    *out = v->value;
    *out_len = v->value_len;
    return GCERT_OK;
  }
  result = gcert_ber_string(&p->ber, v, NULL, 0, &n);
  if (result != GCERT_OK) {
    return result;
  }
  joined = (unsigned char *)gcert_cms_arena(p, n, 1);
  if (joined == NULL) {
    return GCERT_ERR_OOM;
  }
  result = gcert_ber_string(&p->ber, v, joined, n, out_len);
  *out = joined;
  return result;
}

GCERT_Result gcert_cms_algorithm_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsAlgorithm * out) {
  if (!is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  return gcert_cms_algorithm_members(p, v, out);
}

GCERT_Result gcert_cms_algorithm_members(Parse * p, const GCERT_Ber * v,
    GCERT_CmsAlgorithm * out) {
  GCERT_BerCursor c;
  GCERT_Ber item;
  GCERT_Result result;

  if (!v->constructed) {
    return GCERT_ERR_CORRUPT;
  }
  gcert_ber_enter(v, &c);
  result = gcert_cms_next(p, &c, &item);
  if (result == GCERT_OK) {
    result = gcert_cms_oid_read(&item, &out->oid, &out->oid_len);
  }
  if (result == GCERT_OK && c.left != 0) {
    result = gcert_ber_next(&p->ber, &c, &item);
    if (result == GCERT_OK) {
      result = gcert_cms_end(&c);
      if (result == GCERT_OK) {
        result = gcert_cms_der_of(p, &item, 0, &out->parameters, &out->parameters_len);
      }
    }
  }
  return result;
}

GCERT_Result gcert_cms_serial_read(Parse * p, const GCERT_Ber * v,
    const unsigned char ** out, size_t * out_len, int * negative) {
  size_t n = v->value_len;

  if (n == 0 || (n > 1 &&
      ((v->value[0] == 0x00 && (v->value[1] & 0x80u) == 0) ||
          (v->value[0] == 0xff && (v->value[1] & 0x80u) != 0)))) {
    return GCERT_ERR_CORRUPT;
  }
  *out = v->value;
  *out_len = n;
  *negative = (v->value[0] & 0x80u) != 0;
  if (*negative) {
    /* A leading zero, which no magnitude longer than one octet has, so that
     * -128 and 128 are not the same octets. */
    unsigned char * marked = (unsigned char *)gcert_cms_arena(p, n + 1u, 1);
    if (marked == NULL) {
      return GCERT_ERR_OOM;
    }
    memcpy(marked + 1, v->value, n);
    *out = marked;
    *out_len = n + 1u;
  } else if (n > 1 && v->value[0] == 0x00) {
    (*out)++;
    (*out_len)--;
  }
  return GCERT_OK;
}

GCERT_Result gcert_cms_message_read(Parse * p, const void * data,
    size_t len, unsigned flags, const GCERT_Limits * limits, GCERT_Ber * root) {
  GCERT_Limits effective;
  const unsigned char * bytes = (const unsigned char *)data;
  uint32_t max_bytes;
  size_t i;
  GCERT_Result result;

  if ((data == NULL && len != 0) || (flags & ~GCERT_CMS_ZERO_PADDED) != 0) {
    return GCERT_ERR_INVALID;
  }
  gcert_limits_default(&effective);
  if (limits != NULL) {
    effective = *limits;
  }
  max_bytes = effective.max_cms_bytes != 0 ? effective.max_cms_bytes
      : GCERT_CMS_BYTES_DEFAULT;
  memset(p, 0, sizeof *p);
  p->ber.elements = effective.max_cms_elements != 0 ? effective.max_cms_elements
      : GCERT_CMS_ELEMENTS_DEFAULT;
  p->ber.max_depth = effective.max_cms_depth != 0 ? effective.max_cms_depth
      : GCERT_CMS_DEPTH_DEFAULT;
  if (p->ber.max_depth > GCERT_CMS_DEPTH_MAX) {
    p->ber.max_depth = GCERT_CMS_DEPTH_MAX;
  }
  p->entries = effective.max_cms_entries != 0 ? effective.max_cms_entries
      : GCERT_CMS_ENTRIES_DEFAULT;
  if (len > max_bytes) {
    return GCERT_ERR_LIMIT;
  }
  /* Where the message ends, before anything is allocated for it. */
  result = gcert_ber_read(&p->ber, bytes, len, 1, root);
  if (result != GCERT_OK) {
    return result;
  }
  if (root->tag_class != GCERT_DER_UNIVERSAL || !root->constructed ||
      root->number != 16u) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = root->total_len; i < len; i++) {
    if ((flags & GCERT_CMS_ZERO_PADDED) == 0 || bytes[i] != 0) {
      return GCERT_ERR_CORRUPT;
    }
  }
  /* The whole message is BER, also what is handed over without being taken
   * apart: zero octets standing where a value should be are refused, which a
   * message cut short and filled out with them mostly has. */
  return gcert_ber_check(&p->ber, root);
}

GCERT_Result gcert_cms_message_keep(Parse * p, GCERT_CmsArena * arena,
    GCERT_Ber * root) {
  unsigned char * copy;

  p->arena = arena;
  copy = (unsigned char *)gcert_cms_arena(p, root->total_len, 1);
  if (copy == NULL) {
    return GCERT_ERR_OOM;
  }
  memcpy(copy, root->start, root->total_len);
  root->value = copy + (root->value - root->start);
  root->start = copy;
  return GCERT_OK;
}

void gcert_cms_arena_free(GCERT_CmsArena * arena) {
  Block * block = (Block *)arena->blocks;

  while (block != NULL) {
    Block * following = block->next;
    gcert_wiped_free(&arena->alloc, block);
    block = following;
  }
  arena->blocks = NULL;
}
