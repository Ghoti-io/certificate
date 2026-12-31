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
 * A growing buffer that DER is written into, shared by what builds CMS
 * messages. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_CMS_BUF_H
#define GHOTI_IO_GCERT_CMS_BUF_H

#include <ghoti.io/certificate/macros.h>

#include "../ber/ber_int.h"
#include "../core/allocator_int.h"
#include "../der/der_int.h"
#include "cms_int.h"

#include <string.h>

#define TAG_INTEGER 0x02u
#define TAG_OCTET_STRING 0x04u
#define TAG_OID 0x06u
#define TAG_SEQUENCE 0x30u
#define TAG_SET 0x31u

/* ---- a growing buffer ---------------------------------------------------- */

/* The first failure is kept, and everything after it does nothing, so a whole
 * structure is written and the result looked at once. */
typedef struct {
  const GCERT_Allocator * allocator;
  unsigned char * p;
  size_t len;
  size_t cap;
  GCERT_Result result;
} Buf;

static inline void buf_init(Buf * b, const GCERT_Allocator * allocator) {
  b->allocator = allocator;
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
  b->result = GCERT_OK;
}

static inline void buf_fail(Buf * b, GCERT_Result result) {
  if (b->result == GCERT_OK) {
    b->result = result;
  }
}

static inline void buf_free(Buf * b) {
  gcert_wiped_free(b->allocator, b->p);
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
}

static inline int buf_room(Buf * b, size_t n) {
  unsigned char * bigger;
  size_t cap;

  if (b->result != GCERT_OK) {
    return 0;
  }
  if (n <= b->cap - b->len) {
    return 1;
  }
  if (n > SIZE_MAX / 4u || b->len > SIZE_MAX / 4u) {
    b->result = GCERT_ERR_LIMIT;
    return 0;
  }
  cap = (b->len + n) * 2u + 64u;
  bigger = (unsigned char *)gcert_wiped_calloc(b->allocator, cap, 1);
  if (bigger == NULL) {
    b->result = GCERT_ERR_OOM;
    return 0;
  }
  if (b->len != 0) {
    memcpy(bigger, b->p, b->len);
  }
  gcert_wiped_free(b->allocator, b->p);
  b->p = bigger;
  b->cap = cap;
  return 1;
}

static inline void put(Buf * b, const void * p, size_t n) {
  if (n != 0 && buf_room(b, n)) {
    memcpy(b->p + b->len, p, n);
    b->len += n;
  }
}

/* Make what was written from `from` on the contents of a value with this tag. */
static inline void wrap(Buf * b, size_t from, unsigned char tag) {
  if (b->result == GCERT_OK && b->len - from > UINT32_MAX) {
    b->result = GCERT_ERR_LIMIT;
  }
  if (buf_room(b, GCERT_DER_HEAD_MAX)) {
    b->len = from + gcert_der_wrap(b->p + from, b->len - from, tag);
  }
}

static inline void put_value(Buf * b, unsigned char tag, const void * p, size_t n) {
  size_t from = b->len;

  put(b, p, n);
  wrap(b, from, tag);
}

static inline void put_oid(Buf * b, GCERT_CmsOid oid) {
  put_value(b, TAG_OID, oid.p, oid.len);
}

static inline void put_version(Buf * b, unsigned char version) {
  put_value(b, TAG_INTEGER, &version, 1);
}

static inline void put_null(Buf * b) {
  static const unsigned char null_value[] = {0x05, 0x00};
  put(b, null_value, sizeof null_value);
}

static inline void put_buf(Buf * b, const Buf * from) {
  if (from->result != GCERT_OK) {
    buf_fail(b, from->result);
  }
  put(b, from->p, from->len);
}

/* Order the values written from `from` on as a SET OF has them. */
static inline void sort_from(Buf * b, size_t from) {
  if (b->result == GCERT_OK) {
    buf_fail(b, gcert_ber_sort(b->allocator, b->p + from, b->len - from));
  }
}

#endif /* GHOTI_IO_GCERT_CMS_BUF_H */
