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
 * What the readers of CMS messages share. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_CMS_PARSE_INT_H
#define GHOTI_IO_GCERT_CMS_PARSE_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/der.h>

#include "../ber/ber_int.h"
#include "../der/der_int.h"

#include <stddef.h>
#include <stdint.h>

/** Everything a message's view points at. The first member of a message. */
typedef struct GCERT_CmsArena {
  GCERT_Allocator alloc;
  void * blocks;
} GCERT_CmsArena;

/** What a parse carries along. */
typedef struct Parse {
  GCERT_CmsArena * arena;
  GCERT_BerContext ber;
  uint32_t entries; /**< List members that are left. */
} Parse;

#define SEQUENCE 16u
#define SET 17u
#define INTEGER 2u
#define OCTET_STRING 4u
#define OID 6u

static inline int is(const GCERT_Ber * v, unsigned tag_class,
    unsigned constructed, unsigned number) {
  return v->tag_class == tag_class && v->constructed == constructed &&
      v->number == number;
}

static inline int is_universal(const GCERT_Ber * v, unsigned number) {
  return v->tag_class == GCERT_DER_UNIVERSAL && v->number == number;
}

static inline int is_context(const GCERT_Ber * v, unsigned number) {
  return v->tag_class == GCERT_DER_CONTEXT && v->number == number;
}

static inline int oid_is(const unsigned char * oid, size_t oid_len,
    const unsigned char * want, size_t want_len) {
  return gcert_der_eq(oid, oid_len, want, want_len);
}

/** Apply the bounds and check that the input is one BER SEQUENCE. */
GCERT_Result gcert_cms_message_read(Parse * p, const void * data, size_t len,
    unsigned flags, const GCERT_Limits * limits, GCERT_Ber * root);
/** Copy the message into @p arena and move @p root onto the copy. */
GCERT_Result gcert_cms_message_keep(Parse * p, GCERT_CmsArena * arena,
    GCERT_Ber * root);
void gcert_cms_arena_free(GCERT_CmsArena * arena);
void * gcert_cms_arena(Parse * p, size_t n, size_t size);
GCERT_Result gcert_cms_der_of(Parse * p, const GCERT_Ber * value,
    unsigned flags, const unsigned char ** out, size_t * out_len);
GCERT_Result gcert_cms_next(Parse * p, GCERT_BerCursor * c, GCERT_Ber * v);
GCERT_Result gcert_cms_expect(Parse * p, GCERT_BerCursor * c, unsigned number,
    GCERT_Ber * v);
GCERT_Result gcert_cms_end(const GCERT_BerCursor * c);
GCERT_Result gcert_cms_count_members(Parse * p, const GCERT_Ber * list,
    size_t * count);
GCERT_Result gcert_cms_oid_read(const GCERT_Ber * v, const unsigned char ** oid,
    size_t * oid_len);
GCERT_Result gcert_cms_version_read(Parse * p, GCERT_BerCursor * c,
    uint32_t * out);
GCERT_Result gcert_cms_octets(Parse * p, const GCERT_Ber * v,
    const unsigned char ** out, size_t * out_len);
/* The same of a value tagged IMPLICIT, whatever its tag. */
GCERT_Result gcert_cms_algorithm_members(Parse * p, const GCERT_Ber * v,
    GCERT_CmsAlgorithm * out);
GCERT_Result gcert_cms_algorithm_read(Parse * p, const GCERT_Ber * v,
    GCERT_CmsAlgorithm * out);
GCERT_Result gcert_cms_serial_read(Parse * p, const GCERT_Ber * v,
    const unsigned char ** out, size_t * out_len, int * negative);

#endif /* GHOTI_IO_GCERT_CMS_PARSE_INT_H */
