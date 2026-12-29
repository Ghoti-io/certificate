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
 * A bounded reader of BER (X.690), for the formats that permit it: CMS does,
 * and signatures in documents use the indefinite length. Not a public header.
 * The strict DER reader in der.h is separate and accepts none of this.
 *
 * Nothing here allocates except ::gcert_ber_to_der, and nothing recurses past
 * the depth bound. Every header read, including one read again to find where
 * an indefinite length ends, comes out of one budget, so the work a call can
 * be made to do is bounded however the input nests.
 */

#ifndef GHOTI_IO_GCERT_BER_INT_H
#define GHOTI_IO_GCERT_BER_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The bounds of one parse. */
typedef struct GCERT_BerContext {
  uint32_t elements;  ///< Header reads that are left.
  uint32_t max_depth; ///< Deepest nesting read; the outermost value is 1.
} GCERT_BerContext;

/** One BER value, viewed inside the buffer that holds it. */
typedef struct GCERT_Ber {
  unsigned tag_class;
  unsigned constructed;
  unsigned number;
  int indefinite;                ///< 1 when the length is the indefinite form.
  const unsigned char * start;   ///< The first identifier octet.
  const unsigned char * value;   ///< The contents.
  size_t value_len;              ///< Of the contents, without end-of-contents.
  size_t total_len;              ///< The whole encoding.
  uint32_t depth;                ///< 1 for the outermost value.
} GCERT_Ber;

/** A position among the values inside a constructed one. */
typedef struct GCERT_BerCursor {
  const unsigned char * p;
  size_t left;
  uint32_t depth; ///< The depth of the values read through this cursor.
} GCERT_BerCursor;

/**
 * Read the value at the front of @p len bytes of @p p, at nesting depth
 * @p depth. Bytes after it are not looked at. A definite length is taken at
 * its word and the contents are not walked; an indefinite one is walked to
 * find its end.
 *
 * ::GCERT_ERR_CORRUPT for an encoding that is not BER: truncated, the reserved
 * length octet, an indefinite length on a primitive value, end-of-contents
 * octets where no indefinite length is open, or a universal type in a form
 * X.690 does not give it. ::GCERT_ERR_LIMIT past a bound of @p context.
 */
GCERT_Result gcert_ber_read(GCERT_BerContext * context, const unsigned char * p,
    size_t len, uint32_t depth, GCERT_Ber * out);

/**
 * Check that everything inside a value is BER, down to its primitive values:
 * each header is read, against the bounds of @p context.
 */
GCERT_Result gcert_ber_check(GCERT_BerContext * context, const GCERT_Ber * value);

/** A cursor over the values inside @p value, which must be constructed. */
void gcert_ber_enter(const GCERT_Ber * value, GCERT_BerCursor * cursor);

/** Read the next value and step over it. The cursor must not be at its end. */
GCERT_Result gcert_ber_next(GCERT_BerContext * context, GCERT_BerCursor * cursor,
    GCERT_Ber * out);

/**
 * The octets of a string value of the OCTET STRING form (X.690 8.7), which is
 * also the form of the character strings: the contents when it is primitive,
 * and otherwise its segments, each an OCTET STRING in either form, joined.
 * The tag of @p value itself is not looked at, since it may be implicit.
 *
 * @param out Where to write, or NULL to measure.
 * @param cap Room at @p out; less than the string is ::GCERT_ERR_INTERNAL.
 * @param out_len The length of the string.
 */
GCERT_Result gcert_ber_string(GCERT_BerContext * context, const GCERT_Ber * value,
    unsigned char * out, size_t cap, size_t * out_len);

/**
 * Put the values that lie end to end in @p p, each well formed, into the order
 * of a SET OF (X.690 11.6). ::GCERT_ERR_OOM leaves them as they were.
 */
GCERT_Result gcert_ber_sort(const GCERT_Allocator * allocator,
    unsigned char * p, size_t len);

/** Encode @p value as a SET OF, whatever its tag: see ::gcert_ber_to_der. */
#define GCERT_BER_AS_SET 1u

/**
 * Write the DER encoding of @p value, as far as an encoding alone can say what
 * that is (X.690 10 and 11): definite lengths in the shortest form, BOOLEAN
 * true as 0xFF, the unused bits of a BIT STRING zero, a universal string
 * type primitive, and the members of a universal SET in the order of 11.6.
 * What only the ASN.1 type could say is kept as it was received: a string
 * behind an implicit tag stays in the form it had, and a component equal to
 * its DEFAULT stays.
 *
 * @param flags 0, or ::GCERT_BER_AS_SET to write the contents of a
 *   constructed value under the SET OF tag, its members sorted.
 * @param out Receives a block from the allocator, to be freed with
 *   ::gcert_wiped_free. NULL on failure.
 * @param out_len Its length.
 */
GCERT_Result gcert_ber_to_der(GCERT_BerContext * context,
    const GCERT_Allocator * allocator, const GCERT_Ber * value, unsigned flags,
    unsigned char ** out, size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_BER_INT_H */
