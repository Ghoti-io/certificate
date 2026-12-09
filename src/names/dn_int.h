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
 * Distinguished-name comparison, RFC 5280 section 7.1 over RFC 4518. Not a
 * public header; gcert_x509_name_equal in x509.h is the public face.
 */

#ifndef GHOTI_IO_GCERT_DN_INT_H
#define GHOTI_IO_GCERT_DN_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Check a Name's shape: a SEQUENCE of non-empty SETs of SEQUENCE { OID, any }
 * with nothing after it. @p rdns, when not NULL, receives the RDN count.
 * GCERT_OK or GCERT_ERR_CORRUPT.
 */
GCERT_Result gcert_dn_check(const unsigned char * name, size_t name_len, size_t * rdns);

/**
 * GCERT_OK when the two Names are the same name; GCERT_ERR_MISMATCH when they
 * are certainly not; GCERT_ERR_CORRUPT, GCERT_ERR_UNSUPPORTED or
 * GCERT_ERR_LIMIT when it cannot be decided, which is never equality.
 */
GCERT_Result gcert_dn_equal(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len);

/** gcert_dn_equal() == GCERT_OK. What chaining and lookups ask. */
int gcert_dn_same(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len);

/**
 * GCERT_OK when @p name is within the subtree @p base names (RFC 5280
 * 4.2.1.10: @p base's RDNs match @p name's first ones; a base of no RDNs
 * contains every name). Otherwise as gcert_dn_equal().
 */
GCERT_Result gcert_dn_within(const unsigned char * name, size_t name_len,
    const unsigned char * base, size_t base_len);

/**
 * Compare two attribute values, each a whole TLV. @p force_full sends ASCII
 * values through the Unicode pipeline instead of the streaming comparison,
 * so a test can show the two agree. Results as gcert_dn_equal().
 */
GCERT_Result gcert_dn_values(const GCERT_Der * a, const GCERT_Der * b, int force_full);

/**
 * Prepare one attribute value (a whole TLV) into @p out: transcode, map,
 * NFKC, case fold, NFKC, prohibit, insignificant space. @p tmp is scratch of
 * the same capacity. GCERT_ERR_FORMAT when the value's type is not one this
 * library prepares; GCERT_ERR_UNSUPPORTED, GCERT_ERR_LIMIT otherwise.
 */
GCERT_Result gcert_dn_prepare(const GCERT_Der * value, uint32_t * out, uint32_t * tmp,
    size_t cap, size_t * out_len);

/**
 * SHA-256 of @p name's canonical form into @p out: two names gcert_dn_equal
 * calls equal always give the same digest (names it does not may too, rarely
 * and harmlessly for a caller that only narrows a search by it). GCERT_OK, or
 * GCERT_ERR_CORRUPT for a name gcert_dn_check refuses, which equals nothing.
 */
GCERT_Result gcert_dn_digest(const unsigned char * name, size_t name_len,
    unsigned char out[32]);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_DN_INT_H */
