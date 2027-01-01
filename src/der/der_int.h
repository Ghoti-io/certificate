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
 * DER helpers shared by PKCS#8 and X.509. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_DER_INT_H
#define GHOTI_IO_GCERT_DER_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>

#include <stddef.h>
#include <stdint.h>

int gcert_der_is(const GCERT_Der * v, unsigned tag_class, unsigned constructed,
    unsigned number);

/**
 * Read the identifier octets at @p p, of @p n bytes: the class, the
 * constructed bit and the tag number, and in @p used how many octets they are.
 * X.690 8.1.2 makes these the same in BER and DER: the short form for numbers
 * to 30, and no more octets than the number needs.
 */
GCERT_Result gcert_der_read_tag(const unsigned char * p, size_t n, unsigned * used,
    unsigned * tag_class, unsigned * constructed, unsigned * number);

/**
 * Put a DER identifier and length in front of the @p n content bytes at
 * @p buf, moving them up. The buffer must hold @p n plus
 * ::GCERT_DER_HEAD_MAX bytes. Returns the length of the whole value.
 */
size_t gcert_der_wrap(unsigned char * buf, size_t n, unsigned char tag);

/** The most ::gcert_der_wrap adds: a tag and a length of up to four bytes. */
#define GCERT_DER_HEAD_MAX 6u

int gcert_der_eq(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len);

GCERT_Result gcert_der_next(const unsigned char ** p, size_t * left, GCERT_Der * out);

GCERT_Result gcert_der_unsigned(const GCERT_Der * v, const unsigned char ** be,
    size_t * be_len);

GCERT_Result gcert_der_bit_payload(const GCERT_Der * v, const unsigned char ** bits,
    size_t * bits_len);

/**
 * The octets of a BIT STRING that carries a signature or a public key: every
 * algorithm read here defines both as whole octets, so one that declares unused
 * bits is ::GCERT_ERR_CORRUPT, even when those bits are zero and the BIT STRING
 * is well-formed DER.
 */
GCERT_Result gcert_der_octet_payload(const GCERT_Der * v,
    const unsigned char ** sig, size_t * sig_len);

GCERT_Result gcert_der_oid_ok(const GCERT_Der * v);

int gcert_der_oid_is(const GCERT_Der * v, const unsigned char * oid, size_t oid_len);

GCERT_Result gcert_der_set_sorted(const GCERT_Der * v);

GCERT_Result gcert_der_time(const GCERT_Der * v, int64_t * unix_time);

/** The most ::gcert_der_time_write writes. */
#define GCERT_DER_TIME_MAX 17u

/**
 * Write @p unix_time as the Time of RFC 5280 4.1.2.5: a UTCTime from 1950
 * through 2049 and a GeneralizedTime from 2050 through 9999, tag and length
 * included. The number of octets written, or 0 for a time outside 1950 to
 * 9999.
 */
size_t gcert_der_time_write(int64_t unix_time,
    unsigned char out[GCERT_DER_TIME_MAX]);

#endif /* GHOTI_IO_GCERT_DER_INT_H */
