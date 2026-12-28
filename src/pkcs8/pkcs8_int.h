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
 * What PKCS#8 parsing and key loading share.
 */

#ifndef GHOTI_IO_GCERT_PKCS8_INT_H
#define GHOTI_IO_GCERT_PKCS8_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>

/**
 * Read an RSAPrivateKey's prime1 to coefficient from the fields that follow
 * privateExponent, into @p out. All five are set, or none: a key that leaves
 * some off the end, or gives one as zero, is a key without CRT values.
 *
 * @param cursor The bytes after privateExponent.
 * @param left Their length.
 * @param out The view to fill.
 * @return ::GCERT_OK, or ::GCERT_ERR_CORRUPT when a field is not a
 *   non-negative INTEGER or anything follows coefficient.
 */
GCERT_Result gcert_pkcs8_rsa_crt(const unsigned char * cursor, size_t left, GCERT_Pkcs8 * out);

/**
 * Read what follows the privateKey of an ECPrivateKey (RFC 5915 section 3):
 * parameters [0] and publicKey [1], each optional, in that order, and nothing
 * else. Parameters must name the curve of @p kind. The public key is put in
 * @p out as the point's octets (uncompressed or compressed); whether it is the
 * scalar's is for loading the key to decide.
 *
 * @param cursor The bytes after privateKey.
 * @param left Their length.
 * @param kind ::GCERT_PKCS8_P256, ::GCERT_PKCS8_P384 or ::GCERT_PKCS8_P521,
 *   or 0 when nothing has said which curve.
 * @param curve_given Non-zero when something outside this structure named the
 *   curve, so that any other one here is a contradiction
 *   (::GCERT_ERR_CORRUPT) rather than a curve this library does not read
 *   (::GCERT_ERR_UNSUPPORTED).
 * @param out The view to fill.
 */
GCERT_Result gcert_pkcs8_ec_tail(const unsigned char * cursor, size_t left,
    uint32_t kind, int curve_given, GCERT_Pkcs8 * out);

/**
 * Whether the RSAPublicKey in DER (RFC 8017 appendix A.1.1) at @p p is the
 * modulus and public exponent of @p key, both of which are without leading
 * zeros.
 *
 * @return ::GCERT_OK or ::GCERT_ERR_CORRUPT.
 */
GCERT_Result gcert_pkcs8_check_rsa_public(const unsigned char * p, size_t n,
    const GCERT_Pkcs8 * key);

#endif
