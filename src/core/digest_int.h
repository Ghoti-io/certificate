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
 * The one-way hashes certificates, CRLs, OCSP responses and CMS signatures
 * name, by their GSEC_RSA_* ids. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_DIGEST_INT_H
#define GHOTI_IO_GCERT_DIGEST_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/security/rsa.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest digest. */
#define GCERT_DIGEST_MAX 64u

/** The length of a digest; 0 for an id this does not compute. SHAKE128 is 32
 * octets and SHAKE256 64 (RFC 8692, RFC 8702). */
size_t gcert_digest_len(uint32_t hash);

/** Digest @p len octets into gcert_digest_len() octets of @p out.
 * ::GCERT_ERR_UNSUPPORTED for an id this does not compute. */
GCERT_Result gcert_digest(uint32_t hash, const void * data, size_t len,
    unsigned char out[GCERT_DIGEST_MAX]);

/** 1 for SHAKE128 and SHAKE256, which are signed with only in RSASSA-PSS, as
 * their own mask function, and in ECDSA. */
int gcert_digest_is_shake(uint32_t hash);

/** The GSEC_HMAC_* id that derives an ECDSA nonce for a digest of this kind:
 * the hash itself, and for a SHAKE, over which none is specified, the SHA-2 of
 * the same length. 0 for an unknown id. */
uint32_t gcert_digest_nonce_hmac(uint32_t hash);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_DIGEST_INT_H */
