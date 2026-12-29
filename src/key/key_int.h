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
 * Signing over a digest by its hash, for the signatures no TLS scheme names.
 * Not a public header.
 */

#ifndef GHOTI_IO_GCERT_KEY_INT_H
#define GHOTI_IO_GCERT_KEY_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/key.h>

#include <stddef.h>
#include <stdint.h>

/**
 * ::gcert_key_sign_digest with the hash named by its GSEC_RSA_* id, for an RSA
 * or elliptic-curve key: RSASSA-PKCS1-v1_5, or with @p pss RSASSA-PSS with the
 * same hash as its mask function and a salt of the digest's length (a SHAKE
 * only so), or ECDSA as a DER ECDSA-Sig-Value.
 */
GCERT_Result gcert_key_sign_hashed(const GCERT_Key * key, uint32_t hash,
    int pss, const void * digest, size_t digest_len, void * out, size_t cap,
    size_t * out_len);

#endif /* GHOTI_IO_GCERT_KEY_INT_H */
