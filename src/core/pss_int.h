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
 * RSASSA-PSS-params and the id-RSASSA-PSS AlgorithmIdentifier (RFC 4055,
 * RFC 8017 appendix A.2.3). Not a public header.
 */

#ifndef GHOTI_IO_GCERT_PSS_INT_H
#define GHOTI_IO_GCERT_PSS_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** 1 for an RSA key kind, ::GCERT_X509_RSA or ::GCERT_X509_RSA_PSS. */
static inline int gcert_key_is_rsa(uint32_t kind) {
  return kind == GCERT_X509_RSA || kind == GCERT_X509_RSA_PSS;
}

/** The longest salt read, the longest modulus in bytes. */
#define GCERT_PSS_SALT_MAX 512u

/** The most ::gcert_pss_algorithm_write writes. */
#define GCERT_PSS_ALGORITHM_MAX 96u

/** The content octets of id-RSASSA-PSS. */
extern const unsigned char gcert_oid_rsa_pss[9];

/**
 * Read the RSASSA-PSS-params element that is the whole of @p der. Fields may
 * be given at their default values, as RFC 4055 3.1 requires a reader to
 * accept; they must be in order, once each, with nothing else.
 * ::GCERT_ERR_CORRUPT for what is not that structure, and
 * ::GCERT_ERR_UNSUPPORTED for a digest, mask function, trailer field or salt
 * length not done here (MD5 and SHAKE among the digests). @p out is zeroed on
 * failure.
 */
GCERT_Result gcert_pss_params_read(const unsigned char * der, size_t len,
    GCERT_PssParams * out);

/** 1 when @p p names digests and a salt length that are done here. */
int gcert_pss_params_ok(const GCERT_PssParams * p);

/** Write the id-RSASSA-PSS AlgorithmIdentifier, in DER, for @p p: without
 * parameters when @p p->hash is 0. Returns its length, or 0 for parameters
 * ::gcert_pss_params_ok refuses. */
size_t gcert_pss_algorithm_write(const GCERT_PssParams * p,
    unsigned char out[GCERT_PSS_ALGORITHM_MAX]);

/** 1 when a key limited to @p key may have made, or make, a signature with
 * @p signature (RFC 4055 3.3): the same digests, and a salt no shorter. */
int gcert_pss_allows(const GCERT_PssParams * key,
    const GCERT_PssParams * signature);

/**
 * What a key limited to @p key signs a digest under @p hash with: MGF1 over
 * the same digest and a salt of its length, or, for a limited key, its mask
 * digest and no shorter a salt than it asks. 0 when the key does not sign
 * @p hash.
 */
int gcert_pss_choose(const GCERT_PssParams * key, uint32_t hash,
    GCERT_PssParams * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_PSS_INT_H */
