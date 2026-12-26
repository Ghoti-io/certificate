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
 * Path building with its certificate-signature checks asked of the caller,
 * so that the revocation checks can count a CRL issuer's path against their
 * budget of verifications and remember each one. Not a public header;
 * chain.h documents the behavior.
 */

#ifndef GHOTI_IO_GCERT_CHAIN_INT_H
#define GHOTI_IO_GCERT_CHAIN_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/chain.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Did @p signer's key sign @p cert? ::GCERT_OK when it did; ::GCERT_ERR_OOM
 * when there was no memory to find out, which ends the search and is not an
 * answer about the signature; anything else when it did not, the caller's
 * declining to verify (a budget spent) included. A build asks at most once for
 * one certificate and signer key and keeps what it was told.
 */
typedef GCERT_Result (*GCERT_ChainSigFn)(void * ctx, const GCERT_X509 * cert, const GCERT_X509 * signer);

/* gcert_chain_build, with every signature asked of @p sig (NULL: verify
 * directly), which receives @p sig_ctx. */
GCERT_Result gcert_chain_build_sig(const GCERT_TrustStore * store, const void * leaf,
    size_t leaf_len, const void * const * pool, const size_t * pool_lens, size_t pool_count,
    int64_t unix_time, unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, GCERT_ChainSigFn sig, void * sig_ctx, GCERT_Chain * out);

/* gcert_x509_path_policy, with every signature asked of @p sig (NULL: verify
 * directly), which receives @p sig_ctx. */
GCERT_Result gcert_x509_path_sig(const void * leaf, size_t leaf_len, const void * const * mids,
    const size_t * mid_lens, size_t mid_count, const void * anchor, size_t anchor_len,
    int64_t unix_time, unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, const GCERT_Allocator * alloc, GCERT_PolicySet * out,
    GCERT_ChainSigFn sig, void * sig_ctx);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CHAIN_INT_H */
