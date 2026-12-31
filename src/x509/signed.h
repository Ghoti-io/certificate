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
 * Signature algorithm and verification shared by certificates, CRLs, and
 * OCSP. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_X509_SIGNED_H
#define GHOTI_IO_GCERT_X509_SIGNED_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>
#include <ghoti.io/certificate/x509.h>

#include "../pqsig/pqsig_int.h"

/* @p pss receives the parameters of an id-RSASSA-PSS identifier, and zeros for
 * every other; @p key is then ::GCERT_X509_RSA_PSS and @p hash its digest. */
GCERT_Result x509_sig_alg(const GCERT_Der * alg, uint32_t * key, uint32_t * hash,
    GCERT_PssParams * pss);

GCERT_Result x509_sig_bits(uint32_t key, const unsigned char * bits,
    size_t bits_len, const unsigned char ** sig, size_t * sig_len,
    unsigned char raw[132]);

/* Verify @p sig over @p msg under the public key of set @p s, with the empty
 * context. ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_OOM. */
GCERT_Result x509_pqsig_verify(const GCERT_PqSig * s, const unsigned char * pk,
    size_t pk_len, const void * msg, size_t msg_len, const void * sig, size_t sig_len);

/* ::GCERT_ERR_MISMATCH when @p cert has an ML-DSA or SLH-DSA key and a
 * keyUsage that RFC 9881 section 5 or RFC 9909 section 6 forbids for one;
 * ::GCERT_OK otherwise. */
GCERT_Result gcert_x509_usage_fits_key(const GCERT_X509 * cert, int anchor);

/* An ::GCERT_X509_RSA_PSS signature, with @p pss, verifies under an RSA key or
 * an RSASSA-PSS key that allows it; nothing else verifies under the latter. */
GCERT_Result x509_sig_verify(uint32_t key, uint32_t hash,
    const GCERT_PssParams * pss, const unsigned char * sig, size_t sig_len,
    const unsigned char * tbs, size_t tbs_len,
    const GCERT_X509 * issuer);

/** 1 for a key kind that signs with ECDSA: a NIST or Brainpool curve. */
int x509_is_ecdsa_key(uint32_t key);

/** Verify r then s, each at the curve's width, over a digest with the point
 * of an ECDSA key of kind @p key; ::GSEC_ERR_INVALID for any other kind. */
GSEC_Result x509_ecdsa_verify_digest(uint32_t key, const void * point,
    const void * digest, size_t digest_len, const void * sig);

#endif /* GHOTI_IO_GCERT_X509_SIGNED_H */
