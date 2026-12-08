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
 * The extensions revocation needs: authorityInfoAccess,
 * cRLDistributionPoints, freshestCRL, the TLS feature extension and
 * id-pkix-ocsp-nocheck. Not a public header; x509.h documents the rules.
 *
 * Each extension has one validator, called by the parser and by the
 * iterator that starts a walk, so the two cannot disagree about what is
 * well formed.
 */

#ifndef GHOTI_IO_GCERT_EXTENSIONS_INT_H
#define GHOTI_IO_GCERT_EXTENSIONS_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One GeneralName, by the rules x509.h gives for these extensions. */
GCERT_Result gcert_ext_general_name_ok(const GCERT_Der * gn);

/** A GeneralNames' contents: at least one GeneralName, each one well formed. */
GCERT_Result gcert_ext_general_names_ok(const unsigned char * p, size_t n);

/* The parser's half: check the extension value (the OCTET STRING's contents)
 * and record it in @p out. GCERT_ERR_CORRUPT when it is malformed. */
GCERT_Result gcert_ext_parse_aia(const unsigned char * p, size_t n, int critical,
    GCERT_X509 * out);
GCERT_Result gcert_ext_parse_crl_dp(const unsigned char * p, size_t n, int critical,
    unsigned which, GCERT_X509 * out);
GCERT_Result gcert_ext_parse_tls_feature(const unsigned char * p, size_t n,
    int critical, GCERT_X509 * out);
GCERT_Result gcert_ext_parse_ocsp_nocheck(const unsigned char * p, size_t n,
    int critical, GCERT_X509 * out);

/**
 * RFC 7633 4.2.2: GCERT_OK when @p issuer has no TLS feature extension, or
 * one that lists nothing, or when @p cert has the extension and lists every
 * feature @p issuer lists; GCERT_ERR_MISMATCH otherwise; GCERT_ERR_CORRUPT
 * for a view whose extension is malformed.
 */
GCERT_Result gcert_ext_tls_feature_covers(const GCERT_X509 * cert,
    const GCERT_X509 * issuer);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_EXTENSIONS_INT_H */
