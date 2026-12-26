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
 * Certificate policies: the four extensions' profile checks, used by the
 * parser, and RFC 5280 section 6.1's valid_policy_tree, used by path
 * validation. Not a public header; gcert_x509_path_policy in x509.h is the
 * public face.
 */

#ifndef GHOTI_IO_GCERT_POLICY_INT_H
#define GHOTI_IO_GCERT_POLICY_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

/* certificatePolicies (RFC 5280 4.2.1.4), the extension's value: shape and
 * qualifiers. GCERT_OK or GCERT_ERR_CORRUPT. */
GCERT_Result gcert_policy_check_policies(const unsigned char * p, size_t n);

/* policyMappings (4.2.1.5): pairs of OIDs, neither anyPolicy. */
GCERT_Result gcert_policy_check_mappings(const unsigned char * p, size_t n);

/* policyConstraints (4.2.1.11) into out's require_explicit_policy and
 * inhibit_policy_mapping fields. */
GCERT_Result gcert_policy_parse_constraints(const unsigned char * p, size_t n,
    GCERT_X509 * out);

/* inhibitAnyPolicy (4.2.1.14) into out's inhibit_any_policy fields. */
GCERT_Result gcert_policy_parse_inhibit_any(const unsigned char * p, size_t n,
    GCERT_X509 * out);

/* 1 when @p ca, standing as an issuer, has a key the caller refuses a CA:
 * ::GCERT_PolicyInputs::refuse_p256_ca_keys and
 * ::GCERT_RevocationPolicy::refuse_p256_ca_keys, handed in as @p refuse_p256.
 * The one place that says which keys those are. */
static inline int gcert_ca_key_refused(const GCERT_X509 * ca, int refuse_p256) {
  return refuse_p256 != 0 && ca->key == GCERT_X509_P256;
}

/* GCERT_OK when @p in is NULL or every initial policy is a well-formed OID;
 * otherwise GCERT_ERR_INVALID. */
GCERT_Result gcert_policy_inputs_ok(const GCERT_PolicyInputs * in);

/* Sections 6.1.2 to 6.1.5 over certs[0..n-1], the certificate the anchor
 * signed first and the leaf last; self_issued[k] says whether certs[k] is
 * self-issued (read for the intermediates only). @p in has passed
 * gcert_policy_inputs_ok. @p out may be NULL. GCERT_OK, GCERT_ERR_MISMATCH
 * (no valid policy where one is required), GCERT_ERR_CORRUPT (a policy
 * named twice in one certificate), GCERT_ERR_LIMIT, GCERT_ERR_OOM or
 * GCERT_ERR_INTERNAL. */
GCERT_Result gcert_policy_process(const GCERT_X509 * const * certs,
    const int * self_issued, size_t n, const GCERT_PolicyInputs * in,
    uint32_t max_nodes, const GCERT_Allocator * alloc, GCERT_PolicySet * out);

#endif /* GHOTI_IO_GCERT_POLICY_INT_H */
