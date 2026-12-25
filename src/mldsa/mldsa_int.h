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
 * The three ML-DSA parameter sets of FIPS 204 as one table: their object
 * identifiers (RFC 9881), lengths and primitives. Every place that reads a
 * key kind looks it up here, so a parameter set cannot be known to the parser
 * and unknown to the verifier. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_MLDSA_INT_H
#define GHOTI_IO_GCERT_MLDSA_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>
#include <ghoti.io/security/core.h>
#include <ghoti.io/security/mldsa.h>

#include <stddef.h>
#include <stdint.h>

/** Length of the DER AlgorithmIdentifier: a SEQUENCE of the OID alone. */
#define GCERT_MLDSA_ALG_LEN 13u
/** Length of the OID's contents. */
#define GCERT_MLDSA_OID_LEN 9u

typedef struct GCERT_MlDsa {
  uint32_t kind;        /* a GCERT_X509_MLDSA* constant, key and signature */
  uint32_t pkcs8_kind;  /* the GCERT_PKCS8_MLDSA* constant */
  size_t pk_len;
  size_t sk_len;        /* the expanded private key */
  size_t sig_len;
  /* The whole AlgorithmIdentifier; its last 9 bytes are the OID's contents.
   * RFC 9881 section 2: the parameters are absent. */
  unsigned char alg[GCERT_MLDSA_ALG_LEN];
  GSEC_Result (*keygen_from_seed)(const void * seed, void * pk, void * sk);
  GSEC_Result (*public_of)(const void * sk, size_t sk_len, void * pk);
  GSEC_Result (*sign)(const void * sk, size_t sk_len, const void * data, size_t n,
      const void * ctx, size_t ctx_len, void * sig);
  GSEC_Result (*verify)(const void * pk, size_t pk_len, const void * data, size_t n,
      const void * sig, size_t sig_len, const void * ctx, size_t ctx_len);
} GCERT_MlDsa;

/** The set of key or signature kind @p kind, or NULL when it is not ML-DSA. */
const GCERT_MlDsa * gcert_mldsa_by_kind(uint32_t kind);

/** The set whose PKCS#8 kind is @p pkcs8_kind, or NULL. */
const GCERT_MlDsa * gcert_mldsa_by_pkcs8(uint32_t pkcs8_kind);

/** The set whose object identifier is @p oid, or NULL. */
const GCERT_MlDsa * gcert_mldsa_by_oid(const GCERT_Der * oid);

/** The OID's contents, ::GCERT_MLDSA_OID_LEN bytes. */
static inline const unsigned char * gcert_mldsa_oid(const GCERT_MlDsa * m) {
  return m->alg + (GCERT_MLDSA_ALG_LEN - GCERT_MLDSA_OID_LEN);
}

#endif /* GHOTI_IO_GCERT_MLDSA_INT_H */
