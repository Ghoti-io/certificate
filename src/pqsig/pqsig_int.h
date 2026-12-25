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
 * The post-quantum signature parameter sets as one table: ML-DSA's three
 * (FIPS 204, RFC 9881) and SLH-DSA's twelve in both of their forms, pure and
 * HashSLH-DSA (FIPS 205, RFC 9909), with their object identifiers, lengths and
 * primitives. Every place that reads a key kind looks it up here, so a
 * parameter set cannot be known to the parser and unknown to the verifier.
 * Not a public header.
 */

#ifndef GHOTI_IO_GCERT_PQSIG_INT_H
#define GHOTI_IO_GCERT_PQSIG_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/der.h>
#include <ghoti.io/security/core.h>
#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/slhdsa.h>

#include <stddef.h>
#include <stdint.h>

/** Length of the DER AlgorithmIdentifier: a SEQUENCE of the OID alone. */
#define GCERT_PQSIG_ALG_LEN 13u
/** Length of the OID's contents. */
#define GCERT_PQSIG_OID_LEN 9u

/* security gives each ML-DSA set its own functions; SLH-DSA takes the set as
 * an argument and needs no such table. */
typedef struct GCERT_MlDsaOps {
  GSEC_Result (*keygen_from_seed)(const void * seed, void * pk, void * sk);
  GSEC_Result (*public_of)(const void * sk, size_t sk_len, void * pk);
  GSEC_Result (*sign)(const void * sk, size_t sk_len, const void * data, size_t n,
      const void * ctx, size_t ctx_len, void * sig);
  GSEC_Result (*verify)(const void * pk, size_t pk_len, const void * data, size_t n,
      const void * sig, size_t sig_len, const void * ctx, size_t ctx_len);
} GCERT_MlDsaOps;

typedef struct GCERT_PqSig {
  uint32_t kind;        /* a GCERT_X509_* constant, key and signature */
  uint32_t pkcs8_kind;  /* the GCERT_PKCS8_* constant */
  size_t pk_len;
  size_t sk_len;        /* ML-DSA's expanded private key, or SLH-DSA's 4n bytes */
  size_t sig_len;
  /* The whole AlgorithmIdentifier; its last 9 bytes are the OID's contents.
   * RFC 9881 section 2 and RFC 9909 section 3: the parameters are absent. */
  unsigned char alg[GCERT_PQSIG_ALG_LEN];
  const GCERT_MlDsaOps * mldsa;  /* NULL for SLH-DSA */
  uint32_t slhdsa;               /* the GSEC_SLHDSA_* set; 0 for ML-DSA */
  uint32_t prehash;              /* the GSEC_SLHDSA_PREHASH_*; 0 for a pure set */
} GCERT_PqSig;

/** The set of key or signature kind @p kind, or NULL when it is none of these. */
const GCERT_PqSig * gcert_pqsig_by_kind(uint32_t kind);

/** The set whose PKCS#8 kind is @p pkcs8_kind, or NULL. */
const GCERT_PqSig * gcert_pqsig_by_pkcs8(uint32_t pkcs8_kind);

/** The set whose object identifier is @p oid, or NULL. */
const GCERT_PqSig * gcert_pqsig_by_oid(const GCERT_Der * oid);

/** Sign with @p s, hedged. @p sk is s->sk_len bytes, @p sig s->sig_len. */
GSEC_Result gcert_pqsig_sign(const GCERT_PqSig * s, const void * sk, const void * msg,
    size_t msg_len, void * sig);

/** Verify with @p s. */
GSEC_Result gcert_pqsig_verify(const GCERT_PqSig * s, const void * pk, size_t pk_len,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len);

/** The OID's contents, ::GCERT_PQSIG_OID_LEN bytes. */
static inline const unsigned char * gcert_pqsig_oid(const GCERT_PqSig * s) {
  return s->alg + (GCERT_PQSIG_ALG_LEN - GCERT_PQSIG_OID_LEN);
}

#endif /* GHOTI_IO_GCERT_PQSIG_INT_H */
