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
 * The post-quantum signature parameter table, and the three operations that
 * differ between its two families.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>

#include "../der/der_int.h"
#include "pqsig_int.h"

/* 2.16.840.1.101.3.4.3.last: every identifier here is one of NIST's sigAlgs. */
#define ALG(last) {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last}

static const GCERT_MlDsaOps MLDSA44 = {gsec_mldsa44_keygen_from_seed, gsec_mldsa44_public,
    gsec_mldsa44_sign, gsec_mldsa44_verify};
static const GCERT_MlDsaOps MLDSA65 = {gsec_mldsa65_keygen_from_seed, gsec_mldsa65_public,
    gsec_mldsa65_sign, gsec_mldsa65_verify};
static const GCERT_MlDsaOps MLDSA87 = {gsec_mldsa87_keygen_from_seed, gsec_mldsa87_public,
    gsec_mldsa87_sign, gsec_mldsa87_verify};

#define ML(set, oid) \
  {GCERT_X509_MLDSA##set, GCERT_PKCS8_MLDSA##set, GSEC_MLDSA##set##_PK_LEN, \
      GSEC_MLDSA##set##_SK_LEN, GSEC_MLDSA##set##_SIG_LEN, ALG(oid), &MLDSA##set, 0, 0}

/* The lengths of FIPS 205 table 2: the public key is 2n bytes, the private key
 * 4n. PURE takes its identifier from RFC 9909's sigAlgs 20 to 31 and HASHED
 * from 35 to 46, each with the pre-hash its name carries. */
#define PURE(name, n, sig, oid) \
  {GCERT_X509_SLHDSA_##name, GCERT_PKCS8_SLHDSA_##name, 2u * (n), 4u * (n), sig, ALG(oid), \
      NULL, GSEC_SLHDSA_##name, 0}
#define HASHED(name, n, sig, oid, hash) \
  {GCERT_X509_HASH_SLHDSA_##name, GCERT_PKCS8_HASH_SLHDSA_##name, 2u * (n), 4u * (n), sig, \
      ALG(oid), NULL, GSEC_SLHDSA_##name, GSEC_SLHDSA_PREHASH_##hash}

static const GCERT_PqSig SETS[] = {
  ML(44, 0x11),
  ML(65, 0x12),
  ML(87, 0x13),
  PURE(SHA2_128S, 16u, 7856u, 20),
  PURE(SHA2_128F, 16u, 17088u, 21),
  PURE(SHA2_192S, 24u, 16224u, 22),
  PURE(SHA2_192F, 24u, 35664u, 23),
  PURE(SHA2_256S, 32u, 29792u, 24),
  PURE(SHA2_256F, 32u, 49856u, 25),
  PURE(SHAKE_128S, 16u, 7856u, 26),
  PURE(SHAKE_128F, 16u, 17088u, 27),
  PURE(SHAKE_192S, 24u, 16224u, 28),
  PURE(SHAKE_192F, 24u, 35664u, 29),
  PURE(SHAKE_256S, 32u, 29792u, 30),
  PURE(SHAKE_256F, 32u, 49856u, 31),
  HASHED(SHA2_128S, 16u, 7856u, 35, SHA256),
  HASHED(SHA2_128F, 16u, 17088u, 36, SHA256),
  HASHED(SHA2_192S, 24u, 16224u, 37, SHA512),
  HASHED(SHA2_192F, 24u, 35664u, 38, SHA512),
  HASHED(SHA2_256S, 32u, 29792u, 39, SHA512),
  HASHED(SHA2_256F, 32u, 49856u, 40, SHA512),
  HASHED(SHAKE_128S, 16u, 7856u, 41, SHAKE128),
  HASHED(SHAKE_128F, 16u, 17088u, 42, SHAKE128),
  HASHED(SHAKE_192S, 24u, 16224u, 43, SHAKE256),
  HASHED(SHAKE_192F, 24u, 35664u, 44, SHAKE256),
  HASHED(SHAKE_256S, 32u, 29792u, 45, SHAKE256),
  HASHED(SHAKE_256F, 32u, 49856u, 46, SHAKE256),
};

#define SET_COUNT (sizeof SETS / sizeof SETS[0])

const GCERT_PqSig * gcert_pqsig_by_kind(uint32_t kind) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (SETS[i].kind == kind) {
      return &SETS[i];
    }
  }
  return NULL;
}

const GCERT_PqSig * gcert_pqsig_by_pkcs8(uint32_t pkcs8_kind) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (SETS[i].pkcs8_kind == pkcs8_kind) {
      return &SETS[i];
    }
  }
  return NULL;
}

const GCERT_PqSig * gcert_pqsig_by_oid(const GCERT_Der * oid) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (gcert_der_oid_is(oid, gcert_pqsig_oid(&SETS[i]), GCERT_PQSIG_OID_LEN)) {
      return &SETS[i];
    }
  }
  return NULL;
}

/* Both families sign and verify here with the empty context, which is the only
 * one RFC 9881, RFC 9909 and TLS 1.3 use. */

GSEC_Result gcert_pqsig_sign(const GCERT_PqSig * s, const void * sk, const void * msg,
    size_t msg_len, void * sig) {
  if (s->mldsa != NULL) {
    return s->mldsa->sign(sk, s->sk_len, msg, msg_len, NULL, 0, sig);
  }
  if (s->prehash != 0) {
    return gsec_slhdsa_sign_prehash(s->slhdsa, s->prehash, sk, s->sk_len, msg, msg_len, NULL, 0,
        sig, s->sig_len);
  }
  return gsec_slhdsa_sign(s->slhdsa, sk, s->sk_len, msg, msg_len, NULL, 0, sig, s->sig_len);
}

GSEC_Result gcert_pqsig_verify(const GCERT_PqSig * s, const void * pk, size_t pk_len,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len) {
  if (s->mldsa != NULL) {
    return s->mldsa->verify(pk, pk_len, msg, msg_len, sig, sig_len, NULL, 0);
  }
  if (s->prehash != 0) {
    return gsec_slhdsa_verify_prehash(s->slhdsa, s->prehash, pk, pk_len, msg, msg_len, sig,
        sig_len, NULL, 0);
  }
  return gsec_slhdsa_verify(s->slhdsa, pk, pk_len, msg, msg_len, sig, sig_len, NULL, 0);
}
