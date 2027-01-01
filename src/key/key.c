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
 * Private keys, and signing and verifying by scheme. See key.h.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/ecdh_p256.h>
#include <ghoti.io/security/ecdh_p384.h>
#include <ghoti.io/security/ecdh_p521.h>
#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include "../core/out_of_line.h"
#include "../core/sec_result.h"
#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "../pkcs8/pkcs8_int.h"
#include "../core/digest_int.h"
#include "../core/pss_int.h"
#include "../x509/signed.h"
#include "key_int.h"

#include <string.h>

#define RSA_MAX 512u
#define RSA_E_MAX 8u

/* The public bounds hold the longest signature of each family. */
typedef char gcert_sig_max_holds_mldsa87[GCERT_SIG_MAX >= GSEC_MLDSA87_SIG_LEN ? 1 : -1];
typedef char gcert_sig_slhdsa_max_is_security_max[
    GCERT_SIG_SLHDSA_MAX == GSEC_SLHDSA_SIGNATURE_MAX ? 1 : -1];
typedef char gcert_pq_sk_holds_slhdsa[
    GSEC_MLDSA87_SK_LEN >= GSEC_SLHDSA_PRIVATE_KEY_MAX ? 1 : -1];

struct GCERT_Key {
  const GCERT_Allocator * alloc;
  uint32_t kind;
  unsigned char n[RSA_MAX];
  size_t n_len;
  unsigned char e[RSA_E_MAX];
  size_t e_len;
  unsigned char d[RSA_MAX];   /* kept only for an RSA key without CRT values */
  size_t d_len;
  GSEC_RsaPrivateKey * rsa;   /* the CRT key object, or NULL; never changed */
  unsigned char scalar[66];   /* EC scalar, or the Ed25519 or ML-DSA seed */
  size_t scalar_len;
  unsigned char pub[GSEC_MLDSA87_PK_LEN];  /* x then y, or the Ed25519, ML-DSA or SLH-DSA public key */
  size_t pub_len;
  unsigned char pq_sk[GSEC_MLDSA87_SK_LEN];  /* the expanded ML-DSA private key, or SLH-DSA's 4n bytes */
  GCERT_PssParams pss;  /* what an id-RSASSA-PSS key is limited to */
  unsigned char pss_alg[GCERT_PSS_ALGORITHM_MAX];  /* and its AlgorithmIdentifier */
  size_t pss_alg_len;
};

static const unsigned char * strip(const unsigned char * p, size_t * n) {
  while (*n > 1u && p[0] == 0) {
    p++;
    (*n)--;
  }
  return p;
}

/* ---- schemes ---------------------------------------------------------- */

/* One table for both readings of a code point. They differ only for ECDSA:
 * TLS 1.3 ties the code point to the curve in `kind`, and TLS 1.2 reads only
 * the hash in `ec_hash` and takes either curve. A row whose `kind` is 0 has
 * no TLS 1.3 meaning here. A code point that is not in the table is refused
 * by both readings, which is how MD5, SHA-1 and Ed448 are refused. An
 * rsa_pss_rsae row is for an rsaEncryption key and an rsa_pss_pss one for an
 * id-RSASSA-PSS key (RFC 8446 section 4.2.3), which has no PKCS#1 row. */
typedef struct SchemeInfo {
  GCERT_SigScheme scheme;
  uint32_t kind;      /* the key kind under TLS 1.3; 0 for none */
  uint32_t hash;      /* a GSEC_RSA_* id, for RSA */
  uint32_t ec_hash;   /* a GSEC_HMAC_* id, for ECDSA; 0 for every other row */
  int pss;
  size_t digest;      /* digest length: the PSS salt, or the ECDSA digest */
} SchemeInfo;

static const SchemeInfo SCHEMES[] = {
  {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_X509_RSA, GSEC_RSA_SHA256, 0, 0, 32},
  {GCERT_SIG_RSA_PKCS1_SHA384, GCERT_X509_RSA, GSEC_RSA_SHA384, 0, 0, 48},
  {GCERT_SIG_RSA_PKCS1_SHA512, GCERT_X509_RSA, GSEC_RSA_SHA512, 0, 0, 64},
  {GCERT_SIG_RSA_PSS_SHA256, GCERT_X509_RSA, GSEC_RSA_SHA256, 0, 1, 32},
  {GCERT_SIG_RSA_PSS_SHA384, GCERT_X509_RSA, GSEC_RSA_SHA384, 0, 1, 48},
  {GCERT_SIG_RSA_PSS_SHA512, GCERT_X509_RSA, GSEC_RSA_SHA512, 0, 1, 64},
  {GCERT_SIG_RSA_PSS_PSS_SHA256, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, 0, 1, 32},
  {GCERT_SIG_RSA_PSS_PSS_SHA384, GCERT_X509_RSA_PSS, GSEC_RSA_SHA384, 0, 1, 48},
  {GCERT_SIG_RSA_PSS_PSS_SHA512, GCERT_X509_RSA_PSS, GSEC_RSA_SHA512, 0, 1, 64},
  {GCERT_SIG_ECDSA_P256_SHA256, GCERT_X509_P256, 0, GSEC_HMAC_SHA256, 0, 32},
  {GCERT_SIG_ECDSA_P384_SHA384, GCERT_X509_P384, 0, GSEC_HMAC_SHA384, 0, 48},
  {GCERT_SIG_ECDSA_P521_SHA512, GCERT_X509_P521, 0, GSEC_HMAC_SHA512, 0, 64},
  {GCERT_SIG_ED25519, GCERT_X509_ED25519, 0, 0, 0, 0},
  {GCERT_SIG_MLDSA44, GCERT_X509_MLDSA44, 0, 0, 0, 0},
  {GCERT_SIG_MLDSA65, GCERT_X509_MLDSA65, 0, 0, 0, 0},
  {GCERT_SIG_MLDSA87, GCERT_X509_MLDSA87, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_128S, GCERT_X509_SLHDSA_SHA2_128S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_128F, GCERT_X509_SLHDSA_SHA2_128F, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_192S, GCERT_X509_SLHDSA_SHA2_192S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_192F, GCERT_X509_SLHDSA_SHA2_192F, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_256S, GCERT_X509_SLHDSA_SHA2_256S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHA2_256F, GCERT_X509_SLHDSA_SHA2_256F, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_128S, GCERT_X509_SLHDSA_SHAKE_128S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_128F, GCERT_X509_SLHDSA_SHAKE_128F, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_192S, GCERT_X509_SLHDSA_SHAKE_192S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_192F, GCERT_X509_SLHDSA_SHAKE_192F, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_256S, GCERT_X509_SLHDSA_SHAKE_256S, 0, 0, 0, 0},
  {GCERT_SIG_SLHDSA_SHAKE_256F, GCERT_X509_SLHDSA_SHAKE_256F, 0, 0, 0, 0},
};

static const SchemeInfo * scheme_info(GCERT_SigScheme scheme) {
  size_t i;
  for (i = 0; i < sizeof SCHEMES / sizeof SCHEMES[0]; i++) {
    if (SCHEMES[i].scheme == scheme) {
      return &SCHEMES[i];
    }
  }
  return NULL;
}

/* The elliptic curves. The primitives for each have their own names, so one
 * table says which to call and how wide a half of a signature is. */
typedef struct Curve {
  uint32_t kind;
  size_t width;
  GSEC_Result (*public_key)(const void *, void *);
  GSEC_Result (*sign)(const void *, const void *, size_t, void *);
  GSEC_Result (*sign_digest)(const void *, uint32_t, const void *, size_t, void *);
  GSEC_Result (*verify)(const void *, const void *, size_t, const void *);
  GSEC_Result (*verify_digest)(const void *, const void *, size_t, const void *);
} Curve;

static const Curve CURVES[] = {
  {GCERT_X509_P256, 32, gsec_ecdsa_p256_public, gsec_ecdsa_p256_sign,
      gsec_ecdsa_p256_sign_digest, gsec_ecdsa_p256_verify, gsec_ecdsa_p256_verify_digest},
  {GCERT_X509_P384, 48, gsec_ecdsa_p384_public, gsec_ecdsa_p384_sign,
      gsec_ecdsa_p384_sign_digest, gsec_ecdsa_p384_verify, gsec_ecdsa_p384_verify_digest},
  {GCERT_X509_P521, 66, gsec_ecdsa_p521_public, gsec_ecdsa_p521_sign,
      gsec_ecdsa_p521_sign_digest, gsec_ecdsa_p521_verify, gsec_ecdsa_p521_verify_digest},
  {GCERT_X509_BRAINPOOLP256R1, 32, gsec_ecdsa_brainpoolp256r1_public,
      gsec_ecdsa_brainpoolp256r1_sign, gsec_ecdsa_brainpoolp256r1_sign_digest,
      gsec_ecdsa_brainpoolp256r1_verify,
      gsec_ecdsa_brainpoolp256r1_verify_digest},
  {GCERT_X509_BRAINPOOLP384R1, 48, gsec_ecdsa_brainpoolp384r1_public,
      gsec_ecdsa_brainpoolp384r1_sign, gsec_ecdsa_brainpoolp384r1_sign_digest,
      gsec_ecdsa_brainpoolp384r1_verify,
      gsec_ecdsa_brainpoolp384r1_verify_digest},
  {GCERT_X509_BRAINPOOLP512R1, 64, gsec_ecdsa_brainpoolp512r1_public,
      gsec_ecdsa_brainpoolp512r1_sign, gsec_ecdsa_brainpoolp512r1_sign_digest,
      gsec_ecdsa_brainpoolp512r1_verify,
      gsec_ecdsa_brainpoolp512r1_verify_digest},
};

static const Curve * curve_of(uint32_t kind) {
  size_t i;
  for (i = 0; i < sizeof CURVES / sizeof CURVES[0]; i++) {
    if (CURVES[i].kind == kind) {
      return &CURVES[i];
    }
  }
  return NULL;
}

static int is_ec(uint32_t kind) {
  return curve_of(kind) != NULL;
}

/* The curves a TLS scheme of this table, and ECDH here, are for. A Brainpool
 * key has its own TLS code points (RFC 8734), which are not in the table. */
static int is_nist(uint32_t kind) {
  return kind == GCERT_X509_P256 || kind == GCERT_X509_P384 ||
      kind == GCERT_X509_P521;
}

/* Does row @p s sign with a key of @p kind, under TLS 1.2 when @p tls12. */
static int fits(const SchemeInfo * s, uint32_t kind, int tls12) {
  if (s == NULL || kind == 0) {
    return 0;
  }
  /* ML-DSA and SLH-DSA are TLS 1.3 algorithms only (draft-ietf-tls-mldsa,
   * draft-reddy-tls-slhdsa): TLS 1.2 has no code point for them. */
  if (tls12 && gcert_pqsig_by_kind(s->kind) != NULL) {
    return 0;
  }
  if (tls12 && s->ec_hash != 0) {
    return is_nist(kind);
  }
  return s->kind == kind;
}

int gcert_key_scheme_fits(GCERT_SigScheme scheme, uint32_t kind) {
  return fits(scheme_info(scheme), kind, 0);
}

int gcert_key_scheme_fits_tls12(GCERT_SigScheme scheme, uint32_t kind) {
  return fits(scheme_info(scheme), kind, 1);
}

/* Whether row @p s signs a digest the caller made with a key of @p kind. RSA
 * and ECDSA sign a digest; Ed25519, ML-DSA and pure SLH-DSA sign the message
 * itself. An ECDSA row names its hash and takes any of the curves, as TLS 1.2
 * reads it: a digest carries no curve. */
static int fits_digest(const SchemeInfo * s, uint32_t kind) {
  if (s == NULL || (s->hash == 0 && s->ec_hash == 0)) {
    return 0;
  }
  /* The row ::gcert_key_sign_hashed makes, for this key and any curve. */
  if (s->scheme == 0 && s->ec_hash != 0) {
    return is_ec(kind) && s->kind == kind;
  }
  return fits(s, kind, 1);
}

int gcert_key_scheme_fits_digest(GCERT_SigScheme scheme, uint32_t kind) {
  return fits_digest(scheme_info(scheme), kind);
}

/* The digest of @p msg under @p ec_hash, a GSEC_HMAC_* id. */
static GCERT_Result digest_of(uint32_t ec_hash, const void * msg, size_t msg_len,
    unsigned char out[64]) {
  switch (ec_hash) {
    case GSEC_HMAC_SHA256:
      return gcert_from_gsec(gsec_sha256(msg, msg_len, out));
    case GSEC_HMAC_SHA384:
      return gcert_from_gsec(gsec_sha384(msg, msg_len, out));
    case GSEC_HMAC_SHA512:
      return gcert_from_gsec(gsec_sha512(msg, msg_len, out));
    default:
      return GCERT_ERR_INTERNAL;
  }
}

/* ---- loading ---------------------------------------------------------- */

/* RFC 9881 section 6 and appendix C: a seed is expanded; an expanded key that
 * came with it must be the same key, and one that came alone is checked as far
 * as the standard can check it; and a public key carried beside either must be
 * its own. Any disagreement is a malformed key, ::GCERT_ERR_CORRUPT. */
static GCERT_Result load_mldsa(GCERT_Key * k, const GCERT_PqSig * m, const GCERT_Pkcs8 * v) {
  GSEC_Result made;

  if (v->scalar != NULL) {
    if (v->scalar_len != GSEC_MLDSA_SEED_LEN) {
      return GCERT_ERR_CORRUPT;
    }
    made = m->mldsa->keygen_from_seed(v->scalar, k->pub, k->pq_sk);
    if (made != GSEC_OK) {
      return gcert_from_gsec(made);
    }
    if (v->expanded != NULL && (v->expanded_len != m->sk_len ||
        gsec_equal(v->expanded, k->pq_sk, m->sk_len) != GSEC_OK)) {
      return GCERT_ERR_CORRUPT;
    }
    /* Kept, so that the key can be written again as it came. */
    memcpy(k->scalar, v->scalar, GSEC_MLDSA_SEED_LEN);
    k->scalar_len = GSEC_MLDSA_SEED_LEN;
  } else {
    if (v->expanded == NULL || v->expanded_len != m->sk_len) {
      return GCERT_ERR_CORRUPT;
    }
    memcpy(k->pq_sk, v->expanded, m->sk_len);
    made = m->mldsa->public_of(k->pq_sk, m->sk_len, k->pub);
    if (made != GSEC_OK) {
      return gcert_from_gsec(made);
    }
  }
  if (v->pub != NULL && (v->pub_len != m->pk_len ||
      gsec_equal(v->pub, k->pub, m->pk_len) != GSEC_OK)) {
    return GCERT_ERR_CORRUPT;
  }
  k->kind = m->kind;
  k->pub_len = m->pk_len;
  return GCERT_OK;
}

/* An SLH-DSA key is checked as FIPS 205 section 3.1 proves possession:
 * PK.root is made again from the seeds, so a damaged key does not load. A pure
 * key signs with these bytes; a HashSLH-DSA key has no scheme to sign under
 * and keeps them to be written again. */
static GCERT_Result load_slhdsa(GCERT_Key * k, const GCERT_PqSig * s, const GCERT_Pkcs8 * v) {
  GSEC_Result made;

  if (v->scalar == NULL || v->scalar_len != s->sk_len) {
    return GCERT_ERR_CORRUPT;
  }
  made = gsec_slhdsa_public(s->slhdsa, v->scalar, v->scalar_len, k->pub, s->pk_len);
  if (made != GSEC_OK) {
    return gcert_from_gsec(made);
  }
  if (v->pub != NULL && (v->pub_len != s->pk_len ||
      gsec_equal(v->pub, k->pub, s->pk_len) != GSEC_OK)) {
    return GCERT_ERR_CORRUPT;
  }
  memcpy(k->pq_sk, v->scalar, s->sk_len);
  k->kind = s->kind;
  k->pub_len = s->pk_len;
  return GCERT_OK;
}

static void wipe_key(GCERT_Key * k) {
  gsec_rsa_private_key_free(k->rsa);
  (void)gsec_wipe(k, sizeof *k);
}

/* Whether the SEC1 point octets are the point x then y at @p pub. */
static int ec_point_is(const unsigned char * point, size_t len, const unsigned char * pub,
    size_t width) {
  if (len == 2u * width + 1u && point[0] == 4) {
    return gsec_equal(point + 1, pub, 2u * width) == GSEC_OK;
  }
  return len == width + 1u && point[0] == (2u | (pub[2u * width - 1u] & 1u)) &&
      gsec_equal(point + 1, pub, width) == GSEC_OK;
}

GCERT_Result gcert_key_from_pkcs8_view(const GCERT_Allocator * allocator,
    const GCERT_Pkcs8 * view, GCERT_Key ** out);

/* A key without CRT values signs with d alone, and nothing else at load tries
 * it, so sign and verify once. */
static GCERT_Result rsa_roundtrip(const GCERT_Key * k) {
  static const unsigned char msg[] = "gcert key check";
  unsigned char sig[RSA_MAX];
  size_t n_len = k->n_len;
  size_t n_off = 0;
  GCERT_Result result;

  while (n_len > 1u && k->n[n_off] == 0) {
    n_off++;
    n_len--;
  }
  result = gcert_from_gsec(gsec_rsa_private_pkcs1_v15_sign(GSEC_RSA_SHA256, k->n, k->n_len,
      k->e, k->e_len, k->d, k->d_len, msg, sizeof msg - 1u, sig, n_len));
  if (result != GCERT_OK) {
    /* A private exponent that does not invert the public one makes the blinding
     * self-check fail, which the primitive reports as an internal error; here
     * that is the key being wrong, not the library. */
    return result == GCERT_ERR_INVALID || result == GCERT_ERR_INTERNAL
        ? GCERT_ERR_MISMATCH : result;
  }
  result = gcert_from_gsec(gsec_rsa_pkcs1_v15_verify(GSEC_RSA_SHA256, k->n, k->n_len, k->e,
      k->e_len, msg, sizeof msg - 1u, sig, n_len));
  (void)gsec_wipe(sig, sizeof sig);
  return result;
}

/* The key object for a key with CRT values, which signs several times faster
 * than d alone. Making it checks that the values, d among them, are one key
 * with n and e: e undoes dP and dQ, and d is dP modulo p-1 and dQ modulo
 * q-1. */
static GCERT_Result load_rsa_crt(GCERT_Key * k, const GCERT_Pkcs8 * v) {
  GSEC_RsaPrivateParts parts;
  GSEC_Result made;

  parts.n = k->n;
  parts.n_len = k->n_len;
  parts.e = k->e;
  parts.e_len = k->e_len;
  /* Leading zeros are not part of a number's size. */
  parts.d_len = v->d_len;
  parts.d = strip(v->d, &parts.d_len);
  parts.p_len = v->p_len;
  parts.p = strip(v->p, &parts.p_len);
  parts.q_len = v->q_len;
  parts.q = strip(v->q, &parts.q_len);
  parts.dp_len = v->dp_len;
  parts.dp = strip(v->dp, &parts.dp_len);
  parts.dq_len = v->dq_len;
  parts.dq = strip(v->dq, &parts.dq_len);
  parts.qinv_len = v->qinv_len;
  parts.qinv = strip(v->qinv, &parts.qinv_len);
  /* As for n and d: no number of a key taken here is longer than this. */
  if (parts.d_len > RSA_MAX || parts.p_len > RSA_MAX || parts.q_len > RSA_MAX ||
      parts.dp_len > RSA_MAX || parts.dq_len > RSA_MAX ||
      parts.qinv_len > RSA_MAX) {
    return GCERT_ERR_UNSUPPORTED;
  }
  made = gsec_rsa_private_key_new(&parts, &k->rsa);
  return made == GSEC_ERR_INVALID ? GCERT_ERR_MISMATCH : gcert_from_gsec(made);
}

GCERT_Result gcert_key_from_pkcs8_view(const GCERT_Allocator * allocator,
    const GCERT_Pkcs8 * v, GCERT_Key ** out) {
  const GCERT_Allocator * a = allocator != NULL ? allocator : gcert_allocator_default();
  GCERT_Key * k;
  GCERT_Result result = GCERT_OK;

  *out = NULL;
  k = a->calloc_fn(a->ctx, 1, sizeof *k);
  if (k == NULL) {
    return GCERT_ERR_OOM;
  }
  k->alloc = a;
  switch (v->kind) {
    case GCERT_PKCS8_RSA:
    case GCERT_PKCS8_RSA_PSS: {
      size_t nl = v->n_len;
      size_t el = v->e_len;
      size_t dl = v->d_len;
      const unsigned char * n = strip(v->n, &nl);
      const unsigned char * e = strip(v->e, &el);
      const unsigned char * d = strip(v->d, &dl);
      if (nl > RSA_MAX || dl > RSA_MAX || el > RSA_E_MAX || nl == 0 || el == 0 || dl == 0) {
        result = GCERT_ERR_UNSUPPORTED;
        break;
      }
      /* An RSAPublicKey carried beside the numbers must be theirs. The parser
       * has checked one; a caller's view has not been. */
      if (v->pub != NULL) {
        GCERT_Pkcs8 numbers = *v;
        numbers.n = n;
        numbers.n_len = nl;
        numbers.e = e;
        numbers.e_len = el;
        result = gcert_pkcs8_check_rsa_public(v->pub, v->pub_len, &numbers);
        if (result != GCERT_OK) {
          break;
        }
      }
      k->kind = GCERT_X509_RSA;
      if (v->kind == GCERT_PKCS8_RSA_PSS) {
        k->kind = GCERT_X509_RSA_PSS;
        k->pss = v->pss;
        k->pss_alg_len = gcert_pss_algorithm_write(&k->pss, k->pss_alg);
        if (k->pss_alg_len == 0) {
          result = GCERT_ERR_INVALID;
          break;
        }
      }
      memcpy(k->n, n, nl);
      k->n_len = nl;
      memcpy(k->e, e, el);
      k->e_len = el;
      memcpy(k->d, d, dl);
      k->d_len = dl;
      /* d is checked whether or not it will sign: a file damaged in it is
       * damaged. */
      if (v->p == NULL) {
        result = rsa_roundtrip(k);
        break;
      }
      result = load_rsa_crt(k, v);
      if (result == GCERT_OK) {
        (void)gsec_wipe(k->d, sizeof k->d);
        k->d_len = 0;
      }
      break;
    }
    case GCERT_PKCS8_P256:
    case GCERT_PKCS8_P384:
    case GCERT_PKCS8_P521:
    case GCERT_PKCS8_BRAINPOOLP256R1:
    case GCERT_PKCS8_BRAINPOOLP384R1:
    case GCERT_PKCS8_BRAINPOOLP512R1: {
      const Curve * c = curve_of(v->kind == GCERT_PKCS8_P256 ? GCERT_X509_P256
          : v->kind == GCERT_PKCS8_P384 ? GCERT_X509_P384
          : v->kind == GCERT_PKCS8_P521 ? GCERT_X509_P521
          : v->kind == GCERT_PKCS8_BRAINPOOLP256R1 ? GCERT_X509_BRAINPOOLP256R1
          : v->kind == GCERT_PKCS8_BRAINPOOLP384R1 ? GCERT_X509_BRAINPOOLP384R1
          : GCERT_X509_BRAINPOOLP512R1);
      /* Each kind above has a row, which -fanalyzer cannot see. */
      if (c == NULL || v->scalar_len != c->width) {
        result = GCERT_ERR_CORRUPT;
        break;
      }
      k->kind = c->kind;
      memcpy(k->scalar, v->scalar, c->width);
      k->scalar_len = c->width;
      k->pub_len = 2u * c->width;
      result = gcert_from_gsec(c->public_key(k->scalar, k->pub));
      /* A file that carries a public key must carry this scalar's. */
      if (result == GCERT_OK && v->pub != NULL &&
          !ec_point_is(v->pub, v->pub_len, k->pub, c->width)) {
        result = GCERT_ERR_CORRUPT;
      }
      break;
    }
    case GCERT_PKCS8_ED25519:
      if (v->scalar_len != 32) {
        result = GCERT_ERR_CORRUPT;
        break;
      }
      k->kind = GCERT_X509_ED25519;
      memcpy(k->scalar, v->scalar, 32);
      k->scalar_len = 32;
      k->pub_len = 32;
      result = gcert_from_gsec(gsec_ed25519_public(k->scalar, k->pub));
      if (result == GCERT_OK && v->pub != NULL &&
          (v->pub_len != 32 || gsec_equal(v->pub, k->pub, 32) != GSEC_OK)) {
        result = GCERT_ERR_CORRUPT;
      }
      break;
    case GCERT_PKCS8_ED448:
      if (v->scalar_len != 57) {
        result = GCERT_ERR_CORRUPT;
        break;
      }
      k->kind = GCERT_X509_ED448;
      memcpy(k->scalar, v->scalar, 57);
      k->scalar_len = 57;
      k->pub_len = 57;
      result = gcert_from_gsec(gsec_ed448_public(k->scalar, k->pub));
      if (result == GCERT_OK && v->pub != NULL &&
          (v->pub_len != 57 || gsec_equal(v->pub, k->pub, 57) != GSEC_OK)) {
        result = GCERT_ERR_CORRUPT;
      }
      break;
    default: {
      const GCERT_PqSig * m = gcert_pqsig_by_pkcs8(v->kind);
      if (m == NULL) {
        result = GCERT_ERR_UNSUPPORTED;
      } else {
        result = m->mldsa != NULL ? load_mldsa(k, m, v) : load_slhdsa(k, m, v);
      }
      break;
    }
  }
  if (result == GCERT_ERR_INVALID) {
    result = GCERT_ERR_CORRUPT;  /* a scalar out of range is a bad file, not a bad call */
  }
  if (result != GCERT_OK) {
    wipe_key(k);
    a->free_fn(a->ctx, k);
    return result;
  }
  *out = k;
  return GCERT_OK;
}

GCERT_OUT_OF_LINE
static GCERT_Result key_from_pkcs8_body(const GCERT_Allocator * allocator, const void * der,
    size_t len, GCERT_Key ** out) {
  GCERT_Pkcs8 view;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (der == NULL || len == 0) {
    return GCERT_ERR_INVALID;
  }
  result = gcert_pkcs8_parse(der, len, &view);
  if (result != GCERT_OK) {
    return result;
  }
  return gcert_key_from_pkcs8_view(allocator, &view, out);
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_key_from_pkcs8(const GCERT_Allocator * allocator, const void * der,
    size_t len, GCERT_Key ** out) {
  GCERT_Result result = key_from_pkcs8_body(allocator, der, len, out);

  (void)gsec_registers_clear();
  return result;
}

/* Whether @p p and @p n are a field that may be read. */
static int field_ok(const unsigned char * p, size_t n) {
  return p != NULL || n == 0;
}

GCERT_OUT_OF_LINE
static GCERT_Result key_from_parts_body(const GCERT_Allocator * allocator,
    const GCERT_Pkcs8 * v, GCERT_Key ** out) {
  int crt;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (v == NULL || !field_ok(v->n, v->n_len) || !field_ok(v->e, v->e_len) ||
      !field_ok(v->d, v->d_len) || !field_ok(v->scalar, v->scalar_len) ||
      !field_ok(v->expanded, v->expanded_len) || !field_ok(v->pub, v->pub_len) ||
      !field_ok(v->p, v->p_len) || !field_ok(v->q, v->q_len) ||
      !field_ok(v->dp, v->dp_len) || !field_ok(v->dq, v->dq_len) ||
      !field_ok(v->qinv, v->qinv_len)) {
    return GCERT_ERR_INVALID;
  }
  /* A limit no other kind has, or one not done here. */
  if (v->pss.hash != 0 &&
      (v->kind != GCERT_PKCS8_RSA_PSS || !gcert_pss_params_ok(&v->pss))) {
    return GCERT_ERR_INVALID;
  }
  if (v->kind == GCERT_PKCS8_RSA || v->kind == GCERT_PKCS8_RSA_PSS) {
    crt = (v->p != NULL) + (v->q != NULL) + (v->dp != NULL) + (v->dq != NULL) +
        (v->qinv != NULL);
    if (v->n == NULL || v->e == NULL || v->d == NULL || (crt != 0 && crt != 5)) {
      return GCERT_ERR_INVALID;
    }
  } else {
    /* Only an ML-DSA key can be given as its expanded form alone. */
    const GCERT_PqSig * m = gcert_pqsig_by_pkcs8(v->kind);
    if (v->scalar == NULL &&
        (v->expanded == NULL || (m != NULL && m->mldsa == NULL) ||
            v->kind == GCERT_PKCS8_P256 || v->kind == GCERT_PKCS8_P384 ||
            v->kind == GCERT_PKCS8_P521 || v->kind == GCERT_PKCS8_ED25519 ||
            v->kind == GCERT_PKCS8_ED448 ||
            v->kind == GCERT_PKCS8_BRAINPOOLP256R1 ||
            v->kind == GCERT_PKCS8_BRAINPOOLP384R1 ||
            v->kind == GCERT_PKCS8_BRAINPOOLP512R1)) {
      return GCERT_ERR_INVALID;
    }
  }
  return gcert_key_from_pkcs8_view(allocator, v, out);
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_key_from_parts(const GCERT_Allocator * allocator,
    const GCERT_Pkcs8 * v, GCERT_Key ** out) {
  GCERT_Result result = key_from_parts_body(allocator, v, out);

  (void)gsec_registers_clear();
  return result;
}

GCERT_OUT_OF_LINE
static GCERT_Result key_from_rsa_body(const GCERT_Allocator * allocator,
    const GSEC_RsaPrivateKey * rsa, GCERT_Key ** out) {
  unsigned char numbers[GSEC_RSA_PRIVATE_KEY_EXPORT_MAX];
  GSEC_RsaPrivateParts parts;
  GCERT_Pkcs8 v;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if (rsa == NULL) {
    return GCERT_ERR_INVALID;
  }
  result = gcert_from_gsec(gsec_rsa_private_key_export(rsa, numbers, sizeof numbers, &parts));
  if (result == GCERT_OK) {
    memset(&v, 0, sizeof v);
    v.kind = GCERT_PKCS8_RSA;
    v.n = parts.n;
    v.n_len = parts.n_len;
    v.e = parts.e;
    v.e_len = parts.e_len;
    v.d = parts.d;
    v.d_len = parts.d_len;
    v.p = parts.p;
    v.p_len = parts.p_len;
    v.q = parts.q;
    v.q_len = parts.q_len;
    v.dp = parts.dp;
    v.dp_len = parts.dp_len;
    v.dq = parts.dq;
    v.dq_len = parts.dq_len;
    v.qinv = parts.qinv;
    v.qinv_len = parts.qinv_len;
    result = gcert_key_from_pkcs8_view(allocator, &v, out);
  }
  (void)gsec_wipe(numbers, sizeof numbers);
  return result;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_key_from_rsa(const GCERT_Allocator * allocator,
    const GSEC_RsaPrivateKey * rsa, GCERT_Key ** out) {
  GCERT_Result result = key_from_rsa_body(allocator, rsa, out);

  (void)gsec_registers_clear();
  return result;
}

/* ---- writing ----------------------------------------------------------- */

/* The AlgorithmIdentifiers, whole. rsaEncryption takes a NULL (RFC 8017
 * appendix A.1), id-ecPublicKey names its curve (RFC 5480 section 2.1.1) and
 * id-Ed25519 has no parameters (RFC 8410 section 3). The post-quantum ones are
 * in their table. */
static const unsigned char ALG_RSA[] = {
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
};
static const unsigned char ALG_P256[] = {
  0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
static const unsigned char ALG_P384[] = {
  0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22
};
static const unsigned char ALG_P521[] = {
  0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23
};
static const unsigned char ALG_ED25519[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};
static const unsigned char ALG_ED448[] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71};
static const unsigned char ALG_BRAINPOOLP256R1[] = {
  0x30, 0x14, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07
};
static const unsigned char ALG_BRAINPOOLP384R1[] = {
  0x30, 0x14, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b
};
static const unsigned char ALG_BRAINPOOLP512R1[] = {
  0x30, 0x14, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d
};

/* A non-negative INTEGER from a big-endian magnitude: the fewest octets, with
 * a zero in front when the first would read as a sign. */
static size_t put_unsigned(unsigned char * out, const unsigned char * v, size_t n) {
  size_t zero;

  while (n > 1u && v[0] == 0) {
    v++;
    n--;
  }
  zero = (v[0] & 0x80u) != 0 ? 1u : 0u;
  out[0] = 0;
  memcpy(out + zero, v, n);
  return gcert_der_wrap(out, n + zero, 0x02);
}

/* RSAPrivateKey (RFC 8017 appendix A.1.2), version 0, two primes. Out of line,
 * so that the exported numbers have a place of their own on the stack, which
 * only their wipe clears. */
GCERT_OUT_OF_LINE
static GCERT_Result put_rsa(const GCERT_Key * k, unsigned char * out, size_t * len) {
  unsigned char numbers[GSEC_RSA_PRIVATE_KEY_EXPORT_MAX];
  GSEC_RsaPrivateParts parts;
  GCERT_Result result;
  size_t n = 0;

  if (k->rsa == NULL) {
    return GCERT_ERR_UNSUPPORTED; /* the form has no place for d alone */
  }
  result = gcert_from_gsec(gsec_rsa_private_key_export(k->rsa, numbers, sizeof numbers,
      &parts));
  if (result == GCERT_OK) {
    static const unsigned char version[1] = {0};
    n += put_unsigned(out + n, version, 1);
    n += put_unsigned(out + n, parts.n, parts.n_len);
    n += put_unsigned(out + n, parts.e, parts.e_len);
    n += put_unsigned(out + n, parts.d, parts.d_len);
    n += put_unsigned(out + n, parts.p, parts.p_len);
    n += put_unsigned(out + n, parts.q, parts.q_len);
    n += put_unsigned(out + n, parts.dp, parts.dp_len);
    n += put_unsigned(out + n, parts.dq, parts.dq_len);
    n += put_unsigned(out + n, parts.qinv, parts.qinv_len);
    *len = gcert_der_wrap(out, n, 0x30);
  }
  (void)gsec_wipe(numbers, sizeof numbers);
  return result;
}

/* ECPrivateKey (RFC 5915 section 3): version 1, the scalar at the curve's full
 * width, the curve again in parameters [0], which the RFC requires, and the
 * public key in publicKey [1], which it recommends. */
static size_t put_ec(const GCERT_Key * k, const unsigned char * alg, size_t alg_len,
    unsigned char * out) {
  /* The curve's OID is what follows the SEQUENCE header and id-ecPublicKey. */
  const unsigned char * curve = alg + 11;
  size_t curve_len = alg_len - 11u;
  size_t n = 0;
  unsigned char * part;
  size_t m;

  out[n++] = 0x02;
  out[n++] = 0x01;
  out[n++] = 0x01;
  memcpy(out + n, k->scalar, k->scalar_len);
  n += gcert_der_wrap(out + n, k->scalar_len, 0x04);
  memcpy(out + n, curve, curve_len);
  n += gcert_der_wrap(out + n, curve_len, 0xa0);
  part = out + n;
  part[0] = 0; /* no unused bits */
  part[1] = 4; /* uncompressed */
  memcpy(part + 2, k->pub, k->pub_len);
  m = gcert_der_wrap(part, k->pub_len + 2u, 0x03);
  n += gcert_der_wrap(part, m, 0xa1);
  return gcert_der_wrap(out, n, 0x30);
}

/* The contents of privateKey for @p k, and its AlgorithmIdentifier. */
static GCERT_Result put_private(const GCERT_Key * k, unsigned char * out, size_t * len,
    const unsigned char ** alg, size_t * alg_len) {
  const GCERT_PqSig * m;

  switch (k->kind) {
    case GCERT_X509_RSA:
      *alg = ALG_RSA;
      *alg_len = sizeof ALG_RSA;
      return put_rsa(k, out, len);
    case GCERT_X509_RSA_PSS:
      *alg = k->pss_alg;
      *alg_len = k->pss_alg_len;
      return put_rsa(k, out, len);
    case GCERT_X509_P256:
    case GCERT_X509_P384:
    case GCERT_X509_P521:
    case GCERT_X509_BRAINPOOLP256R1:
    case GCERT_X509_BRAINPOOLP384R1:
    case GCERT_X509_BRAINPOOLP512R1:
      if (k->kind == GCERT_X509_P256) {
        *alg = ALG_P256;
        *alg_len = sizeof ALG_P256;
      } else if (k->kind == GCERT_X509_P384) {
        *alg = ALG_P384;
        *alg_len = sizeof ALG_P384;
      } else if (k->kind == GCERT_X509_P521) {
        *alg = ALG_P521;
        *alg_len = sizeof ALG_P521;
      } else if (k->kind == GCERT_X509_BRAINPOOLP256R1) {
        *alg = ALG_BRAINPOOLP256R1;
        *alg_len = sizeof ALG_BRAINPOOLP256R1;
      } else if (k->kind == GCERT_X509_BRAINPOOLP384R1) {
        *alg = ALG_BRAINPOOLP384R1;
        *alg_len = sizeof ALG_BRAINPOOLP384R1;
      } else {
        *alg = ALG_BRAINPOOLP512R1;
        *alg_len = sizeof ALG_BRAINPOOLP512R1;
      }
      *len = put_ec(k, *alg, *alg_len, out);
      return GCERT_OK;
    case GCERT_X509_ED448:
      memcpy(out, k->scalar, 57);
      *len = gcert_der_wrap(out, 57, 0x04);
      *alg = ALG_ED448;
      *alg_len = sizeof ALG_ED448;
      return GCERT_OK;
    case GCERT_X509_ED25519:
      /* CurvePrivateKey, an OCTET STRING (RFC 8410 section 7). */
      memcpy(out, k->scalar, 32);
      *len = gcert_der_wrap(out, 32, 0x04);
      *alg = ALG_ED25519;
      *alg_len = sizeof ALG_ED25519;
      return GCERT_OK;
    default:
      break;
  }
  m = gcert_pqsig_by_kind(k->kind);
  if (m == NULL) {
    return GCERT_ERR_INTERNAL;
  }
  *alg = m->alg;
  *alg_len = sizeof m->alg;
  if (m->mldsa == NULL) {
    memcpy(out, k->pq_sk, m->sk_len); /* RFC 9909 section 7: the bytes themselves */
    *len = m->sk_len;
  } else if (k->scalar_len != 0) {
    /* RFC 9881 section 6 recommends the seed: seed [0] IMPLICIT. */
    memcpy(out, k->scalar, k->scalar_len);
    *len = gcert_der_wrap(out, k->scalar_len, 0x80);
  } else {
    /* The seed cannot be had back from an expanded key. */
    memcpy(out, k->pq_sk, m->sk_len);
    *len = gcert_der_wrap(out, m->sk_len, 0x04);
  }
  return GCERT_OK;
}

GCERT_OUT_OF_LINE
static GCERT_Result key_to_pkcs8_body(const GCERT_Key * k, void * out, size_t cap,
    size_t * out_len) {
  unsigned char der[GCERT_PKCS8_DER_MAX];
  unsigned char body[GCERT_PKCS8_DER_MAX];
  const unsigned char * alg = NULL;
  size_t alg_len = 0;
  size_t body_len = 0;
  size_t n = 0;
  GCERT_Result result;

  if (out != NULL) {
    (void)gsec_wipe(out, cap);
  }
  if (out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out_len = 0;
  if (k == NULL || (out == NULL && cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  result = put_private(k, body, &body_len, &alg, &alg_len);
  if (result == GCERT_OK) {
    der[n++] = 0x02; /* version v1(0): no publicKey (RFC 5958 section 2) */
    der[n++] = 0x01;
    der[n++] = 0x00;
    memcpy(der + n, alg, alg_len);
    n += alg_len;
    memcpy(der + n, body, body_len);
    n += gcert_der_wrap(der + n, body_len, 0x04);
    n = gcert_der_wrap(der, n, 0x30);
    if (n > cap) {
      result = GCERT_ERR_LIMIT;
    } else {
      memcpy(out, der, n);
      *out_len = n;
    }
  }
  (void)gsec_wipe(body, sizeof body);
  (void)gsec_wipe(der, sizeof der);
  return result;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_key_to_pkcs8(const GCERT_Key * k, void * out, size_t cap,
    size_t * out_len) {
  GCERT_Result result = key_to_pkcs8_body(k, out, cap, out_len);

  (void)gsec_registers_clear();
  return result;
}

/* PKCS#1 RSAPrivateKey: SEQUENCE { version, n, e, d, p, q, dP, dQ, qInv }. */
static GCERT_Result from_pkcs1(const GCERT_Allocator * allocator, const unsigned char * der,
    size_t len, GCERT_Key ** out) {
  GCERT_Der seq;
  GCERT_Der f[4];
  GCERT_Pkcs8 v;
  const unsigned char * p;
  size_t left;
  size_t i;
  GCERT_Result result = gcert_der_tlv(der, len, &seq);

  if (result != GCERT_OK || seq.total_len != len ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  for (i = 0; i < 4; i++) {
    result = gcert_der_next(&p, &left, &f[i]);
    if (result != GCERT_OK || !gcert_der_is(&f[i], GCERT_DER_UNIVERSAL, 0, 2)) {
      return GCERT_ERR_CORRUPT;
    }
  }
  /* f[0] is the version, 0 for two primes. */
  {
    const unsigned char * ver;
    size_t ver_len;
    if (gcert_der_unsigned(&f[0], &ver, &ver_len) != GCERT_OK || ver_len != 1 || ver[0] != 0) {
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  memset(&v, 0, sizeof v);
  v.kind = GCERT_PKCS8_RSA;
  result = gcert_pkcs8_rsa_crt(p, left, &v);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_der_unsigned(&f[1], &v.n, &v.n_len) != GCERT_OK ||
      gcert_der_unsigned(&f[2], &v.e, &v.e_len) != GCERT_OK ||
      gcert_der_unsigned(&f[3], &v.d, &v.d_len) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  return gcert_key_from_pkcs8_view(allocator, &v, out);
}

/* SEC1 ECPrivateKey: SEQUENCE { 1, OCTET STRING scalar, [0] curve OID, [1] public }. */
static GCERT_Result from_sec1(const GCERT_Allocator * allocator, const unsigned char * der,
    size_t len, GCERT_Key ** out) {
  GCERT_Der seq;
  GCERT_Der f;
  GCERT_Pkcs8 v;
  const unsigned char * p;
  size_t left;
  const unsigned char * ver;
  size_t ver_len;
  GCERT_Result result = gcert_der_tlv(der, len, &seq);

  if (result != GCERT_OK || seq.total_len != len ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&p, &left, &f);
  if (result != GCERT_OK || gcert_der_unsigned(&f, &ver, &ver_len) != GCERT_OK ||
      ver_len != 1 || ver[0] != 1) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(&p, &left, &f);
  if (result != GCERT_OK || !gcert_der_is(&f, GCERT_DER_UNIVERSAL, 0, 4)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&v, 0, sizeof v);
  v.scalar = f.value;
  v.scalar_len = f.value_len;
  /* The parameters are optional, so the scalar's length names the curve, and
   * parameters that are there must agree with it. */
  v.kind = f.value_len == 32 ? GCERT_PKCS8_P256
      : (f.value_len == 48 ? GCERT_PKCS8_P384
      : (f.value_len == 66 ? GCERT_PKCS8_P521 : 0u));
  result = gcert_pkcs8_ec_tail(p, left, v.kind, 0, &v);
  if (result != GCERT_OK) {
    return result;
  }
  if (v.kind == 0) {
    return GCERT_ERR_UNSUPPORTED;
  }
  return gcert_key_from_pkcs8_view(allocator, &v, out);
}

static int label_is(const char * label, const char * want) {
  size_t n = strlen(want);
  return strlen(label) == n && gcert_der_eq((const unsigned char *)label,
      n, (const unsigned char *)want, n);
}

GCERT_OUT_OF_LINE
static GCERT_Result key_from_pem_body(const GCERT_Allocator * allocator, const void * pem,
    size_t len, const void * password, size_t password_len, const GCERT_Limits * limits,
    GCERT_Key ** out) {
  const GCERT_Allocator * a = allocator != NULL ? allocator : gcert_allocator_default();
  unsigned char * buf;
  unsigned char * plain = NULL;
  size_t pos = 0;
  GCERT_Result result = GCERT_ERR_FORMAT;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out = NULL;
  if ((pem == NULL && len != 0) || (password == NULL && password_len != 0)) {
    return GCERT_ERR_INVALID;
  }
  buf = a->malloc_fn(a->ctx, len + 1u);
  if (buf == NULL) {
    return GCERT_ERR_OOM;
  }
  for (;;) {
    char label[GCERT_PEM_LABEL_MAX + 1u];
    size_t n = 0;

    result = gcert_pem_next(pem, len, &pos, buf, len + 1u, &n, label, sizeof label);
    if (result == GCERT_ERR_FORMAT) {
      break;  /* no private key in the file */
    }
    if (result != GCERT_OK) {
      continue;  /* a block that does not decode is not this key; try the next */
    }
    if (label_is(label, "PRIVATE KEY")) {
      result = gcert_key_from_pkcs8(a, buf, n, out);
    } else if (label_is(label, "RSA PRIVATE KEY")) {
      result = from_pkcs1(a, buf, n, out);
    } else if (label_is(label, "EC PRIVATE KEY")) {
      result = from_sec1(a, buf, n, out);
    } else if (label_is(label, "ENCRYPTED PRIVATE KEY")) {
      size_t plain_len = 0;
      if (password == NULL && password_len == 0) {
        result = GCERT_ERR_INVALID;
        break;
      }
      plain = a->malloc_fn(a->ctx, n + 1u);
      if (plain == NULL) {
        result = GCERT_ERR_OOM;
        break;
      }
      result = gcert_pkcs8_decrypt(buf, n, password, password_len, plain, n + 1u,
          &plain_len, limits);
      if (result == GCERT_OK) {
        result = gcert_key_from_pkcs8(a, plain, plain_len, out);
      }
      (void)gsec_wipe(plain, n + 1u);
      a->free_fn(a->ctx, plain);
    } else {
      continue;  /* a certificate, or something else in a combined file */
    }
    break;
  }
  (void)gsec_wipe(buf, len + 1u);
  a->free_fn(a->ctx, buf);
  return result;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_key_from_pem(const GCERT_Allocator * allocator, const void * pem,
    size_t len, const void * password, size_t password_len, const GCERT_Limits * limits,
    GCERT_Key ** out) {
  GCERT_Result result = key_from_pem_body(
      allocator, pem, len, password, password_len, limits, out);

  (void)gsec_registers_clear();
  return result;
}

void gcert_key_free(GCERT_Key * k) {
  const GCERT_Allocator * a;
  if (k == NULL) {
    return;
  }
  a = k->alloc;
  wipe_key(k);
  a->free_fn(a->ctx, k);
}

uint32_t gcert_key_kind(const GCERT_Key * k) {
  return k == NULL ? 0u : k->kind;
}

GCERT_Result gcert_key_public(const GCERT_Key * k, GCERT_KeyPublic * out) {
  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(out, 0, sizeof *out);
  if (k == NULL) {
    return GCERT_ERR_INVALID;
  }
  out->kind = k->kind;
  if (gcert_key_is_rsa(k->kind)) {
    out->pss = k->pss;
    out->n = k->n;
    out->n_len = k->n_len;
    out->e = k->e;
    out->e_len = k->e_len;
  } else {
    out->point = k->pub;
    out->point_len = k->pub_len;
  }
  return GCERT_OK;
}

GCERT_Result gcert_key_same_numbers(const GCERT_Key * k,
    const GCERT_X509 * cert) {
  if (k == NULL || cert == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (k->kind != cert->key) {
    return GCERT_ERR_MISMATCH;
  }
  if (gcert_key_is_rsa(k->kind)) {
    size_t cn = cert->n_len;
    size_t ce = cert->e_len;
    const unsigned char * n = strip(cert->n, &cn);
    const unsigned char * e = strip(cert->e, &ce);
    return gcert_der_eq(n, cn, k->n, k->n_len) && gcert_der_eq(e, ce, k->e, k->e_len)
        ? GCERT_OK : GCERT_ERR_MISMATCH;
  }
  return gcert_der_eq(cert->point, cert->point_len, k->pub, k->pub_len)
      ? GCERT_OK : GCERT_ERR_MISMATCH;
}

GCERT_Result gcert_key_matches(const GCERT_Key * k, const GCERT_X509 * cert) {
  GCERT_Result result = gcert_key_same_numbers(k, cert);

  /* A certificate limited by parameters is the certificate of a key that can
   * make nothing outside them: an unlimited key is not (RFC 4055 3.3). */
  if (result == GCERT_OK && k->kind == GCERT_X509_RSA_PSS &&
      cert->key_pss.hash != 0 &&
      (k->pss.hash == 0 || !gcert_pss_allows(&cert->key_pss, &k->pss))) {
    result = GCERT_ERR_MISMATCH;
  }
  return result;
}

/* ---- ECDSA-Sig-Value --------------------------------------------------- */

/* One INTEGER from a big-endian magnitude of @p n bytes. */
static size_t put_integer(unsigned char * out, const unsigned char * v, size_t n) {
  size_t i = 0;
  size_t o = 0;
  while (i + 1u < n && v[i] == 0) {
    i++;
  }
  out[o++] = 0x02;
  out[o++] = (unsigned char)(n - i + ((v[i] & 0x80u) != 0 ? 1u : 0u));
  if ((v[i] & 0x80u) != 0) {
    out[o++] = 0;
  }
  memcpy(out + o, v + i, n - i);
  return o + (n - i);
}

/* Two INTEGERs of P-521, each at most 68 bytes with its header, then the
 * SEQUENCE header, which is past 127 bytes of contents and so takes the long
 * form. */
#define ECDSA_DER_MAX 139u

static size_t der_ecdsa(unsigned char out[ECDSA_DER_MAX], const unsigned char * raw,
    size_t width) {
  unsigned char body[ECDSA_DER_MAX - 3u];
  size_t n = put_integer(body, raw, width);
  size_t head = 0;
  n += put_integer(body + n, raw + width, width);
  out[head++] = 0x30;
  if (n > 127u) {
    out[head++] = 0x81;
  }
  out[head++] = (unsigned char)n;
  memcpy(out + head, body, n);
  return n + head;
}

/* ---- signing ----------------------------------------------------------- */

/* The RSA signature of a message, or with @p hashed of its digest, with the
 * CRT key object when there is one and with d when there is not. */
static GCERT_Result rsa_pkcs1(const GCERT_Key * k, const SchemeInfo * s, int hashed,
    const void * msg, size_t msg_len, void * out, size_t sl) {
  GSEC_Result made;

  if (k->rsa != NULL) {
    made = hashed
        ? gsec_rsa_private_key_pkcs1_v15_sign_digest(k->rsa, s->hash, msg, msg_len, out, sl)
        : gsec_rsa_private_key_pkcs1_v15_sign(k->rsa, s->hash, msg, msg_len, out, sl);
  } else {
    made = hashed
        ? gsec_rsa_private_pkcs1_v15_sign_digest(s->hash, k->n, k->n_len, k->e, k->e_len,
              k->d, k->d_len, msg, msg_len, out, sl)
        : gsec_rsa_private_pkcs1_v15_sign(s->hash, k->n, k->n_len, k->e, k->e_len, k->d,
              k->d_len, msg, msg_len, out, sl);
  }
  return gcert_from_gsec(made);
}

/* As rsa_pkcs1, for PSS under @p p with its salt. */
static GCERT_Result rsa_pss(const GCERT_Key * k, const GCERT_PssParams * p, int hashed,
    const void * msg, size_t msg_len, void * out, size_t sl, const unsigned char * salt) {
  GSEC_Result made;

  if (k->rsa != NULL) {
    made = hashed
        ? gsec_rsa_private_key_pss_sign_digest(k->rsa, p->hash, p->mgf_hash, msg, msg_len, out,
              sl, salt, p->salt_len)
        : gsec_rsa_private_key_pss_sign(k->rsa, p->hash, p->mgf_hash, msg, msg_len, out, sl,
              salt, p->salt_len);
  } else {
    made = hashed
        ? gsec_rsa_private_pss_sign_digest(p->hash, p->mgf_hash, k->n, k->n_len, k->e, k->e_len,
              k->d, k->d_len, msg, msg_len, out, sl, salt, p->salt_len)
        : gsec_rsa_private_pss_sign(p->hash, p->mgf_hash, k->n, k->n_len, k->e, k->e_len, k->d,
              k->d_len, msg, msg_len, out, sl, salt, p->salt_len);
  }
  return gcert_from_gsec(made);
}

/* How sign_by reads its input: a message under TLS 1.3 or TLS 1.2, or a digest
 * the caller made. */
typedef enum { SIGN_TLS13, SIGN_TLS12, SIGN_DIGEST } SignAs;

/* One function for the three: under TLS 1.3 an ECDSA scheme signs with the
 * curve's own hash, and under TLS 1.2 with the hash its code point names. A
 * digest is signed where that hashing would have put it. */
static GCERT_Result sign_row(const GCERT_Key * k, const SchemeInfo * s, SignAs as,
    const GCERT_PssParams * given, const void * msg, size_t msg_len, void * out,
    size_t cap, size_t * out_len) {
  unsigned char raw[132];
  GCERT_Result result;
  size_t n;

  if (out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out_len = 0;
  if (k == NULL || (msg == NULL && (msg_len != 0 || as == SIGN_DIGEST)) ||
      (out == NULL && cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  if (as == SIGN_DIGEST ? !fits_digest(s, k->kind)
                        : !fits(s, k->kind, as == SIGN_TLS12)) {
    if (out != NULL) {
      (void)gsec_wipe(out, cap);
    }
    return GCERT_ERR_UNSUPPORTED;
  }
  if (as == SIGN_DIGEST && msg_len != s->digest) {
    if (out != NULL) {
      (void)gsec_wipe(out, cap);
    }
    return GCERT_ERR_INVALID;
  }
  switch (k->kind) {
    case GCERT_X509_ED25519:
      if (cap < 64u) {
        result = GCERT_ERR_LIMIT;
        break;
      }
      result = gcert_from_gsec(gsec_ed25519_sign(k->scalar, msg, msg_len, out));
      if (result == GCERT_OK) {
        *out_len = 64;
      }
      break;
    case GCERT_X509_P256:
    case GCERT_X509_P384:
    case GCERT_X509_P521:
    case GCERT_X509_BRAINPOOLP256R1:
    case GCERT_X509_BRAINPOOLP384R1:
    case GCERT_X509_BRAINPOOLP512R1: {
      const Curve * c = curve_of(k->kind);
      unsigned char der[ECDSA_DER_MAX];
      if (c == NULL) {
        result = GCERT_ERR_UNSUPPORTED;
        break;
      }
      if (as == SIGN_DIGEST) {
        result = gcert_from_gsec(c->sign_digest(k->scalar, s->ec_hash, msg, msg_len, raw));
      } else if (as == SIGN_TLS12) {
        unsigned char digest[64];
        result = digest_of(s->ec_hash, msg, msg_len, digest);
        if (result == GCERT_OK) {
          result = gcert_from_gsec(c->sign_digest(k->scalar, s->ec_hash, digest, s->digest,
              raw));
        }
        (void)gsec_wipe(digest, sizeof digest);
      } else {
        result = gcert_from_gsec(c->sign(k->scalar, msg, msg_len, raw));
      }
      if (result != GCERT_OK) {
        break;
      }
      n = der_ecdsa(der, raw, c->width);
      if (n > cap) {
        result = GCERT_ERR_LIMIT;
        break;
      }
      memcpy(out, der, n);
      *out_len = n;
      break;
    }
    case GCERT_X509_RSA:
    case GCERT_X509_RSA_PSS: {
      size_t sl = k->n_len;
      unsigned char salt[GCERT_PSS_SALT_MAX];
      if (sl > cap) {
        result = GCERT_ERR_LIMIT;
        break;
      }
      if (s->pss) {
        GCERT_PssParams p;
        if (given != NULL) {
          p = *given;
          result = gcert_pss_allows(&k->pss, &p) ? GCERT_OK : GCERT_ERR_UNSUPPORTED;
        } else {
          /* A code point fixes the mask's digest and the salt's length (RFC
           * 8446 section 4.2.3): a key limited otherwise does not sign it. */
          result = gcert_pss_choose(&k->pss, s->hash, &p) && p.mgf_hash == s->hash &&
                  p.salt_len == s->digest
              ? GCERT_OK : GCERT_ERR_UNSUPPORTED;
        }
        if (result == GCERT_OK && p.salt_len > sizeof salt) {
          result = GCERT_ERR_INVALID;
        }
        if (result == GCERT_OK && p.salt_len != 0) {
          result = gcert_from_gsec(gsec_random_bytes(salt, p.salt_len, NULL));
        }
        if (result == GCERT_OK) {
          result = rsa_pss(k, &p, as == SIGN_DIGEST, msg, msg_len, out, sl, salt);
        }
        (void)gsec_wipe(salt, sizeof salt);
      } else {
        result = rsa_pkcs1(k, s, as == SIGN_DIGEST, msg, msg_len, out, sl);
      }
      if (result == GCERT_OK) {
        *out_len = sl;
      }
      break;
    }
    default: {
      /* Only the ML-DSA and pure SLH-DSA rows of the scheme table are left:
       * see fits(). */
      const GCERT_PqSig * m = gcert_pqsig_by_kind(k->kind);
      if (m == NULL || m->prehash != 0) {
        result = GCERT_ERR_INTERNAL;
        break;
      }
      if (cap < m->sig_len) {
        result = GCERT_ERR_LIMIT;
        break;
      }
      /* The empty context, and fresh randomness (the hedged form of FIPS 204
       * and 205). */
      result = gcert_from_gsec(gcert_pqsig_sign(m, k->pq_sk, msg, msg_len, out));
      if (result == GCERT_OK) {
        *out_len = m->sig_len;
      }
      break;
    }
  }
  (void)gsec_wipe(raw, sizeof raw);
  if (result != GCERT_OK && out != NULL) {
    (void)gsec_wipe(out, cap);
  }
  return result;
}

static GCERT_Result sign_by(const GCERT_Key * k, GCERT_SigScheme scheme, SignAs as,
    const void * msg, size_t msg_len, void * out, size_t cap, size_t * out_len) {
  return sign_row(k, scheme_info(scheme), as, NULL, msg, msg_len, out, cap,
      out_len);
}

GCERT_Result gcert_key_sign_hashed(const GCERT_Key * k, uint32_t hash,
    const GCERT_PssParams * pss, const void * digest, size_t digest_len,
    void * out, size_t cap, size_t * out_len) {
  SchemeInfo row;

  memset(&row, 0, sizeof row);
  row.digest = gcert_digest_len(hash);
  if (k != NULL && row.digest != 0 &&
      (gcert_key_is_rsa(k->kind) || is_ec(k->kind))) {
    /* A row of the table's shape, for a signature it has no code point for.
     * An RSASSA-PSS key has no PKCS#1 one. */
    row.kind = k->kind;
    row.pss = pss != NULL;
    if (gcert_key_is_rsa(k->kind)) {
      row.hash = hash;
      if (pss != NULL ? pss->hash != hash : k->kind == GCERT_X509_RSA_PSS) {
        row.kind = 0;
      }
    } else {
      row.ec_hash = gcert_digest_nonce_hmac(hash);
    }
  }
  return sign_row(k, &row, SIGN_DIGEST, pss, digest, digest_len, out, cap,
      out_len);
}

GCERT_Result gcert_key_sign_ed448(const GCERT_Key * k, const void * msg,
    size_t msg_len, void * out, size_t cap, size_t * out_len) {
  GCERT_Result result;

  if (k == NULL || (msg == NULL && msg_len != 0) || out == NULL ||
      out_len == NULL) {
    return GCERT_ERR_INVALID;
  }
  *out_len = 0;
  if (k->kind != GCERT_X509_ED448) {
    return GCERT_ERR_UNSUPPORTED;
  }
  if (cap < GSEC_ED448_SIG_LEN) {
    (void)gsec_wipe(out, cap);
    return GCERT_ERR_LIMIT;
  }
  result = gcert_from_gsec(gsec_ed448_sign(k->scalar, msg, msg_len, out));
  if (result == GCERT_OK) {
    *out_len = GSEC_ED448_SIG_LEN;
  } else {
    (void)gsec_wipe(out, cap);
  }
  return result;
}

size_t gcert_key_signature_max(const GCERT_Key * k) {
  const GCERT_PqSig * m;

  if (k == NULL) {
    return 0;
  }
  switch (k->kind) {
    case GCERT_X509_ED25519:
      return 64u;
    case GCERT_X509_P256:
      return 72u; /* SEQUENCE of two INTEGERs of at most 33 bytes */
    case GCERT_X509_P384:
      return 104u; /* ... of at most 49 */
    case GCERT_X509_P521:
      return ECDSA_DER_MAX; /* ... of at most 66, the top byte being 0 or 1 */
    case GCERT_X509_BRAINPOOLP256R1:
      return 72u;
    case GCERT_X509_BRAINPOOLP384R1:
      return 104u;
    case GCERT_X509_BRAINPOOLP512R1:
      return 137u; /* ... of at most 65, past the short form of a length */
    case GCERT_X509_ED448:
      return GSEC_ED448_SIG_LEN;
    case GCERT_X509_RSA:
    case GCERT_X509_RSA_PSS:
      return k->n_len;
    default:
      m = gcert_pqsig_by_kind(k->kind);
      return m != NULL && m->prehash == 0 ? m->sig_len : 0u;
  }
}

GCERT_Result gcert_key_sign(const GCERT_Key * k, GCERT_SigScheme scheme, const void * msg,
    size_t msg_len, void * out, size_t cap, size_t * out_len) {
  return sign_by(k, scheme, SIGN_TLS13, msg, msg_len, out, cap, out_len);
}

GCERT_Result gcert_key_sign_tls12(const GCERT_Key * k, GCERT_SigScheme scheme,
    const void * msg, size_t msg_len, void * out, size_t cap, size_t * out_len) {
  return sign_by(k, scheme, SIGN_TLS12, msg, msg_len, out, cap, out_len);
}

GCERT_Result gcert_key_sign_digest(const GCERT_Key * k, GCERT_SigScheme scheme,
    const void * digest, size_t digest_len, void * out, size_t cap, size_t * out_len) {
  return sign_by(k, scheme, SIGN_DIGEST, digest, digest_len, out, cap, out_len);
}

/* ---- verifying --------------------------------------------------------- */

/* Both readings, as sign_by. */
static GCERT_Result verify_by(const GCERT_X509 * cert, GCERT_SigScheme scheme, int tls12,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len) {
  const SchemeInfo * s = scheme_info(scheme);

  if (cert == NULL || (msg == NULL && msg_len != 0) || sig == NULL || sig_len == 0) {
    return GCERT_ERR_INVALID;
  }
  if (!fits(s, cert->key, tls12)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  switch (cert->key) {
    case GCERT_X509_ED25519:
      if (sig_len != 64u) {
        return GCERT_ERR_MISMATCH;
      }
      return gcert_from_gsec(gsec_ed25519_verify(cert->point, msg, msg_len, sig));
    case GCERT_X509_P256:
    case GCERT_X509_P384:
    case GCERT_X509_P521: {
      const Curve * c = curve_of(cert->key);
      const unsigned char * raw;
      size_t raw_len;
      unsigned char buf[132];
      if (c == NULL) {
        return GCERT_ERR_UNSUPPORTED;
      }
      GCERT_Result result = x509_sig_bits(cert->key, sig, sig_len, &raw, &raw_len, buf);
      if (result != GCERT_OK) {
        /* A signature that is not a well-formed ECDSA-Sig-Value is a signature
         * that does not verify, whatever the reason for the malformation. */
        return GCERT_ERR_MISMATCH;
      }
      if (tls12) {
        unsigned char digest[64];
        result = digest_of(s->ec_hash, msg, msg_len, digest);
        if (result == GCERT_OK) {
          result = gcert_from_gsec(c->verify_digest(cert->point, digest, s->digest, raw));
        }
        return result;
      }
      return gcert_from_gsec(c->verify(cert->point, msg, msg_len, raw));
    }
    case GCERT_X509_RSA:
    case GCERT_X509_RSA_PSS:
      if (s->pss) {
        GCERT_PssParams p = {s->hash, s->hash, s->digest};
        if (cert->key == GCERT_X509_RSA_PSS && !gcert_pss_allows(&cert->key_pss, &p)) {
          return GCERT_ERR_MISMATCH;
        }
        return gcert_from_gsec(gsec_rsa_pss_verify(s->hash, s->hash, cert->n, cert->n_len,
            cert->e, cert->e_len, msg, msg_len, sig, sig_len, s->digest));
      }
      return gcert_from_gsec(gsec_rsa_pkcs1_v15_verify(s->hash, cert->n, cert->n_len, cert->e,
          cert->e_len, msg, msg_len, sig, sig_len));
    default: {
      const GCERT_PqSig * m = gcert_pqsig_by_kind(cert->key);
      return m == NULL ? GCERT_ERR_UNSUPPORTED
          : x509_pqsig_verify(m, cert->point, cert->point_len, msg, msg_len, sig, sig_len);
    }
  }
}

GCERT_Result gcert_x509_verify_signature(const GCERT_X509 * cert, GCERT_SigScheme scheme,
    const void * msg, size_t msg_len, const void * sig, size_t sig_len) {
  return verify_by(cert, scheme, 0, msg, msg_len, sig, sig_len);
}

GCERT_Result gcert_x509_verify_signature_tls12(const GCERT_X509 * cert,
    GCERT_SigScheme scheme, const void * msg, size_t msg_len, const void * sig,
    size_t sig_len) {
  return verify_by(cert, scheme, 1, msg, msg_len, sig, sig_len);
}

/* Content keys shorter than this, in octets, can be searched for: DES and
 * the short keys of RC2 and RC4. */
#define RSA_V15_SHORT_KEY 16u

static GSEC_Result v15_implicit(const GCERT_Key * key, const void * cipher,
    size_t cipher_len, void * msg, size_t msg_len) {
  return key->rsa != NULL
      ? gsec_rsa_private_key_pkcs1_v15_decrypt_implicit(key->rsa, cipher,
            cipher_len, msg, msg_len)
      : gsec_rsa_pkcs1_v15_decrypt_implicit(key->n, key->n_len, key->e,
            key->e_len, key->d, key->d_len, cipher, cipher_len, msg, msg_len);
}

/* security's substitutes for one ciphertext at two lengths share their last
 * octets, and a real message shares nothing with either. The sender chooses the
 * content algorithm and so the length, and a short key can be found from what
 * it decrypted, or from which altered contents have good padding: two of them
 * compared would say whether the RSA padding was good. So a short key's
 * substitute is derived again, for its own length, from the substitute of the
 * longest length the modulus allows, which nothing else here ever returns. */
static GSEC_Result v15_implicit_short(const GCERT_Key * key,
    const void * cipher, size_t cipher_len, unsigned char * msg,
    size_t msg_len) {
  unsigned char info[] = "gcert v1.5 short key\0";
  unsigned char seed[RSA_MAX];
  size_t seed_len = key->n_len - 11u;
  GSEC_Result made = v15_implicit(key, cipher, cipher_len, seed, seed_len);

  if (made == GSEC_OK) {
    info[sizeof info - 1u] = (unsigned char)msg_len;
    made = gsec_hkdf(GSEC_HMAC_SHA256, NULL, 0, seed, seed_len, info,
        sizeof info, msg, msg_len);
  }
  /* The message, if its padding is good and its length is this one. */
  if (made == GSEC_OK && key->rsa != NULL) {
    made = gsec_rsa_private_key_pkcs1_v15_decrypt_fixed(key->rsa, cipher,
        cipher_len, msg, msg_len);
  } else if (made == GSEC_OK) {
    made = gsec_rsa_pkcs1_v15_decrypt_fixed(key->n, key->n_len, key->e,
        key->e_len, key->d, key->d_len, cipher, cipher_len, msg, msg_len);
  }
  (void)gsec_wipe(seed, sizeof seed);
  return made;
}

GCERT_Result gcert_key_rsa_decrypt_v15(const GCERT_Key * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len) {
  GSEC_Result made;

  if (key->kind != GCERT_X509_RSA) {
    return GCERT_ERR_MISMATCH;
  }
  made = msg_len < RSA_V15_SHORT_KEY
      ? v15_implicit_short(key, cipher, cipher_len, msg, msg_len)
      : v15_implicit(key, cipher, cipher_len, msg, msg_len);
  /* A ciphertext or a content key that does not fit the modulus is a public
   * fact about the message. */
  return made == GSEC_ERR_INVALID || made == GSEC_ERR_LIMIT
      ? GCERT_ERR_MISMATCH : gcert_from_gsec(made);
}

GCERT_Result gcert_key_rsa_decrypt_oaep(const GCERT_Key * key, uint32_t hash,
    uint32_t mgf_hash, const void * label, size_t label_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len) {
  GSEC_Result made;

  if (key->kind != GCERT_X509_RSA) {
    return GCERT_ERR_MISMATCH;
  }
  if (key->rsa != NULL) {
    made = gsec_rsa_private_key_oaep_decrypt(key->rsa, hash, mgf_hash, label,
        label_len, cipher, cipher_len, msg, msg_cap, msg_len);
  } else {
    made = gsec_rsa_oaep_mgf_decrypt(hash, mgf_hash, key->n, key->n_len,
        key->e, key->e_len, key->d, key->d_len, label, label_len, cipher,
        cipher_len, msg, msg_cap, msg_len);
  }
  return made == GSEC_ERR_INVALID || made == GSEC_ERR_LIMIT
      ? GCERT_ERR_MISMATCH : gcert_from_gsec(made);
}

GCERT_Result gcert_key_ecdh(const GCERT_Key * key, const void * peer,
    size_t peer_len, unsigned char * shared, size_t * shared_len) {
  const Curve * c = curve_of(key->kind);
  GSEC_Result made;

  if (c == NULL || !is_nist(key->kind) || peer_len != 2u * c->width) {
    return GCERT_ERR_MISMATCH;
  }
  made = key->kind == GCERT_X509_P256
      ? gsec_ecdh_p256(key->scalar, peer, shared)
      : key->kind == GCERT_X509_P384
          ? gsec_ecdh_p384(key->scalar, peer, shared)
          : gsec_ecdh_p521(key->scalar, peer, shared);
  if (made != GSEC_OK) {
    return made == GSEC_ERR_IO || made == GSEC_ERR_OOM
        ? gcert_from_gsec(made) : GCERT_ERR_MISMATCH;
  }
  *shared_len = c->width;
  return GCERT_OK;
}
