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
 * The same signature rules a certificate uses, for a CRL and an OCSP
 * response.
 */

#include <ghoti.io/certificate/macros.h>
#include "../core/sec_result.h"

#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ecdsa_brainpoolp256r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp384r1.h>
#include <ghoti.io/security/ecdsa_brainpoolp512r1.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/ed448.h>
#include <ghoti.io/security/rsa.h>

#include "../core/digest_int.h"
#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "signed.h"
#include "../core/pss_int.h"

#include <string.h>

static const unsigned char OID_RSA_MD5[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04
};
static const unsigned char OID_RSA_SHA1[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05
};
static const unsigned char OID_RSA_SHA256[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
};
static const unsigned char OID_RSA_SHA384[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c
};
static const unsigned char OID_RSA_SHA512[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d
};
static const unsigned char OID_ECDSA_SHA256[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
};
static const unsigned char OID_ECDSA_SHA384[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03
};
static const unsigned char OID_ECDSA_SHA512[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04
};
static const unsigned char OID_RSA_SHA224[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e
};
static const unsigned char OID_ECDSA_SHA224[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x01
};
/* id-ecdsa-with-sha3-* and id-rsassa-pkcs1-v1-5-with-sha3-*. */
static const unsigned char OID_ECDSA_SHA3_224[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x09
};
static const unsigned char OID_ECDSA_SHA3_256[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0a
};
static const unsigned char OID_ECDSA_SHA3_384[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0b
};
static const unsigned char OID_ECDSA_SHA3_512[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0c
};
static const unsigned char OID_RSA_SHA3_224[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0d
};
static const unsigned char OID_RSA_SHA3_256[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e
};
static const unsigned char OID_RSA_SHA3_384[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0f
};
static const unsigned char OID_RSA_SHA3_512[] = {
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x10
};
/* id-RSASSA-PSS-SHAKE* and id-ecdsa-with-shake* (RFC 8692). */
static const unsigned char OID_PSS_SHAKE128[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1e
};
static const unsigned char OID_PSS_SHAKE256[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1f
};
static const unsigned char OID_ECDSA_SHAKE128[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x20
};
static const unsigned char OID_ECDSA_SHAKE256[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x21
};

/* The identifiers that name a hash, with the key that signs under it. The
 * RSASSA-PKCS1-v1_5 ones carry NULL parameters and the rest none. */
static const struct {
  const unsigned char * oid;
  size_t oid_len;
  uint32_t key;
  uint32_t hash;
} SIGNATURES[] = {
  {OID_RSA_MD5, sizeof OID_RSA_MD5, GCERT_X509_RSA, GSEC_RSA_MD5},
  {OID_RSA_SHA1, sizeof OID_RSA_SHA1, GCERT_X509_RSA, GSEC_RSA_SHA1},
  {OID_RSA_SHA224, sizeof OID_RSA_SHA224, GCERT_X509_RSA, GSEC_RSA_SHA224},
  {OID_RSA_SHA256, sizeof OID_RSA_SHA256, GCERT_X509_RSA, GSEC_RSA_SHA256},
  {OID_RSA_SHA384, sizeof OID_RSA_SHA384, GCERT_X509_RSA, GSEC_RSA_SHA384},
  {OID_RSA_SHA512, sizeof OID_RSA_SHA512, GCERT_X509_RSA, GSEC_RSA_SHA512},
  {OID_RSA_SHA3_224, sizeof OID_RSA_SHA3_224, GCERT_X509_RSA, GSEC_RSA_SHA3_224},
  {OID_RSA_SHA3_256, sizeof OID_RSA_SHA3_256, GCERT_X509_RSA, GSEC_RSA_SHA3_256},
  {OID_RSA_SHA3_384, sizeof OID_RSA_SHA3_384, GCERT_X509_RSA, GSEC_RSA_SHA3_384},
  {OID_RSA_SHA3_512, sizeof OID_RSA_SHA3_512, GCERT_X509_RSA, GSEC_RSA_SHA3_512},
  {OID_PSS_SHAKE128, sizeof OID_PSS_SHAKE128, GCERT_X509_RSA, GSEC_RSA_SHAKE128},
  {OID_PSS_SHAKE256, sizeof OID_PSS_SHAKE256, GCERT_X509_RSA, GSEC_RSA_SHAKE256},
  {OID_ECDSA_SHA224, sizeof OID_ECDSA_SHA224, GCERT_X509_ECDSA, GSEC_RSA_SHA224},
  {OID_ECDSA_SHA256, sizeof OID_ECDSA_SHA256, GCERT_X509_ECDSA, GSEC_RSA_SHA256},
  {OID_ECDSA_SHA384, sizeof OID_ECDSA_SHA384, GCERT_X509_ECDSA, GSEC_RSA_SHA384},
  {OID_ECDSA_SHA512, sizeof OID_ECDSA_SHA512, GCERT_X509_ECDSA, GSEC_RSA_SHA512},
  {OID_ECDSA_SHA3_224, sizeof OID_ECDSA_SHA3_224, GCERT_X509_ECDSA, GSEC_RSA_SHA3_224},
  {OID_ECDSA_SHA3_256, sizeof OID_ECDSA_SHA3_256, GCERT_X509_ECDSA, GSEC_RSA_SHA3_256},
  {OID_ECDSA_SHA3_384, sizeof OID_ECDSA_SHA3_384, GCERT_X509_ECDSA, GSEC_RSA_SHA3_384},
  {OID_ECDSA_SHA3_512, sizeof OID_ECDSA_SHA3_512, GCERT_X509_ECDSA, GSEC_RSA_SHA3_512},
  {OID_ECDSA_SHAKE128, sizeof OID_ECDSA_SHAKE128, GCERT_X509_ECDSA, GSEC_RSA_SHAKE128},
  {OID_ECDSA_SHAKE256, sizeof OID_ECDSA_SHAKE256, GCERT_X509_ECDSA, GSEC_RSA_SHAKE256},
};

static const unsigned char OID_ED25519[] = {0x2b, 0x65, 0x70};
static const unsigned char OID_ED448[] = {0x2b, 0x65, 0x71};

/* The ECDSA key kinds, with the width of a coordinate and of half a
 * signature, and the primitive that verifies. */
static const struct {
  uint32_t key;
  size_t width;
  GSEC_Result (*verify_digest)(const void *, const void *, size_t,
      const void *);
} ECDSA_KEYS[] = {
  {GCERT_X509_P256, 32, gsec_ecdsa_p256_verify_digest},
  {GCERT_X509_P384, 48, gsec_ecdsa_p384_verify_digest},
  {GCERT_X509_P521, 66, gsec_ecdsa_p521_verify_digest},
  {GCERT_X509_BRAINPOOLP256R1, 32, gsec_ecdsa_brainpoolp256r1_verify_digest},
  {GCERT_X509_BRAINPOOLP384R1, 48, gsec_ecdsa_brainpoolp384r1_verify_digest},
  {GCERT_X509_BRAINPOOLP512R1, 64, gsec_ecdsa_brainpoolp512r1_verify_digest},
};

#define ECDSA_KEY_COUNT (sizeof ECDSA_KEYS / sizeof ECDSA_KEYS[0])

/* The row of @p key, or ECDSA_KEY_COUNT. */
static size_t ecdsa_row(uint32_t key) {
  size_t i;

  for (i = 0; i < ECDSA_KEY_COUNT && ECDSA_KEYS[i].key != key; i++) {
  }
  return i;
}

int x509_is_ecdsa_key(uint32_t key) {
  return ecdsa_row(key) != ECDSA_KEY_COUNT;
}

GSEC_Result x509_ecdsa_verify_digest(uint32_t key, const void * point,
    const void * digest, size_t digest_len, const void * sig) {
  size_t row = ecdsa_row(key);

  if (row == ECDSA_KEY_COUNT) {
    return GSEC_ERR_INVALID;
  }
  return ECDSA_KEYS[row].verify_digest(point, digest, digest_len, sig);
}

static GCERT_Result null_param(const unsigned char ** p, size_t * left) {
  GCERT_Der param;
  GCERT_Result result;

  if (*left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(p, left, &param);
  if (result != GCERT_OK || *left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (!gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) || param.value_len != 0) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

GCERT_Result x509_sig_alg(const GCERT_Der * alg, uint32_t * key, uint32_t * hash,
    GCERT_PssParams * pss) {
  const unsigned char * p;
  size_t left;
  GCERT_Der oid;
  GCERT_Result result;
  size_t i;

  *key = 0;
  *hash = 0;
  memset(pss, 0, sizeof *pss);
  if (!gcert_der_is(alg, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = alg->value;
  left = alg->value_len;
  result = gcert_der_next(&p, &left, &oid);
  if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  /* RFC 4055 3.1: in a signature's identifier the parameters are there. */
  if (gcert_der_oid_is(&oid, gcert_oid_rsa_pss, sizeof gcert_oid_rsa_pss)) {
    if (left == 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_pss_params_read(p, left, pss);
    if (result != GCERT_OK) {
      return result;
    }
    *key = GCERT_X509_RSA_PSS;
    *hash = pss->hash;
    return GCERT_OK;
  }
  for (i = 0; i < sizeof SIGNATURES / sizeof SIGNATURES[0]; i++) {
    if (!gcert_der_oid_is(&oid, SIGNATURES[i].oid, SIGNATURES[i].oid_len)) {
      continue;
    }
    *key = SIGNATURES[i].key;
    *hash = SIGNATURES[i].hash;
    /* A SHAKE under RSA is RSASSA-PSS, whose identifier takes none. */
    if (*key == GCERT_X509_RSA && !gcert_digest_is_shake(*hash)) {
      return null_param(&p, &left);
    }
    return left != 0 ? GCERT_ERR_CORRUPT : GCERT_OK;
  }
  if (gcert_der_oid_is(&oid, OID_ED25519, sizeof OID_ED25519)) {
    *key = GCERT_X509_ED25519;
    if (left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    return GCERT_OK;
  } else if (gcert_der_oid_is(&oid, OID_ED448, sizeof OID_ED448)) {
    /* RFC 8410 section 3: the parameters are absent. */
    if (left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    *key = GCERT_X509_ED448;
    return GCERT_OK;
  } else {
    const GCERT_PqSig * s = gcert_pqsig_by_oid(&oid);
    if (s == NULL) {
      return GCERT_ERR_UNSUPPORTED;
    }
    /* RFC 9881 section 3 and RFC 9909 section 3: the parameters are absent. */
    if (left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    *key = s->kind;
    return GCERT_OK;
  }
}

/* A P-521 half: the order is 521 bits. */
#define ECDSA_WIDEST 66u

static GCERT_Result ecdsa_raw(const unsigned char * bits, size_t bits_len,
    size_t width, unsigned char * raw) {
  GCERT_Der seq;
  GCERT_Der num;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  const unsigned char * be;
  size_t be_len;
  size_t i;

  result = gcert_der_tlv(bits, bits_len, &seq);
  if (result != GCERT_OK || seq.total_len != bits_len ||
      !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  for (i = 0; i < width * 2u; i++) {
    raw[i] = 0;
  }
  for (i = 0; i < 2; i++) {
    size_t j;
    unsigned char * dest;
    result = gcert_der_next(&p, &left, &num);
    if (result != GCERT_OK) {
      return result;
    }
    result = gcert_der_unsigned(&num, &be, &be_len);
    if (result == GCERT_OK && be_len > width && be_len <= ECDSA_WIDEST) {
      /* An integer wider than the curve this signature is read for, but no
       * wider than the widest curve here: another curve's signature, not a
       * malformed certificate. */
      return GCERT_ERR_UNSUPPORTED;
    }
    if (result != GCERT_OK || be_len == 0 || be_len > width) {
      return GCERT_ERR_CORRUPT;
    }
    dest = raw + i * width + (width - be_len);
    for (j = 0; j < be_len; j++) {
      dest[j] = be[j];
    }
  }
  if (left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

GCERT_Result x509_sig_bits(uint32_t key, const unsigned char * bits,
    size_t bits_len, const unsigned char ** sig, size_t * sig_len,
    unsigned char raw[132]) {
  if (key == GCERT_X509_RSA || key == GCERT_X509_RSA_PSS ||
      key == GCERT_X509_ED25519 || key == GCERT_X509_ED448 ||
      gcert_pqsig_by_kind(key) != NULL) {
    *sig = bits;
    *sig_len = bits_len;
    return GCERT_OK;
  }
  /* The algorithm identifier names a hash and not a curve, so a certificate's
   * signature is read at the widest curve's size and cut to the issuer's when
   * the issuer is known. */
  if (x509_is_ecdsa_key(key) || key == GCERT_X509_ECDSA) {
    size_t width = key == GCERT_X509_ECDSA
        ? ECDSA_WIDEST : ECDSA_KEYS[ecdsa_row(key)].width;
    GCERT_Result result = ecdsa_raw(bits, bits_len, width, raw);
    if (result != GCERT_OK) {
      return result;
    }
    *sig = raw;
    *sig_len = width * 2u;
    return GCERT_OK;
  }
  return GCERT_ERR_UNSUPPORTED;
}

/* The signature is r and s at the widest curve's width, and the hash is the
 * algorithm identifier's: any curve here may sign with any of the three. */
static GCERT_Result ecdsa_verify(uint32_t key, uint32_t hash,
    const unsigned char * sig, size_t sig_len, const unsigned char * tbs,
    size_t tbs_len, const GCERT_X509 * issuer) {
  unsigned char digest[GCERT_DIGEST_MAX];
  unsigned char cut[2u * ECDSA_WIDEST] = {0};
  size_t digest_len;
  size_t width;
  size_t i;

  if (key != GCERT_X509_ECDSA || sig_len != 2u * ECDSA_WIDEST) {
    return GCERT_ERR_MISMATCH;
  }
  /* An identifier that names MD5 or SHA-1 under ECDSA is not one read. */
  digest_len = gcert_digest_len(hash);
  if (digest_len < 28u) {
    return GCERT_ERR_UNSUPPORTED;
  }
  {
    GCERT_Result result = gcert_digest(hash, tbs, tbs_len, digest);
    if (result != GCERT_OK) {
      return result;
    }
  }
  width = ECDSA_KEYS[ecdsa_row(issuer->key)].width;
  for (i = 0; i < ECDSA_WIDEST - width; i++) {
    /* Wider than the issuer's order, so it was not made with this key. */
    if (sig[i] != 0 || sig[ECDSA_WIDEST + i] != 0) {
      return GCERT_ERR_MISMATCH;
    }
  }
  for (i = 0; i < width; i++) {
    cut[i] = sig[ECDSA_WIDEST - width + i];
    cut[width + i] = sig[2u * ECDSA_WIDEST - width + i];
  }
  return gcert_from_gsec(x509_ecdsa_verify_digest(issuer->key, issuer->point,
      digest, digest_len, cut));
}

GCERT_Result x509_pqsig_verify(const GCERT_PqSig * s, const unsigned char * pk,
    size_t pk_len, const void * msg, size_t msg_len, const void * sig, size_t sig_len) {
  GSEC_Result made;

  if (sig_len != s->sig_len || pk_len != s->pk_len) {
    return GCERT_ERR_MISMATCH;
  }
  made = gcert_pqsig_verify(s, pk, pk_len, msg, msg_len, sig, sig_len);
  /* An ML-DSA hint that is not a hint's one encoding is a signature that does
   * not verify, not a corrupt file: the file parsed. */
  return made == GSEC_ERR_CORRUPT ? GCERT_ERR_MISMATCH : gcert_from_gsec(made);
}

GCERT_Result x509_sig_verify(uint32_t key, uint32_t hash,
    const GCERT_PssParams * pss, const unsigned char * sig, size_t sig_len,
    const unsigned char * tbs, size_t tbs_len,
    const GCERT_X509 * issuer) {
  if (issuer == NULL || tbs == NULL || sig == NULL || issuer->key == 0) {
    return GCERT_ERR_INVALID;
  }
  if (x509_is_ecdsa_key(issuer->key)) {
    return ecdsa_verify(key, hash, sig, sig_len, tbs, tbs_len, issuer);
  }
  if (key == GCERT_X509_RSA_PSS) {
    GSEC_Result made;
    /* RFC 4055 1.2 and 3.3: either RSA key, within an RSASSA-PSS key's
     * parameters. */
    if ((issuer->key != GCERT_X509_RSA && issuer->key != GCERT_X509_RSA_PSS) ||
        (issuer->key == GCERT_X509_RSA_PSS &&
            !gcert_pss_allows(&issuer->key_pss, pss))) {
      return GCERT_ERR_MISMATCH;
    }
    made = gsec_rsa_pss_verify(pss->hash, pss->mgf_hash, issuer->n,
        issuer->n_len, issuer->e, issuer->e_len, tbs, tbs_len, sig, sig_len,
        pss->salt_len);
    return gcert_from_gsec(made);
  }
  if (key != issuer->key) {
    return GCERT_ERR_MISMATCH;
  }
  if (issuer->key == GCERT_X509_RSA && gcert_digest_is_shake(hash)) {
    return gcert_from_gsec(gsec_rsa_pss_verify(hash, hash, issuer->n,
        issuer->n_len, issuer->e, issuer->e_len, tbs, tbs_len, sig, sig_len,
        gcert_digest_len(hash)));
  }
  if (issuer->key == GCERT_X509_RSA) {
    return gcert_from_gsec(gsec_rsa_pkcs1_v15_verify(hash, issuer->n, issuer->n_len, issuer->e,
        issuer->e_len, tbs, tbs_len, sig, sig_len));
  }
  if (issuer->key == GCERT_X509_ED25519) {
    /* The primitive reads 64 bytes whatever the certificate carried. */
    if (sig_len != 64u) {
      return GCERT_ERR_MISMATCH;
    }
    return gcert_from_gsec(gsec_ed25519_verify(issuer->point, tbs, tbs_len, sig));
  }
  if (issuer->key == GCERT_X509_ED448) {
    GSEC_Result made;
    if (sig_len != GSEC_ED448_SIG_LEN) {
      return GCERT_ERR_MISMATCH;
    }
    made = gsec_ed448_verify(issuer->point, tbs, tbs_len, sig);
    /* Bytes that encode no point or scalar do not verify. */
    return made == GSEC_ERR_INVALID ? GCERT_ERR_MISMATCH : gcert_from_gsec(made);
  }
  {
    const GCERT_PqSig * s = gcert_pqsig_by_kind(issuer->key);
    if (s != NULL) {
      return x509_pqsig_verify(s, issuer->point, issuer->point_len, tbs, tbs_len, sig, sig_len);
    }
  }
  return GCERT_ERR_UNSUPPORTED;
}
