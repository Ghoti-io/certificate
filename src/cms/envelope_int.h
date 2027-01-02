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
 * What the reader, the decryption and the builder of encrypted messages share.
 * Not a public header.
 */

#ifndef GHOTI_IO_GCERT_CMS_ENVELOPE_INT_H
#define GHOTI_IO_GCERT_CMS_ENVELOPE_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/envelope.h>

#include "cms_int.h"
#include "parse_int.h"

#include <ghoti.io/security/core.h>

#include <stddef.h>
#include <stdint.h>

struct GCERT_CmsEnvelope {
  GCERT_CmsArena arena; /* the first member, as a message's must be */
  GCERT_CmsEnvelopedData data;
  uint32_t max_iterations; /* GCERT_Limits::max_pbe_iterations at the parse */
  uint32_t min_tag_len;    /* GCERT_Limits::min_cms_tag_len, 0 resolved */
};

/** The longest content key taken: RC4's here, longer than any AES key. */
#define GCERT_CMS_CEK_MAX 128u

typedef enum GCERT_CmsMode {
  GCERT_CMS_MODE_AES_CBC,
  GCERT_CMS_MODE_AES_GCM,
  GCERT_CMS_MODE_DES3,
  GCERT_CMS_MODE_DES,
  GCERT_CMS_MODE_RC2,
  GCERT_CMS_MODE_RC4,
  GCERT_CMS_MODE_CHACHA20_POLY1305,
  GCERT_CMS_MODE_AES_CCM
} GCERT_CmsMode;

typedef struct GCERT_CmsCipherInfo {
  const unsigned char * oid;
  size_t oid_len;
  GCERT_CmsMode mode;
  size_t key_len; /**< For RC2 and RC4, the usual one. */
} GCERT_CmsCipherInfo;

/** NULL for a content cipher that is not decrypted here. */
const GCERT_CmsCipherInfo * gcert_cms_env_cipher(const unsigned char * oid,
    size_t len);

/**
 * CCMParameters (RFC 5084 3.1), from the DER the parse made of them: a nonce of
 * 7 to 13 octets and aes-ICVlen, DEFAULT 12, one of 4, 6, 8, 10, 12, 14 and
 * 16. @p nonce points into the parameters. ::GCERT_ERR_CORRUPT otherwise.
 */
GCERT_Result gcert_cms_env_ccm_parameters(const GCERT_CmsAlgorithm * algorithm,
    const unsigned char ** nonce, size_t * nonce_len, size_t * tag_len);

typedef struct GCERT_CmsWrapInfo {
  const unsigned char * oid;
  size_t oid_len;
  size_t key_len;
  int des3;
} GCERT_CmsWrapInfo;

/** NULL for a key wrap that is not done here. */
const GCERT_CmsWrapInfo * gcert_cms_env_wrap(const unsigned char * oid,
    size_t len);

/** RFC 3394. @p out has room for @p len + 8. */
GCERT_Result gcert_cms_wrap_aes(const unsigned char * kek, size_t kek_len,
    const unsigned char * in, size_t len, unsigned char * out);
/** RFC 3394. @p out has room for @p len - 8. ::GCERT_ERR_MISMATCH when the
 * check value is not right, with @p out wiped. */
GCERT_Result gcert_cms_unwrap_aes(const unsigned char * kek, size_t kek_len,
    const unsigned char * in, size_t len, unsigned char * out);
/** The longest wrapped key of a password recipient: a count of 255, three
 * check octets and the key, to a whole block of sixteen. */
#define GCERT_CMS_PWRI_MAX 272u

/** A CBC cipher, by key: AES when @p des3 is 0, and three-key Triple DES. */
GCERT_Result gcert_cms_pwri_wrap(const unsigned char * kek, size_t kek_len,
    const unsigned char * iv, const unsigned char * cek, size_t cek_len,
    unsigned char * out, size_t * out_len);
/** RFC 3211 2.3.2. @p len is a whole number of blocks, at least two and at
 * most ::GCERT_CMS_PWRI_MAX; @p out has room for ::GCERT_CMS_CEK_MAX.
 * ::GCERT_ERR_MISMATCH when the count or the check octets are not right. */
GCERT_Result gcert_cms_pwri_unwrap(const unsigned char * kek, size_t kek_len,
    int des3, const unsigned char * iv, const unsigned char * in, size_t len,
    unsigned char * out, size_t * out_len);

/** RFC 3217 3.2, of a three-key Triple DES key: 40 octets to 24. */
GCERT_Result gcert_cms_unwrap_des3(const unsigned char * kek,
    const unsigned char * in, size_t len, unsigned char * out);

/** The X9.63 key derivation (RFC 5753 7.1, SEC 1 3.6.1). */
GCERT_Result gcert_cms_env_kdf_x963(uint32_t hash, const unsigned char * z,
    size_t z_len, const unsigned char * info, size_t info_len,
    unsigned char * out, size_t out_len);

/** ECC-CMS-SharedInfo (RFC 5753 7.2), in DER, in a block from the allocator. */
GCERT_Result gcert_cms_env_shared_info(const GCERT_Allocator * allocator,
    const GCERT_CmsAlgorithm * wrap, const unsigned char * ukm, size_t ukm_len,
    int has_ukm, size_t kek_len, unsigned char ** out, size_t * out_len);

/** CMSORIforKEMOtherInfo (RFC 9629 5), likewise. */
GCERT_Result gcert_cms_env_kem_info(const GCERT_Allocator * allocator,
    const GCERT_CmsAlgorithm * wrap, size_t kek_len, const unsigned char * ukm,
    size_t ukm_len, int has_ukm, unsigned char ** out, size_t * out_len);

/** What a recipient's certificate says, pointing into it. */
typedef struct GCERT_CmsCert {
  const unsigned char * issuer; /**< The whole Name. */
  size_t issuer_len;
  const unsigned char * serial; /**< Without a leading zero octet. */
  size_t serial_len;
  const unsigned char * key_id; /**< The subject key identifier, or NULL. */
  size_t key_id_len;
  const unsigned char * key_oid;
  size_t key_oid_len;
  const unsigned char * key_parameter; /**< Contents of an OID parameter, or NULL. */
  size_t key_parameter_len;
  const unsigned char * key; /**< The subjectPublicKey octets. */
  size_t key_len;
} GCERT_CmsCert;

/** Read what a recipient is named and encrypted to by. Nothing is validated. */
GCERT_Result gcert_cms_env_cert(const void * der, size_t len,
    GCERT_CmsCert * out);

/* Algorithm identifiers both directions name. */
extern const GCERT_CmsOid gcert_cms_oid_rsa;
extern const GCERT_CmsOid gcert_cms_oid_rsa_oaep;
extern const GCERT_CmsOid gcert_cms_oid_mgf1;
extern const GCERT_CmsOid gcert_cms_oid_ec_public_key;
extern const GCERT_CmsOid gcert_cms_oid_hkdf_sha256;

/** One of ML-KEM's three parameter sets. */
typedef struct GCERT_CmsKem {
  GCERT_CmsOid oid;
  size_t ek_len;
  size_t dk_len;
  size_t ct_len;
  GSEC_Result (*encaps)(const void * ek, size_t ek_len, void * ct, void * ss);
  GSEC_Result (*decaps)(const void * dk, size_t dk_len, const void * ct,
      size_t ct_len, void * ss);
} GCERT_CmsKem;

/** NULL for an identifier that names none of them. */
const GCERT_CmsKem * gcert_cms_env_mlkem(const unsigned char * oid, size_t len);

/** A curve that keys are agreed on: a short Weierstrass curve, named by a
 * namedCurve parameter of id-ecPublicKey (RFC 5753), or X25519 or X448, each
 * named by an algorithm identifier of its own (RFC 8418). */
typedef struct GCERT_CmsCurve {
  GCERT_CmsOid oid;  /**< The namedCurve, or the Montgomery key algorithm. */
  uint32_t kind;     /**< The ::GCERT_X509_P256 or other key constant; 0 for X25519 and X448. */
  size_t width;      /**< Octets of a coordinate, and of the shared secret. */
  GSEC_Result (*keygen)(void * scalar, void * public_out);
  /** Takes the peer's x then y, or its u-coordinate. */
  GSEC_Result (*derive)(const void * scalar, const void * peer, void * out);
} GCERT_CmsCurve;

/** The widest of them: P-521's. */
#define GCERT_CMS_CURVE_MAX 66u

/** The curve of a namedCurve identifier; NULL for one not agreed on here. */
const GCERT_CmsCurve * gcert_cms_env_curve(const unsigned char * oid,
    size_t len);

/** X25519 or X448, of a key's algorithm identifier; NULL for neither. */
const GCERT_CmsCurve * gcert_cms_env_montgomery(const unsigned char * oid,
    size_t len);

/** The GSEC_HMAC_* id of a digest, for HKDF; 0 for one that has none here. */
uint32_t gcert_cms_env_hmac(uint32_t hash);

#endif /* GHOTI_IO_GCERT_CMS_ENVELOPE_INT_H */
