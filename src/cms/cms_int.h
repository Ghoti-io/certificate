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
 * What the CMS verifier and builder share: the object identifiers and the
 * algorithms they name. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_CMS_INT_H
#define GHOTI_IO_GCERT_CMS_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/der.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest digest computed here. */
#define GCERT_CMS_DIGEST_MAX 64u

/** An object identifier's content octets. */
typedef struct GCERT_CmsOid {
  const unsigned char * p;
  size_t len;
} GCERT_CmsOid;

extern const GCERT_CmsOid gcert_cms_oid_data;
extern const GCERT_CmsOid gcert_cms_oid_signed_data;
extern const GCERT_CmsOid gcert_cms_oid_content_type;
extern const GCERT_CmsOid gcert_cms_oid_message_digest;
extern const GCERT_CmsOid gcert_cms_oid_signing_time;
extern const GCERT_CmsOid gcert_cms_oid_countersignature;
extern const GCERT_CmsOid gcert_cms_oid_signing_certificate;
extern const GCERT_CmsOid gcert_cms_oid_signing_certificate_v2;
extern const GCERT_CmsOid gcert_cms_oid_algorithm_protection;
extern const GCERT_CmsOid gcert_cms_oid_signature_timestamp;
extern const GCERT_CmsOid gcert_cms_oid_revocation_archival;
extern const GCERT_CmsOid gcert_cms_oid_ocsp_response;

int gcert_cms_oid_is(const unsigned char * p, size_t len, GCERT_CmsOid oid);

/** The digest algorithm an AlgorithmIdentifier names, as a GSEC_RSA_* id; 0
 * for one that is not computed here, or parameters that are not absent or, for
 * MD5, SHA-1 and SHA-2, NULL (RFC 5754 2, RFC 3370 2.1, RFC 9688 2, RFC 8702
 * 2). */
uint32_t gcert_cms_hash_of(const GCERT_CmsAlgorithm * algorithm);

/** The identifier of a digest, or NULL oid for an id this does not know. */
GCERT_CmsOid gcert_cms_hash_oid(uint32_t hash);

/** The length of a digest; 0 for an unknown id. */
size_t gcert_cms_hash_len(uint32_t hash);

/** Digest @p len octets. ::GCERT_ERR_INVALID for an unknown id. */
GCERT_Result gcert_cms_hash(uint32_t hash, const void * data, size_t len,
    unsigned char out[GCERT_CMS_DIGEST_MAX]);

/** ecdsa-with-* for a digest; a NULL oid for one that has none. */
GCERT_CmsOid gcert_cms_ecdsa_oid(uint32_t hash);

/** What a SignerInfo's signatureAlgorithm says. */
typedef struct GCERT_CmsSigAlg {
  uint32_t key;     ///< ::GCERT_X509_RSA, ::GCERT_X509_ECDSA, ::GCERT_X509_ED25519, ::GCERT_X509_ED448 or a pure ML-DSA or SLH-DSA kind.
  uint32_t hash;    ///< The digest the identifier names; 0 when it names none.
  int pss;
  uint32_t mgf_hash;
  size_t salt_len;
} GCERT_CmsSigAlg;

/** ::GCERT_ERR_UNSUPPORTED for an algorithm, or parameters, not verified
 * here. */
GCERT_Result gcert_cms_sig_alg(const GCERT_CmsAlgorithm * algorithm,
    GCERT_CmsSigAlg * out);

/** 1 when two AlgorithmIdentifiers say the same: absent and NULL parameters
 * alike, and RSASSA-PSS defaults whether written or not (RFC 6211 3). */
int gcert_cms_same_algorithm(const GCERT_CmsAlgorithm * a,
    const GCERT_CmsAlgorithm * b);

/** The one value of the signed attribute of type @p type in the DER SET OF at
 * @p input. 0 without one, 1 with one, -1 for one that is repeated, has not
 * one value or cannot be read. */
int gcert_cms_attribute_value(const unsigned char * input, size_t len,
    GCERT_CmsOid type, GCERT_Der * value);

/** 1 when @p data is a SET of Attributes, in BER or DER, with content-type
 * and message-digest among them. */
int gcert_cms_looks_like_attributes(const unsigned char * data, size_t len);

/** What is kept while the certificates that match a signer identifier are
 * gone through. Zero it. */
typedef struct GCERT_CmsPick {
  const unsigned char * first;  ///< The first that matched.
  size_t first_len;
  const unsigned char * chosen; ///< The first the signed attributes endorse.
  size_t chosen_len;
  int several;                  ///< A different certificate matched too.
  int several_chosen;           ///< A different one is endorsed too.
} GCERT_CmsPick;

/** Add a certificate that matches. The pointer is kept, not the octets. */
void gcert_cms_pick_add(GCERT_CmsPick * pick, const unsigned char * der,
    size_t len, int is_endorsed);

/** The bits of an RSA modulus. */
size_t gcert_cms_modulus_bits(const unsigned char * n, size_t n_len);

/** The least length of a digest for an ML-DSA or SLH-DSA key of this kind, as
 * RFC 9882 3.3 and RFC 9814 4 give it; 0 for any other key. */
size_t gcert_cms_pq_digest_min(uint32_t key);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CMS_INT_H */
