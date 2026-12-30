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
 * @file tsp.h
 *
 * RFC 3161 time-stamps, the side that asks for one and checks it: a
 * TimeStampReq is built, the caller sends it, the TimeStampResp is read, and
 * the TimeStampToken is verified. A token that travels alone (a PDF document
 * time-stamp, or the signature-time-stamp attribute of a CMS signature) is
 * verified the same way.
 *
 * **Nothing is fetched**, and there is no clock here. Issuing tokens (the
 * time-stamping authority's side: a trusted clock and serial numbers that are
 * never reused) is not part of this library.
 *
 * **Verifies is not trusted.** A report with no problems says that the token
 * is well made, that its signature verifies with a certificate that is for
 * time-stamping and nothing else, and that it stamps the data asked about.
 * Whether that certificate is to be believed is the caller's to find out, as
 * for any CMS signature: ::gcert_chain_build on it at the token's genTime,
 * with the certificates the token carries (::gcert_tsp_token_cms), and a
 * revocation check of that path.
 */

#ifndef GHOTI_IO_GCERT_TSP_H
#define GHOTI_IO_GCERT_TSP_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest request ::gcert_tsp_request_build writes. */
#define GCERT_TSP_REQUEST_MAX 256u

/** The longest nonce ::gcert_tsp_request_build takes, in octets. */
#define GCERT_TSP_NONCE_MAX 64u

/** The longest policy identifier ::gcert_tsp_request_build takes, in content
 *  octets. */
#define GCERT_TSP_POLICY_MAX 64u

/** What to ask a time-stamping authority for. Zero it, then set what
 *  applies. */
typedef struct GCERT_TspNewRequest {
  uint32_t hash;        ///< The digest's algorithm: a ::GSEC_RSA_SHA224 to ::GSEC_RSA_SHA3_512 id (SHA-2 or SHA-3). MD5 and SHA-1 are not asked for.
  const void * digest;  ///< The digest of what is to be stamped. The data itself is never sent.
  size_t digest_len;    ///< Its length, which must be the algorithm's.
  const void * policy;  ///< reqPolicy: an object identifier's content octets, or NULL for the authority's own.
  size_t policy_len;    ///< Length of @p policy, at most ::GCERT_TSP_POLICY_MAX.
  const void * nonce;   ///< A random number, big-endian, or NULL for none. It is what ties the answer to this request.
  size_t nonce_len;     ///< Length of @p nonce, at most ::GCERT_TSP_NONCE_MAX.
  int cert_req;         ///< Nonzero: the token is to carry the authority's certificate.
} GCERT_TspNewRequest;

/**
 * @brief Build a TimeStampReq (RFC 3161 2.4.1), in DER.
 *
 * To be sent as the caller likes (RFC 3161 3.4: an HTTP POST of type
 * `application/timestamp-query`). Keep the bytes: they are what the answer is
 * checked against (GCERT_TspVerifyInput::request).
 *
 * @param in What to ask. Not NULL.
 * @param out Receives the request. ::GCERT_TSP_REQUEST_MAX is always enough.
 * @param cap Room at @p out.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when @p cap is too small, with nothing
 *   written; or ::GCERT_ERR_INVALID for a NULL argument, a @p hash that is not
 *   a SHA-2 or SHA-3 id, a digest of another length, a policy that is not an
 *   object identifier, or a nonce or policy that is too long or empty.
 */
GCERT_API GCERT_Result gcert_tsp_request_build(const GCERT_TspNewRequest * in,
    void * out, size_t cap, size_t * out_len);

/** A TimeStampReq read. The pointers are into the bytes given. */
typedef struct GCERT_TspRequest {
  uint32_t hash;                ///< The imprint's algorithm as a ::GSEC_RSA_SHA256 or other id; 0 when not one that is computed here.
  const unsigned char * hash_oid; ///< Its object identifier.
  size_t hash_oid_len;          ///< Length of @p hash_oid.
  const unsigned char * digest; ///< hashedMessage.
  size_t digest_len;            ///< Length of @p digest.
  const unsigned char * policy; ///< reqPolicy, or NULL.
  size_t policy_len;            ///< Length of @p policy.
  const unsigned char * nonce;  ///< The nonce's magnitude without leading zeros, or NULL.
  size_t nonce_len;             ///< Length of @p nonce.
  int cert_req;                 ///< certReq.
} GCERT_TspRequest;

/**
 * @brief Read a TimeStampReq, DER, with nothing after it.
 *
 * @return ::GCERT_OK; ::GCERT_ERR_CORRUPT for bytes that are not one, a
 *   negative nonce, or a digest of another length than its known algorithm's;
 *   ::GCERT_ERR_UNSUPPORTED for a version that is not 1; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_tsp_request_parse(const void * der, size_t len,
    GCERT_TspRequest * out);

/** PKIStatus (RFC 3161 2.4.2). */
typedef enum GCERT_TspStatus {
  GCERT_TSP_GRANTED = 0,            ///< A token is here.
  GCERT_TSP_GRANTED_WITH_MODS,      ///< A token is here, not quite what was asked for.
  GCERT_TSP_REJECTION,              ///< Refused.
  GCERT_TSP_WAITING,                ///< Not done.
  GCERT_TSP_REVOCATION_WARNING,     ///< A revocation is imminent.
  GCERT_TSP_REVOCATION_NOTIFICATION ///< A revocation has happened.
} GCERT_TspStatus;

/* The bits of GCERT_TspResponse::fail_info: bit n of PKIFailureInfo. */
#define GCERT_TSP_FAIL_BAD_ALG (1u << 0)               ///< An algorithm not known or not accepted.
#define GCERT_TSP_FAIL_BAD_REQUEST (1u << 2)           ///< A transaction not permitted or supported.
#define GCERT_TSP_FAIL_BAD_DATA_FORMAT (1u << 5)       ///< The data submitted has the wrong format.
#define GCERT_TSP_FAIL_TIME_NOT_AVAILABLE (1u << 14)   ///< The authority has no time.
#define GCERT_TSP_FAIL_UNACCEPTED_POLICY (1u << 15)    ///< The policy asked for is not supported.
#define GCERT_TSP_FAIL_UNACCEPTED_EXTENSION (1u << 16) ///< An extension asked for is not supported.
#define GCERT_TSP_FAIL_ADD_INFO_NOT_AVAILABLE (1u << 17) ///< Additional information is not available.
#define GCERT_TSP_FAIL_SYSTEM_FAILURE (1u << 25)       ///< The authority's system failed.

/** A TimeStampResp read. The pointers are into the bytes given. */
typedef struct GCERT_TspResponse {
  GCERT_TspStatus status;      ///< What the authority said.
  uint32_t fail_info;          ///< `GCERT_TSP_FAIL_*` bits; 0 when there is no failInfo.
  const unsigned char * status_text; ///< The first string of statusString, UTF-8 as sent, unchecked and not NUL-terminated: text a stranger wrote. NULL without one.
  size_t status_text_len;      ///< Length of @p status_text.
  const unsigned char * token; ///< The TimeStampToken, to be read with ::gcert_tsp_token_parse; NULL when the status is neither granted.
  size_t token_len;            ///< Length of @p token.
} GCERT_TspResponse;

/**
 * @brief Read a TimeStampResp, with nothing after it. **Nothing in it is
 * verified**; the status is the authority's unsigned word.
 *
 * @param der The bytes, DER or BER.
 * @param len Their length.
 * @param out Receives the view. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_CORRUPT for bytes that are not one, a
 *   granted status without a token or another status with one;
 *   ::GCERT_ERR_UNSUPPORTED for a status or failInfo bit RFC 3161 does not
 *   define, which it says a client must treat as an error;
 *   ::GCERT_ERR_LIMIT past ::GCERT_CMS_BYTES_DEFAULT octets; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_tsp_response_parse(const void * der, size_t len,
    GCERT_TspResponse * out);

/** A parsed TimeStampToken. */
typedef struct GCERT_TspToken GCERT_TspToken;

/** The TSTInfo of a token. Unverified until ::gcert_tsp_token_verify says
 *  otherwise. The pointers are good while the token is. */
typedef struct GCERT_TspInfo {
  const unsigned char * policy;  ///< The policy the token was made under: an object identifier's content octets.
  size_t policy_len;             ///< Length of @p policy.
  uint32_t hash;                 ///< The imprint's algorithm as a ::GSEC_RSA_SHA256 or other id; 0 when not one that is computed here.
  const unsigned char * hash_oid; ///< Its object identifier.
  size_t hash_oid_len;           ///< Length of @p hash_oid.
  const unsigned char * imprint; ///< hashedMessage.
  size_t imprint_len;            ///< Length of @p imprint.
  const unsigned char * serial;  ///< serialNumber, unsigned magnitude.
  size_t serial_len;             ///< Length of @p serial.
  int64_t gen_time;              ///< genTime, seconds since 1970-01-01 UTC, the fraction dropped.
  uint32_t gen_time_nanos;       ///< The fraction, in nanoseconds; digits past the ninth are dropped.
  int has_accuracy;              ///< 1 when the token states its accuracy.
  uint32_t accuracy_seconds;     ///< 0 when absent.
  uint32_t accuracy_millis;      ///< 0 when absent, else 1 to 999.
  uint32_t accuracy_micros;      ///< 0 when absent, else 1 to 999.
  int ordering;                  ///< ordering.
  const unsigned char * nonce;   ///< The nonce's magnitude without leading zeros, or NULL.
  size_t nonce_len;              ///< Length of @p nonce.
  const unsigned char * tsa;     ///< tsa, one GeneralName in DER, or NULL: the authority's unverified hint of its own name.
  size_t tsa_len;                ///< Length of @p tsa.
  const unsigned char * extensions; ///< The contents of extensions, or NULL.
  size_t extensions_len;         ///< Length of @p extensions.
  int critical_extension;        ///< 1 when an extension is marked critical. None is understood here.
} GCERT_TspInfo;

/**
 * @brief Read a TimeStampToken: a CMS SignedData over a TSTInfo.
 *
 * Reading verifies nothing. The bytes are read as ::gcert_cms_parse reads
 * them, within the same bounds, and copied.
 *
 * @param allocator NULL for the default.
 * @param data The token: GCERT_TspResponse::token, one value of a
 *   signature-time-stamp attribute, or the contents of a PDF document
 *   time-stamp.
 * @param len Its length.
 * @param flags 0, or ::GCERT_CMS_ZERO_PADDED for a PDF file's padding.
 * @param limits NULL for the defaults.
 * @param out Receives the token, to be freed with ::gcert_tsp_token_free;
 *   NULL on any failure.
 * @return ::GCERT_OK; what ::gcert_cms_parse returns; ::GCERT_ERR_FORMAT for a
 *   SignedData over another content type than id-ct-TSTInfo;
 *   ::GCERT_ERR_CORRUPT for a detached one or a TSTInfo that is not one; or
 *   ::GCERT_ERR_UNSUPPORTED for a TSTInfo of another version than 1.
 */
GCERT_API GCERT_Result gcert_tsp_token_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_TspToken ** out);

/** @brief The token's TSTInfo; NULL when @p token is NULL. */
GCERT_API const GCERT_TspInfo * gcert_tsp_token_info(const GCERT_TspToken * token);

/** @brief The token as a CMS message, for its certificates, CRLs and signer;
 *  NULL when @p token is NULL. It is the token's, and is not to be freed. */
GCERT_API const GCERT_Cms * gcert_tsp_token_cms(const GCERT_TspToken * token);

/** @brief Wipe and free a token. NULL is allowed. */
GCERT_API void gcert_tsp_token_free(GCERT_TspToken * token);

/* The bits of GCERT_TspReport::problems. With none, the token verifies. */
/** The token has not exactly one signer (RFC 3161 2.4.2). */
#define GCERT_TSP_PROBLEM_SIGNERS 0x0001u
/** The signature does not verify over the TSTInfo: GCERT_TspReport::signer says why. */
#define GCERT_TSP_PROBLEM_SIGNATURE 0x0002u
/** No signingCertificate or signingCertificateV2 attribute names the signer's certificate (RFC 3161 2.4.2, RFC 5816). */
#define GCERT_TSP_PROBLEM_NO_SIGNING_CERTIFICATE 0x0004u
/** The certificate's extendedKeyUsage is not a critical one naming id-kp-timeStamping and nothing else (RFC 3161 2.3). */
#define GCERT_TSP_PROBLEM_KEY_PURPOSE 0x0008u
/** The certificate has a keyUsage with neither digitalSignature nor nonRepudiation (RFC 5280 4.2.1.12). */
#define GCERT_TSP_PROBLEM_KEY_USAGE 0x0010u
/** genTime is outside the certificate's validity period. */
#define GCERT_TSP_PROBLEM_GEN_TIME 0x0020u
/** The tsa field names no subject name of the certificate (RFC 3161 2.4.2). */
#define GCERT_TSP_PROBLEM_TSA_NAME 0x0040u
/** A critical TSTInfo extension. */
#define GCERT_TSP_PROBLEM_CRITICAL_EXTENSION 0x0080u
/** The imprint is not that of the request, of the data or of the digest given. */
#define GCERT_TSP_PROBLEM_IMPRINT 0x0100u
/** Nothing was given to compare the imprint with, or its algorithm is not computed here: the token is not known to stamp anything in particular. */
#define GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED 0x0200u
/** The request had a nonce and the token has another, or none. */
#define GCERT_TSP_PROBLEM_NONCE 0x0400u
/** The request named a policy and the token's is another. */
#define GCERT_TSP_PROBLEM_POLICY 0x0800u
/** The request asked for the certificate (certReq) and the token does not carry it. */
#define GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT 0x1000u
/** The imprint or the signature rests on MD5, or on SHA-1 where
 *  GCERT_TspVerifyInput::allow_sha1 is 0: which, GCERT_TspReport::weaknesses
 *  and GCERT_CmsSignerReport::weaknesses say. */
#define GCERT_TSP_PROBLEM_WEAK_ALGORITHM 0x2000u

/** For GCERT_TspReport::weaknesses: the imprint is MD5 or SHA-1. The
 *  signature's own weaknesses are GCERT_CmsSignerReport::weaknesses. */
#define GCERT_TSP_WEAK_IMPRINT 0x01u

/** For GCERT_TspReport::notes: the request did not ask for certificates and
 *  the token carries some, which RFC 3161 2.4.1 says it must not. */
#define GCERT_TSP_NOTE_CERTIFICATES_NOT_ASKED 0x01u

/** What a token is checked against. Zero it, then set what applies; at least
 *  one of @p request, @p data and @p digest is needed for the token to stamp
 *  anything (::GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED). All that are given are
 *  compared. */
typedef struct GCERT_TspVerifyInput {
  const void * request;   ///< The TimeStampReq the token answers, as sent: its imprint, nonce, policy and certReq are checked.
  size_t request_len;     ///< Length of @p request.
  const void * data;      ///< The stamped data itself, or NULL. It is digested with the token's algorithm.
  size_t data_len;        ///< Length of @p data.
  const void * digest;    ///< Its digest, or NULL; GCERT_TspInfo::hash says by which algorithm to make it.
  size_t digest_len;      ///< Length of @p digest.
  uint32_t digest_hash;   ///< The algorithm of @p digest, as a ::GSEC_RSA_SHA256 or other id.
  const void * signer_certificate; ///< The authority's certificate, when the token does not carry it; NULL otherwise.
  size_t signer_certificate_len;   ///< Length of @p signer_certificate.
  const GCERT_CmsValue * certificates; ///< Further certificates to look in for the signer's.
  size_t certificate_count;            ///< How many.
  /**
   * 1 to take SHA-1, in the imprint and in the signature, for what it was:
   * time-stamps made with it are still found in old PDF files. MD5 is a
   * problem whatever this says (RFC 6151). Collisions can be made for SHA-1
   * too, so a token taken this way dates a document only as far as the caller
   * has other reason to believe it.
   */
  int allow_sha1;
} GCERT_TspVerifyInput;

/** What ::gcert_tsp_token_verify found. */
typedef struct GCERT_TspReport {
  unsigned problems;   ///< `GCERT_TSP_PROBLEM_*` bits; 0 is a token that verifies, which is not trust.
  unsigned weaknesses; ///< `GCERT_TSP_WEAK_*` bits.
  unsigned notes;      ///< `GCERT_TSP_NOTE_*` bits.
  GCERT_CmsSignerReport signer; ///< The CMS signature: its certificate, in DER, is what to build a path from at genTime.
} GCERT_TspReport;

/**
 * @brief Verify a token (RFC 3161 2.2 to 2.4, RFC 5816): its signature, the
 * signing certificate attribute, the signer's key purpose, and that it stamps
 * what @p input names.
 *
 * Every check is made and reported, whatever else failed, except those that
 * need a certificate when none was found. It does not decide trust: see the
 * top of this file. The accuracy, the policy and genTime are the token's to
 * state (::gcert_tsp_token_info) and the caller's to judge.
 *
 * @param token The token. Not NULL.
 * @param input What to check it against. NULL is an empty one.
 * @param report Always written. Not NULL.
 * @return ::GCERT_OK when the report was made, whatever it says;
 *   ::GCERT_ERR_CORRUPT or ::GCERT_ERR_UNSUPPORTED for a request that
 *   ::gcert_tsp_request_parse refuses; ::GCERT_ERR_INVALID for a NULL
 *   argument, a pointer and length that disagree, or a digest of another
 *   length than its algorithm's; ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_tsp_token_verify(const GCERT_TspToken * token,
    const GCERT_TspVerifyInput * input, GCERT_TspReport * report);

/**
 * @brief Verify a signature time-stamp (RFC 3161 appendix A) as one of
 * @p signer's: ::gcert_tsp_token_verify with the stamped data being
 * GCERT_CmsSigner::signature.
 *
 * The token is a value of an unsigned attribute that
 * ::gcert_cms_signature_timestamp_next gives. **A token that verifies says
 * that this signature existed at its genTime**, and no more: the signature
 * itself is checked with ::gcert_cms_verify_signer, and the authority's
 * certificate is still to be trusted.
 *
 * @param token The token. Not NULL.
 * @param signer The signer whose signature it stamps. Not NULL.
 * @param input As for ::gcert_tsp_token_verify, but its @p data and @p digest
 *   must be NULL. NULL is an empty one.
 * @param report Always written. Not NULL.
 * @return As ::gcert_tsp_token_verify.
 */
GCERT_API GCERT_Result gcert_tsp_token_verify_signature(
    const GCERT_TspToken * token, const GCERT_CmsSigner * signer,
    const GCERT_TspVerifyInput * input, GCERT_TspReport * report);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_TSP_H */
