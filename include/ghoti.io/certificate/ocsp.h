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
 * @file ocsp.h
 *
 * A basic OCSP response, as RFC 6960 specifies it, and the request that
 * asks for one.
 *
 * Parsing, the signature check and the request builder live here.
 * Fetching does not: the request is bytes for the caller to send, and the
 * response is bytes the caller received. A critical extension this parser
 * does not understand is rejected: the response's own at parse time, and
 * the answered SingleResponse's by ::gcert_ocsp_status and
 * ::gcert_ocsp_check, which is where a per-entry one can matter. Every
 * SingleResponse is parsed strictly for its syntax, whichever certificate it
 * is about: the entries are under the signature, which the check verifies
 * first, so only the responder can make one malformed, and a response with
 * a malformed entry is malformed. The one thing left unexamined on another
 * certificate's entry is a critical extension, which says nothing about the
 * certificate asked about. The pointers address the
 * caller's buffer, except an ECDSA signature, which is copied into the
 * result.
 *
 * Which key signed the response, and whether that key may speak for the
 * issuer (the issuer itself, a responder it delegated to, or one the
 * caller trusts locally), is ::gcert_ocsp_check's question, in
 * revocation.h. This file exposes what that check reads: the ResponderID,
 * the certificates the response carries, and the nonce.
 */

#ifndef GHOTI_IO_GCERT_OCSP_H
#define GHOTI_IO_GCERT_OCSP_H

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The certificate is not revoked. */
#define GCERT_OCSP_GOOD 0u

/** The certificate is revoked. */
#define GCERT_OCSP_REVOKED 1u

/** The responder does not know the certificate. */
#define GCERT_OCSP_UNKNOWN 2u

/** A ResponderID that names the responder (byName, RFC 6960 4.2.1). */
#define GCERT_OCSP_BY_NAME 1u

/** A ResponderID that is the SHA-1 hash of the responder's key (byKey). */
#define GCERT_OCSP_BY_KEY 2u

/** The length of a nonce ::gcert_ocsp_request_build writes: RFC 8954 2.1. */
#define GCERT_OCSP_NONCE_LEN 32u

/** The longest nonce a response may carry, and a caller may pass: RFC 8954 2.1. */
#define GCERT_OCSP_NONCE_MAX 32u

/** Enough for any request ::gcert_ocsp_request_build writes. */
#define GCERT_OCSP_REQUEST_MAX 512u

/**
 * Largest OCSP response this library reads, in bytes. A response is a
 * signature and, when a delegated responder signed it, that responder's
 * certificate: with SLH-DSA each is up to about 50 KiB, so this is larger
 * than ::GCERT_X509_DER_MAX.
 */
#define GCERT_OCSP_DER_MAX 262144u

/**
 * @brief A parsed basic OCSP response. The view is valid while the DER is.
 */
typedef struct GCERT_Ocsp {
  const unsigned char * tbs;      ///< The signed ResponseData, header included.
  size_t tbs_len;                 ///< Length of @p tbs.
  uint32_t sig_key;               ///< Signature kind: ::GCERT_X509_RSA, ::GCERT_X509_RSA_PSS, ::GCERT_X509_ECDSA, ::GCERT_X509_ED25519, ::GCERT_X509_ED448, an ML-DSA one (::GCERT_X509_MLDSA44) or an SLH-DSA one (::GCERT_X509_SLHDSA_SHA2_128S).
  uint32_t sig_hash;              ///< Signature digest, a ::GSEC_RSA_SHA256 or other id.
  GCERT_PssParams sig_pss;        ///< The parameters when @p sig_key is ::GCERT_X509_RSA_PSS; zeros otherwise.
  const unsigned char * sig;      ///< The signature bits (for ECDSA, see @p ecdsa_raw).
  size_t sig_len;                 ///< Length of @p sig.
  unsigned char ecdsa_raw[132];   ///< An ECDSA signature as r then s, each zero-padded to 66 bytes (P-521's width): the signature does not say which curve made it.
  const unsigned char * responses; ///< The single responses, as they sit in the DER.
  size_t responses_len;           ///< Length of @p responses.
  /** producedAt, as seconds since 1970-01-01 UTC. */
  int64_t produced_at;
  uint32_t responder_id_kind;     ///< ::GCERT_OCSP_BY_NAME or ::GCERT_OCSP_BY_KEY; see ::gcert_ocsp_responder_id.
  const unsigned char * responder_id; ///< byName: the Name, whole SEQUENCE. byKey: the 20-octet SHA-1 hash.
  size_t responder_id_len;        ///< Length of @p responder_id.
  const unsigned char * certs;    ///< The contents of `certs`' SEQUENCE OF Certificate, or NULL when the field is absent; walk it with ::gcert_ocsp_cert_next.
  size_t certs_len;               ///< Length of @p certs.
  const unsigned char * nonce_value; ///< The nonce extension's extnValue contents, or NULL when the response has none; read it with ::gcert_ocsp_nonce.
  size_t nonce_value_len;         ///< Length of @p nonce_value.
} GCERT_Ocsp;

/**
 * @brief One certificate's entry in a response.
 *
 * @p this_update and @p next_update are what make a response's age
 * visible. A signed response stays valid forever otherwise, which is to
 * say a captured "good" answer can be replayed until the responder's
 * certificate expires. @p have_next_update is 0 when the response omits
 * nextUpdate, which RFC 6960 permits and which means the responder has
 * newer information available at all times.
 *
 * @p revoked_at and @p reason_code are meaningful only when @p status is
 * ::GCERT_OCSP_REVOKED. @p reason_code is the RevokedInfo's
 * revocationReason, an RFC 5280 CRLReason (0 to 10, never 7, which RFC 5280
 * leaves unused), or -1 when the entry gives none. A revocationReason that
 * is not one of those values is ::GCERT_ERR_CORRUPT, never a number here.
 */
typedef struct GCERT_Ocsp_Single {
  uint32_t status;         ///< ::GCERT_OCSP_GOOD, ::GCERT_OCSP_REVOKED or ::GCERT_OCSP_UNKNOWN.
  int64_t this_update;     ///< thisUpdate, as seconds since 1970-01-01 UTC.
  int64_t next_update;     ///< nextUpdate, in the same units; meaningful when @p have_next_update is 1.
  int have_next_update;    ///< 1 when the response carries nextUpdate.
  int64_t revoked_at;      ///< When the certificate was revoked, in the same units.
  int reason_code;         ///< The CRLReason, or -1 when absent.
} GCERT_Ocsp_Single;

/**
 * @brief Parse one successful basic OCSP response.
 *
 * A response status other than successful is ::GCERT_ERR_UNSUPPORTED.
 * Only id-pkix-ocsp-basic is read. The ResponderID is read and kept (a
 * byName that is not a well-formed Name, or a byKey hash that is not 20
 * octets, is ::GCERT_ERR_CORRUPT); so is where `certs` and the nonce are.
 * A response that carries the nonce extension twice is ::GCERT_ERR_CORRUPT.
 * The nonce's value and the certificates are checked when they are read,
 * by ::gcert_ocsp_nonce and ::gcert_ocsp_cert_next.
 *
 * @param der DER encoding. NULL only when @p len is 0.
 * @param len Length of @p der. Above ::GCERT_OCSP_DER_MAX is
 *   ::GCERT_ERR_LIMIT.
 * @param out View. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED,
 *   ::GCERT_ERR_LIMIT, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_ocsp_parse(const void * der, size_t len,
    GCERT_Ocsp * out);

/**
 * @brief Check that @p issuer's key signed @p ocsp.
 *
 * A signature and nothing else: an SHA-1 or MD5 one verifies here.
 * ::gcert_ocsp_check is what holds revocation evidence to its strength
 * (GCERT_RevocationPolicy::allow_sha1).
 *
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_ocsp_signed_by(const GCERT_Ocsp * ocsp,
    const GCERT_X509 * issuer);

/**
 * @brief Look up one certificate in the response.
 *
 * @p hash is ::GSEC_HMAC_SHA1, ::GSEC_HMAC_SHA256, ::GSEC_HMAC_SHA384, or
 * ::GSEC_HMAC_SHA512, and both hashes are that digest. A CertID that is
 * not in the response is ::GCERT_ERR_MISMATCH.
 *
 * **Freshness is the caller's, and it is not optional.** This function
 * reports what the response says; it has no clock. A response is a
 * statement about the instant in @p out->this_update, and replaying an
 * old one is the cheapest attack on revocation there is. Compare
 * @p out->this_update and, when @p out->have_next_update is set,
 * @p out->next_update against the time the caller already had to supply
 * to ::gcert_x509_path.
 *
 * Nothing here decides who signed the response, either, and this reports
 * the first entry for the CertID only. ::gcert_ocsp_check is the whole
 * check: it chooses the signer by the ResponderID (the issuer, a delegated
 * responder, or a locally trusted one), tries every CertID hash, reads every
 * entry for the certificate and refuses entries that disagree.
 *
 * @param out Filled on ::GCERT_OK. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_MISMATCH when no entry is for the CertID;
 *   ::GCERT_ERR_CORRUPT when any SingleResponse in the response is
 *   malformed, including one for another certificate, or the answered entry
 *   carries a critical extension this parser does not understand; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_ocsp_status(const GCERT_Ocsp * ocsp, uint32_t hash,
    const void * name_hash, size_t name_hash_len, const void * key_hash,
    size_t key_hash_len, const void * serial, size_t serial_len,
    GCERT_Ocsp_Single * out);


/**
 * @brief The ResponderID: who says they signed the response.
 *
 * byName gives the Name, whole SEQUENCE, compared with a certificate's
 * subject as RFC 5280 7.1 compares names. byKey gives the SHA-1 hash of the
 * responder's subjectPublicKey bits (GCERT_X509::key_bits), 20 octets (RFC
 * 6960 4.2.1). Pointers address the response.
 *
 * @param kind Receives ::GCERT_OCSP_BY_NAME or ::GCERT_OCSP_BY_KEY.
 * @return ::GCERT_OK, or ::GCERT_ERR_INVALID (including a view that holds no
 *   ResponderID, which ::gcert_ocsp_parse never leaves).
 */
GCERT_API GCERT_Result gcert_ocsp_responder_id(const GCERT_Ocsp * ocsp,
    uint32_t * kind, const unsigned char ** value, size_t * len);

/**
 * @brief The response's nonce (RFC 6960 4.4.1, RFC 8954).
 *
 * The extension's value is an OCTET STRING holding the nonce, 1 to
 * ::GCERT_OCSP_NONCE_MAX octets (RFC 8954 2.1). One that is empty, longer,
 * or not exactly one OCTET STRING is ::GCERT_ERR_CORRUPT, and
 * ::gcert_ocsp_check calls such a response malformed.
 *
 * @param value Receives the nonce octets, in the response.
 * @param len Receives their number.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT when the response carries no nonce;
 *   ::GCERT_ERR_CORRUPT; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_ocsp_nonce(const GCERT_Ocsp * ocsp,
    const unsigned char ** value, size_t * len);

/**
 * @brief Step through the certificates the response carries (`certs`).
 *
 * The walk is ::gcert_x509_eku_next's: start with @p *cursor of 0 and call
 * again with the same variable until ::GCERT_ERR_FORMAT, which is also the
 * answer at once when the field is absent or empty. The call that starts a
 * walk checks the field whole: each entry must be one SEQUENCE, and more
 * than ::GCERT_OCSP_CERTS_DEFAULT entries is ::GCERT_ERR_LIMIT, with no
 * entries yielded. ::gcert_ocsp_check applies GCERT_Limits::max_ocsp_certs
 * instead. Each entry is returned as its DER, for ::gcert_x509_parse; this
 * does not parse it. On any result but ::GCERT_OK the outputs are left as
 * they were.
 *
 * @param der Receives one certificate's DER, in the response.
 * @param len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end; ::GCERT_ERR_LIMIT;
 *   ::GCERT_ERR_CORRUPT when the field is malformed or the cursor is past it;
 *   or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_ocsp_cert_next(const GCERT_Ocsp * ocsp,
    size_t * cursor, const unsigned char ** der, size_t * len);

/**
 * @brief Build an OCSP request for one certificate (RFC 6960 4.1).
 *
 * One Request, with no requestorName, no signature and no
 * singleRequestExtensions, in DER, ready to send as the body of an HTTP POST
 * (`Content-Type: application/ocsp-request`) or to encode for a GET with
 * ::gcert_ocsp_request_url. The CertID hashes @p issuer's subject name and
 * @p issuer's subjectPublicKey bits with @p hash, and carries @p cert's
 * serial.
 *
 * **A nonce is not added unless asked for.** RFC 5019 2.1 says a client
 * "SHOULD NOT include the requestExtensions structure", and a nonce makes
 * every request unique, which defeats the HTTP caching RFC 5019 section 5
 * relies on; responders that serve precomputed answers ignore it. When
 * @p nonce is given, requestExtensions holds the nonce extension and nothing
 * else, and the nonce is exactly ::GCERT_OCSP_NONCE_LEN octets, as RFC 8954
 * 2.1 requires; ::gcert_ocsp_nonce_generate makes one. Keep it: it is what
 * ::GCERT_OcspOptions::nonce checks the response against.
 *
 * @param hash ::GSEC_HMAC_SHA1, ::GSEC_HMAC_SHA256, ::GSEC_HMAC_SHA384 or
 *   ::GSEC_HMAC_SHA512; 0 is SHA-1, which RFC 5019 2.1 profiles ("MUST use
 *   SHA1") and every responder answers.
 * @param nonce NULL with @p nonce_len 0 for none; otherwise
 *   ::GCERT_OCSP_NONCE_LEN octets.
 * @param out Receives the request. ::GCERT_OCSP_REQUEST_MAX is always
 *   enough.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_MISMATCH when @p cert does not name
 *   @p issuer as its issuer (names compared as RFC 5280 7.1 compares them);
 *   ::GCERT_ERR_LIMIT when @p cap is too small, with nothing written;
 *   ::GCERT_ERR_INVALID for a NULL argument, a @p hash that is not one of the
 *   four, a nonce of any length but ::GCERT_OCSP_NONCE_LEN, or a serial of
 *   0 or more than 20 octets (the bound ::gcert_x509_parse enforces, RFC
 *   5280 4.1.2.2); or
 *   ::GCERT_ERR_INTERNAL when a hash fails.
 */
GCERT_API GCERT_Result gcert_ocsp_request_build(const GCERT_X509 * cert,
    const GCERT_X509 * issuer, uint32_t hash, const void * nonce,
    size_t nonce_len, void * out, size_t cap, size_t * out_len);

/**
 * @brief Fill @p out with a fresh ::GCERT_OCSP_NONCE_LEN-octet nonce from
 *   `security`'s random source (gsec_random_bytes).
 *
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for a NULL @p out; or the random
 *   source's failure, converted to a ::GCERT_Result, in which case @p out is
 *   zeroed.
 */
GCERT_API GCERT_Result gcert_ocsp_nonce_generate(unsigned char out[GCERT_OCSP_NONCE_LEN]);

/**
 * @brief The URL for sending a request with HTTP GET (RFC 6960 A.1, RFC 5019
 *   section 5).
 *
 * Writes @p url, then `/` unless @p url already ends in one, then @p req in
 * standard base64 (RFC 4648 section 4, padded, no line breaks; not base64url)
 * with `+`, `/` and `=` percent-encoded as `%2B`, `%2F` and `%3D`. Nothing is
 * checked about @p url: its scheme and form are the caller's.
 *
 * Which method to use is RFC 5019 section 5's rule: GET when the whole URL
 * this writes is 255 octets or fewer (it "MUST use the GET method", so that
 * caches can answer it), and otherwise POST, with the DER request as the body
 * and `Content-Type: application/ocsp-request`.
 *
 * @param out Receives the URL, not NUL-terminated.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when @p cap is too small, with
 *   nothing written; or ::GCERT_ERR_INVALID (a NULL argument, or an empty
 *   @p url or @p req).
 */
GCERT_API GCERT_Result gcert_ocsp_request_url(const char * url, size_t url_len,
    const void * req, size_t req_len, char * out, size_t cap, size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_OCSP_H */
