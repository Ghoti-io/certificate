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
 * @file revocation.h
 *
 * What a verifier does with a CRL or an OCSP response once it has one.
 *
 * crl.h and ocsp.h read and authenticate the bytes. This file adds the
 * checks that make an answer count: that it is about this certificate's
 * issuer, that the issuer was allowed to sign it, that it is fresh, and
 * that the person who has no answer at all gets a decision the caller chose
 * rather than one the library did. **Fetching stays with the caller**,
 * because fetching is I/O; so does the clock, which is an argument.
 *
 * A check never returns an error for evidence it cannot use. It returns
 * ::GCERT_OK with a ::GCERT_Revocation whose status says GOOD, REVOKED or
 * UNUSABLE and, for the last, why. Only a malformed call is an error. That
 * is so that the decision is made in one place, ::gcert_revocation_verdict,
 * and cannot be made differently by every caller who forgot to look at an
 * error code.
 *
 * Not handled: delta CRLs, indirect CRLs and CRLs partitioned by an issuing
 * distribution point (each is a critical extension that crl.h refuses, so
 * the answer is a parse error from there, not a wrong answer from here).
 *
 * OCSP is checked as RFC 6960 says: the signer is chosen by the response's
 * ResponderID among the issuer, a responder the issuer delegated to (handed
 * in, or carried in the response's `certs`), and responders the caller
 * trusts locally; every CertID hash is tried; every entry for the
 * certificate is read, and entries that disagree make the response unusable;
 * a delegated responder's own revocation is honored (id-pkix-ocsp-nocheck,
 * or CRLs the caller supplies); and the nonce of a request the caller sent
 * is checked. Nothing here fetches: a response that needs a CRL for its
 * responder says so, and which certificate, for the caller to fetch.
 */

#ifndef GHOTI_IO_GCERT_REVOCATION_H
#define GHOTI_IO_GCERT_REVOCATION_H

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Default for ::GCERT_RevocationPolicy::max_age: seven days, in seconds. */
#define GCERT_REVOCATION_MAX_AGE_DEFAULT (7 * 24 * 60 * 60)

/** Default for ::GCERT_RevocationPolicy::clock_skew: five minutes, in seconds. */
#define GCERT_REVOCATION_SKEW_DEFAULT 300

/** No CRLReason was given; see ::GCERT_Revocation::reason_code. */
#define GCERT_REVOCATION_NO_REASON (-1)

/**
 * @brief What is decided, and what is tolerated.
 *
 * A zeroed struct is the default policy: **hard fail**, five minutes of
 * clock skew, a seven-day age limit for answers that carry no nextUpdate,
 * an answer without nextUpdate accepted under that limit, and a nonce not
 * required. @p clock_skew and @p max_age of 0 mean those defaults; to allow
 * no skew at all set @p clock_skew to 1.
 */
typedef struct GCERT_RevocationPolicy {
  int soft_fail;       ///< 0 (the default): no usable evidence refuses. Nonzero: no usable evidence accepts.
  int64_t clock_skew;  ///< Seconds a thisUpdate may be ahead of, and a nextUpdate behind, the caller's clock; 0 is the default.
  int64_t max_age;     ///< Longest an answer without nextUpdate stays fresh, in seconds; 0 is the default.
  /**
   * Nonzero: an OCSP answer without nextUpdate is ::GCERT_REVOCATION_STALE,
   * as RFC 5019 4 lets a client require. 0 (the default): it is fresh for
   * @p max_age.
   */
  int require_next_update;
  /**
   * Nonzero: when the caller sent a nonce (::GCERT_OcspOptions::nonce), an
   * OCSP response that does not carry one is ::GCERT_REVOCATION_NONCE rather
   * than judged by its times (RFC 5019 7.1). For responders known to honor
   * nonces. A response checked without a nonce of the caller's, a staple
   * among them, is never affected: nothing could have been echoed.
   */
  int require_nonce;
} GCERT_RevocationPolicy;

/** @brief What a piece of evidence says about the certificate. */
typedef enum GCERT_RevocationStatus {
  GCERT_REVOCATION_UNUSABLE = 0,  ///< It says nothing that can be relied on; see the reason.
  GCERT_REVOCATION_GOOD,          ///< Authentic, fresh, and the certificate is not revoked.
  GCERT_REVOCATION_REVOKED        ///< Authentic, fresh, and the certificate is revoked.
} GCERT_RevocationStatus;

/** @brief Why evidence was unusable. */
typedef enum GCERT_RevocationReason {
  GCERT_REVOCATION_NONE = 0,         ///< The evidence was usable.
  GCERT_REVOCATION_WRONG_ISSUER,     ///< It is not from this certificate's issuer.
  GCERT_REVOCATION_CANNOT_SIGN,      ///< The issuer's keyUsage or basicConstraints forbids signing it.
  GCERT_REVOCATION_BAD_SIGNATURE,    ///< The signature does not verify.
  GCERT_REVOCATION_NOT_YET_VALID,    ///< Its thisUpdate is in the future beyond the skew.
  GCERT_REVOCATION_STALE,            ///< Past its nextUpdate, or older than the age limit.
  GCERT_REVOCATION_UNKNOWN_CERT,     ///< An OCSP response that does not cover this certificate, or says unknown.
  GCERT_REVOCATION_RESPONDER,        ///< No signer the ResponderID names may answer for this issuer, or the delegated responder is revoked on a CRL the caller supplied; in the second case ::GCERT_Revocation::responder names it.
  GCERT_REVOCATION_MALFORMED,        ///< It could not be read far enough to answer.
  /**
   * The response says good and is otherwise usable, and signed by a
   * delegated responder whose own revocation could not be established: it
   * has no
   * id-pkix-ocsp-nocheck and none of the CRLs supplied covers it.
   * ::GCERT_Revocation::responder names the responder's certificate, whose
   * cRLDistributionPoints say what to fetch. Unlike
   * ::GCERT_REVOCATION_RESPONDER, this is a fetch away from usable. A
   * revoked answer from such a responder is reported as revoked: believing
   * it can only refuse, so the responder's standing cannot make it worse.
   */
  GCERT_REVOCATION_RESPONDER_UNCHECKED,
  GCERT_REVOCATION_CONFLICT,         ///< Two entries for the certificate disagree in status, revocation time or reason.
  GCERT_REVOCATION_NONCE             ///< The nonce is not the one the caller sent, or is missing when the policy requires it.
} GCERT_RevocationReason;

/** @brief Which key signed an OCSP response that was used. */
typedef enum GCERT_OcspSigner {
  GCERT_OCSP_SIGNER_NONE = 0,   ///< None was used: a CRL, or unusable evidence.
  GCERT_OCSP_SIGNER_ISSUER,     ///< The certificate's issuer itself.
  GCERT_OCSP_SIGNER_DELEGATED,  ///< A responder the issuer certified with id-kp-OCSPSigning.
  GCERT_OCSP_SIGNER_LOCAL       ///< A responder the caller trusts locally (::GCERT_OcspLocalResponder).
} GCERT_OcspSigner;

/**
 * @brief The result of checking one piece of evidence.
 *
 * The times are filled in whenever the answer for the certificate was found
 * and read: for OCSP, an answer that is good, revoked, unknown, stale, not
 * yet valid, or whose responder is unchecked; for a CRL, one that is good,
 * revoked, stale or not yet valid. ::GCERT_REVOCATION_CONFLICT and every
 * failure before the answer is read leave them 0, and the signer
 * ::GCERT_OCSP_SIGNER_NONE. @p expires is when the answer stops being fresh
 * under the policy the check used: nextUpdate plus the skew, or, without
 * nextUpdate, thisUpdate plus the age limit; for OCSP from a delegated
 * responder vouched for by CRLs, no later than the earliest expiry among
 * those CRLs' verdicts, since the answer is only as good as that evidence.
 */
typedef struct GCERT_Revocation {
  GCERT_RevocationStatus status;  ///< Good, revoked, or unusable.
  GCERT_RevocationReason reason;  ///< Why unusable; ::GCERT_REVOCATION_NONE otherwise.
  int64_t revoked_at;             ///< For a revocation in OCSP, when; 0 when unknown, and for a CRL.
  int reason_code;                ///< For a revocation in OCSP, the RFC 5280 CRLReason; ::GCERT_REVOCATION_NO_REASON when absent, and for a CRL.
  int64_t this_update;            ///< thisUpdate of the answer; 0 when not read.
  int64_t next_update;            ///< nextUpdate of the answer; 0 when absent or not read.
  int64_t expires;                ///< When the answer stops being fresh; 0 when not read.
  GCERT_OcspSigner signer;        ///< Who signed the OCSP response, set whenever the times are (see above); ::GCERT_OCSP_SIGNER_NONE otherwise, and for a CRL.
  /**
   * With ::GCERT_REVOCATION_RESPONDER_UNCHECKED, and with
   * ::GCERT_REVOCATION_RESPONDER when a supplied CRL revokes the delegated
   * responder, that responder's certificate, as DER, in the response's
   * `certs` or the caller's certificate (NULL when the caller's view has no
   * GCERT_X509::der). Otherwise NULL.
   */
  const unsigned char * responder;
  size_t responder_len;           ///< Length of @p responder.
} GCERT_Revocation;

/**
 * @brief An OCSP responder the caller trusts for a CA, or for all of them
 *   (RFC 6960 4.2.2.2, the first criterion: "a local configuration of OCSP
 *   signing authority").
 *
 * Trusting it is the caller's statement, so nothing else is asked of it: it
 * need not be issued by the CA, carry id-kp-OCSPSigning, be in force, or be
 * checked for revocation.
 */
typedef struct GCERT_OcspLocalResponder {
  const GCERT_X509 * responder;  ///< The responder's certificate: its subject and key are what the ResponderID and the signature are checked against.
  const GCERT_X509 * for_ca;     ///< The CA it may answer for, matched by the same TBSCertificate, byte for byte; NULL for every CA.
} GCERT_OcspLocalResponder;

/**
 * @brief What ::gcert_ocsp_check is told besides the response. A zeroed
 *   struct, or NULL, is the defaults: the default policy and limits, no
 *   responder beyond the issuer and the response's `certs`, no local
 *   responders, no nonce, and no CRLs for a responder.
 */
typedef struct GCERT_OcspOptions {
  const GCERT_RevocationPolicy * policy;  ///< NULL for the defaults.
  const GCERT_Limits * limits;            ///< NULL for the defaults; ::GCERT_Limits::max_ocsp_singles and ::GCERT_Limits::max_ocsp_certs are read.
  const GCERT_X509 * responder;           ///< A delegated responder's certificate the caller holds, tried before the response's `certs`; NULL for none.
  const GCERT_OcspLocalResponder * local_responders; ///< Locally trusted responders; NULL only when @p local_count is 0.
  size_t local_count;                     ///< Number of @p local_responders.
  const unsigned char * nonce;            ///< The nonce the request carried, which the response must echo; NULL for none.
  size_t nonce_len;                       ///< Length of @p nonce, 1 to ::GCERT_OCSP_NONCE_MAX; 0 when @p nonce is NULL.
  const GCERT_Crl * const * responder_crls; ///< Parsed CRLs that may cover a delegated responder; NULL only when @p responder_crl_count is 0.
  size_t responder_crl_count;             ///< Number of @p responder_crls.
} GCERT_OcspOptions;

/** @brief Fill @p policy with the defaults. */
GCERT_API void gcert_revocation_policy_default(GCERT_RevocationPolicy * policy);

/**
 * @brief Check @p cert against a CRL from @p issuer.
 *
 * Tests, in this order: that @p cert was issued by @p issuer and the list
 * names @p issuer (names compared as ::gcert_x509_name_equal does, so an
 * issuer whose name was re-encoded still matches, and one that cannot be
 * compared does not); that @p issuer may sign lists (cRLSign when keyUsage is
 * present, and a CA when basicConstraints is); that its key signed it; that
 * it is fresh at @p now; and then whether the serial is on it. A usable
 * list's thisUpdate, nextUpdate and expiry are reported in @p out. The date
 * and reason of a listed certificate are not read yet:
 * GCERT_Revocation::revoked_at is 0 and GCERT_Revocation::reason_code is
 * ::GCERT_REVOCATION_NO_REASON.
 *
 * @param policy NULL for the defaults.
 * @param out Always written. Not NULL.
 * @return ::GCERT_OK, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_crl_check(const GCERT_Crl * crl, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_RevocationPolicy * policy,
    GCERT_Revocation * out);

/**
 * @brief Check @p cert against an OCSP response.
 *
 * In this order, and the first that fails is the reason:
 *
 * 1. @p cert names @p issuer as its issuer (::GCERT_REVOCATION_WRONG_ISSUER),
 *    and a nonce the response carries is well formed
 *    (::GCERT_REVOCATION_MALFORMED; see ::gcert_ocsp_nonce).
 * 2. **The signer**, chosen by the ResponderID (byName compared as RFC 5280
 *    7.1 compares names, byKey as the SHA-1 of the candidate's key bits); a
 *    certificate the ResponderID does not name is never tried. The
 *    candidates, in order (RFC 6960 4.2.2.2):
 *    - a local responder whose @p for_ca is NULL or is @p issuer, as is;
 *    - @p issuer itself, which must be allowed to sign
 *      (::GCERT_REVOCATION_CANNOT_SIGN when basicConstraints says it is not a
 *      CA);
 *    - a delegated responder: ::GCERT_OcspOptions::responder, then the
 *      response's `certs` (at most GCERT_Limits::max_ocsp_certs, or
 *      ::GCERT_ERR_LIMIT). It must be signed by @p issuer's key, name
 *      @p issuer as its issuer, carry extendedKeyUsage id-kp-OCSPSigning (a
 *      certificate with no extendedKeyUsage is not a responder), allow
 *      digitalSignature when it carries keyUsage (RFC 5280 4.2.1.3; the
 *      issuer's own key is not held to this, since CA keys commonly lack
 *      it), and be in force at @p now within the clock skew either side.
 *
 *    The first whose key verifies the response's signature signs it.
 *    ::GCERT_REVOCATION_BAD_SIGNATURE when some candidate qualified and none
 *    verified; ::GCERT_REVOCATION_RESPONDER when none qualified.
 * 3. **A delegated responder's own revocation** (RFC 6960 4.2.2.2.1): with
 *    id-pkix-ocsp-nocheck it is trusted for its validity. Otherwise each of
 *    ::GCERT_OcspOptions::responder_crls that ::gcert_crl_check can use for
 *    it decides: revoked on any is ::GCERT_REVOCATION_RESPONDER, with
 *    ::GCERT_Revocation::responder set to the revoked responder; good on
 *    any vouches for it, and the result expires no later than that CRL's
 *    verdict. When none can be used, the response is judged on through
 *    step 6 and then, if it would have been good, is
 *    ::GCERT_REVOCATION_RESPONDER_UNCHECKED, with
 *    ::GCERT_Revocation::responder set: a CRL away from usable, and only
 *    then. A revoked answer is reported as revoked all the same. No OCSP is asked about a responder, so this never recurses.
 *    Local responders and the issuer are not checked here.
 * 4. **The nonce** (RFC 8954, RFC 5019 4 and 7.1): with
 *    ::GCERT_OcspOptions::nonce, a response nonce that differs is
 *    ::GCERT_REVOCATION_NONCE; a response without one is judged by its times,
 *    unless GCERT_RevocationPolicy::require_nonce makes that
 *    ::GCERT_REVOCATION_NONCE too. Without a nonce of the caller's, the
 *    response's is not compared with anything.
 * 5. **The entries.** Every SingleResponse is walked (at most
 *    GCERT_Limits::max_ocsp_singles; more is ::GCERT_ERR_LIMIT and
 *    ::GCERT_REVOCATION_MALFORMED), and every one whose CertID is @p cert's
 *    under any of SHA-1, SHA-256, SHA-384 and SHA-512 is read: responders
 *    echo the hash of the request they were sent. The issuer-name hash may be
 *    over @p cert's issuer field or @p issuer's subject when their encodings
 *    differ (RFC 6960 4.1.1 hashes the issuer's name, which both are). Two
 *    matches that disagree in status, revocation time or reason are
 *    ::GCERT_REVOCATION_CONFLICT; matches that agree are one answer, with the
 *    latest thisUpdate and the earliest nextUpdate among them, and if that
 *    nextUpdate is before that thisUpdate they are a conflict too. No match is
 *    ::GCERT_REVOCATION_UNKNOWN_CERT; so is a status of unknown, which is
 *    unusable, not good. A critical singleExtension this library does not
 *    understand on a matching entry is ::GCERT_REVOCATION_MALFORMED.
 * 6. **Freshness:** thisUpdate against the skew and nextUpdate, or the age
 *    limit when there is no nextUpdate (::GCERT_REVOCATION_STALE when
 *    GCERT_RevocationPolicy::require_next_update is set).
 *
 * @param issuer The certificate's issuer. Not NULL.
 * @param opt NULL for the defaults; see ::GCERT_OcspOptions.
 * @param out Always written. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when the response has more entries
 *   or certificates than the limits allow (and @p out says
 *   ::GCERT_REVOCATION_MALFORMED); ::GCERT_ERR_INVALID for a malformed call
 *   (a NULL argument, a count without its array, a nonce longer than
 *   ::GCERT_OCSP_NONCE_MAX); or ::GCERT_ERR_INTERNAL when a hash fails.
 */
GCERT_API GCERT_Result gcert_ocsp_check(const GCERT_Ocsp * ocsp,
    const GCERT_X509 * issuer, const GCERT_X509 * cert, int64_t now,
    const GCERT_OcspOptions * opt, GCERT_Revocation * out);

/**
 * @brief Decide, from everything the caller found, whether to go on.
 *
 * Any revoked answer refuses. Otherwise any good answer accepts. Otherwise,
 * which is no evidence or none usable, the policy decides: refuse unless
 * ::GCERT_RevocationPolicy::soft_fail. An answer that is merely unusable
 * never outvotes a good one (a stale CRL beside a fresh OCSP response is
 * fine), and never outvotes a revoked one the other way either.
 *
 * @param evidence @p count results from the check functions; NULL only when
 *   @p count is 0, which is the caller having found nothing.
 * @param policy NULL for the defaults.
 * @return ::GCERT_OK to go on, ::GCERT_ERR_MISMATCH to refuse, or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_revocation_verdict(const GCERT_Revocation * evidence,
    size_t count, const GCERT_RevocationPolicy * policy);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_REVOCATION_H */
