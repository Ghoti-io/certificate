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
 * Whether a validated certification path is revoked, and the evidence that
 * says so.
 *
 * **The entry point is ::gcert_revocation_check_path.** It takes the path a
 * validator accepted (leaf first, the anchor last), the OCSP responses
 * stapled to it, a ::GCERT_RevocationStore of CRLs and responses held from
 * earlier, and the answers fetched for this check; it evaluates every one of
 * them for every certificate but the anchor, and returns one outcome per
 * certificate, one verdict, and for each certificate left without a usable
 * answer exactly what to fetch: an OCSP request, and the URLs the
 * certificate names. **Fetching stays with the caller**, because fetching is
 * I/O; so does the clock, which is an argument. A caller fetches what the
 * result names and calls again with the answers.
 *
 * The verdict tells apart the cases a TLS client must not merge: a
 * certificate shown revoked; a staple that was offered and is unsatisfactory
 * (RFC 6066 section 8: the client MUST abort), which refuses in every mode;
 * and no usable evidence at all, which the policy decides (hard fail by
 * default, soft fail when the caller chooses it).
 *
 * The store (::gcert_revstore_new) keeps CRLs and OCSP responses, the
 * caller's own and those fetched, until each expires, and past that when it
 * revokes a certificate for good; it is bounded, safe to
 * share between threads, indexes each CRL once, and remembers each
 * signature it has verified, so that a multi-megabyte list costs one parse
 * and one verification however many handshakes read it.
 *
 * Below the path check are the checks of one piece of evidence for one
 * certificate, ::gcert_crl_check and ::gcert_ocsp_check, and the old
 * reduction of several results to go-or-refuse, ::gcert_revocation_verdict.
 * A check never returns an error for evidence it cannot use. It returns
 * ::GCERT_OK with a ::GCERT_Revocation whose status says GOOD, REVOKED or
 * UNUSABLE and, for the last, why. Only a malformed call is an error.
 *
 * CRLs are checked as RFC 5280 6.3.3 says, over a set of candidate lists for
 * one certificate (::gcert_crl_check): the scope an issuingDistributionPoint
 * gives a list, partitions by reason, indirect lists, delta lists, and the
 * CRL issuer's own certification path and revocation status. A list with a
 * critical extension not understood, in the list or in an entry, is never
 * used.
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

#include <ghoti.io/certificate/allocator.h>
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
 * an answer without nextUpdate accepted under that limit, a nonce not
 * required, and delta CRLs applied. @p clock_skew and @p max_age of 0 mean those defaults; to allow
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
  /**
   * Whether ::gcert_crl_check applies delta CRLs (RFC 5280's use-deltas):
   * 0 (the default) or positive, it does; negative, it ignores them and
   * judges by complete lists alone. That holds in a check of a past instant
   * too: a revocation or a hold that only a delta states is then not seen.
   */
  int use_deltas;
  /**
   * Nonzero: **an ECDSA P-256 (secp256r1) CA key calls no certificate good**.
   * 0, the default: it may. The CA keys, as for
   * ::GCERT_PolicyInputs::refuse_p256_ca_keys, are those that act with a CA's
   * authority:
   *
   * - **the certificate's issuer**, whether it signs a CRL, signs an OCSP
   *   response itself, or has certified the delegated responder that signs
   *   one;
   * - **a CRL issuer that is not the certificate's issuer** (an indirect CRL,
   *   or a CA's separate key for signing lists), and every certificate on its
   *   path to the anchor, the anchor included.
   *
   * The key of a delegated OCSP responder is not a CA key, since its
   * certificate is an end entity's, and neither is that of a responder the
   * caller trusts locally (::GCERT_OcspLocalResponder), which answers on the
   * caller's authority. The key of the certificate asked about is not looked
   * at.
   *
   * **It takes good answers away and changes nothing else.** The check is
   * first made in full as without this setting. An answer that came out good
   * is then asked for again with no refused key signing anything or standing
   * on a path, and a CRL issuer relied on then has to stand in both readings.
   * When that reading does not say good the answer is unusable:
   * ::GCERT_REVOCATION_KEY_REFUSED where the certificate's issuer's key is the
   * reason, and otherwise as that reading found it
   * (::GCERT_REVOCATION_SIGNER for a CRL issuer that does not serve). A staple
   * it does not show to be usable without such a key is unsatisfactory, which
   * soft fail refuses too (::GCERT_PATH_BAD_STAPLE). So turning the setting on
   * never turns a refusal into an acceptance. Under
   * GCERT_RevocationPolicy::soft_fail an answer taken away is unchecked, and
   * so accepted: a caller that means the setting to refuse does not fail soft.
   *
   * In ::gcert_revocation_check_path, GCERT_RevocationResult::checks, the
   * targets and what goes into the store are those of the check without the
   * setting, and GCERT_RevocationResult::unrefused_outcomes and
   * ::unrefused_verdict say what it came to. So an answer the setting takes
   * away is not fetched again. **The second reading costs** up to
   * GCERT_RevocationCheck::max_revocation_checks verifications more, on a
   * budget of its own that is counted nowhere; it remembers none of them, so a
   * check from a store pays for them each time. Running out of it takes the
   * answer away (::GCERT_REVOCATION_KEY_REFUSED, never
   * ::GCERT_REVOCATION_LIMIT), and a larger max_revocation_checks gives it
   * more. That can happen with no P-256 key anywhere: a bound that was enough
   * for the first reading, which had verifications from the store, can be too
   * small for the second.
   *
   * It does not refuse a certification path: that is
   * ::GCERT_PolicyInputs::refuse_p256_ca_keys, at validation. A caller that
   * sets one sets both.
   */
  int refuse_p256_ca_keys;
  /**
   * Nonzero: **SHA-1 signatures on revocation evidence count like any other**.
   * 0, the default: a CRL or an OCSP response signed with SHA-1 (as the
   * message digest, or as the mask's digest in RSASSA-PSS), and a delegated
   * responder whose certificate is signed with it, **may only revoke**. A
   * revocation they state is believed, as it can only refuse; they call
   * nothing good (::GCERT_REVOCATION_WEAK_SIGNATURE). Adding such evidence to
   * any set, in a check or in a store with room for it (weak entries take room from
   * each other, and from nothing else), never turns a revoked answer into
   * another, never changes what evidence signed with a stronger hash says of a
   * revocation, and never turns an answer that is not good into a good one.
   * The CA/Browser Forum Baseline Requirements (7.1.3.2) list no
   * SHA-1 algorithm for a certificate, CRL or OCSP response signed since
   * 2026-09-15; older private deployments still sign with it, which is what
   * this is for.
   *
   * It does not reach the certificates of a path, or of a CRL issuer that is
   * not the certificate's issuer: those are refused with SHA-1 whatever it
   * says, as ::gcert_x509_path refuses them. MD5 is refused whatever it says,
   * for a revocation too (RFC 6151).
   */
  int allow_sha1;
} GCERT_RevocationPolicy;

/** @brief What a piece of evidence says about the certificate. */
typedef enum GCERT_RevocationStatus {
  GCERT_REVOCATION_UNUSABLE = 0,  ///< It says nothing that can be relied on; see the reason.
  GCERT_REVOCATION_GOOD,          ///< Authentic, fresh, and the certificate is not revoked.
  GCERT_REVOCATION_REVOKED        ///< Authentic, and the certificate is revoked: fresh, or past its freshness and permanent (::GCERT_Revocation::stale).
} GCERT_RevocationStatus;

/** @brief Why evidence was unusable. */
typedef enum GCERT_RevocationReason {
  GCERT_REVOCATION_NONE = 0,         ///< The evidence was usable.
  GCERT_REVOCATION_WRONG_ISSUER,     ///< It is not from this certificate's issuer.
  GCERT_REVOCATION_CANNOT_SIGN,      ///< The issuer's keyUsage, or without one its basicConstraints, forbids signing it.
  GCERT_REVOCATION_BAD_SIGNATURE,    ///< The signature does not verify.
  GCERT_REVOCATION_NOT_YET_VALID,    ///< Its thisUpdate is in the future beyond the skew.
  GCERT_REVOCATION_STALE,            ///< Past its nextUpdate, or older than the age limit, and stating no permanent revocation of the certificate (::GCERT_Revocation::stale).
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
  GCERT_REVOCATION_NONCE,            ///< The nonce is not the one the caller sent, or is missing when the policy requires it.
  /**
   * CRLs: usable lists were found, and together they do not cover every
   * reason (RFC 5280 6.3.3 ends with reasons_mask short of all-reasons):
   * some reasons are not covered. A partition by onlySomeReasons is missing.
   */
  GCERT_REVOCATION_REASONS,
  GCERT_REVOCATION_SCOPE,            ///< CRLs: a list from the right issuer is not in scope for the certificate: its issuingDistributionPoint names another distribution point, or holds only CA, only end-entity or only attribute certificates, or none of its reasons apply. Also: no candidate at all.
  /**
   * CRLs: the list needs a CRL issuer other than the certificate's issuer (an
   * indirect list, or one signed with another key of the CA), and no
   * certificate in GCERT_CrlOptions::pool signs it, may sign CRLs, and has a
   * path to GCERT_CrlOptions::anchor; or the one that does is revoked.
   */
  GCERT_REVOCATION_SIGNER,
  /**
   * CRLs: the list is otherwise usable, and its CRL issuer is not the
   * certificate's issuer and its own revocation could not be established
   * from the candidates. ::GCERT_Revocation::responder names that CRL
   * issuer's certificate, whose cRLDistributionPoints say what to fetch.
   * The CRL counterpart of ::GCERT_REVOCATION_RESPONDER_UNCHECKED.
   */
  GCERT_REVOCATION_SIGNER_UNCHECKED,
  /**
   * Not decided for want of room to read the evidence. In the path check
   * (::GCERT_RevocationOutcome::reason), GCERT_RevocationCheck's
   * signature-verification budget was spent first. From ::gcert_crl_check and
   * ::gcert_ocsp_check, only beside ::GCERT_ERR_LIMIT, whichever limit it
   * was. ::gcert_revocation_verdict refuses on it in every mode.
   */
  GCERT_REVOCATION_LIMIT,
  /**
   * The response says good and is in force, and is signed by a delegated
   * responder whose key is that of the certificate it is about. Whoever holds
   * a certificate's key does not call it good, so it counts as no answer,
   * whether or not the responder's certificate carries id-pkix-ocsp-nocheck
   * (RFC 6960 4.2.2.2 allows further acceptance criteria). A revoked answer so
   * signed counts, and the issuer and a configured local responder are not
   * affected. In the path check a staple that does this is
   * ::GCERT_STAPLE_NONE, not a bad one.
   */
  GCERT_REVOCATION_OWN_KEY,
  /**
   * The evidence says good on the authority of a CA key that
   * GCERT_RevocationPolicy::refuse_p256_ca_keys refuses: an OCSP response of
   * the certificate's issuer or of its delegated responder, or a CRL the
   * certificate's issuer signed. A revocation by the same key counts, and no
   * revocation is ever reported as this.
   */
  GCERT_REVOCATION_KEY_REFUSED,
  /**
   * The evidence, or the certificate of the delegated responder that signed it,
   * carries a signature too weak for what it says: MD5, which is believed about
   * nothing, or SHA-1 under a policy without
   * GCERT_RevocationPolicy::allow_sha1, which is believed about a revocation
   * only. A delegated responder that such a list revokes is
   * ::GCERT_REVOCATION_RESPONDER for a good answer, and its revoked answers
   * are still read.
   */
  GCERT_REVOCATION_WEAK_SIGNATURE,
  /**
   * A check of a past instant only (GCERT_RevocationCheck::at): the evidence
   * calls the certificate good and was issued after the certificate's
   * notAfter, when an issuer may have dropped its entry (RFC 5280 3.3). It
   * counts only if it says it keeps expired certificates: a CRL with
   * expiredCertsOnCRL, or an OCSP entry with an archive cutoff (RFC 6960
   * 4.4.4), whose date is no later than that notAfter.
   */
  GCERT_REVOCATION_EXPIRED_CERT,
  /**
   * A check of a past instant only: the evidence's signer (or the CA behind
   * it) has a certificate that ended before the time the evidence is proven
   * to have existed by (GCERT_RevocationEvidence::proven_at), so whoever
   * holds that key now could have dated it back. A time-stamp over the
   * evidence, made while the certificate was in force, is what repairs it.
   */
  GCERT_REVOCATION_UNPROVEN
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
 * yet valid, or whose responder is unchecked; for CRLs, an answer that is
 * good or revoked, and an unusable one whose deciding list was read as far as
 * its times (stale, not yet valid, or found after that). ::GCERT_REVOCATION_CONFLICT and every
 * failure before the answer is read leave them 0, and the signer
 * ::GCERT_OCSP_SIGNER_NONE. @p expires is when the answer stops being fresh
 * under the policy the check used: nextUpdate plus the skew, or, without
 * nextUpdate, thisUpdate plus the age limit; for OCSP from a delegated
 * responder vouched for by CRLs, no later than the earliest expiry among
 * those CRLs' verdicts, since the answer is only as good as that evidence.
 * For CRLs it is the earliest expiry among the lists that decided (every
 * complete and delta list that a good answer rests on, or the one that
 * revoked), and no later than the verdict on a CRL issuer's own revocation
 * that one of them rested on; @p this_update and @p next_update are those of
 * the list whose expiry that is.
 */
typedef struct GCERT_Revocation {
  GCERT_RevocationStatus status;  ///< Good, revoked, or unusable.
  GCERT_RevocationReason reason;  ///< Why unusable; ::GCERT_REVOCATION_NONE otherwise.
  int64_t revoked_at;             ///< For a revocation, when (OCSP's revocationTime, a CRL entry's revocationDate); 0 when unknown.
  int64_t invalidity_date;        ///< For a revocation, the invalidityDate (RFC 5280 5.3.2) of the CRL entry or the OCSP singleExtensions: when the key is known or suspected to have been compromised; 0 when absent.
  int reason_code;                ///< For a revocation, the RFC 5280 CRLReason (6 is certificateHold); ::GCERT_REVOCATION_NO_REASON when absent.
  int64_t this_update;            ///< thisUpdate of the answer; 0 when not read.
  int64_t next_update;            ///< nextUpdate of the answer; 0 when absent or not read.
  int64_t expires;                ///< When the answer stops being fresh; 0 when not read. Never after the caller's clock when @p stale is 1: an answer the policy never took as fresh (GCERT_RevocationPolicy::require_next_update) expires at its thisUpdate, or at the clock if that is earlier.
  /**
   * 1 when the certificate is revoked by evidence past its freshness, which
   * then fails no other check. **A permanent revocation does not expire with
   * the evidence that states it**, so a stale list or response still refuses
   * the certificate it revokes, and says nothing else: it never makes a
   * certificate good, nor covers a reason. RFC 5280 has two reasons that are
   * not permanent, certificateHold and removeFromCRL; for an absent one see
   * @p permanent. Evidence whose signer's certificate has expired since it was
   * issued is past its freshness too, whatever its own dates, and counts only
   * if it was known by then (::GCERT_STORE_LOADED). 0 for any other
   * result. A caller that sees 1 is reading evidence it should have replaced.
   */
  int stale;
  /**
   * 1 when the certificate is revoked for good: for a stated reason other
   * than certificateHold and removeFromCRL, or by a CRL entry that states
   * none (or unspecified) and cannot be a hold. RFC 5280 5.3.1 tells a CA to
   * leave the reason out rather than write unspecified, so an entry without
   * one is revoked for an unspecified reason, for good. **But on a list with
   * onlySomeReasons it is revoked for one of the reasons the list covers**
   * (5.2.5), so it may be a hold, and is 0, when certificateHold is among
   * them. An OCSP answer with no revocationReason, or with unspecified, is 0
   * too: a responder need not send the reason (RFC 6960 4.2.1), and says
   * revoked of a hold as well (2.2). 0 does not mean that the revocation is a
   * hold. 0 for any other result.
   */
  int permanent;
  /**
   * 1 when the certificate is revoked by a delta CRL that no complete list
   * in force was read beside, because none that it updates was among the
   * candidates.
   * RFC 5280 6.3.3 needs the complete list to say that a certificate is not
   * revoked, and looks on the delta first: **an entry for a permanent reason
   * there revokes by itself**. It says nothing else, as with @p stale, which
   * may be 1 as well. 0 for any other result, and when a complete list says
   * the same. A caller that sees 1 lacks a list it should have.
   */
  int delta_only;
  /**
   * 1 with ::GCERT_REVOCATION_REVOKED when the revocation rests on evidence
   * that may only revoke: a SHA-1 signature the policy does not allow
   * (GCERT_RevocationPolicy::allow_sha1), on a list, a response or a
   * delegated responder's certificate, or a CRL signer that may not vouch.
   * Where evidence that does not rest on it
   * revokes too, that evidence is the whole answer and this is 0; anyone who
   * merges results from gcert_crl_check() and gcert_ocsp_check() should report
   * one with @p weak 0 over one with @p weak 1. 0 otherwise.
   */
  int weak;
  GCERT_OcspSigner signer;        ///< Who signed the OCSP response, set whenever the times are (see above); ::GCERT_OCSP_SIGNER_NONE otherwise, and for a CRL.
  /**
   * The certificate whose own revocation is in question, as DER: with
   * ::GCERT_REVOCATION_RESPONDER_UNCHECKED, and with
   * ::GCERT_REVOCATION_RESPONDER when a supplied CRL revokes the delegated
   * responder, that responder's certificate, in the response's `certs` or
   * the caller's certificate (NULL when the caller's view has no
   * GCERT_X509::der); with ::GCERT_REVOCATION_SIGNER_UNCHECKED, the CRL
   * issuer's certificate, in GCERT_CrlOptions::pool. Otherwise NULL.
   */
  const unsigned char * responder;
  size_t responder_len;           ///< Length of @p responder.
  const unsigned char * responder_issuer; ///< The certificate that issued @p responder, as DER: the OCSP response's issuer, or the end of the CRL issuer's path. NULL without @p responder, or when that view has no GCERT_X509::der.
  size_t responder_issuer_len;    ///< Length of @p responder_issuer.
} GCERT_Revocation;

/**
 * @brief One CRL offered to ::gcert_crl_check: a complete list or a delta.
 */
typedef struct GCERT_CrlCandidate {
  const GCERT_Crl * crl;          ///< The parsed list. Not NULL.
  const GCERT_CrlIndex * index;   ///< Its index, built by ::gcert_crl_index_build from this list, or NULL to walk the entries (the small-list path).
} GCERT_CrlCandidate;

/**
 * @brief What ::gcert_crl_check is told besides the candidates. A zeroed
 *   struct, or NULL, is the defaults: the default policy and limits, the
 *   default allocator, and no anchor and no pool, so that only lists the
 *   certificate's issuer signed can be used.
 */
typedef struct GCERT_CrlOptions {
  const GCERT_RevocationPolicy * policy;  ///< NULL for the defaults.
  const GCERT_Limits * limits;            ///< NULL for the defaults; ::GCERT_Limits::max_chain_pool bounds @p pool_count, and ::GCERT_Limits::max_chain_attempts each CRL issuer's path build.
  const GCERT_Allocator * alloc;          ///< NULL for ::gcert_allocator_default; the path builds and name expansions allocate.
  const unsigned char * anchor;           ///< The DER of the target path's trust anchor: a CRL issuer other than the certificate's issuer must have a path to this anchor (RFC 5280 6.3.3 (f)). NULL for none.
  size_t anchor_len;                      ///< Length of @p anchor.
  const void * const * pool;              ///< Certificates (DER) a CRL issuer and its path may be found among, the target path's own included; the caller answers for them (step 4 of ::gcert_crl_check); NULL only when @p pool_count is 0.
  const size_t * pool_lens;               ///< Length of each.
  size_t pool_count;                      ///< How many; above ::GCERT_Limits::max_chain_pool is ::GCERT_ERR_LIMIT.
} GCERT_CrlOptions;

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
  const GCERT_Limits * limits;            ///< NULL for the defaults; ::GCERT_Limits::max_ocsp_singles, ::GCERT_Limits::max_ocsp_certs and, over @p responder_crls, ::GCERT_Limits::max_crl_weak_work are read.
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
 * @brief Decide @p cert's revocation status from a set of candidate CRLs,
 * as RFC 5280 section 6.3.3 does.
 *
 * The candidates are every list the caller holds that might bear on the
 * certificate, complete and delta, in any order; the check chooses among
 * them, and the answer does not depend on their order. **Every list in
 * force and in scope is read**, not only those a reasons mask still needs, so
 * that a revocation on any usable list is reported whichever list came first.
 * They are read in this order: the complete lists in force, latest first; the
 * deltas in force; and then, only when none of those revoked, what is stale,
 * latest first, until one of them revokes.
 *
 * @p cert must name @p issuer as its issuer (names compared as
 * ::gcert_x509_name_equal does), or the answer is
 * ::GCERT_REVOCATION_WRONG_ISSUER. Then, for each of @p cert's
 * cRLDistributionPoints (or, with none, one implicit point whose CRL issuer
 * is @p issuer), each complete list is taken through these steps, and the
 * first that fails is that list's reason. The numbering is this library's,
 * used in its design notes and source alike; the letters are RFC 5280
 * 6.3.3's.
 *
 * 1. **Issuer** (b)(1). With a cRLIssuer in the point, the list's issuer
 *    must be a directoryName there, and the list must say indirectCRL;
 *    otherwise its issuer must be @p cert's issuer.
 *    (::GCERT_REVOCATION_WRONG_ISSUER, or ::GCERT_REVOCATION_SCOPE for a
 *    list that is not indirect.) A delta from the right issuer is taken
 *    through steps 2 to 7 on its own for one purpose, a permanent
 *    revocation (step 9); one that states none for @p cert, or fails a
 *    step before the seventh, is ::GCERT_REVOCATION_SCOPE.
 * 2. **Scope** (b)(2), ::GCERT_REVOCATION_SCOPE. An issuingDistributionPoint
 *    name must match a name of the point (or, when the point has none, of
 *    its cRLIssuer); a point from a certificate without cRLDistributionPoints
 *    matches no name. A nameRelativeToCRLIssuer is appended to its CRL
 *    issuer's name first: the list's issuer for the list, and for the point
 *    its cRLIssuer's first directoryName or else @p cert's issuer.
 *    directoryNames are compared by RFC 5280 7.1 (::gcert_x509_name_equal),
 *    every other form by its bytes. onlyContainsUserCerts excludes a
 *    certificate whose basicConstraints says cA; onlyContainsCACerts needs
 *    one that does; onlyContainsAttributeCerts excludes every certificate.
 *    The reasons the list covers here (c) are the point's reasons and the
 *    list's onlySomeReasons, either of which may be absent (all reasons),
 *    intersected; none is out of scope.
 * 3. **Usable as a list** (::GCERT_REVOCATION_MALFORMED): no critical CRL
 *    extension this library does not understand.
 * 4. **The CRL issuer** (e), (f), (g). @p issuer, when the list names it
 *    and the list's authorityKeyIdentifier (if any) is @p issuer's
 *    subjectKeyIdentifier (if any); it must be allowed to sign lists
 *    (::GCERT_REVOCATION_CANNOT_SIGN) and its key must verify the list
 *    (::GCERT_REVOCATION_BAD_SIGNATURE). Otherwise, or when that fails, a
 *    certificate in GCERT_CrlOptions::pool whose subject is the list's issuer
 *    (and whose subjectKeyIdentifier is the list's authorityKeyIdentifier when
 *    both are present), that may sign lists, whose key verifies the list, and
 *    for which ::gcert_chain_build finds a path to GCERT_CrlOptions::anchor
 *    at @p now (for a permanent revocation the list's thisUpdate also serves:
 *    step 9); a pool certificate identical to the anchor needs no path. A
 *    path build that passes GCERT_Limits::max_chain_attempts is that pool
 *    certificate refused, as ::gcert_chain_build refuses an issuer, and the
 *    check goes on. When none is found: the failure of @p issuer when it
 *    was a candidate, and ::GCERT_REVOCATION_SIGNER otherwise.
 *
 *    **A key that @p cert certified does not vouch for @p cert**, whatever its
 *    point names: @p cert's key can certify any name, its issuer's and its CRL
 *    issuer's too. A path that goes through @p cert, or through another
 *    certificate with its key, is no path for this, and another is looked for.
 *    When there is none, the list still counts for what it revokes and for
 *    nothing else: not that @p cert is good, and not that a CRL issuer of step 7
 *    is revoked (that one then only revokes too). It displaces no other list.
 *    ::gcert_revocation_check_path, which knows where @p cert stands on a path,
 *    asks more (GCERT_RevocationCheck::path). Here every certificate of the pool
 *    is the caller's word but for that key.
 *
 *    @p cert itself never signs a list about itself reached through a point
 *    without a cRLIssuer: there the list speaks for @p cert's issuer, and a key
 *    of that name certified as @p cert would vouch for its own status. Through
 *    a point that names a cRLIssuer, @p cert's issuer said where its status
 *    is kept, and @p cert may be that CRL issuer. But no list signed by
 *    @p cert's own key makes @p cert good, whichever certificate the key is
 *    read from (::GCERT_REVOCATION_SIGNER): whoever has the key could say so,
 *    @p cert revoked or not. (One that names @p cert, read from @p cert itself,
 *    has a revoked signer and is not used either: step 7.) The one exception
 *    is a CA's key in another certificate of its issuer's name, through a
 *    point without a cRLIssuer, since a CA that changes keys signs the list about its own certificates.
 *    (A CRL issuer that this check asks about in step 7 may be good by its own
 *    list, when its distribution point says so.)
 *
 *    **Who may sign a list.** With a keyUsage extension, one that has cRLSign,
 *    whatever basicConstraints says: a CRL issuer need not be a CA (RFC 5280
 *    6.3.3 (f), 4.2.1.9). Without a keyUsage extension, one with no
 *    basicConstraints or with cA. That is deliberately stricter than RFC 5280,
 *    which asks for cRLSign only when keyUsage is present: otherwise an ordinary
 *    end entity's certificate without a keyUsage could sign lists.
 *    **Only the current list counts**: a complete list is
 *    passed over, neither deciding nor failing, when another complete
 *    candidate has the same issuer, the same issuingDistributionPoint and
 *    authorityKeyIdentifier (byte for byte, or both absent), is later, is
 *    verified by the signer's key (whichever certificate it is read from),
 *    and could decide itself:
 *    usable as a list (step 3), fresh or kept by a delta (step 5), and its
 *    entries usable (step 6). So a certificateHold the newer list lifted
 *    does not revoke from the older, in either order of the candidates. A
 *    newer list signed by another key, or one that could not decide,
 *    displaces nothing. Whether a list is displaced is asked before its own
 *    signature is verified, so a displaced one costs nothing. Later is the greater cRLNumber, or, of two lists
 *    that both lack one, the later thisUpdate; when only one has a number,
 *    or two dates are equal, neither is later, and an entry on either
 *    revokes. Deltas are chosen by step 8's own rules.
 * 5. **Fresh** at @p now, by the rules of ::gcert_ocsp_check
 *    (::GCERT_REVOCATION_STALE, ::GCERT_REVOCATION_NOT_YET_VALID). A stale
 *    complete list stays usable (a)(1)(i) when deltas are in use, @p cert or
 *    the list carries freshestCRL, and a delta qualifies for it by step 8;
 *    the list's own times then bind nothing, and the delta's do. Any other
 *    stale list goes on for one purpose, a permanent revocation, as step 9
 *    says; when it states none for @p cert, ::GCERT_REVOCATION_STALE is its
 *    failure, a fault in its entries (step 6) included.
 * 6. **Entries usable** (::GCERT_REVOCATION_MALFORMED), believed only
 *    once the list's signature has verified: no critical entry extension not
 *    understood, no certificateIssuer unless the list is indirect, no two
 *    entries for @p cert, and every entry well formed.
 * 7. **The CRL issuer's own revocation**, one level down, when it is
 *    not @p issuer and not the anchor: it is checked by this same procedure
 *    against all the candidates, with the issuer its path ended at, except
 *    that a CRL issuer found at that level has its path validated and its
 *    own revocation is not asked about, so the check never recurses further.
 *    Revoked: ::GCERT_REVOCATION_SIGNER. No usable answer:
 *    ::GCERT_REVOCATION_SIGNER_UNCHECKED, with GCERT_Revocation::responder
 *    set to the CRL issuer's certificate. When several pool certificates have
 *    the key that signed the list, the first one good at this step is the CRL
 *    issuer, those valid at @p now before those of step 9's second rule.
 * 8. **A delta** (h), unless GCERT_RevocationPolicy::use_deltas is negative
 *    (and found already when step 5 kept a stale list):
 *    among the candidates with deltaCRLIndicator, one with the same issuer,
 *    the same issuingDistributionPoint (byte for byte, or both absent), the
 *    same authorityKeyIdentifier, a cRLNumber greater than the complete
 *    list's and a BaseCRLNumber no greater than it, usable (as steps 3 and
 *    6; a delta without cRLNumber is not, RFC 5280 5.2.4), fresh, and signed
 *    by the same CRL issuer. Of several, the one with the greatest
 *    cRLNumber; of several with that number, the one whose signed bytes
 *    (tbsCertList) are least, so that the order of the candidates does not
 *    choose.
 *    One that does not qualify is passed over. A delta offered is read
 *    whether or not freshestCRL points at deltas: freshestCRL is the reason
 *    to fetch one, and the caller has.
 * 9. **The status** (i), (j). An entry for @p cert is one whose serial is
 *    @p cert's and whose issuer in effect (the list's, or the
 *    certificateIssuer carried forward) names @p cert's issuer. Listed on the
 *    delta: revoked, unless its reason is removeFromCRL (8), which means not
 *    revoked whatever the complete list says, a permanent reason included
 *    (6.3.3 (k)): a complete list and the delta in force that updates it are
 *    one statement of the issuer's, the delta its later part. Otherwise listed on the
 *    complete list with any reason but removeFromCRL: revoked.
 *    certificateHold (6) is revoked.
 *    **Past its freshness** a list revokes only for a permanent reason, any
 *    but certificateHold and removeFromCRL, and an entry without a reasonCode
 *    when it cannot be a hold (GCERT_Revocation::stale and ::permanent). RFC 5280 3.3 keeps an entry on
 *    every list until the certificate has expired, and 5.3.1 has
 *    removeFromCRL lift only a hold, so nothing said since takes one back: no
 *    list in force that covers the certificate, no later good answer
 *    (::gcert_revocation_verdict), no later delta but one in force that updates
 *    the very list, which it keeps in force. What stands apart is
 *    step 4: the issuer's current complete list has taken the place of its
 *    older ones, and of the deltas up to its own cRLNumber or to that of the
 *    delta that updates it. A stale list's
 *    hold is no evidence, a stale removeFromCRL lifts nothing, and a stale
 *    list covers no reason. The same rule reads the lists about a CRL
 *    issuer (step 7) and a delegated OCSP responder.
 *    **Past its CRL issuer's certificate** a list in a store that was known
 *    before the certificate ended revokes for the same permanent reasons, also
 *    while it is fresh, and says nothing else. Known is a list a check of ::gcert_revocation_check_path accepted while its CRL
 *    issuer's path was valid, or one the application loaded
 *    (::GCERT_STORE_LOADED). A list in @p crls here, a fetched one, or one stored
 *    as ::GCERT_STORE_FETCHED that no check accepted in time is not known: whoever
 *    holds the key of an expired certificate can date a list back. RFC
 *    5280 6.3.3 (f) validates the CRL issuer's path as of the current time; a
 *    pool certificate with no path at @p now is taken here when it had one at
 *    the list's thisUpdate, or within GCERT_RevocationPolicy::clock_skew of it,
 *    every certificate of the path and the anchor in force. The rest of steps
 *    4 and 7 holds as ever: the same anchor, cRLSign, the signature, and the
 *    CRL issuer's own revocation asked at @p now. The result is reported as
 *    GCERT_Revocation::stale, whatever the list's own dates.
 *    **On a delta alone** (GCERT_Revocation::delta_only), fresh or stale, an
 *    entry revokes for the same permanent reasons, unless a complete list of
 *    the same issuer, scope and key that could decide has a cRLNumber no
 *    less, itself or with a delta that updates it. A hold or a removal on a
 *    lone delta is no evidence, and a lone delta covers no reason.
 *
 * A fresh list that passes every step adds its reasons to the reasons mask (k).
 * **REVOKED** when any list revokes, with GCERT_Revocation::reason_code (or
 * ::GCERT_REVOCATION_NO_REASON), GCERT_Revocation::revoked_at and
 * GCERT_Revocation::invalidity_date from the entry; of several revoking
 * entries, one on fresh evidence before one on stale, then a permanent one
 * (GCERT_Revocation::permanent) before one that is not, then one on or beside
 * a complete list in force before one on a delta alone, then the earliest revocationDate, then the
 * lesser reasonCode, then the earlier invalidityDate. **GOOD** only when the mask holds every reason
 * (all of keyCompromise to aACompromise, ReasonFlags bits 1 to 8).
 * Otherwise **UNUSABLE**, with the highest-ranked reason among the lists'
 * failures and ::GCERT_REVOCATION_REASONS (counted as a failure when usable
 * lists covered some reasons but not all), from the highest:
 * ::GCERT_REVOCATION_SIGNER_UNCHECKED, ::GCERT_REVOCATION_SIGNER,
 * ::GCERT_REVOCATION_WEAK_SIGNATURE, ::GCERT_REVOCATION_KEY_REFUSED,
 * ::GCERT_REVOCATION_BAD_SIGNATURE, ::GCERT_REVOCATION_CANNOT_SIGN,
 * ::GCERT_REVOCATION_STALE, ::GCERT_REVOCATION_NOT_YET_VALID,
 * ::GCERT_REVOCATION_MALFORMED, ::GCERT_REVOCATION_REASONS,
 * ::GCERT_REVOCATION_SCOPE, ::GCERT_REVOCATION_WRONG_ISSUER. So partial
 * coverage is reported as ::GCERT_REVOCATION_REASONS only when no list
 * failed for a reason ranked above it. No candidates at all is
 * ::GCERT_REVOCATION_SCOPE. Between two lists that failed for one reason,
 * the one whose times were read wins, then the earlier expiry, thisUpdate
 * and nextUpdate, then the lesser GCERT_Revocation::responder (none first),
 * so that the result never depends on the order of the candidates. The
 * times are documented with ::GCERT_Revocation.
 *
 * **Weak signatures** (GCERT_RevocationPolicy::allow_sha1). Lists signed with
 * neither MD5 nor, unless the policy allows it, SHA-1 are read alone first,
 * and a revocation they state is the whole answer. Otherwise they are read
 * with each list signed with SHA-1, one at a time: a revocation found so is
 * reported with GCERT_Revocation::weak, and a good answer stands only if every
 * such reading with a list that revokes @p cert, or a certificate of the pool,
 * says good too. Nothing weak gives a good answer, and one signed with MD5
 * only ever explains why there is none
 * (::GCERT_REVOCATION_WEAK_SIGNATURE).
 *
 * That reading once for each such list is bounded by
 * GCERT_Limits::max_crl_weak_work (::gcert_ocsp_check reads its responder's
 * lists so too: past the bound it returns ::GCERT_ERR_LIMIT, unless the
 * response states the certificate revoked, which it then goes on saying). A list that cannot change the answer (no
 * certificate at hand signed it, or it and the other lists name nothing that
 * matters) costs no reading. Past the bound the lists that name @p cert are
 * read first, the latest first: a revocation found by then is the answer (of
 * several weak ones, not necessarily the one a check with more room reports),
 * and otherwise the result is ::GCERT_ERR_LIMIT with @p out unusable for
 * ::GCERT_REVOCATION_LIMIT. Treat it as a refusal: the certificate may be
 * revoked.
 *
 * @param cert The certificate. Not NULL.
 * @param issuer Its issuer, from the validated path. Not NULL.
 * @param crls @p count candidates; NULL only when @p count is 0.
 * @param opt NULL for the defaults; see ::GCERT_CrlOptions.
 * @param out Always written. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when GCERT_CrlOptions::pool_count is
 *   above GCERT_Limits::max_chain_pool, or past
 *   GCERT_Limits::max_crl_weak_work as above (@p out says
 *   ::GCERT_REVOCATION_LIMIT unless it says revoked); ::GCERT_ERR_OOM, which ends the check:
 *   @p out says ::GCERT_REVOCATION_REVOKED, as above, when a revocation was
 *   found before it, and ::GCERT_REVOCATION_MALFORMED otherwise; or
 *   ::GCERT_ERR_INVALID for a malformed call (a NULL argument, a count
 *   without its array, an index built from another list).
 */
GCERT_API GCERT_Result gcert_crl_check(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, GCERT_Revocation * out);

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
 *      **For an answer in a store that says revoked and gives a permanent
 *      reason, in force at its thisUpdate is enough** (within the same skew)
 *      when the answer was known before the certificate ended: a check of
 *      ::gcert_revocation_check_path accepted it by then, or the application
 *      loaded it (::GCERT_STORE_LOADED). The revocation outlives the
 *      responder's certificate as it outlives the answer (step 6), and is
 *      reported as stale. Everything else asked of the certificate stays
 *      asked. An answer handed to this function, a
 *      staple or a fetched answer is not known: whoever holds the key of an
 *      expired certificate can date an answer back.
 *
 *    A delegated responder's certificate signed with MD5 is not one
 *    (::GCERT_REVOCATION_WEAK_SIGNATURE when no other candidate qualifies);
 *    one signed with SHA-1, unless GCERT_RevocationPolicy::allow_sha1, may only
 *    revoke, and is tried after every delegated responder certified otherwise.
 *    A response itself signed with MD5 says nothing
 *    (::GCERT_REVOCATION_WEAK_SIGNATURE), and one signed with SHA-1, unless the
 *    policy allows it, may only revoke: a good answer on either SHA-1
 *    signature is ::GCERT_REVOCATION_WEAK_SIGNATURE, and a revoked one is
 *    believed.
 *
 *    The first whose key verifies the response's signature signs it.
 *    ::GCERT_REVOCATION_BAD_SIGNATURE when some candidate qualified and none
 *    verified; ::GCERT_REVOCATION_RESPONDER when none qualified.
 * 3. **A delegated responder's own revocation** (RFC 6960 4.2.2.2.1): with
 *    id-pkix-ocsp-nocheck it is trusted for its validity. Otherwise
 *    ::GCERT_OcspOptions::responder_crls are offered to one
 *    ::gcert_crl_check together (as its candidates, with @p issuer as the
 *    responder's issuer, the policy of this check, no pool, and
 *    ::gcert_allocator_default; under ::gcert_revocation_check_path, the
 *    path check's ::GCERT_RevocationCheck::alloc), so that a
 *    delta or partitions by reason are read as for any certificate: revoked
 *    is ::GCERT_REVOCATION_RESPONDER, with
 *    ::GCERT_Revocation::responder set to the revoked responder; good
 *    vouches for it, and the result expires no later than that verdict.
 *    When the lists give no usable answer, the response is judged on through
 *    step 6 and then, if it would have been good, is
 *    ::GCERT_REVOCATION_RESPONDER_UNCHECKED, with
 *    ::GCERT_Revocation::responder set: a CRL away from usable, and only
 *    then. A revoked answer is reported as revoked all the same. No OCSP is asked about a responder, so this never recurses.
 *    Local responders and the issuer are not checked here.
 *    A good answer in force from a delegated responder whose key is @p cert's
 *    is ::GCERT_REVOCATION_OWN_KEY whatever its certificate carries: whoever
 *    holds a certificate's key does not call it good.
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
 *    GCERT_RevocationPolicy::require_next_update is set). A stale answer
 *    that says revoked **and gives a permanent reason** (any but
 *    unspecified, certificateHold and removeFromCRL) still revokes, with
 *    GCERT_Revocation::stale set, and so does one in force whose responder's
 *    certificate no longer is (step 2). One that gives no reason does not, nor one
 *    that gives unspecified, which says no more: RFC 6960 2.2 lets revoked
 *    mean a hold, and 4.2.1 makes the reason optional, so the answer may be
 *    of a hold since lifted.
 *
 * @param issuer The certificate's issuer. Not NULL.
 * @param opt NULL for the defaults; see ::GCERT_OcspOptions.
 * @param out Always written. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when the response has more entries
 *   or certificates than the limits allow (and @p out says
 *   ::GCERT_REVOCATION_MALFORMED); ::GCERT_ERR_OOM when step 3 runs out of
 *   memory (@p out says ::GCERT_REVOCATION_RESPONDER if the responder was
 *   found revoked first, ::GCERT_REVOCATION_MALFORMED otherwise);
 *   ::GCERT_ERR_INVALID for a malformed call
 *   (a NULL argument, a count without its array, a nonce longer than
 *   ::GCERT_OCSP_NONCE_MAX); or ::GCERT_ERR_INTERNAL when a hash fails.
 */
GCERT_API GCERT_Result gcert_ocsp_check(const GCERT_Ocsp * ocsp,
    const GCERT_X509 * issuer, const GCERT_X509 * cert, int64_t now,
    const GCERT_OcspOptions * opt, GCERT_Revocation * out);

/**
 * @brief Decide, from the results of single-evidence checks for one
 * certificate, whether to go on.
 *
 * An answer of ::GCERT_REVOCATION_LIMIT refuses, beside any good answer and
 * under soft fail too: what that check did not read may revoke.
 *
 * Any revoked answer refuses, beside any good answer: RFC 6960 2.2 makes good
 * only the absence of a known revocation. That includes one from stale
 * evidence (GCERT_Revocation::stale), which is always permanent. RFC 5280 3.3
 * keeps a revoked certificate on every list until it has expired, and RFC 6960
 * 2.2 lets no responder call one good, so no later answer of a conforming
 * issuer contradicts it, and one that does is not believed. So the verdict
 * depends neither on the order of the evidence nor on its dates.
 * Otherwise any good answer
 * accepts. Otherwise, which is no evidence or none usable, the policy decides:
 * refuse unless ::GCERT_RevocationPolicy::soft_fail. An answer that is merely unusable
 * never outvotes a good one (a stale CRL beside a fresh OCSP response is
 * fine), and never outvotes a revoked one the other way either.
 *
 * **What it cannot tell apart.** It sees results, not where they came from,
 * so a stapled response that is unsatisfactory reads here as no evidence:
 * under soft fail it accepts, where RFC 6066 section 8 says a client MUST
 * abort. It also judges one certificate, not a path. A caller with a path,
 * a staple or a store wants ::gcert_revocation_check_path, whose verdict
 * keeps a bad staple apart (::GCERT_PATH_BAD_STAPLE); this function stays
 * for a caller holding single pieces of evidence it judged itself.
 *
 * @param evidence @p count results from the check functions; NULL only when
 *   @p count is 0, which is the caller having found nothing.
 * @param policy NULL for the defaults.
 * @return ::GCERT_OK to go on, ::GCERT_ERR_MISMATCH to refuse, or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_revocation_verdict(const GCERT_Revocation * evidence,
    size_t count, const GCERT_RevocationPolicy * policy);

/* --- The evidence store ---------------------------------------------------- */

/**
 * @brief A store of CRLs and OCSP responses, shared across checks and
 *   threads. Opaque; made by ::gcert_revstore_new, freed by
 *   ::gcert_revstore_free, read by ::gcert_revocation_check_path.
 *
 * **What it holds.** Copies of the bytes it is given, each parsed and
 * bounds-checked on the way in (a CRL with ::gcert_crl_parse and indexed with
 * ::gcert_crl_index_build; a response with ::gcert_ocsp_parse and its
 * SingleResponses read), so a malformed one is refused with nothing stored.
 * Insertion does not authenticate: an entry is checked against an issuer the
 * first time a check uses it, and the outcome is remembered for that entry and
 * that issuer key, so each signature is verified once per entry and key,
 * not once per use.
 *
 * **Keys.** An OCSP response is found by (issuer name hash, issuer key hash,
 * serial) for each SingleResponse it carries, under the CertID hash that
 * entry names; a CRL by its issuer (names compared as RFC 5280 7.1 compares
 * them), which a lookup matches against the certificate's issuer, the
 * cRLIssuer names of its distribution points, and the issuers of the CRL
 * issuers the check may use. CRLs are grouped by issuer, each encoding of an
 * issuer's name seen so far kept as a hash key: a lookup by a name encoded as
 * a held list's issuer is a hash probe, and one encoded otherwise costs one
 * name comparison per distinct CRL issuer held (never one per list); adding
 * a list of a new issuer name costs the same once. CRLs of one issuer and
 * one scope (the issuer, the issuingDistributionPoint's bytes, the
 * authorityKeyIdentifier, and for a delta its BaseCRLNumber) supersede each
 * other by cRLNumber, or by thisUpdate when neither has one, but only once
 * verified: see ::gcert_revstore_add_crl. A lookup's cost grows with the
 * entries it returns, not with how they divide into scopes.
 *
 * **Expiry.** The store judges no freshness; a check does, by its policy. An
 * entry expires when no check the store serves could still take it as fresh:
 * at its nextUpdate plus the longest GCERT_RevocationPolicy::clock_skew, or
 * without one at its thisUpdate plus the longest ::max_age (an OCSP
 * response's keys each at their own SingleResponse's), of the policies it has
 * been told of. **Every check tells it its policy**, and
 * ::gcert_revstore_serve does so ahead of the first. A store told of none
 * drops nothing for its age. An expired entry is neither returned by a lookup
 * nor kept by ::gcert_revstore_expire, unless it states a permanent
 * revocation (GCERT_Revocation::stale), which a check still reads: a usable
 * list with an entry that is permanent (GCERT_Revocation::permanent), or a
 * response that says revoked and gives a permanent reason. What makes room
 * for a newer list is stricter: see ::gcert_revstore_add_crl.
 *
 * **Bounds.** GCERT_Limits::max_store_bytes and ::max_store_entries. To make
 * room, these go, in this order, each kind least recently used first:
 * 1. expired entries kept for nothing;
 * 2. fetched entries that state a permanent revocation, expired, no signature
 *    of which has verified;
 * 3. fetched entries in force, no signature of which has verified;
 * 4. loaded entries that state a permanent revocation, expired, no signature
 *    of which has verified;
 * 5. fetched entries in force, verified, that state no permanent revocation.
 *
 * **A permanent revocation that has verified is never evicted**, nor is a
 * loaded entry in force. An entry makes room only among what is worth less: one
 * that has not verified never pushes out one that has, one added as fetched
 * and not verified pushes out only 1 to 3, and an expired one nothing verified
 * in force. When that is not enough, adding is ::GCERT_ERR_LIMIT and nothing is
 * evicted. So a store can fill with revocations: GCERT_RevocationStoreStats::lost
 * counts what it had no room for, and ::permanent what it is full of. Then
 * give it larger bounds. A check meanwhile still reads what it is handed; the
 * store only does not remember it.
 *
 * **What a new entry takes the place of is room for it**, when the entry was
 * verified on its way in (::gcert_revstore_add_fetched,
 * ::gcert_revocation_check_path): the older list, or the expired answer it
 * repeats, leaves in the same step as the new one comes in, so a full store
 * still takes its own lists' successors, and never has neither. **If the new
 * one does not fit even so, the older evidence stays and no longer says
 * good**: the store knows that later evidence has verified, by the key that
 * verified the older one. (While nothing has verified the older one, the store
 * remembers up to four keys that verified later evidence, and decides when it
 * is verified; a fifth makes it old at once.) It is the same
 * whatever the store ran out of, memory (::GCERT_ERR_OOM) included. A certificate
 * that such a list, complete or delta, does not name is unchecked
 * (::GCERT_REVOCATION_STALE), not good, unless a later delta is read beside
 * the list; and so is one that a good OCSP answer vouches for and the later
 * answer revokes. What the older evidence revokes stays revoked. The same
 * holds when a verified entry is evicted and older evidence of its place (a
 * loaded list, say) stays. This is known of the store's own entries: an old
 * list, delta or response handed to a check from elsewhere (a staple, a
 * fetched answer, ::gcert_crl_check's candidates) is judged by its own dates,
 * and while those have it in force it may say good. That is what evidence in
 * force means: nothing in it says that later evidence exists.
 *
 * **What it never holds.** An answer of "unavailable": a failed fetch is the
 * caller's to remember and retry. A certificateHold is kept until its own
 * expiry, like a good answer, since it can be lifted.
 *
 * **Threads.** Every function but ::gcert_revstore_free may be called from
 * several threads at once on one store. A check takes a reference to each
 * entry it reads, so an entry superseded, expired or evicted by another
 * thread meanwhile is freed only when the last reader is done with it.
 */
typedef struct GCERT_RevocationStore GCERT_RevocationStore;

/** ::gcert_revstore_add_crl, ::gcert_revstore_add_ocsp: evidence the caller
 *  configured, never evicted while it is in force (unless it is signed with what
 *  may only revoke, GCERT_RevocationPolicy::allow_sha1: any entry that is not
 *  takes its room). **The caller vouches that it
 *  was issued when it says it was**: a permanent revocation in it counts also
 *  when its delegated responder's or CRL issuer's certificate has expired by the
 *  time it is first read. Its signature and its signer are checked as ever. */
#define GCERT_STORE_LOADED 1u

/** ::gcert_revstore_add_crl, ::gcert_revstore_add_ocsp: evidence fetched, and not
 *  verified, so evicted before any that is. Once its signer's certificate has
 *  expired it revokes only if a check accepted it before that. Prefer
 *  ::gcert_revstore_add_fetched, which verifies it first. */
#define GCERT_STORE_FETCHED 2u

/** @brief What a store holds; see ::gcert_revstore_stats. */
typedef struct GCERT_RevocationStoreStats {
  size_t entries;   ///< Entries held, expired ones not yet dropped, or kept for a permanent revocation, included.
  size_t bytes;     ///< Bytes counted against GCERT_Limits::max_store_bytes.
  size_t permanent; ///< How many of @p entries state a permanent revocation and are verified or loaded.
  size_t loaded;    ///< How many of @p entries are ::GCERT_STORE_LOADED.
  size_t evicted;   ///< Entries evicted to make room, since the store was made.
  /**
   * **Evidence the store does not remember for want of room**, since it was
   * made: entries loaded or verified that were refused, whatever they say,
   * and loaded ones that were evicted, expired, never verified, and stating a
   * permanent revocation. (A fetched entry in force that is evicted counts in
   * @p evicted only.) Nonzero says that its bounds are too small: a certificate
   * revoked by one of them, or on hold, may again be merely unchecked.
   */
  size_t lost;
} GCERT_RevocationStoreStats;

/**
 * @brief Make an empty store.
 *
 * @param limits NULL for the defaults; GCERT_Limits::max_store_bytes,
 *   ::max_store_entries, ::max_crl_bytes, ::max_crl_entries and
 *   ::max_ocsp_singles are read now and kept.
 * @param alloc NULL for ::gcert_allocator_default; everything the store holds
 *   comes from it.
 * @param out Receives the store; NULL on any result but ::GCERT_OK.
 * @return ::GCERT_OK, ::GCERT_ERR_OOM, ::GCERT_ERR_INTERNAL (the mutex could
 *   not be made), or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_revstore_new(const GCERT_Limits * limits,
    const GCERT_Allocator * alloc, GCERT_RevocationStore ** out);

/**
 * @brief Free a store and every entry in it. NULL is ignored. No check
 * may be running on the store, and no other call on it may be running or
 * start. Every block the store frees, here or when an entry is evicted,
 * expires or is superseded, is wiped before it goes back to the allocator:
 * the store holds copies of the evidence it was given. (A CRL's lookup
 * index holds only positions in the list's copy, and is not wiped.)
 */
GCERT_API void gcert_revstore_free(GCERT_RevocationStore * store);

/**
 * @brief Tell the store of a policy its evidence will be read by, so that it
 *   keeps what a check under that policy could read (::GCERT_RevocationStore,
 *   "Expiry").
 *
 * ::gcert_revocation_check_path does this for its own policy, so a caller has
 * no need to. Doing it when the policy is configured makes ::gcert_revstore_expire
 * and an add drop what has expired from the start. It only ever lengthens what
 * the store keeps.
 *
 * **Tell it of every policy before any evidence is loaded**, or, with a
 * library that does so when a context is made, make the contexts first. A
 * store told of none drops nothing for its age, but one told only of a short
 * policy drops, or refuses to take, what a longer one told of afterwards could
 * still have read, and that is not brought back.
 *
 * @param policy NULL for the defaults. Only GCERT_RevocationPolicy::clock_skew
 *   and ::max_age are read, 0 meaning the default of each.
 * @return ::GCERT_OK, or ::GCERT_ERR_INVALID for a NULL store.
 */
GCERT_API GCERT_Result gcert_revstore_serve(GCERT_RevocationStore * store,
    const GCERT_RevocationPolicy * policy);

/**
 * @brief Add a CRL, complete or delta, that the caller has reason to believe.
 *
 * For evidence the caller configured. **What was fetched goes through
 * ::gcert_revstore_add_fetched**: CRLs and OCSP responses travel over plain
 * HTTP, so anyone on the way may have written them. Loading a list
 * (::GCERT_STORE_LOADED) vouches for when it was issued, which matters once the
 * certificate of its signer has expired: the signature alone then no longer
 * shows it, since whoever holds that key by now can date a list back.
 *
 * The list is parsed and indexed; ::GCERT_ERR_CORRUPT, ::GCERT_ERR_LIMIT and
 * ::GCERT_ERR_UNSUPPORTED from either leave nothing stored. A list with a
 * critical extension this library does not understand is stored (the check
 * refuses to use it, as it would refuse it from anywhere). Then, with
 * @p *stored set to 0 and ::GCERT_OK returned, it is not stored when:
 * - it has expired at @p now and states no permanent revocation (see
 *   "Expiry" at ::GCERT_RevocationStore);
 * - the same bytes are held already (one entry: a ::GCERT_STORE_LOADED add
 *   of a held fetched entry makes it loaded).
 *
 * **Nothing is superseded here**, because insertion does not authenticate: a
 * list with any cRLNumber is kept beside the others of its issuer and scope
 * (see ::GCERT_RevocationStore), within the bounds, so that a forged list
 * with a greater number, added directly, cannot push a genuine one out. A
 * list is superseded later, when a check has accepted a list of its issuer and
 * scope with a greater cRLNumber (or, when neither has one, a later
 * thisUpdate), and the same issuer key has verified both. Accepted means that
 * the check relied on it: its signer was in force and not revoked. A list that
 * only says how a CRL issuer stands is not accepted when its own signer is
 * another certificate off the path, since the check does not ask how that one
 * stands. A signature is not enough, or the key of a revoked CRL issuer could
 * remove what that issuer had revoked before. Then the lesser leaves the store, if the greater
 * would be the current list of any ::gcert_crl_check about any certificate. So the greater must be
 * **in force under every policy**: @p now, the caller's clock, is between its
 * thisUpdate and its nextUpdate with no skew, and it has a nextUpdate. And it
 * must be usable for every certificate: no critical extension not understood,
 * on the list or an entry, no certificateIssuer unless it is indirect, and no
 * certificate entered twice. Until then both stay, and each check judges by
 * its own policy which counts. A complete list also takes the place of an expired delta
 * of its scope with a cRLNumber no greater than its own. A fetched list never displaces a
 * loaded one that has not expired (both stay), and a list's origin is never
 * handed to another. A list with a cRLNumber and one without never supersede
 * each other, nor does a delta supersede one that states a permanent
 * revocation it does not repeat: without their complete list each delta speaks
 * for itself, and the later one's silence takes nothing back.
 *
 * @param origin ::GCERT_STORE_LOADED or ::GCERT_STORE_FETCHED.
 * @param now The caller's clock, for expiry.
 * @param stored NULL, or receives 1 when the list was stored and 0 when not.
 * @return ::GCERT_OK; the parse's or the index's failure; ::GCERT_ERR_LIMIT
 *   past the store's bounds when nothing can be evicted to make room;
 *   ::GCERT_ERR_OOM; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_revstore_add_crl(GCERT_RevocationStore * store,
    const void * der, size_t len, unsigned origin, int64_t now, int * stored);

/**
 * @brief Add an OCSP response.
 *
 * The response is parsed and every SingleResponse read (at most
 * GCERT_Limits::max_ocsp_singles, or ::GCERT_ERR_LIMIT); a failure leaves
 * nothing stored. It is not stored, with @p *stored 0 and ::GCERT_OK, when
 * every SingleResponse is already expired at @p now and none says revoked
 * with a permanent reason, or the same bytes are
 * held already. Responses never supersede one another: two for one
 * certificate are both kept, each until its own expiry (or past it, for a
 * permanent revocation), and a check reads them all. The one exception costs
 * nothing: of two about one certificate alone that both state a permanent
 * revocation and have verified by one key, the earlier goes once it has expired
 * and a check has accepted the other.
 *
 * @return As ::gcert_revstore_add_crl.
 */
GCERT_API GCERT_Result gcert_revstore_add_ocsp(GCERT_RevocationStore * store,
    const void * der, size_t len, unsigned origin, int64_t now, int * stored);

/**
 * @brief Drop every entry expired at @p now, loaded or fetched, but those
 * that state a permanent revocation, which stay until they are superseded
 * (see ::GCERT_RevocationStore, also for when an entry has expired: never,
 * before the store has been told of a policy). Of those, a list whose every
 * permanent revocation a later list of its issuer and scope repeats, both
 * verified by one key and the later accepted by a check, is dropped too: it can never matter again.
 *
 * @return How many were dropped; 0 for a NULL store.
 */
GCERT_API size_t gcert_revstore_expire(GCERT_RevocationStore * store, int64_t now);

/**
 * @brief Report what @p store holds, at one instant.
 *
 * @return ::GCERT_OK, or ::GCERT_ERR_INVALID for a NULL argument.
 */
GCERT_API GCERT_Result gcert_revstore_stats(GCERT_RevocationStore * store,
    GCERT_RevocationStoreStats * out);

/* --- Asking without the issuer -------------------------------------------- */

/** The longest serial (its magnitude, leading zero octets dropped) a
 *  ::GCERT_RevocationId holds: RFC 5280 4.1.2.2's 20 octets. */
#define GCERT_REVOCATION_ID_SERIAL_MAX 20u

/**
 * @brief A certificate's identity for ::gcert_revstore_may_be_revoked, made
 * while its issuer is at hand and kept without it (in a TLS session ticket,
 * say). Every field is an octet string, so the struct has no padding and its
 * 105 bytes may be copied as they are; it holds nothing secret.
 */
typedef struct GCERT_RevocationId {
  /** SHA-256 of the issuer name's canonical form: two names RFC 5280 7.1
   *  compares equal (::gcert_x509_name_equal) give the same digest. */
  unsigned char name_hash[32];
  /** SHA-256 of the issuer's subjectPublicKey, as an OCSP CertID's
   *  issuerKeyHash under SHA-256. */
  unsigned char key_sha256[32];
  /** SHA-1 of the same: the hash most CertIDs carry, compared as it is. */
  unsigned char key_sha1[20];
  unsigned char serial[GCERT_REVOCATION_ID_SERIAL_MAX]; ///< The serial's magnitude, in its first @p serial_len octets; the rest zero.
  unsigned char serial_len;                             ///< 1 to ::GCERT_REVOCATION_ID_SERIAL_MAX.
} GCERT_RevocationId;

/**
 * @brief Make @p cert's ::GCERT_RevocationId, @p issuer being the
 * certificate that issued it.
 *
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for a NULL argument or a
 *   certificate without its issuer name, serial or key; ::GCERT_ERR_CORRUPT
 *   for an issuer name that is not a well-formed Name;
 *   ::GCERT_ERR_LIMIT for a serial longer than ::GCERT_REVOCATION_ID_SERIAL_MAX
 *   octets, which cannot be asked about without the certificate (*out is
 *   zeroed on every failure).
 */
GCERT_API GCERT_Result gcert_revocation_id(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    GCERT_RevocationId * out);

/**
 * @brief Might the certificate @p id names now be revoked, by what the store
 * holds?
 *
 * **A hit means do a full check; no hit is not a verdict.** Nothing is
 * authenticated here: every stored entry not expired at @p now counts, and
 * of an expired one its permanent revocations (GCERT_Revocation::stale),
 * whether or not any check has yet verified it, so evidence loaded after
 * @p id was made is never missed. *hit is 1 when one of these says the
 * certificate is revoked, a certificateHold included:
 * - **a CRL**, complete or delta, that lists the serial with any reason but
 *   removeFromCRL (which, being no revocation, neither hits nor lifts
 *   another list's entry), when the list's issuer name has @p id's
 *   canonical digest, or under any certificateIssuer of an indirect list
 *   (whatever that issuer, since it is not compared). The list's
 *   authorityKeyIdentifier is not compared: a keyIdentifier need not be any
 *   hash of the key, so nothing in @p id can contradict it, and a list from
 *   another key of the same name is a hit;
 * - **an OCSP response** with a SingleResponse for the serial whose status is
 *   revoked, when its CertID's issuerKeyHash is @p id's under SHA-1 or
 *   SHA-256; under any other hash it is a hit on the serial alone. The
 *   issuerNameHash is not compared, since it is a hash of the name's
 *   encoding, which @p id does not keep.
 *
 * So a hit can be false (another issuer's certificate with the same serial,
 * or a name that differs only where RFC 5280 7.1 cannot decide); a miss
 * cannot, as far as the store goes. The work, under the store's lock, is one
 * binary search per certificateIssuer group of each stored CRL plus the
 * OCSP SingleResponses in one hash bucket: proportional to the store's
 * size, GCERT_Limits::max_store_entries, never to what one list holds. Safe
 * to call from any thread, as the store's other functions are.
 *
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for a NULL argument, or an @p id
 *   whose serial_len is 0 or past ::GCERT_REVOCATION_ID_SERIAL_MAX (*hit is
 *   then 1, if @p hit is not NULL).
 */
GCERT_API GCERT_Result gcert_revstore_may_be_revoked(GCERT_RevocationStore * store,
    const GCERT_RevocationId * id, int64_t now, int * hit);

/* --- The path check ---------------------------------------------------------- */

/** Default for GCERT_RevocationCheck::max_revocation_checks. */
#define GCERT_REVOCATION_CHECKS_DEFAULT 64u

/** Most answers GCERT_RevocationCheck::staples and ::fetched may each hold. */
#define GCERT_REVOCATION_ANSWERS_MAX 256u

/** @brief Which certificates of a path are checked. */
typedef enum GCERT_RevocationScope {
  /**
   * Every certificate but the anchor (the default), as NIST SP 800-52r2
   * sections 3.5.1 and 4.5.1 require.
   */
  GCERT_SCOPE_PATH = 0,
  /**
   * The leaf only. This does **not** meet NIST SP 800-52r2 3.5.1 or 4.5.1;
   * it is for callers whose CAs publish no status for intermediates. The
   * intermediates are reported ::GCERT_OUTCOME_NOT_CHECKED.
   *
   * **A revoked CA on the path is not noticed**, under hard fail too, and it
   * can vouch for any leaf below it: it can issue a new one, or certify a key
   * under the name of the CA that a revoked leaf's list comes from, which then
   * signs a list without that leaf. Use ::GCERT_SCOPE_PATH where that
   * matters.
   */
  GCERT_SCOPE_LEAF
} GCERT_RevocationScope;

/** The most distinct issue times of evidence that a check of a past instant
 *  (GCERT_RevocationCheck::at) reads at, besides the instant itself, among the
 *  evidence signed with neither MD5 nor SHA-1; the rest share half as many
 *  again. */
#define GCERT_REVOCATION_INSTANTS_MAX 16u

/** GCERT_RevocationAnswer::kind: an OCSP response. */
#define GCERT_EVIDENCE_OCSP 1u
/** GCERT_RevocationAnswer::kind: a CRL, complete or delta. */
#define GCERT_EVIDENCE_CRL 2u

/** @brief One piece of evidence handed to the path check: a staple, or an
 *  answer fetched for this check. */
typedef struct GCERT_RevocationAnswer {
  size_t position;             ///< The path position it was obtained for; a staple's certificate. Below GCERT_RevocationCheck::path_len.
  unsigned kind;               ///< ::GCERT_EVIDENCE_OCSP or ::GCERT_EVIDENCE_CRL (a staple is always OCSP).
  const unsigned char * der;   ///< The bytes; read only during the call.
  size_t len;                  ///< Their length.
  const unsigned char * nonce; ///< A fetched OCSP answer: the nonce of the request it answers (GCERT_RevocationTarget::nonce), which it must echo; NULL for none. Ignored for anything else.
  size_t nonce_len;            ///< Length of @p nonce, 1 to ::GCERT_OCSP_NONCE_MAX; 0 when @p nonce is NULL.
} GCERT_RevocationAnswer;

/**
 * @brief One CRL or OCSP response that travels with a signature or a
 *   document, for a check of a past instant (GCERT_RevocationCheck::at).
 *
 * It is not tied to a certificate: the check finds which ones each is about.
 * A CMS message carries them in GCERT_CmsSignedData::revocations and in the
 * Adobe attribute ::gcert_cms_archived_revocation_next reads; a PDF file in
 * its DSS. ::GCERT_EVIDENCE_OCSP is an OCSPResponse, or a bare
 * BasicOCSPResponse, which CAdES revocation values and some PDF writers hold.
 */
typedef struct GCERT_RevocationEvidence {
  unsigned kind;              ///< ::GCERT_EVIDENCE_OCSP or ::GCERT_EVIDENCE_CRL.
  const unsigned char * der;  ///< The DER.
  size_t len;                 ///< Length of @p der.
  /**
   * The earliest time the caller can prove these bytes existed, seconds since
   * 1970-01-01 UTC: the genTime of a verified, trusted time-stamp over them
   * (a PDF document time-stamp over the revision that added them). 0 for
   * none, which is the caller's clock. It decides only whether a signer whose
   * certificate has since ended can still be believed
   * (::GCERT_REVOCATION_UNPROVEN). A time before the evidence's own
   * thisUpdate cannot be that proof and is read as 0.
   */
  int64_t proven_at;
} GCERT_RevocationEvidence;

/**
 * @brief Why one piece of evidence did not settle one certificate that a
 *   check of a past instant left unchecked.
 */
typedef struct GCERT_RevocationUnused {
  size_t position;               ///< Which certificate of the path.
  size_t evidence;               ///< Which of GCERT_RevocationCheck::evidence.
  /**
   * Why, judged alone at the instant it would count: ::GCERT_REVOCATION_NONE
   * for one that does answer by itself and was not enough (something it rests
   * on was left unread).
   */
  GCERT_RevocationReason reason;
} GCERT_RevocationUnused;

/**
 * @brief Everything ::gcert_revocation_check_path is told. Zeroed, every
 *   optional field is its default.
 */
typedef struct GCERT_RevocationCheck {
  /**
   * The validated path, leaf first and the trust anchor last, each parsed
   * with ::gcert_x509_parse so that GCERT_X509::der is set. Each certificate
   * is checked against the next as its issuer; the anchor is never checked.
   * 1 to ::GCERT_X509_CHAIN_MAX + 2 certificates.
   *
   * **Each is vouched for from above.** A CRL calls path[i] good only when its
   * signer, and every step of that signer's path, is the anchor, a certificate
   * after path[i], or one of @p pool, whatever name the signer has and whatever
   * path[i]'s distribution point names; and so for a CRL about such a signer. A
   * peer sends its own path, and whoever holds path[i]'s key could have made
   * everything before it. A list whose signer has only another path revokes what
   * it names, and says nothing else.
   */
  const GCERT_X509 * path;
  size_t path_len;
  const GCERT_RevocationAnswer * staples; ///< OCSP responses stapled to the path, at most one per position; NULL only when @p staple_count is 0.
  size_t staple_count;
  GCERT_RevocationStore * store;          ///< NULL for none; otherwise read, and fetched answers are added to it.
  const GCERT_RevocationAnswer * fetched; ///< Answers the caller fetched for this check; NULL only when @p fetched_count is 0.
  size_t fetched_count;
  const GCERT_OcspLocalResponder * local_responders; ///< Locally trusted OCSP responders (RFC 6960 4.2.2.2); NULL only when @p local_count is 0.
  size_t local_count;
  const GCERT_RevocationPolicy * policy;  ///< NULL for the defaults: hard fail.
  GCERT_RevocationScope scope;            ///< ::GCERT_SCOPE_PATH (0, the default) or ::GCERT_SCOPE_LEAF.
  /**
   * Most signature verifications the check may spend: OCSP responses, CRLs,
   * delegated responders' certificates, and the certificates of a CRL issuer's
   * own path (RFC 5280 6.3.3 (f)), those tried in vain too. Each is counted once
   * per entry or certificate and issuer key, and not again when the store
   * remembers it. The check makes no other: GCERT_RevocationResult::checks is
   * how many it made. 0 is ::GCERT_REVOCATION_CHECKS_DEFAULT.
   *
   * Evidence signed with what is weak (GCERT_RevocationPolicy::allow_sha1) has
   * an allowance of its own of the same size, so that none of it uses up what
   * the rest needs; GCERT_RevocationResult::checks counts both.
   *
   * **It is spent on evidence in force first**, for every certificate of the
   * path, and on stale evidence only then, latest first: what is in force can
   * say good, and there is no end to what is stale. Evidence that could
   * change nothing (stale with no permanent revocation of the certificate, or
   * displaced by a list that has been read) costs nothing.
   *
   * **No unverified source gets more than half of it**: the staples, the
   * fetched answers, and what lies in the store as ::GCERT_STORE_FETCHED and
   * has never verified are three such sources, which together get at most
   * three quarters (both rounded up). The rest is for evidence that has
   * verified or that the caller loaded, which may still need a responder's
   * certificate or a CRL issuer's path verified: no amount of forged evidence
   * uses it up. What a source's own share does not reach is left unread, as
   * below.
   *
   * Past it, evidence whose signature is remembered is still read, and what
   * is left unread is looked at, unauthenticated, for one thing: does it say
   * that the certificate is revoked? GCERT_RevocationOutcome::unread reports
   * the answer. If something does, the certificate is not good whatever else
   * was found, and the path is refused in every mode
   * (::GCERT_PATH_UNREAD_REVOCATION). If nothing does, reading the rest could
   * not have revoked it: a good answer found stands, and without one the
   * certificate is ::GCERT_OUTCOME_UNCHECKED with ::GCERT_REVOCATION_LIMIT.
   *
   * An ordinary path costs a handful: a leaf, one or two intermediates and
   * an anchor, with a staple signed by the issuer and the store's lists for
   * the intermediates, is one verification per non-anchor certificate, two
   * or three for a staple from a delegated responder (the response, the
   * responder's certificate, its CA's list), and none for anything the store
   * has verified before. The default of 64 is ten times a four-certificate
   * path with delegated responders throughout, so it binds only on a path
   * built to be expensive (many candidate lists or responders, a decoy
   * pool), and what it leaves undecided is never read as checked.
   * GCERT_RevocationPolicy::refuse_p256_ca_keys adds a second reading with
   * this bound of its own.
   */
  uint32_t max_revocation_checks;
  /**
   * Nonzero: every OCSP request the result names carries a fresh
   * ::GCERT_OCSP_NONCE_LEN-octet nonce. Without it a request carries one only
   * when GCERT_RevocationPolicy::require_nonce is set or a local responder
   * may answer for the certificate's issuer: RFC 5019 2.1 says a client
   * "SHOULD NOT" send one, and a nonce defeats HTTP caching.
   */
  int nonce;
  /**
   * Certificates (DER) a CRL issuer and its path may be found among, beside
   * the path's own (RFC 5280 6.3.3 (f); see ::gcert_crl_check): an indirect
   * CRL's issuer, or a CA's other CRL-signing key. NULL only when
   * @p pool_count is 0. With the path's non-anchor certificates, at most
   * GCERT_Limits::max_chain_pool.
   *
   * **Only certificates that the application chose for this purpose, never
   * ones that a peer sent.** The check asks for the status of a list's signer,
   * and not for that of the CAs above the signer, in either scope. So a revoked
   * CA under the same anchor can certify a key under another CA's name, and with
   * that certificate and its own in the pool a list signed with the key makes a
   * revoked leaf of the other CA good, under hard fail too.
   */
  const void * const * pool;
  const size_t * pool_lens;
  size_t pool_count;
  const GCERT_Limits * limits;            ///< NULL for the defaults.
  const GCERT_Allocator * alloc;          ///< NULL for ::gcert_allocator_default; the result and the check's working memory come from it.
  /**
   * 0 (the default): the check is of the present, at the caller's clock.
   * Otherwise the instant asked about, seconds since 1970-01-01 UTC, which
   * must not be after the clock by more than the skew: was each certificate
   * of the path revoked **then**? See ::gcert_revocation_check_path, "A past
   * instant". @p store, @p staples and @p fetched must then be empty: what
   * the check reads is @p evidence.
   */
  int64_t at;
  const GCERT_RevocationEvidence * evidence; ///< CRLs and OCSP responses, for a check with @p at; NULL only when @p evidence_count is 0.
  size_t evidence_count;                  ///< At most ::GCERT_REVOCATION_ANSWERS_MAX; 0 without @p at.
  /**
   * With @p at, nonzero: only evidence issued at or after @p at calls a
   * certificate good (its thisUpdate). 0 (the default): evidence issued
   * before @p at and still in force then does too. ETSI EN 319 102-1 5.2.5
   * leaves the choice to the validation constraints; a caller building a
   * long-term signature, which wants evidence that postdates the time-stamp,
   * sets it. It does not change what revokes.
   */
  int evidence_after_at;
} GCERT_RevocationCheck;

/** @brief What was decided about one certificate. */
typedef enum GCERT_OutcomeStatus {
  GCERT_OUTCOME_UNCHECKED = 0,  ///< No usable evidence; ::GCERT_RevocationOutcome::reason says why, ::GCERT_REVOCATION_NONE when there was none at all.
  GCERT_OUTCOME_GOOD,           ///< Usable evidence says not revoked, and none says revoked.
  GCERT_OUTCOME_REVOKED,        ///< Usable evidence says revoked.
  GCERT_OUTCOME_BAD_STAPLE,     ///< No usable evidence, and the staple offered for it is unsatisfactory.
  GCERT_OUTCOME_NOT_CHECKED     ///< Outside the check: the anchor, or an intermediate under ::GCERT_SCOPE_LEAF.
} GCERT_OutcomeStatus;

/**
 * @brief What the staple offered for one certificate says on its own,
 * whichever source decided the certificate. A caller that requires a
 * satisfactory staple (a must-staple certificate, RFC 7633) accepts only
 * ::GCERT_STAPLE_USABLE.
 */
typedef enum GCERT_StapleStatus {
  GCERT_STAPLE_NONE = 0,  ///< No staple was offered for the certificate, or only one that answers for its own key (::GCERT_REVOCATION_OWN_KEY).
  GCERT_STAPLE_USABLE,    ///< The staple was read in full and would decide alone: good or revoked, its signer accepted, a delegated responder's own status included, from whatever evidence the check holds (the store's and the fetched CRLs among it).
  GCERT_STAPLE_BAD,       ///< Unsatisfactory: ::GCERT_RevocationOutcome::bad_staple, with ::GCERT_RevocationOutcome::staple_reason.
  GCERT_STAPLE_PENDING,   ///< Usable once a fetch answers its signer's status: ::GCERT_RevocationOutcome::staple_reason is ::GCERT_REVOCATION_RESPONDER_UNCHECKED or ::GCERT_REVOCATION_SIGNER_UNCHECKED, and a depth-1 ::GCERT_RevocationTarget names what to fetch, whichever source decided the certificate.
  GCERT_STAPLE_UNJUDGED   ///< Not judged: GCERT_RevocationCheck::max_revocation_checks cut its reading short or stopped the check before it, or the certificate is ::GCERT_OUTCOME_NOT_CHECKED.
} GCERT_StapleStatus;

/** @brief Where the deciding evidence came from. */
typedef enum GCERT_EvidenceSource {
  GCERT_SOURCE_NONE = 0,        ///< No evidence decided.
  GCERT_SOURCE_STAPLE,          ///< A staple.
  GCERT_SOURCE_STORE,           ///< The store.
  GCERT_SOURCE_FETCHED,         ///< An answer fetched for this check (for CRLs, the fetched lists read together with the store's).
  GCERT_SOURCE_LOCAL_RESPONDER, ///< An OCSP response signed by a locally trusted responder, from whichever of the others.
  GCERT_SOURCE_EVIDENCE         ///< GCERT_RevocationCheck::evidence, in a check of a past instant.
} GCERT_EvidenceSource;

/** @brief What a spent budget left unread about a certificate. */
typedef enum GCERT_Unread {
  GCERT_UNREAD_NONE = 0,   ///< Nothing: every piece of evidence that could matter was read.
  GCERT_UNREAD_OTHER,      ///< Something, and none of it says that the certificate is revoked.
  /**
   * Something that says the certificate is revoked: evidence in force that
   * gives any reason, or stale evidence that gives a permanent one. **Its signature was not verified**, so this is not a
   * revocation; it is a check that did not finish where it mattered. More of
   * GCERT_RevocationCheck::max_revocation_checks, or the same check again
   * (the store remembers what this one verified), reads on.
   */
  GCERT_UNREAD_REVOCATION
} GCERT_Unread;

/**
 * @brief The outcome for one certificate of the path.
 *
 * Every local source is read: the staple, the store and the fetched answers.
 * **Any usable revoked answer in force wins**, whatever else says good, one on
 * a delta CRL alone (@p delta_only) included. A revoked answer from stale
 * evidence that ::gcert_crl_check or ::gcert_ocsp_check still counts
 * (@p stale) wins too, whatever a later answer says, as
 * ::gcert_revocation_verdict does. Otherwise any usable good answer makes the
 * certificate good. By the current-list rule, a
 * revocation the store's lists state and a fetched list of the same issuer,
 * scope and key has replaced does not count; and a CRL issuer that the store's
 * and the fetched lists together show revoked says good of nothing through the
 * store's lists either. Among several revoked
 * answers one in force goes before a stale one, then a permanent one before
 * one that is not, then one a complete list states before one on a delta alone,
 * then the earliest revocation, then the lesser reason code, then the
 * earlier invalidity date decides; among several good ones, the one that
 * expires last; among unusable ones, the most actionable reason
 * (::GCERT_REVOCATION_RESPONDER_UNCHECKED and
 * ::GCERT_REVOCATION_SIGNER_UNCHECKED first, since a fetch makes them usable).
 * Ties go to the source in the order of ::GCERT_EvidenceSource, then by
 * content, so the outcome never depends on the order of the evidence.
 *
 * A revoked answer found by an evaluation that
 * GCERT_RevocationCheck::max_revocation_checks cut short still counts (its
 * signature verified), except one that is not permanent
 * (GCERT_Revocation::permanent): a delta CRL, or the responder's own status,
 * left unread may lift a hold, so that answer counts as a revocation left
 * unread (@p unread), which refuses the path as well.
 *
 * **What is compared with what** (the nonce rule): a staple and a stored
 * answer are judged by their times only; there is no request of this check's
 * for them to answer. GCERT_RevocationPolicy::require_nonce applies to a
 * fetched OCSP answer only, the one kind that answers a request this caller
 * sent (GCERT_RevocationAnswer::nonce).
 */
typedef struct GCERT_RevocationOutcome {
  GCERT_OutcomeStatus status;
  GCERT_RevocationReason reason;  ///< When no evidence is usable, why; ::GCERT_REVOCATION_NONE otherwise, and when there was no evidence.
  GCERT_EvidenceSource source;    ///< Where the deciding evidence came from: for GOOD and REVOKED the usable answer, otherwise the answer whose reason is reported.
  int64_t revoked_at;             ///< REVOKED: the revocation time; in a check of a past instant, also on GOOD with a revocation dated after it. 0 otherwise or when unknown.
  int reason_code;                ///< The CRLReason that goes with @p revoked_at, or ::GCERT_REVOCATION_NO_REASON.
  int64_t invalidity_date;        ///< The invalidityDate that goes with @p revoked_at; 0 when there is none.
  int64_t expires;                ///< When the deciding evidence stops being fresh; 0 when none decided. Never after the caller's clock when @p stale is 1 (GCERT_Revocation::expires).
  int stale;                      ///< REVOKED: 1 when the revocation reported rests on evidence past its freshness, which no fresh evidence repeated (GCERT_Revocation::stale); 0 otherwise.
  int delta_only;                 ///< REVOKED: 1 when the revocation reported rests on a delta CRL with no complete list in force beside it (GCERT_Revocation::delta_only); 0 otherwise.
  int weak;                       ///< REVOKED: 1 when nothing but evidence that may only revoke states it (GCERT_Revocation::weak); 0 otherwise.
  /**
   * What GCERT_RevocationCheck::max_revocation_checks left unread about this
   * certificate, whatever @p status is. With ::GCERT_UNREAD_REVOCATION it is
   * never ::GCERT_OUTCOME_GOOD.
   */
  GCERT_Unread unread;
  /**
   * 1 when a staple was offered for this certificate and is unsatisfactory:
   * unparseable, a bad signature, not about this certificate, stale, not yet
   * valid, unknown, or unusable for any other reason but two. Reported
   * whatever the status, a good or revoked answer from elsewhere included.
   * The two are ::GCERT_REVOCATION_RESPONDER_UNCHECKED and
   * ::GCERT_REVOCATION_SIGNER_UNCHECKED: a fetch can still make such a
   * staple usable, so it is reported as the certificate's reason with a
   * depth-1 target, not as unsatisfactory. A stale staple whose permanent
   * revocation counts is unsatisfactory all the same, for
   * ::GCERT_REVOCATION_STALE. A staple left unread because the
   * check passed GCERT_RevocationCheck::max_revocation_checks is not
   * unsatisfactory either. Always the same as @p staple_status being
   * ::GCERT_STAPLE_BAD.
   */
  int bad_staple;
  GCERT_RevocationReason staple_reason; ///< Why the staple does not decide: with ::GCERT_STAPLE_BAD (@p bad_staple) why it is unsatisfactory, with ::GCERT_STAPLE_PENDING which status it waits on (::GCERT_REVOCATION_RESPONDER_UNCHECKED or ::GCERT_REVOCATION_SIGNER_UNCHECKED); ::GCERT_REVOCATION_NONE otherwise.
  GCERT_StapleStatus staple_status;     ///< What the staple says on its own, set on every outcome whichever source decided; ::GCERT_STAPLE_NONE when none was offered.
  /**
   * With ::GCERT_REVOCATION_RESPONDER_UNCHECKED or
   * ::GCERT_REVOCATION_SIGNER_UNCHECKED (and ::GCERT_REVOCATION_RESPONDER
   * when a CRL revoked the responder): the certificate whose own revocation
   * is in question, as DER owned by the result. Otherwise NULL.
   */
  const unsigned char * responder;
  size_t responder_len;
} GCERT_RevocationOutcome;

/** GCERT_RevocationUrl::kind: from authorityInfoAccess id-ad-ocsp. */
#define GCERT_URL_OCSP 1u
/** GCERT_RevocationUrl::kind: from cRLDistributionPoints. */
#define GCERT_URL_CRL 2u
/** GCERT_RevocationUrl::kind: from freshestCRL (a delta CRL). */
#define GCERT_URL_DELTA_CRL 3u

/** @brief One URL to fetch from, as the certificate wrote it. */
typedef struct GCERT_RevocationUrl {
  unsigned kind;      ///< ::GCERT_URL_OCSP, ::GCERT_URL_CRL or ::GCERT_URL_DELTA_CRL.
  const char * url;   ///< The URL's bytes, owned by the result; not NUL-terminated.
  size_t len;         ///< Their length.
  /**
   * 1 for an `http:` URL (the scheme compared without regard to case), the
   * only scheme RFC 5280 4.2.1.13 and RFC 6960 Appendix A profile for this.
   * 0 for any other (`ldap:`, `https:`, ...), reported as written and never
   * to be fetched by a caller that follows this library's contract.
   */
  int fetchable;
} GCERT_RevocationUrl;

/**
 * @brief What to fetch for one certificate left without a usable answer, or
 * decided by one that ought to be replaced.
 *
 * **Depth 0** is about the path certificate at @p position: the OCSP request
 * for it (built by ::gcert_ocsp_request_build with a SHA-1 CertID, and a
 * nonce as GCERT_RevocationCheck::nonce says), then its authorityInfoAccess
 * OCSP URLs, then its cRLDistributionPoints URLs, then its freshestCRL URLs:
 * NIST's order, OCSP first. **Depth 1** is about the certificate an answer for
 * @p position depends on: a delegated OCSP responder whose own revocation is
 * unchecked (RFC 6960 4.2.2.2.1), or a CRL issuer's (RFC 5280 6.3.3 (f)).
 * Its cRLDistributionPoints URLs are the target, never an OCSP request about
 * it, and never anything deeper. A staple that is ::GCERT_STAPLE_PENDING gets
 * the depth-1 target for its responder (or CRL issuer) whatever decided
 * @p position, even good or revoked from another source, and then no depth
 * 0: fetching it and passing the answer as GCERT_RevocationCheck::fetched
 * makes the staple ::GCERT_STAPLE_USABLE, or ::GCERT_STAPLE_BAD when that
 * answer revokes the responder. URLs come only from certificates on the
 * validated path and, at depth 1, from the responder or CRL issuer that
 * path's issuer certified. Every pointer is owned by the result.
 */
typedef struct GCERT_RevocationTarget {
  size_t position;                 ///< The path position the target serves.
  int depth;                       ///< 0 or 1, as above.
  const unsigned char * cert;      ///< The certificate the target is about, DER.
  size_t cert_len;
  const unsigned char * issuer;    ///< The certificate that issued @p cert, DER: the next one of the path at depth 0; at depth 1 the one that vouched for it, which need not be on the path.
  size_t issuer_len;
  const unsigned char * request;   ///< Depth 0: the OCSP request, DER, for POST or ::gcert_ocsp_request_url; NULL at depth 1, or when it could not be built.
  size_t request_len;
  const unsigned char * nonce;     ///< The request's nonce, to hand back as GCERT_RevocationAnswer::nonce; NULL when it has none.
  size_t nonce_len;
  const GCERT_RevocationUrl * urls; ///< In the order above; NULL when @p url_count is 0.
  size_t url_count;
} GCERT_RevocationTarget;

/**
 * @brief The path's verdict.
 *
 * ::GCERT_PATH_CHECKED is 0, so a zeroed result would read as success: read
 * a verdict only from a result ::gcert_revocation_check_path returned with
 * ::GCERT_OK, and refuse on any other return.
 */
typedef enum GCERT_PathVerdict {
  GCERT_PATH_CHECKED = 0,       ///< Every certificate in scope is good. Go on.
  GCERT_PATH_UNCHECKED_SOFT,    ///< None revoked and no staple bad, and some certificate has no usable evidence; soft fail goes on, reporting it.
  GCERT_PATH_REVOKED,           ///< Some certificate is shown revoked. Refuse, in every mode.
  GCERT_PATH_BAD_STAPLE,        ///< None revoked, and some staple is unsatisfactory (RFC 6066 section 8). Refuse, in every mode.
  GCERT_PATH_UNCHECKED_HARD,    ///< As ::GCERT_PATH_UNCHECKED_SOFT, under hard fail. Refuse.
  /**
   * None revoked and no staple bad, and for some certificate the budget ran
   * out with evidence unread that says it is revoked
   * (::GCERT_UNREAD_REVOCATION). Refuse, in every mode. Soft fail is a choice
   * to go on when evidence cannot be had. Here it is at hand, and going on
   * would let whoever can add evidence hide a revocation behind the volume of
   * it. Refusing gives them nothing: the certificate is refused also if what
   * was not read proves genuine.
   */
  GCERT_PATH_UNREAD_REVOCATION
} GCERT_PathVerdict;

/**
 * @brief The result of ::gcert_revocation_check_path, allocated by it and
 *   freed by ::gcert_revocation_result_free. Read-only to the caller; every
 *   pointer in it is owned by it.
 */
typedef struct GCERT_RevocationResult {
  GCERT_PathVerdict verdict;
  const GCERT_RevocationOutcome * outcomes; ///< One per path certificate, in path order, the anchor included.
  size_t outcome_count;                     ///< GCERT_RevocationCheck::path_len.
  const GCERT_RevocationTarget * targets;   ///< What to fetch; at most three per non-anchor certificate: depth 0, the reported answer's depth 1, and a pending staple's depth 1 when that is another certificate. NULL when @p target_count is 0.
  size_t target_count;
  uint32_t checks;                          ///< Signature verifications this check spent.
  size_t not_stored;                        ///< Fetched answers that passed and that the store did not take, for want of room or of memory: they counted in this check, and the next will not have them. The first is what GCERT_RevocationStoreStats::lost counts.
  /**
   * The verdict and the outcomes without
   * GCERT_RevocationPolicy::refuse_p256_ca_keys, which is what @p checks and
   * @p targets belong to; @p unrefused_outcomes has @p outcome_count entries.
   * Without the setting they are @p verdict and @p outcomes themselves. A
   * caller that suspends for a fetch decides on these, and then refuses what
   * @p verdict refuses.
   */
  GCERT_PathVerdict unrefused_verdict;
  const GCERT_RevocationOutcome * unrefused_outcomes; ///< See @p unrefused_verdict.
  /**
   * A check of a past instant only: for each certificate left
   * ::GCERT_OUTCOME_UNCHECKED, one entry for every piece of evidence, saying
   * why it did not settle that certificate, in order of position and then of
   * evidence. NULL when @p unused_count is 0. What to fetch for those
   * certificates is in @p targets.
   */
  const GCERT_RevocationUnused * unused;
  size_t unused_count;
} GCERT_RevocationResult;

/**
 * @brief Check a validated path's revocation status.
 *
 * For each certificate in scope (every one but the anchor, or the leaf under
 * ::GCERT_SCOPE_LEAF), with the next certificate as its issuer, every local
 * source is evaluated, and none of them stops the others:
 *
 * 1. **The staple** for its position, by ::gcert_ocsp_check with the local
 *    responders and with the CRLs of steps 2 and 3 for a delegated
 *    responder's own status.
 * 2. **The store**: each OCSP response it holds for the certificate, checked
 *    the same way; and the CRLs it holds for the issuers that matter, read
 *    together by one ::gcert_crl_check (with the path's own certificates and
 *    GCERT_RevocationCheck::pool as the pool, and the path's anchor).
 * 3. **The fetched answers**: each OCSP response fetched for this position,
 *    checked against the nonce its request carried; and every fetched CRL,
 *    read together with the store's by one ::gcert_crl_check.
 *
 * Evidence in force is read for every certificate before stale evidence is
 * for any (GCERT_RevocationCheck::max_revocation_checks).
 *
 * The answers are combined as ::GCERT_RevocationOutcome says. Then the
 * verdict, from the most severe: any certificate REVOKED is
 * ::GCERT_PATH_REVOKED; any bad staple (even beside a good answer) is
 * ::GCERT_PATH_BAD_STAPLE; any certificate for which a revocation was left
 * unread is ::GCERT_PATH_UNREAD_REVOCATION; any certificate in scope without a usable answer
 * is ::GCERT_PATH_UNCHECKED_HARD, or ::GCERT_PATH_UNCHECKED_SOFT under
 * GCERT_RevocationPolicy::soft_fail; otherwise ::GCERT_PATH_CHECKED. A
 * certificate left ::GCERT_REVOCATION_LIMIT
 * counts as without a usable answer.
 *
 * For each certificate in scope left UNCHECKED or BAD_STAPLE, or REVOKED by
 * evidence that ought to be replaced (GCERT_RevocationOutcome::stale or
 * ::delta_only), the result
 * names what to fetch (::GCERT_RevocationTarget), a depth-1 target too when
 * the reported reason is ::GCERT_REVOCATION_RESPONDER_UNCHECKED or
 * ::GCERT_REVOCATION_SIGNER_UNCHECKED. A certificate another source decided
 * GOOD, or REVOKED by evidence in force, gets none, even beside a bad staple:
 * nothing fetched could change the outcome, and the bad staple is reported
 * regardless. A stale or lone revocation keeps its verdict, and the target
 * says what would replace it: a list in force that confirms it, or the issuer's
 * newer complete list, which takes the older one's place.
 *
 * A fetched answer is added to the store as ::GCERT_STORE_FETCHED only when
 * its own check made it usable for this path (good or revoked, with a signer
 * accepted, its own path built, in scope, fresh or a permanent revocation,
 * and a nonce that matched),
 * in an order sorted by content so that what the store holds does not depend
 * on the order of the answers. One refused (a bad signature, a signer with no
 * path, a nonce that differs, stale with nothing permanent to say) is never stored, so it cannot be
 * accepted from the store later; one the store has no room for is not an
 * error here (GCERT_RevocationResult::not_stored and
 * GCERT_RevocationStoreStats::lost count it).
 *
 * **A past instant** (GCERT_RevocationCheck::at, say the genTime of a
 * verified time-stamp over a signature). The path is one validated at that
 * instant, and the evidence is what travels with the signature: each item is
 * offered for every certificate, and @p local_responders, @p pool, the policy
 * and the budget mean what they always do. Each certificate comes out:
 *
 * - **revoked** when any piece of evidence states a revocation dated at or
 *   before @p at (within the skew), however old that evidence is: the earlier
 *   of the revocation date and the invalidityDate, so that a key compromised
 *   before @p at and revoked after it is revoked at @p at. A certificateHold,
 *   one not dated 1970-01-01 (RFC 6960 2.2), is lifted when something issued
 *   after it and no later than @p at calls the certificate good; nothing else
 *   is;
 * - **good** when evidence shows it, or shows a revocation dated after @p at
 *   and passes everything a good answer passes, in which case
 *   GCERT_RevocationOutcome::revoked_at, ::invalidity_date and ::reason_code
 *   report that later revocation;
 * - **unchecked** otherwise, with @p targets saying what to fetch and
 *   GCERT_RevocationResult::unused why each piece of evidence did not serve.
 *
 * What evidence states revoked is read from each list and response by itself,
 * as of its thisUpdate: stale, superseded, or a delta without its complete
 * list makes no difference. What calls a certificate good is read at @p at
 * when it was in force then, and when it was issued after @p at, at its
 * thisUpdate, its signer authorized and in force then (RFC 6960 4.2.2.2; ETSI
 * EN 319 102-1 5.2.6.4, the issuance date within the signer's validity).
 * Evidence issued after @p at therefore counts, which it does not in a check
 * of the present made at @p at. Three things bound it, and each list, delta
 * and response that good relies on is held to them:
 *
 * - good from evidence issued after the certificate's notAfter needs the
 *   issuer's word that it keeps expired certificates
 *   (::GCERT_REVOCATION_EXPIRED_CERT);
 * - good is ::GCERT_REVOCATION_UNPROVEN when the certificate's issuer, the
 *   signer, or a certificate on the signer's path ended before the time the
 *   evidence is proven to exist by, so without
 *   GCERT_RevocationEvidence::proven_at they must be in force at @p now. The anchor and a local responder are the caller's trust and are
 *   not held to it;
 * - with GCERT_RevocationCheck::evidence_after_at, good only from evidence
 *   issued at or after @p at.
 *
 * A revocation dated at or before @p at is believed past all three, since
 * believing it can only refuse. Evidence signed with what may only revoke
 * (GCERT_RevocationPolicy::allow_sha1) never makes a certificate good here
 * either. At most ::GCERT_REVOCATION_INSTANTS_MAX distinct issue times after
 * @p at are read at, the earliest and the latest of them; a CRL and what
 * vouches for its signer, or a response and the CRL for its responder, must
 * have an instant at which both are in force. No request carries a nonce,
 * no staple or store is read, and nothing is remembered between calls.
 *
 * The library never fetches and has no clock: @p now is the caller's.
 *
 * @param in What to check. Not NULL.
 * @param now The caller's clock, in seconds since 1970-01-01 UTC.
 * @param out Receives the result; NULL on any result but ::GCERT_OK.
 * @return ::GCERT_OK, whatever the verdict; ::GCERT_ERR_LIMIT for a path
 *   longer than ::GCERT_X509_CHAIN_MAX + 2, more than
 *   ::GCERT_REVOCATION_ANSWERS_MAX staples or fetched answers, or a pool
 *   past GCERT_Limits::max_chain_pool; ::GCERT_ERR_OOM; ::GCERT_ERR_INTERNAL
 *   when a hash fails; or ::GCERT_ERR_INVALID for a malformed call (a NULL
 *   argument, a count without its array, a certificate without
 *   GCERT_X509::der, a position past the path, two staples for one position,
 *   a staple that is not OCSP, an unknown kind or scope, or a nonce longer
 *   than ::GCERT_OCSP_NONCE_MAX; evidence without GCERT_RevocationCheck::at,
 *   or with it a store, staples or fetched answers, an instant after @p now,
 *   or a proven_at after @p now, the skew allowed for in both).
 */
GCERT_API GCERT_Result gcert_revocation_check_path(const GCERT_RevocationCheck * in,
    int64_t now, GCERT_RevocationResult ** out);

/**
 * @brief Verify what was fetched, and keep in the store only what passes.
 *
 * **The way to put a fetched CRL or OCSP response into a store** when no check
 * is waiting for it: to replace evidence that has expired, or to have it ready
 * for the next check. @p in is what ::gcert_revocation_check_path takes, and
 * the same is done with it, the verdict aside: each of
 * GCERT_RevocationCheck::fetched is judged for the path, by the policy and
 * within the budget, and kept only if it was usable. With a certificate and its
 * issuer at hand and no more, those two are the path.
 *
 * What does not pass is not an error: it is not kept, and @p *held does not
 * count it. A delta passes beside its complete list, in the store or handed in
 * with it, or alone for a permanent revocation of a certificate on the path.
 * What a signer signed whose certificate has ended by @p now does not pass,
 * whatever its dates; what passed before that stays, and goes on revoking.
 *
 * @param in Its store must not be NULL, so it cannot have
 *   GCERT_RevocationCheck::at.
 * @param now The caller's clock, in seconds since 1970-01-01 UTC.
 * @param held NULL, or receives how many of the fetched answers passed and are
 *   in the store, held there before or not. One that passed when the store
 *   already holds a later list that takes its place is not among them.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT when one that passed found no room in
 *   the store; ::GCERT_ERR_INVALID without a store; or as
 *   ::gcert_revocation_check_path.
 */
GCERT_API GCERT_Result gcert_revstore_add_fetched(const GCERT_RevocationCheck * in,
    int64_t now, size_t * held);

/**
 * @brief Free a result. NULL is ignored. Every block of it is wiped before
 * it goes back to the allocator, since the result holds copies of the
 * certificates its targets are about (a server certificate can travel
 * encrypted). The check's own working memory holds no such copies and is
 * freed as it is.
 */
GCERT_API void gcert_revocation_result_free(GCERT_RevocationResult * result);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_REVOCATION_H */
