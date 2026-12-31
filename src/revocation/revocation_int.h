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
 * What the path check (path.c) needs from the single-evidence checks
 * (revocation.c): the same checks, with every signature verification routed
 * through the caller, so that a verification can be remembered per piece of
 * evidence and counted against GCERT_RevocationCheck::max_revocation_checks.
 * Not a public header; revocation.h documents the behavior.
 */

#ifndef GHOTI_IO_GCERT_REVOCATION_INT_H
#define GHOTI_IO_GCERT_REVOCATION_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/revocation.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a check did not read, all of it unauthenticated: enough to tell a
 *  check that was cut short from one that found nothing. */
typedef struct GCERT_RevUnread {
  int other;                  /* a verification was refused, and what it was for left unread */
  int revocation;             /* ... evidence that names the certificate as revoked: in force, or stale and for a permanent reason */
  int deferred;               /* stale evidence that would be read, and was not (defer_stale) */
  int withdrawn;              /* evidence signed with what is weak took a good answer away */
} GCERT_RevUnread;

/* How far GCERT_RevHook::crl_used's list is vouched for. */
typedef enum GCERT_Vouched {
  GCERT_VOUCHED_NOT,          /* its signer may only revoke */
  GCERT_VOUCHED_TO_REVOKE,    /* its signature is weak: it may only revoke */
  GCERT_VOUCHED
} GCERT_Vouched;

/**
 * Every signature a check verifies, asked of the caller instead. Each
 * function answers ::GCERT_OK when @p signer's key verifies the signature,
 * ::GCERT_ERR_OOM when there was no memory to find out, which ends the check
 * with that result, and anything else otherwise. It may answer otherwise
 * without verifying (a budget spent), which the check reads as a signature
 * that does not verify.
 */
typedef struct GCERT_RevHook {
  void * ctx;
  GCERT_Result (*crl_sig)(void * ctx, const GCERT_Crl * crl, const GCERT_X509 * signer);
  GCERT_Result (*ocsp_sig)(void * ctx, const GCERT_Ocsp * ocsp, const GCERT_X509 * signer);
  GCERT_Result (*cert_sig)(void * ctx, const GCERT_X509 * cert, const GCERT_X509 * signer);
  /* A CRL (complete or delta) that passed every step before the status
   * (RFC 5280 6.3.3 (a) to (j): issuer, scope, a signer accepted with its own
   * path, fresh, its entries usable, its signer's own status good) and so
   * decided for the certificate it was read about; or a stale one that
   * revoked it for a permanent reason, its signer still in force.
   * @p unasked is NULL, or its signer when the check did not ask for that one's
   * own status, as it does not for a list about a CRL issuer. @p vouched says
   * how far it is believed. NULL: not told. */
  void (*crl_used)(void * ctx, const GCERT_Crl * crl, const GCERT_X509 * unasked,
      GCERT_Vouched vouched);
  /* Is newer evidence known than @p crl or @p ocsp (the other is NULL), which
   * the check is not handed? Then it still revokes, and says good of nothing.
   * NULL: never. */
  int (*outdated)(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp);
  /* Was @p crl or @p ocsp (the other is NULL) accepted while its signer was in
   * force, or loaded by the application? Only then does what it revokes for
   * good count once its signer's certificate has expired: the holder of an
   * expired key dates what they sign as they like. NULL: never. */
  int (*known)(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp);
  /* How a CRL issuer, @p signer, was found to stand among the certificates that
   * may vouch: @p revoked, or @p doubted (revoked by a list whose signer may
   * only revoke). The caller may remember it, and set either from what another
   * check of the same certificate learned from evidence this one is not handed.
   * NULL: not told. */
  void (*standing)(void * ctx, const GCERT_X509 * signer, int * revoked, int * doubted);
  /* How many verifications the functions above have refused so far, read
   * around each call to tell a refusal from a signature that does not verify.
   * NULL: none ever is. */
  const uint32_t * refused;
  /* How many of GCERT_CrlOptions::pool may vouch for the certificate asked
   * about: sign a list that calls it, or a CRL issuer relied on for it, good, or
   * be a step of such a signer's path. The first so many; a signer that needs
   * any of the rest may only revoke. NULL: all of them. */
  const size_t * vouch;
  /* Nonzero: evidence past its freshness is not read, only reported in
   * @p unread, so that a caller can read everything in force first. */
  int defer_stale;
  /* Around the readings that take in evidence signed with what is weak: @p by
   * is 1 going in and -1 coming out. Their verifications have an allowance of
   * their own, so that none of that evidence uses up what the rest needs.
   * NULL: not told. */
  void (*weighing)(void * ctx, int by);
  /* Nonzero: crl_used is told of this list only. */
  const GCERT_Crl * used_only;
  /* Receives what the check left unread; NULL: not told. */
  GCERT_RevUnread * unread;
  /* A check of the past instant @p at (GCERT_RevocationCheck::at): 0 none.
   * @p subject is then the path certificate being checked. A revocation of it
   * dated after @p at is read as saying it stood then, and passes what any
   * good answer passes: it may not have been issued after the certificate
   * expired without saying that such entries are kept, its signer must be
   * proven (@p unproven), and about @p after_for (@p subject, or NULL) it
   * must be issued at or after @p at. The answer's revoked_at is then that
   * later date's. */
  int64_t at;
  const GCERT_X509 * subject;
  const GCERT_X509 * after_for;
  /* Nonzero: the CA that issued @p subject, or a CRL issuer or responder
   * whose certificates end at @p signer_until, ended before the time @p crl or
   * @p ocsp (the other is NULL) is proven to have existed. */
  int (*unproven)(void * ctx, const GCERT_Crl * crl, const GCERT_Ocsp * ocsp,
      int64_t signer_until);
  /* Nonzero, in a check of a past instant: what this one list states of
   * @p subject is asked, whether or not it was still in force, superseded, or
   * a delta without its complete list; nothing calls it good, and none of the
   * rules of a good answer is applied. The other candidates are read for the
   * standing of its signer. */
  const GCERT_Crl * collect;
  /* A good answer about @p subject: the thisUpdate of the least recent of
   * what calls it good, a list and its delta counted as the later of the two.
   * NULL: not told. */
  int64_t * issued;
} GCERT_RevHook;

/* Is a revocation dated @p revoked_at, with @p invalidity_date (0 for none),
 * one that stood at @p at? An unknown date is. */
int gcert_revocation_by(int64_t revoked_at, int64_t invalidity_date, int64_t at,
    int64_t skew);

/* Whether @p ocsp answers about @p cert: -1 when it has no entry for it, 1
 * with the entry's thisUpdate in @p this_update, and 0 when that cannot be
 * said (the check says why). */
int gcert_ocsp_answer_time(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, uint32_t max_singles, int64_t * this_update);

/* @p in with every field that is 0 replaced by gcert_limits_default's; NULL
 * is every default. The one reading of GCERT_Limits for the path check and
 * the store. */
void gcert_revocation_limits(const GCERT_Limits * in, GCERT_Limits * out);

/* @p in as the checks read it: defaults where it has none (NULL: throughout). */
void gcert_revocation_policy_resolve(const GCERT_RevocationPolicy * in,
    GCERT_RevocationPolicy * out);

/* Is a signature over these digests one that may not say all it says: MD5, or
 * SHA-1 where @p p does not allow it? */
int gcert_revocation_weak(uint32_t sig_hash, uint32_t mgf_hash,
    const GCERT_RevocationPolicy * p);

/* Does the response carry certificates, self-issued ones aside, and every one
 * signed so? A delegated responder's then is. */
int gcert_revocation_weak_certs(const GCERT_Ocsp * ocsp, const GCERT_RevocationPolicy * p);

/* The first part of the order in which revocations are reported: <0 when @p a
 * goes before @p b. One in force goes before a stale one, which is read only
 * when nothing in force revokes; then a permanent one before one that may be
 * lifted; then one on a complete list, or beside it, before one on a delta
 * alone. */
typedef struct GCERT_RevocationFooting {
  int permanent;
  int stale;
  int delta_only;
} GCERT_RevocationFooting;
int gcert_revocation_order(GCERT_RevocationFooting a, GCERT_RevocationFooting b);

/* gcert_crl_check, with @p hook (NULL: verify directly). */
GCERT_Result gcert_crl_check_hook(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    const GCERT_CrlCandidate * crls, size_t count, const GCERT_CrlOptions * opt,
    int64_t now, const GCERT_RevHook * hook, GCERT_Revocation * out);

/* gcert_ocsp_check, with @p hook (NULL: verify directly) and @p alloc (NULL:
 * gcert_allocator_default), which a delegated responder's own CRL check
 * allocates from: a path check passes its caller's. When
 * @p responder_cands is not NULL, a delegated responder's own revocation is
 * judged over those candidates (indexed where they have an index) instead of
 * GCERT_OcspOptions::responder_crls. */
GCERT_Result gcert_ocsp_check_hook(const GCERT_Ocsp * ocsp, const GCERT_X509 * issuer,
    const GCERT_X509 * cert, int64_t now, const GCERT_OcspOptions * opt,
    const GCERT_CrlCandidate * responder_cands, size_t responder_cand_count,
    const GCERT_RevHook * hook, const GCERT_Allocator * alloc, GCERT_Revocation * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_REVOCATION_INT_H */
