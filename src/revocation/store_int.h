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
 * What the path check reads from the evidence store: lookups that return
 * referenced entries, the entries' parsed views, and the per-entry memory of
 * signature verifications. Not a public header; revocation.h documents the
 * store's behavior.
 */

#ifndef GHOTI_IO_GCERT_STORE_INT_H
#define GHOTI_IO_GCERT_STORE_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/revocation.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One stored CRL or OCSP response. Its DER and parsed views never change
 *  while it lives; a reference keeps it alive. */
typedef struct GCERT_RevEntry GCERT_RevEntry;

/** The digests an OCSP CertID for one certificate may carry: for each of
 *  SHA-1, SHA-256, SHA-384 and SHA-512, the issuer key hash and up to two
 *  issuer name hashes (the certificate's issuer field and the issuer's
 *  subject, when their encodings differ). */
typedef struct GCERT_RevCertId {
  unsigned char key[4][64];
  unsigned char name[4][2][64];
  size_t name_count;
  const unsigned char * serial;   /* magnitude, leading zeros stripped */
  size_t serial_len;
} GCERT_RevCertId;

/* Fill @p id for @p cert issued by @p issuer. 0 when a hash fails. */
int gcert_revstore_cert_id(const GCERT_X509 * cert, const GCERT_X509 * issuer,
    GCERT_RevCertId * id);

/* The CRLs, not expired at @p now or kept for a permanent revocation
 * (revocation.h, "Expiry"), whose issuer is one of the @p n names
 * (compared as RFC 5280 7.1 compares them). *out receives an array of
 * referenced entries (NULL when *count is 0), to be handed back to
 * gcert_revstore_release. */
GCERT_Result gcert_revstore_find_crls(GCERT_RevocationStore * store,
    const unsigned char * const * names, const size_t * name_lens, size_t n, int64_t now,
    GCERT_RevEntry *** out, size_t * count);

/* The OCSP responses carrying a SingleResponse, not expired at @p now or
 * a revocation for a stated permanent reason, whose
 * CertID is @p id's under its own hash. As gcert_revstore_find_crls. */
GCERT_Result gcert_revstore_find_ocsp(GCERT_RevocationStore * store,
    const GCERT_RevCertId * id, int64_t now, GCERT_RevEntry *** out, size_t * count);

/* Drop the references in @p entries (NULL slots skipped) and free the array,
 * which a lookup allocated. */
void gcert_revstore_release(GCERT_RevocationStore * store, GCERT_RevEntry ** entries,
    size_t count);

/* Drop the references in @p entries (NULL slots skipped); the array is the
 * caller's. */
void gcert_revstore_unref(GCERT_RevocationStore * store, GCERT_RevEntry ** entries,
    size_t count);

/* gcert_revstore_add_crl or _ocsp by @p kind (GCERT_EVIDENCE_*). When
 * @p entry is not NULL it receives a reference to the entry now holding these
 * bytes (the one added, or the one already held), or NULL when none does; it
 * is asked for by a caller whose check verified and accepted them
 * (gcert_revstore_accept), and the entry makes room as a verified one. With
 * @p to_revoke the check took a revocation from them on what may only revoke:
 * the entry is acknowledged instead (gcert_revstore_acknowledge). @p key
 * is the key that verified them, as
 * gcert_revstore_memo_get takes it, or NULL when it is not at hand. The store
 * remembers it, counts what the entry takes the place of as room, and lets it
 * go in the same step; an entry whose place a later list there has taken is
 * not added, which is GCERT_OK. */
GCERT_Result gcert_revstore_add(GCERT_RevocationStore * store, unsigned kind,
    const void * der, size_t len, unsigned origin, int64_t now, int * stored,
    const unsigned char * key, int to_revoke, GCERT_RevEntry ** entry);

/* An entry's kind (GCERT_EVIDENCE_*), bytes and views. */
unsigned gcert_reventry_kind(const GCERT_RevEntry * e);
const unsigned char * gcert_reventry_der(const GCERT_RevEntry * e, size_t * len);
const GCERT_Crl * gcert_reventry_crl(const GCERT_RevEntry * e);
const GCERT_CrlIndex * gcert_reventry_index(const GCERT_RevEntry * e);
const GCERT_Ocsp * gcert_reventry_ocsp(const GCERT_RevEntry * e);

/* Copy out up to @p max of what is remembered of @p e's signature, for a
 * reading that is cut off from the store. How many. */
size_t gcert_revstore_memo_copy(GCERT_RevocationStore * store, const GCERT_RevEntry * e,
    unsigned char (*keys)[32], int * ok, size_t max);

/* What a verification of @p e's signature by the key whose SubjectPublicKeyInfo
 * hashes to @p key (SHA-256) found: 1 and *ok when remembered, 0 when not. A
 * list accepted before it was in force displaces the older ones here, once it
 * is (gcert_revstore_accept). */
int gcert_revstore_memo_get(GCERT_RevocationStore * store, GCERT_RevEntry * e,
    const unsigned char key[32], int64_t now, int * ok);

/* Was newer evidence than @p e accepted that the store does not hold for want
 * of room (a later list of its place, a later revocation of a certificate it
 * answers for), by the key that verified @p e? While no key has, no. What @p e
 * revokes stands; it says good of nothing. */
int gcert_revstore_outdated(GCERT_RevocationStore * store, const GCERT_RevEntry * e);

/* A check accepted @p e while its signer was in force. Remembered as long as
 * the entry lives. Only from then on does it take the place of others: a CRL
 * that is in force at @p now under every policy and could decide for every
 * certificate removes the older lists it replaces (revocation.h,
 * gcert_revstore_add_crl). */
void gcert_revstore_accept(GCERT_RevocationStore * store, GCERT_RevEntry * e, int64_t now);

/* A check took a revocation from @p e, its signer in force, on evidence that
 * may only revoke (a SHA-1 signature the policy does not allow). It is known
 * from then on, and takes no other entry's place. */
void gcert_revstore_acknowledge(GCERT_RevocationStore * store, GCERT_RevEntry * e);

/* Did the caller load @p e, or has a check accepted or acknowledged it in
 * time? */
int gcert_revstore_known(GCERT_RevocationStore * store, const GCERT_RevEntry * e);

/* Did the caller load @p e, or has some key verified its signature? */
int gcert_revstore_trusted(GCERT_RevocationStore * store, const GCERT_RevEntry * e);

/* Remember it. An entry accepted before, @p e or another, takes the place of
 * what it replaces once one key has verified both (gcert_revstore_accept). */
void gcert_revstore_memo_put(GCERT_RevocationStore * store, GCERT_RevEntry * e,
    const unsigned char key[32], int ok, int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_STORE_INT_H */
