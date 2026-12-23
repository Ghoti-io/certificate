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
 * A CRL's entries: the walk, and the lookup by issuer and serial that the
 * check makes with or without an index. Not a public header; crl.h
 * documents the rules.
 */

#ifndef GHOTI_IO_GCERT_CRL_INT_H
#define GHOTI_IO_GCERT_CRL_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/crl.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One entry, read and checked. */
typedef struct GCERT_CrlEntry {
  const unsigned char * serial;   /* the magnitude for a positive serial; the content octets for a negative one */
  size_t serial_len;
  int negative;                   /* the serial is negative, and matches no certificate */
  int64_t revoked_at;             /* revocationDate */
  int reason_code;                /* reasonCode, or GCERT_REVOCATION_NO_REASON (-1) */
  int64_t invalidity_date;        /* invalidityDate, or 0 */
  const unsigned char * issuer;   /* the certificateIssuer in effect (GeneralNames contents), or NULL for the list's issuer */
  size_t issuer_len;
  int has_cert_issuer;            /* this entry carries certificateIssuer itself */
  int critical_unknown;           /* it carries a critical extension not understood */
  size_t at;                      /* its offset in GCERT_Crl::revoked */
} GCERT_CrlEntry;

/* One step of the walk. *cursor starts at 0; *carry and *carry_len hold the
 * certificateIssuer in effect and start NULL and 0. GCERT_ERR_FORMAT at the
 * end; GCERT_ERR_CORRUPT for a malformed entry. */
GCERT_Result gcert_crl_entry_next(const GCERT_Crl * crl, size_t * cursor,
    const unsigned char ** carry, size_t * carry_len, GCERT_CrlEntry * out);

/* Whether a revocation for @p reason (a CRLReason, or
 * GCERT_REVOCATION_NO_REASON) is permanent, so that it still holds once the
 * evidence for it is stale. RFC 5280 defines two reasons that are not:
 * certificateHold, which a CA may lift, and removeFromCRL, which is the
 * lifting. A CRL entry with no reasonCode is a revocation for an unspecified
 * reason (5.3.1), which cannot be lifted. */
int gcert_crl_reason_permanent(int reason);

/** What a lookup found, and what the walk saw on the way. */
typedef struct GCERT_CrlLookup {
  int found;                      /* an entry for the certificate */
  GCERT_CrlEntry entry;           /* that entry, when found */
  int critical_unknown;           /* some entry carries a critical extension not understood */
  int cert_issuer_seen;           /* some entry carries certificateIssuer */
} GCERT_CrlLookup;

/* Find the entry for the certificate with @p serial (a magnitude) issued by
 * @p cert_issuer (a Name). An entry is for it when its serial is that
 * magnitude and the issuer in effect is that name: the list's issuer when no
 * certificateIssuer is in effect, or a directoryName in the certificateIssuer
 * that is, by RFC 5280 7.1. With @p index (which must be @p crl's), a binary
 * search per issuer; without one, a walk that checks every entry. Two
 * entries for the certificate are GCERT_ERR_CORRUPT either way. */
GCERT_Result gcert_crl_lookup(const GCERT_Crl * crl, const GCERT_CrlIndex * index,
    const unsigned char * cert_issuer, size_t cert_issuer_len, const unsigned char * serial,
    size_t serial_len, GCERT_CrlLookup * out);

/* Whether @p index (@p crl's) may list @p serial (a magnitude) as revoked,
 * for any issuer: 1 when an entry for that serial, with any reason but
 * removeFromCRL (8), is in a certificateIssuer group, or in the list's own
 * issuer's group when @p list_issuer. With @p permanent_only (a stale list),
 * only a gcert_crl_reason_permanent entry counts. One binary search per
 * group. Without a usable index, 1. */
int gcert_crl_index_may_list(const GCERT_Crl * crl, const GCERT_CrlIndex * index,
    int list_issuer, int permanent_only, const unsigned char * serial, size_t serial_len);

/* Whether any entry of the indexed list is a permanent revocation, and none
 * carries a critical extension not understood, so that the list still says
 * something once it is stale. 0 for NULL. */
int gcert_crl_index_has_permanent(const GCERT_CrlIndex * index);

/* Whether any entry of the indexed list is a certificateHold. 0 for NULL. */
int gcert_crl_index_has_hold(const GCERT_CrlIndex * index);

/* Whether the delta @p d updates the complete list @p l as far as their
 * extensions say (RFC 5280 6.3.3 (c)): the same issuingDistributionPoint and
 * authorityKeyIdentifier, a base no newer than @p l, and a cRLNumber above
 * @p l's. The issuers are the caller's to compare. */
int gcert_crl_delta_fits(const GCERT_Crl * d, const GCERT_Crl * l);

/* Whether @p n is later than @p l, two lists of one issuer, scope and key:
 * the greater cRLNumber, or, when neither has one, the later thisUpdate.
 * RFC 5280 5.2.3 makes the number the order and requires it of every list; an
 * issuer that leaves it out has still dated them. With a number on one only,
 * neither is later: numbers and dates together could order three lists in a
 * circle, each passed over for the next. */
int gcert_crl_later(const GCERT_Crl * n, const GCERT_Crl * l);

/* The memory @p index holds, in bytes; 0 for NULL. */
size_t gcert_crl_index_bytes(const GCERT_CrlIndex * index);

/* A GeneralNames' contents holds a directoryName that is @p name by RFC 5280
 * 7.1. */
int gcert_crl_names_hold_dn(const unsigned char * names, size_t names_len,
    const unsigned char * name, size_t name_len);

/* Order two byte strings: by the first differing byte, then by length; NULL
 * first. <0, 0 or >0. */
int gcert_crl_bytes_cmp(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len);

/* Compare two CRL numbers (magnitudes): <0, 0 or >0. */
int gcert_crl_number_cmp(const unsigned char * a, size_t a_len, const unsigned char * b,
    size_t b_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CRL_INT_H */
