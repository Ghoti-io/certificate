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
 * @file crl.h
 *
 * A certificate revocation list, as RFC 5280 sections 5.1 to 5.3 specify it.
 *
 * Parsing, the signature check and an index live here; what a list says about
 * a certificate is decided by ::gcert_crl_check (revocation.h). Fetching the
 * list does not live anywhere in this library.
 *
 * **Parsing is a view.** ::gcert_crl_parse reads the TBSCertList and every
 * CRL extension, and leaves the entries in the caller's buffer: a list of
 * millions of entries costs nothing to parse. The entries are walked, and
 * every one of them checked, by ::gcert_crl_index_build once, or by
 * ::gcert_crl_check each time it is given a list without an index (the
 * small-list path).
 *
 * **What makes a list unusable rather than malformed.** RFC 5280 says a list
 * with a critical extension the reader does not understand MUST NOT be used
 * (5.2 for the list, 5.3 for an entry). That is not a broken encoding, so it
 * is not a parse error: the parse succeeds, reports it
 * (GCERT_Crl::unusable_critical, or the entry walk's result), and the check
 * refuses to use the list. The same holds for a delta CRL without a cRLNumber
 * (5.2.4) and for a certificateIssuer entry extension on a list that is not
 * indirect (5.3.3).
 *
 * The pointers address the caller's buffer, except an ECDSA signature, which
 * is copied into the result.
 */

#ifndef GHOTI_IO_GCERT_CRL_H
#define GHOTI_IO_GCERT_CRL_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/x509.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Most octets in a cRLNumber or BaseCRLNumber (RFC 5280 5.2.3). */
#define GCERT_CRL_NUMBER_MAX 20u

/**
 * The most extensions one CRL entry may carry. RFC 5280 5.3 defines three,
 * and the repeat check compares each extnID with those before it in every
 * entry of a list that may hold millions, so the count is bounded before
 * any comparison: more is ::GCERT_ERR_LIMIT, as more than
 * ::GCERT_X509_EXTENSIONS_MAX CRL extensions is.
 */
#define GCERT_CRL_ENTRY_EXTENSIONS_MAX 32u

/**
 * @brief A CRL's issuingDistributionPoint (RFC 5280 5.2.5).
 *
 * The distribution point name is held as ::GCERT_DistPoint holds one. The
 * pointers address the CRL's DER.
 */
typedef struct GCERT_CrlIdp {
  unsigned name_kind;             ///< ::GCERT_DP_NAME_NONE, ::GCERT_DP_NAME_FULL or ::GCERT_DP_NAME_RELATIVE.
  const unsigned char * name;     ///< As GCERT_DistPoint::name: FULL is the GeneralNames' contents, RELATIVE the RDN's whole TLV (tag `A1`).
  size_t name_len;                ///< Length of @p name.
  int only_user_certs;            ///< onlyContainsUserCerts.
  int only_ca_certs;              ///< onlyContainsCACerts.
  int only_some_reasons_set;      ///< 1 when onlySomeReasons is present.
  unsigned only_some_reasons;     ///< onlySomeReasons, as the `GCERT_DP_REASON_*` bits.
  int indirect_crl;               ///< indirectCRL: entries may name another issuer (certificateIssuer).
  int only_attribute_certs;       ///< onlyContainsAttributeCerts.
} GCERT_CrlIdp;

/**
 * @brief A parsed CRL. The view is valid while the DER is.
 *
 * Every CRL extension RFC 5280 5.2 defines is read whether or not it is
 * marked critical: authorityKeyIdentifier (its keyIdentifier is kept),
 * cRLNumber, issuingDistributionPoint, deltaCRLIndicator, freshestCRL and
 * authorityInfoAccess. A non-critical issuingDistributionPoint or
 * deltaCRLIndicator, which RFC 5280 requires to be critical, is read and
 * honored all the same: skipping it would make a partition or a delta read
 * as a complete list.
 */
typedef struct GCERT_Crl {
  const unsigned char * tbs;      ///< The signed TBSCertList, header included.
  size_t tbs_len;                 ///< Length of @p tbs.
  const unsigned char * issuer;   ///< The issuer Name, whole SEQUENCE.
  size_t issuer_len;              ///< Length of @p issuer.
  int64_t this_update;            ///< thisUpdate, as seconds since 1970-01-01 UTC.
  int next_set;                   ///< 1 when the list carries nextUpdate.
  int64_t next_update;            ///< nextUpdate, in the same units; meaningful when @p next_set is 1.
  uint32_t sig_key;               ///< Signature kind: ::GCERT_X509_RSA, ::GCERT_X509_RSA_PSS, ::GCERT_X509_ECDSA, ::GCERT_X509_ED25519, ::GCERT_X509_ED448, an ML-DSA one (::GCERT_X509_MLDSA44) or an SLH-DSA one (::GCERT_X509_SLHDSA_SHA2_128S).
  uint32_t sig_hash;              ///< Signature digest, a ::GSEC_RSA_SHA256 or other id.
  GCERT_PssParams sig_pss;        ///< The parameters when @p sig_key is ::GCERT_X509_RSA_PSS; zeros otherwise.
  const unsigned char * sig;      ///< The signature bits (for ECDSA, see @p ecdsa_raw).
  size_t sig_len;                 ///< Length of @p sig.
  unsigned char ecdsa_raw[132];   ///< An ECDSA signature as r then s, each zero-padded to 66 bytes (P-521's width): the signature does not say which curve made it.
  const unsigned char * revoked;  ///< The revokedCertificates entries (the SEQUENCE's contents), or NULL when there are none.
  size_t revoked_len;             ///< Length of @p revoked.
  const unsigned char * aki;      ///< authorityKeyIdentifier's keyIdentifier, or NULL.
  size_t aki_len;                 ///< Length of @p aki.
  int crl_number_set;             ///< 1 when the list carries cRLNumber.
  const unsigned char * crl_number; ///< cRLNumber, unsigned magnitude, 1 to ::GCERT_CRL_NUMBER_MAX octets (0 is the single octet 00).
  size_t crl_number_len;          ///< Length of @p crl_number.
  int idp_set;                    ///< 1 when the list carries issuingDistributionPoint.
  int idp_critical;               ///< 1 when that extension was marked critical.
  GCERT_CrlIdp idp;               ///< Its fields; zeroed when @p idp_set is 0.
  const unsigned char * idp_value; ///< The extension value, the whole SEQUENCE, or NULL: a delta CRL's scope is compared with its base's by it.
  size_t idp_value_len;           ///< Length of @p idp_value.
  int delta;                      ///< 1 when the list carries deltaCRLIndicator: a delta CRL.
  int delta_critical;             ///< 1 when that extension was marked critical.
  const unsigned char * base_crl_number; ///< BaseCRLNumber, as @p crl_number; NULL unless @p delta.
  size_t base_crl_number_len;     ///< Length of @p base_crl_number.
  const unsigned char * freshest_crl; ///< freshestCRL's value, the whole SEQUENCE, or NULL; walk it with ::gcert_crl_freshest_next.
  size_t freshest_crl_len;        ///< Length of @p freshest_crl.
  int expired_certs_set;          ///< 1 when the list carries expiredCertsOnCRL (X.509 9.5.2.7, id-ce 60).
  int64_t expired_certs_since;    ///< Its date: entries are kept for certificates that expired at or after it.
  const unsigned char * aia;      ///< authorityInfoAccess's value, the whole SEQUENCE, or NULL; walk it with ::gcert_crl_aia_next.
  size_t aia_len;                 ///< Length of @p aia.
  /**
   * 1 when the list carries a critical CRL extension this library does not
   * understand (RFC 5280 5.2), or is a delta CRL without a cRLNumber
   * (5.2.4). The list MUST NOT be used; the parse still succeeds so that
   * what it holds can be reported.
   */
  int unusable_critical;
} GCERT_Crl;

/**
 * @brief Parse one CertificateList.
 *
 * The TBSCertList's fields and every CRL extension are checked; the entries
 * are not walked (see the file comment). The CRL extensions follow these
 * rules:
 *
 * - An extnID present twice is ::GCERT_ERR_CORRUPT; so is more than
 *   ::GCERT_X509_EXTENSIONS_MAX extensions, which is ::GCERT_ERR_LIMIT,
 *   decided before any two are compared.
 * - authorityKeyIdentifier is a SEQUENCE of its three optional fields:
 *   keyIdentifier [0] primitive, authorityCertIssuer [1] a constructed
 *   GeneralNames, authorityCertSerialNumber [2] a primitive, non-empty
 *   INTEGER. Only a non-empty keyIdentifier is kept.
 * - An extension's critical flag may be an explicit BOOLEAN FALSE, read as
 *   not critical, as the certificate parser reads it.
 * - crlExtensions in a v1 list (one without a version) are
 *   ::GCERT_ERR_CORRUPT (RFC 5280 5.1.2.1).
 * - cRLNumber and deltaCRLIndicator's BaseCRLNumber are non-negative
 *   INTEGERs of at most ::GCERT_CRL_NUMBER_MAX octets (RFC 5280 5.2.3,
 *   5.2.4).
 * - issuingDistributionPoint holds its six fields in order, each at most
 *   once. The distribution point name follows ::gcert_x509_crl_dp_next's
 *   rules. A BOOLEAN must be TRUE, since DER leaves a FALSE default out;
 *   onlySomeReasons follows ReasonFlags' rules there. At most one of the
 *   three onlyContains booleans may be TRUE, and an empty
 *   issuingDistributionPoint is malformed (RFC 5280 5.2.5).
 * - freshestCRL and authorityInfoAccess follow the rules of
 *   ::gcert_x509_crl_dp_next and ::gcert_x509_aia_next.
 * - Any other extension marked critical sets GCERT_Crl::unusable_critical;
 *   one not marked critical is skipped.
 * - A deltaCRLIndicator without a cRLNumber also sets
 *   GCERT_Crl::unusable_critical.
 *
 * @param der DER encoding. NULL only when @p len is 0.
 * @param len Length of @p der. Above GCERT_Limits::max_crl_bytes is
 *   ::GCERT_ERR_LIMIT.
 * @param limits NULL for the defaults; GCERT_Limits::max_crl_bytes is read.
 * @param out View. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED (a
 *   signature algorithm this library does not verify), ::GCERT_ERR_LIMIT,
 *   or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_crl_parse(const void * der, size_t len,
    const GCERT_Limits * limits, GCERT_Crl * out);

/**
 * @brief Check that @p issuer's key signed @p crl.
 *
 * A signature and nothing else: an SHA-1 or MD5 one verifies here.
 * ::gcert_crl_check is what holds revocation evidence to its strength
 * (GCERT_RevocationPolicy::allow_sha1).
 *
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_crl_signed_by(const GCERT_Crl * crl,
    const GCERT_X509 * issuer);

/**
 * @brief Report whether @p serial is listed for a certificate of the list's
 * own issuer.
 *
 * Every entry is walked and checked, by the rules of
 * ::gcert_crl_index_build. An entry whose certificateIssuer names another
 * issuer is not a hit: on an indirect list it is about another CA's
 * certificate. @p serial is the unsigned magnitude; an entry for a negative
 * serial never matches it. This answers what the list says, not whether it
 * may be used; ::gcert_crl_check decides that. The signature is not
 * checked, so call ::gcert_crl_signed_by first: the walk is linear in the
 * list's size whoever made it.
 *
 * @return ::GCERT_OK for a hit, ::GCERT_ERR_MISMATCH for none,
 *   ::GCERT_ERR_UNSUPPORTED when an entry carries a critical extension this
 *   library does not understand (RFC 5280 5.3: the list must not be used),
 *   ::GCERT_ERR_CORRUPT for a malformed entry or two entries for this
 *   serial, ::GCERT_ERR_LIMIT for an entry with too many extensions, or
 *   ::GCERT_ERR_INVALID (including a @p serial_len of 0: serial 0 is the
 *   single octet 00).
 */
GCERT_API GCERT_Result gcert_crl_contains(const GCERT_Crl * crl, const void * serial,
    size_t serial_len);

/**
 * @brief Step through a CRL's freshestCRL (RFC 5280 5.2.6), one
 * DistributionPoint at a time.
 *
 * The syntax, the rules and the results are ::gcert_x509_crl_dp_next's; the
 * pointers address the CRL's DER.
 */
GCERT_API GCERT_Result gcert_crl_freshest_next(const GCERT_Crl * crl, size_t * cursor,
    GCERT_DistPoint * out);

/**
 * @brief Step through a CRL's authorityInfoAccess (RFC 5280 5.2.7), one
 * AccessDescription at a time.
 *
 * The syntax, the rules and the results are ::gcert_x509_aia_next's.
 */
GCERT_API GCERT_Result gcert_crl_aia_next(const GCERT_Crl * crl, size_t * cursor,
    GCERT_AccessDescription * out);

/**
 * @brief A sorted index of a CRL's entries. Opaque; built by
 * ::gcert_crl_index_build, freed by ::gcert_crl_index_free, and read by
 * ::gcert_crl_check. It points into the CRL's DER, which must outlive it.
 * Once built it is not modified, so one index may be read by several
 * threads at once.
 */
typedef struct GCERT_CrlIndex GCERT_CrlIndex;

/**
 * @brief Walk and check every entry of @p crl once, and build a table sorted
 * by (issuer, serial) so that a lookup costs log n.
 *
 * Each entry is `SEQUENCE { userCertificate INTEGER, revocationDate Time,
 * crlEntryExtensions OPTIONAL }`. The serial is any minimally encoded
 * INTEGER; one that is negative is checked and kept out of the table, since
 * no certificate this library parses has one. The entry extensions RFC 5280
 * 5.3 defines are read whether or not they are critical: reasonCode (an
 * ENUMERATED, 0 to 10 except 7), invalidityDate (a GeneralizedTime) and
 * certificateIssuer (a GeneralNames, by the rules above
 * ::gcert_x509_aia_next). An invalidityDate that is no GeneralizedTime does
 * not fail the list: its entry revokes from its revocationDate, and a check
 * of a past instant before that date takes no good from the list. More than ::GCERT_CRL_ENTRY_EXTENSIONS_MAX
 * extensions in one entry is ::GCERT_ERR_LIMIT; any entry extension in a v1
 * list (one without a version) is ::GCERT_ERR_CORRUPT (RFC 5280 5.1.2.1). A
 * critical flag that is an explicit BOOLEAN FALSE is read as not critical,
 * as the certificate parser reads it. A certificateIssuer applies to its entry and to
 * every later one until the next (5.3.3); before the first, entries are about
 * the list's own issuer. An extnID present twice in one entry is
 * ::GCERT_ERR_CORRUPT. Any other extension marked critical is recorded,
 * and makes ::gcert_crl_check refuse the list; so does a certificateIssuer
 * on a list whose issuingDistributionPoint does not say indirectCRL.
 *
 * Two entries for one certificate are ::GCERT_ERR_CORRUPT when that
 * certificate is looked up, from the index as from the walk: the list would
 * be answering twice, and might disagree with itself. They do not fail the
 * build, since a duplicate for another certificate says nothing about the
 * one asked about. Issuers are grouped by their encoded certificateIssuer,
 * so two encodings of one name are two groups here; a lookup finds an entry
 * under either, and two entries under both are a duplicate.
 *
 * **What a lookup costs.** Within one issuer group a lookup is a binary
 * search, log n. The groups are compared with the certificate's issuer one
 * after another, each by RFC 5280 7.1's name comparison, because names have
 * no canonical form to sort by: a lookup is linear in the number of
 * groups, which is one on a list that is not indirect. Only the list's
 * signer can add groups, so ::gcert_crl_check looks entries up only after
 * the list's signature has verified.
 *
 * @param limits NULL for the defaults; GCERT_Limits::max_crl_entries is
 *   read.
 * @param alloc NULL for ::gcert_allocator_default.
 * @param out Receives the index; NULL on any result but ::GCERT_OK.
 * @return ::GCERT_OK; ::GCERT_ERR_LIMIT past GCERT_Limits::max_crl_entries;
 *   ::GCERT_ERR_CORRUPT; ::GCERT_ERR_OOM; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_crl_index_build(const GCERT_Crl * crl,
    const GCERT_Limits * limits, const GCERT_Allocator * alloc, GCERT_CrlIndex ** out);

/** @brief Free an index. NULL is ignored. */
GCERT_API void gcert_crl_index_free(GCERT_CrlIndex * index);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CRL_H */
