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
 * @file x509.h
 *
 * An X.509 certificate and a path check, as RFC 5280 specifies them.
 *
 * It does not depend on anything but the primitives in `security`. The time is a
 * Unix second the caller already decided, not a chron instant. A DNS
 * name is compared as stored: internationalized names are the caller's
 * to turn into A-labels. The path check does not check revocation;
 * revocation.h checks a validated path's. A critical extension
 * this parser does not understand is rejected. Certificate policies are
 * processed as RFC 5280 section 6.1 says, by ::gcert_x509_path_policy.
 * Matching a certificate to a name is names.h. PKCS#12 is not a
 * certificate and is not read here.
 *
 * The pointers in the result address the certificate the caller passed
 * in, except an ECDSA signature, which is copied into the result so the
 * raw r and s have a fixed width. Do not relocate the result without
 * the certificate bytes.
 */

#ifndef GHOTI_IO_GCERT_X509_H
#define GHOTI_IO_GCERT_X509_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Largest certificate this parser will read. */
#define GCERT_X509_DER_MAX 65536u

/** Most extensions a certificate may carry; more is ::GCERT_ERR_LIMIT. */
#define GCERT_X509_EXTENSIONS_MAX 256u

/** Intermediates ::gcert_x509_path will walk, not counting the leaf or the anchor. */
#define GCERT_X509_CHAIN_MAX 16u

/**
 * Longest attribute value ::gcert_x509_name_equal prepares, in code points,
 * at every stage of the preparation. It bounds only values that are not
 * byte-identical and not ASCII on both sides; a longer one is
 * ::GCERT_ERR_LIMIT, which is never equality.
 */
#define GCERT_X509_NAME_VALUE_MAX 256u

/**
 * Most attributes in one RDN ::gcert_x509_name_equal matches against
 * another RDN's, when the two are not byte-identical. More is
 * ::GCERT_ERR_LIMIT, which is never equality.
 */
#define GCERT_X509_NAME_RDN_ATTRS_MAX 16u

/** RSA public key. */
#define GCERT_X509_RSA 1u

/** P-256 public key, x then y. */
#define GCERT_X509_P256 2u

/** P-384 public key, x then y. */
#define GCERT_X509_P384 3u

/** Ed25519 public key. */
#define GCERT_X509_ED25519 4u

/**
 * ECDSA, as a signature and not as a key: the algorithm identifier names a
 * hash, and the curve is the issuer's.
 */
#define GCERT_X509_ECDSA 5u

/**
 * ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), as keys and as signatures,
 * encoded as RFC 9881 says. The public key is the standard's byte string,
 * 1312, 1952 or 2592 bytes, and a signature 2420, 3309 or 4627. HashML-DSA,
 * which RFC 9881 section 8.3 forbids in certificates, CRLs and OCSP, is not
 * read.
 */
#define GCERT_X509_MLDSA44 6u
/** See ::GCERT_X509_MLDSA44. */
#define GCERT_X509_MLDSA65 7u
/** See ::GCERT_X509_MLDSA44. */
#define GCERT_X509_MLDSA87 8u

/**
 * SLH-DSA (FIPS 205), as keys and as signatures, encoded as RFC 9909 says: the
 * twelve parameter sets of pure SLH-DSA here, and the twelve of HashSLH-DSA
 * below. Each has its own object identifier, so a key of one form does not
 * verify a signature of the other (RFC 9909 section 8). The public key is the
 * standard's 2n bytes, 32, 48 or 64, and a signature 7856 to 49856 bytes. A
 * certificate signed with the largest leaves about 15 KiB of
 * ::GCERT_X509_DER_MAX for everything else; one that does not fit is
 * ::GCERT_ERR_LIMIT.
 */
/** SLH-DSA-SHA2-128s. */
#define GCERT_X509_SLHDSA_SHA2_128S 9u
/** SLH-DSA-SHA2-128f. */
#define GCERT_X509_SLHDSA_SHA2_128F 10u
/** SLH-DSA-SHA2-192s. */
#define GCERT_X509_SLHDSA_SHA2_192S 11u
/** SLH-DSA-SHA2-192f. */
#define GCERT_X509_SLHDSA_SHA2_192F 12u
/** SLH-DSA-SHA2-256s. */
#define GCERT_X509_SLHDSA_SHA2_256S 13u
/** SLH-DSA-SHA2-256f. */
#define GCERT_X509_SLHDSA_SHA2_256F 14u
/** SLH-DSA-SHAKE-128s. */
#define GCERT_X509_SLHDSA_SHAKE_128S 15u
/** SLH-DSA-SHAKE-128f. */
#define GCERT_X509_SLHDSA_SHAKE_128F 16u
/** SLH-DSA-SHAKE-192s. */
#define GCERT_X509_SLHDSA_SHAKE_192S 17u
/** SLH-DSA-SHAKE-192f. */
#define GCERT_X509_SLHDSA_SHAKE_192F 18u
/** SLH-DSA-SHAKE-256s. */
#define GCERT_X509_SLHDSA_SHAKE_256S 19u
/** SLH-DSA-SHAKE-256f. */
#define GCERT_X509_SLHDSA_SHAKE_256F 20u

/*
 * HashSLH-DSA: the same parameter sets, each signing a digest of the message
 * under the pre-hash its name carries (RFC 9909 sections 3 and 4). Each kind
 * is its pure set's plus 12.
 */
/** HashSLH-DSA, SLH-DSA-SHA2-128s with SHA-256. */
#define GCERT_X509_HASH_SLHDSA_SHA2_128S 21u
/** HashSLH-DSA, SLH-DSA-SHA2-128f with SHA-256. */
#define GCERT_X509_HASH_SLHDSA_SHA2_128F 22u
/** HashSLH-DSA, SLH-DSA-SHA2-192s with SHA-512. */
#define GCERT_X509_HASH_SLHDSA_SHA2_192S 23u
/** HashSLH-DSA, SLH-DSA-SHA2-192f with SHA-512. */
#define GCERT_X509_HASH_SLHDSA_SHA2_192F 24u
/** HashSLH-DSA, SLH-DSA-SHA2-256s with SHA-512. */
#define GCERT_X509_HASH_SLHDSA_SHA2_256S 25u
/** HashSLH-DSA, SLH-DSA-SHA2-256f with SHA-512. */
#define GCERT_X509_HASH_SLHDSA_SHA2_256F 26u
/** HashSLH-DSA, SLH-DSA-SHAKE-128s with SHAKE128. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_128S 27u
/** HashSLH-DSA, SLH-DSA-SHAKE-128f with SHAKE128. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_128F 28u
/** HashSLH-DSA, SLH-DSA-SHAKE-192s with SHAKE256. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_192S 29u
/** HashSLH-DSA, SLH-DSA-SHAKE-192f with SHAKE256. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_192F 30u
/** HashSLH-DSA, SLH-DSA-SHAKE-256s with SHAKE256. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_256S 31u
/** HashSLH-DSA, SLH-DSA-SHAKE-256f with SHAKE256. */
#define GCERT_X509_HASH_SLHDSA_SHAKE_256F 32u

/** P-521 public key, x then y, 132 bytes (RFC 5480, secp521r1). */
#define GCERT_X509_P521 33u

/**
 * An RSA key under id-RSASSA-PSS (RFC 4055), which signs with RSASSA-PSS and
 * does nothing else; also, in a @c sig_key, a signature under that
 * identifier, made by such a key or by an ::GCERT_X509_RSA one.
 */
#define GCERT_X509_RSA_PSS 34u

/**
 * Ed448 public key, 57 bytes, and as a signature, 114 bytes (RFC 8410,
 * RFC 8032). It verifies certificates, lists, responses and CMS, and signs CMS
 * and issued certificates; no TLS scheme (::GCERT_SigScheme) fits it.
 */
#define GCERT_X509_ED448 35u

/**
 * brainpoolP256r1 public key, x then y, 64 bytes (RFC 5639, RFC 5480).
 * It verifies certificates, lists, responses and CMS, and signs CMS and
 * issued certificates; no TLS scheme (::GCERT_SigScheme) fits it, in either
 * reading. A path built by ::gcert_chain_build may hold certificates
 * signed with it, so a program that checks a peer's chain through this
 * library, TLS included, accepts such a chain unless it refuses the key kind
 * itself. The same holds for Ed448 and the two curves below.
 */
#define GCERT_X509_BRAINPOOLP256R1 36u
/** brainpoolP384r1, 96 bytes; see ::GCERT_X509_BRAINPOOLP256R1. */
#define GCERT_X509_BRAINPOOLP384R1 37u
/** brainpoolP512r1, 128 bytes; see ::GCERT_X509_BRAINPOOLP256R1. */
#define GCERT_X509_BRAINPOOLP512R1 38u

/** extendedKeyUsage: anyExtendedKeyUsage. */
#define GCERT_X509_EKU_ANY 0x01u

/** extendedKeyUsage: id-kp-serverAuth. */
#define GCERT_X509_EKU_SERVER_AUTH 0x02u

/** extendedKeyUsage: id-kp-clientAuth. */
#define GCERT_X509_EKU_CLIENT_AUTH 0x04u

/** extendedKeyUsage: id-kp-codeSigning. */
#define GCERT_X509_EKU_CODE_SIGNING 0x08u

/** extendedKeyUsage: id-kp-emailProtection. */
#define GCERT_X509_EKU_EMAIL_PROTECTION 0x10u

/** extendedKeyUsage: id-kp-timeStamping. */
#define GCERT_X509_EKU_TIME_STAMPING 0x20u

/** extendedKeyUsage: id-kp-OCSPSigning. */
#define GCERT_X509_EKU_OCSP_SIGNING 0x40u

/*
 * keyUsage bits as GCERT_X509::key_usage holds them. The field keeps the
 * BIT STRING's bytes as encoded: the first in the low eight bits, the second
 * (present only for decipherOnly) in the next eight. ASN.1 numbers a BIT
 * STRING's bits from the most significant end, so RFC 5280 4.2.1.3's bit 0,
 * digitalSignature, is 0x80 here, not 1 << 0. Test with these masks.
 */

/** keyUsage: digitalSignature (bit 0). */
#define GCERT_X509_KU_DIGITAL_SIGNATURE 0x0080u
/** keyUsage: nonRepudiation, now contentCommitment (bit 1). */
#define GCERT_X509_KU_CONTENT_COMMITMENT 0x0040u
/** keyUsage: keyEncipherment (bit 2). */
#define GCERT_X509_KU_KEY_ENCIPHERMENT 0x0020u
/** keyUsage: dataEncipherment (bit 3). */
#define GCERT_X509_KU_DATA_ENCIPHERMENT 0x0010u
/** keyUsage: keyAgreement (bit 4). */
#define GCERT_X509_KU_KEY_AGREEMENT 0x0008u
/** keyUsage: keyCertSign (bit 5). */
#define GCERT_X509_KU_KEY_CERT_SIGN 0x0004u
/** keyUsage: cRLSign (bit 6). */
#define GCERT_X509_KU_CRL_SIGN 0x0002u
/** keyUsage: encipherOnly (bit 7). */
#define GCERT_X509_KU_ENCIPHER_ONLY 0x0001u
/** keyUsage: decipherOnly (bit 8, the second byte's high bit). */
#define GCERT_X509_KU_DECIPHER_ONLY 0x8000u

/**
 * Smallest RSA modulus ::gcert_x509_path will accept in a chain, in bits.
 * The primitives in rsa.h have a lower floor, because a self-test and a
 * fuzz harness sign with a small key on purpose; a certificate is a trust
 * decision and does not get that latitude.
 */
#define GCERT_X509_RSA_MIN_BITS 2048u

/**
 * @brief A parsed certificate. The view is valid while the DER is.
 *
 * @p key_usage holds the keyUsage bits in the layout the
 * `GCERT_X509_KU_*` masks give; test it with them, never by bit position.
 *
 * @p eku holds the `GCERT_X509_EKU_*` bits of the purposes named by
 * extendedKeyUsage, @p eku_unknown is 1 when it named a purpose this
 * parser does not have a bit for, and @p eku_critical is 1 when the
 * extension was marked critical. All three are 0 when @p eku_set is 0.
 * @p eku_value is the extension's value, so that ::gcert_x509_eku_next can
 * report the purposes that have no bit; it is NULL exactly when @p eku_set
 * is 0.
 * ::gcert_x509_purpose is what reads them; the extension used to be
 * syntax-checked and discarded, which meant a critical
 * extendedKeyUsage was accepted and then ignored.
 *
 * The four policy extensions are checked against RFC 5280's profile when
 * the certificate is parsed and are acted on by ::gcert_x509_path_policy.
 * certificatePolicies (4.2.1.4) must be a non-empty list of
 * PolicyInformation; a qualifier is checked for its shape only (an
 * id-qt-cps qualifier is an IA5String, an id-qt-unotice qualifier a
 * UserNotice whose texts are IA5String, VisibleString, BMPString or
 * UTF8String of any length, any other qualifier one well-formed value) and
 * is not interpreted. policyMappings (4.2.1.5) must be a non-empty list of
 * pairs of OIDs, and anyPolicy on either side of a pair is
 * ::GCERT_ERR_CORRUPT: the profile forbids mapping to or from it.
 * policyConstraints (4.2.1.11) must hold requireExplicitPolicy,
 * inhibitPolicyMapping or both, in that order; an empty one is
 * ::GCERT_ERR_CORRUPT. A SkipCerts value (there and in inhibitAnyPolicy,
 * 4.2.1.14) is a non-negative INTEGER, and one above 2^32 - 1 is held as
 * 2^32 - 1, which no path can tell apart from it. Criticality is not
 * required of any of them: the profile asks it of the issuing CA, and
 * refusing a non-critical one would refuse what the extension asks for.
 * A policy named twice in certificatePolicies is refused when the
 * certificate is in a path, not here.
 *
 * Five extensions that revocation and stapling need are checked strictly
 * when the certificate is parsed and kept: authorityInfoAccess (RFC 5280
 * 4.2.2.1), cRLDistributionPoints (4.2.1.13), freshestCRL (4.2.1.15), the
 * TLS feature extension (RFC 7633) and id-pkix-ocsp-nocheck (RFC 6960
 * 4.2.2.2.1). A malformed one, or a second copy of one, is
 * ::GCERT_ERR_CORRUPT. Each one's criticality is recorded and never refuses
 * the certificate: this parser understands all five, and RFC 5280 4.2
 * refuses only a critical extension that is not understood. What each holds
 * is reported by ::gcert_x509_aia_next, ::gcert_x509_crl_dp_next and
 * ::gcert_x509_tls_feature_next, whose documentation gives the rules.
 * id-pkix-ocsp-nocheck's value must be exactly a NULL (`05 00`).
 */
typedef struct GCERT_X509 {
  const unsigned char * tbs;      ///< The signed TBSCertificate, header included.
  size_t tbs_len;                 ///< Length of @p tbs.
  const unsigned char * issuer;   ///< The issuer Name, whole SEQUENCE.
  size_t issuer_len;              ///< Length of @p issuer.
  const unsigned char * subject;  ///< The subject Name, whole SEQUENCE.
  size_t subject_len;             ///< Length of @p subject.
  int64_t not_before;             ///< notBefore, as seconds since 1970-01-01 UTC.
  int64_t not_after;              ///< notAfter, in the same units.
  uint32_t key;                   ///< Subject key kind: ::GCERT_X509_RSA, ::GCERT_X509_P256, ::GCERT_X509_P384, ::GCERT_X509_P521, a Brainpool one (::GCERT_X509_BRAINPOOLP256R1), ::GCERT_X509_ED25519, ::GCERT_X509_ED448, an ML-DSA one (::GCERT_X509_MLDSA44) or an SLH-DSA one (::GCERT_X509_SLHDSA_SHA2_128S and ::GCERT_X509_HASH_SLHDSA_SHA2_128S and their siblings).
  const unsigned char * n;        ///< RSA modulus, when @p key is RSA.
  size_t n_len;                   ///< Length of @p n.
  const unsigned char * e;        ///< RSA public exponent, when @p key is RSA.
  size_t e_len;                   ///< Length of @p e.
  const unsigned char * point;    ///< x then y for a curve key, or the Ed25519, ML-DSA or SLH-DSA public key.
  size_t point_len;               ///< Length of @p point.
  uint32_t sig_key;               ///< Signature kind: ::GCERT_X509_RSA, ::GCERT_X509_RSA_PSS, ::GCERT_X509_ECDSA, ::GCERT_X509_ED25519, ::GCERT_X509_ED448, an ML-DSA one (::GCERT_X509_MLDSA44) or an SLH-DSA one (::GCERT_X509_SLHDSA_SHA2_128S and ::GCERT_X509_HASH_SLHDSA_SHA2_128S and their siblings).
  uint32_t sig_hash;              ///< Signature digest, a ::GSEC_RSA_SHA256 or other id.
  GCERT_PssParams sig_pss;        ///< The signature's parameters when @p sig_key is ::GCERT_X509_RSA_PSS; zeros otherwise.
  GCERT_PssParams key_pss;        ///< What an ::GCERT_X509_RSA_PSS key is limited to; @c hash is 0 when it is not, and for other keys.
  const unsigned char * sig;      ///< The signature bits (for ECDSA, see @p ecdsa_raw).
  size_t sig_len;                 ///< Length of @p sig.
  unsigned char ecdsa_raw[132];   ///< An ECDSA signature as r then s, each zero-padded to 66 bytes (P-521's width): the signature does not say which curve made it.
  int ca;                         ///< 1 when basicConstraints sets cA.
  int basic_constraints;          ///< 1 when the certificate has a basicConstraints extension.
  int path_len_set;               ///< 1 when basicConstraints carries pathLenConstraint.
  uint32_t path_len;              ///< pathLenConstraint; meaningful when @p path_len_set is 1.
  int key_usage_set;              ///< 1 when the certificate has a keyUsage extension.
  unsigned key_usage;             ///< keyUsage bits, as the `GCERT_X509_KU_*` masks; meaningful when @p key_usage_set is 1.
  const unsigned char * san;      ///< The subjectAltName extension value, or NULL.
  size_t san_len;                 ///< Length of @p san.
  int dns_san;                    ///< 1 when subjectAltName names at least one dNSName.
  const unsigned char * name_constraints; ///< The nameConstraints extension value, or NULL.
  size_t name_constraints_len;    ///< Length of @p name_constraints.
  int eku_set;                    ///< 1 when the certificate has an extendedKeyUsage extension.
  int eku_critical;               ///< 1 when that extension was marked critical.
  int eku_unknown;                ///< 1 when it named a purpose with no bit here.
  unsigned eku;                   ///< The `GCERT_X509_EKU_*` bits it names.
  const unsigned char * eku_value; ///< The extendedKeyUsage extension value, the whole SEQUENCE, or NULL; read it with ::gcert_x509_eku_next.
  size_t eku_value_len;           ///< Length of @p eku_value.
  const unsigned char * ski;      ///< subjectKeyIdentifier's key identifier, or NULL.
  size_t ski_len;                 ///< Length of @p ski.
  const unsigned char * aki;      ///< authorityKeyIdentifier's keyIdentifier, or NULL.
  size_t aki_len;                 ///< Length of @p aki.
  const unsigned char * serial;   ///< The serial number, unsigned magnitude (1 to 20 bytes).
  size_t serial_len;              ///< Length of @p serial.
  const unsigned char * spki;     ///< The whole SubjectPublicKeyInfo, as it sits in the DER.
  size_t spki_len;                ///< Length of @p spki.
  const unsigned char * key_bits; ///< The subjectPublicKey bits: what an OCSP key hash is taken over.
  size_t key_bits_len;            ///< Length of @p key_bits.
  const unsigned char * policies; ///< The certificatePolicies extension value, the whole SEQUENCE, or NULL.
  size_t policies_len;            ///< Length of @p policies.
  const unsigned char * policy_mappings; ///< The policyMappings extension value, the whole SEQUENCE, or NULL.
  size_t policy_mappings_len;     ///< Length of @p policy_mappings.
  int require_explicit_policy_set; ///< 1 when policyConstraints carries requireExplicitPolicy.
  uint32_t require_explicit_policy; ///< Its SkipCerts; meaningful when @p require_explicit_policy_set is 1.
  int inhibit_policy_mapping_set; ///< 1 when policyConstraints carries inhibitPolicyMapping.
  uint32_t inhibit_policy_mapping; ///< Its SkipCerts; meaningful when @p inhibit_policy_mapping_set is 1.
  int inhibit_any_policy_set;     ///< 1 when the certificate has an inhibitAnyPolicy extension.
  uint32_t inhibit_any_policy;    ///< Its SkipCerts; meaningful when @p inhibit_any_policy_set is 1.
  const unsigned char * aia;      ///< The authorityInfoAccess extension value, the whole SEQUENCE, or NULL; read it with ::gcert_x509_aia_next.
  size_t aia_len;                 ///< Length of @p aia.
  int aia_critical;               ///< 1 when that extension was marked critical.
  const unsigned char * crl_dp;   ///< The cRLDistributionPoints extension value, the whole SEQUENCE, or NULL; read it with ::gcert_x509_crl_dp_next.
  size_t crl_dp_len;              ///< Length of @p crl_dp.
  int crl_dp_critical;            ///< 1 when that extension was marked critical.
  const unsigned char * freshest_crl; ///< The freshestCRL extension value, the whole SEQUENCE, or NULL; read it with ::gcert_x509_crl_dp_next.
  size_t freshest_crl_len;        ///< Length of @p freshest_crl.
  int freshest_crl_critical;      ///< 1 when that extension was marked critical.
  int tls_feature_set;            ///< 1 when the certificate has a TLS feature extension (RFC 7633), even one that lists nothing.
  int tls_feature_critical;       ///< 1 when that extension was marked critical.
  const unsigned char * tls_feature; ///< The TLS feature extension value, the whole SEQUENCE, or NULL exactly when @p tls_feature_set is 0; read it with ::gcert_x509_tls_feature_next.
  size_t tls_feature_len;         ///< Length of @p tls_feature.
  int ocsp_nocheck;               ///< 1 when the certificate has id-pkix-ocsp-nocheck (RFC 6960 4.2.2.2.1).
  int ocsp_nocheck_critical;      ///< 1 when that extension was marked critical.
  const unsigned char * der;      ///< The whole certificate, as ::gcert_x509_parse was given it; NULL in a view the caller filled in.
  size_t der_len;                 ///< Length of @p der.
} GCERT_X509;

/**
 * @brief Parse one certificate.
 *
 * Any extension present twice, known or not, critical or not, is
 * ::GCERT_ERR_CORRUPT (RFC 5280 4.2). A critical extension this parser does
 * not recognize is ::GCERT_ERR_UNSUPPORTED. More than
 * ::GCERT_X509_EXTENSIONS_MAX extensions is ::GCERT_ERR_LIMIT, decided
 * before any extension is compared with another: real certificates carry
 * well under 30, and the cap bounds the repeat check at 32,640 comparisons
 * of two OIDs.
 *
 * @param der DER encoding. NULL only when @p len is 0.
 * @param len Length of @p der. Above ::GCERT_X509_DER_MAX is
 *   ::GCERT_ERR_LIMIT.
 * @param out View. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED,
 *   ::GCERT_ERR_LIMIT, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_parse(const void * der, size_t len,
    GCERT_X509 * out);

/**
 * @brief Check that @p issuer's key signed @p cert.
 *
 * Names and times are not considered, and neither is the strength of the
 * digest: this will verify an MD5 or SHA-1 signature, which is what makes
 * it possible to identify an old certificate and then refuse it for its
 * algorithm. An RSASSA-PSS signature is checked with the parameters in
 * @p cert->sig_pss, and an issuer whose key is under id-RSASSA-PSS verifies
 * only those within what the key is limited to. @p cert->sig_hash is the digest that was used.
 * ::gcert_x509_path is the function that applies a policy.
 *
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_signed_by(const GCERT_X509 * cert,
    const GCERT_X509 * issuer);

/**
 * @brief Validate a chain from the leaf up to a trust anchor.
 *
 * @p mids are the intermediates in the order the anchor's signature runs
 * down the chain: @p mids[0] is the certificate the anchor signed, and the
 * last one is the certificate that signed the leaf. (This text used to say
 * the reverse, which is not what the code does, and nothing tested an order
 * of more than one.) @p mid_count of 0 means the anchor signed the leaf.
 * The anchor is trusted as a CA even when it has no basicConstraints.
 * An anchor that says it is not a CA is rejected. An intermediate must
 * be a CA and, when keyUsage is present, must have keyCertSign. Both
 * ends of the validity period are inclusive. Each issuer's name must equal
 * the subject of the certificate above it by ::gcert_x509_name_equal.
 *
 * Name constraints are applied as RFC 5280 sections 4.2.1.10 and 6.1.3 (b)
 * say, with RFC 9598 section 6 for internationalized mailboxes, from the
 * anchor's and every intermediate's nameConstraints to every certificate
 * below it. A form is constrained only when the extension has a subtree of
 * that form; a name must then be within at least one permitted subtree of
 * its form, when there are any, and within none of the excluded ones. Every
 * base is checked when the extension is read, before any name, and a
 * malformed one, or an extension with no subtrees, is ::GCERT_ERR_CORRUPT.
 * Host names compare in ASCII without regard to case, and one trailing dot
 * is ignored on a name and a base. A host whose last label is a number
 * (decimal, or 0x and hex) is an address written as a name, never a domain.
 *
 * - **directoryName** constrains the subject, when it has at least one RDN,
 *   and every directoryName in subjectAltName. A name is within a subtree
 *   when the subtree's RDNs match its *first* RDNs by the comparison of
 *   ::gcert_x509_name_equal; a subtree of no RDNs holds every name.
 * - **dNSName** constrains every dNSName in subjectAltName: a base holds
 *   itself and every name below it at a label boundary, and the empty base
 *   holds every name. RFC 5280 gives a dNSName base no leading dot; one with
 *   a leading dot, ".example.com", permits only the names below
 *   example.com but excludes example.com as well (the narrow reading for a
 *   permission and the wide one for an exclusion). A wildcard "*.D" is
 *   permitted only when D is within a permitted subtree, and excluded also
 *   when an excluded base is exactly one label left of D, a name the
 *   wildcard stands for. For the leaf, when it has no dNSName in
 *   subjectAltName, each subject commonName that is a host name by the test
 *   ::gcert_x509_hostname holds a reference name to (so every commonName its
 *   fallback could match), less one trailing dot, is constrained too: a
 *   dotted one by both lists, a single label (a user name, say) by the
 *   excluded ones only.
 * - **rfc822Name** constrains every rfc822Name in subjectAltName and every
 *   emailAddress attribute of the subject (RFC 5280 requires the attribute
 *   only when there is no subjectAltName; it is a name the certificate
 *   asserts either way). A base is a mailbox (that mailbox: local-part
 *   byte for byte once a quoted string is read as what it quotes, host in
 *   any case), a host (every mailbox at it, and only at it), or ".domain"
 *   (every mailbox at a host below it); a mailbox base at an address literal
 *   holds no name. A name that is not a mailbox is ::GCERT_ERR_CORRUPT; one
 *   at an address literal or a numeric host is ::GCERT_ERR_MISMATCH, as no
 *   domain subtree can hold it and no exclusion can name it; a non-ASCII
 *   emailAddress, or one that is not an IA5String or UTF8String, is
 *   ::GCERT_ERR_UNSUPPORTED.
 * - **SmtpUTF8Mailbox** otherNames are constrained by the rfc822Name
 *   subtrees: a host or domain base compares the mailbox's domain; a
 *   permitted mailbox base never holds one (its local-part is not ASCII),
 *   and an excluded mailbox base excludes its domain. An ASCII local-part or
 *   ill-formed UTF-8 is ::GCERT_ERR_CORRUPT; a domain that is not A-labels
 *   is ::GCERT_ERR_UNSUPPORTED (comparing it needs IDNA2008's conversion).
 * - **uniformResourceIdentifier** constrains every URI in subjectAltName by
 *   its host: a base is a host (that host only) or ".domain" (the hosts
 *   below it). A URI with no authority, or whose host is an IP literal, a
 *   numeric host or not a host name, is ::GCERT_ERR_MISMATCH, as section
 *   4.2.1.10 requires; so is one whose userinfo holds a character RFC 3986
 *   does not allow there, which another parser could read as ending it.
 * - **iPAddress** constrains every iPAddress in subjectAltName: a base is an
 *   address and a contiguous mask, 8 octets for IPv4 or 32 for IPv6, and
 *   holds the addresses that agree with it under the mask. IPv4 and IPv6
 *   never hold each other's addresses, except that to an exclusion an
 *   IPv4-mapped IPv6 address and the IPv4 address are the same address. An
 *   address of another length is ::GCERT_ERR_CORRUPT.
 * - **otherName, x400Address, ediPartyName and registeredID** are not
 *   compared. A base of one is checked for shape (otherName a type and a
 *   value, registeredID an OID, the other two DER values end to end), and
 *   the certificate is
 *   ::GCERT_ERR_UNSUPPORTED only when its subjectAltName carries a name of
 *   that form (an SmtpUTF8Mailbox under an otherName base included): section
 *   4.2.1.10 says to process such a constraint or reject that certificate.
 * - **A self-issued intermediate** (subject equals issuer) is exempt, and
 *   the leaf never is. Its own constraints still apply below it.
 * - A comparison that cannot be decided (a value the RFC 4518 preparation
 *   refuses, a malformed name, a bound exceeded) refuses the certificate
 *   with that result, never passes it. A minimum other than 0, or a maximum,
 *   in a subtree is ::GCERT_ERR_UNSUPPORTED. Of several undecided results
 *   the most serious is reported (corrupt, unsupported, then a limit), so
 *   the order of the subtrees does not change the answer.
 *
 * The TLS feature extension constrains the certificates a CA issues, as RFC
 * 7633 section 4.2.2 says: when the issuer of a certificate in the path (the
 * anchor included, as for name constraints) has the extension and it lists
 * at least one feature, the certificate must have the extension too, and
 * list every feature its issuer lists, or the path is ::GCERT_ERR_MISMATCH.
 * Order and duplicates do not matter, and features the issuer does not list
 * are allowed. An issuer whose extension lists nothing constrains nothing.
 * The check is linear in the two lists. Whether a feature the leaf lists is
 * honored (must-staple, `status_request`) is the TLS layer's to decide.
 *
 * Certificate policies are processed as ::gcert_x509_path_policy processes
 * them with the default inputs (any policy, nothing required or inhibited)
 * and the default ::GCERT_Limits::max_policy_nodes, and the set is not
 * returned. With those inputs a path is refused on policy grounds when one
 * of its own certificates requires an explicit policy (policyConstraints)
 * and the path is valid for none (::GCERT_ERR_MISMATCH), when its tree
 * passes the bound (::GCERT_ERR_LIMIT), and when a certificate names a
 * policy twice (::GCERT_ERR_CORRUPT).
 *
 * What it refuses that RFC 5280's algorithm does not require, each
 * because a caller of this function is making a trust decision and the
 * alternative is that it makes it wrongly:
 *
 * - **A link signed with MD5 or SHA-1** is ::GCERT_ERR_UNSUPPORTED, and so
 *   is an RSASSA-PSS link whose mask function is over SHA-1. Chosen-prefix collisions are practical for both. ::gcert_x509_signed_by
 *   still verifies them, which is how an old certificate is identified
 *   before being refused.
 * - **An RSA key below ::GCERT_X509_RSA_MIN_BITS** anywhere in the chain is
 *   ::GCERT_ERR_UNSUPPORTED. The three ML-DSA parameter sets are all
 *   accepted: the weakest, ML-DSA-44, is in FIPS 204's security category 2.
 *   All of SLH-DSA's are too, the 128-bit ones being category 1.
 * - **A P-256 CA key**, only when the caller asks:
 *   ::GCERT_PolicyInputs::refuse_p256_ca_keys, through
 *   ::gcert_x509_path_policy.
 * - **A keyUsage that RFC 9881 section 5 forbids for an ML-DSA key, or
 *   RFC 9909 section 6 for an SLH-DSA key**, on any certificate of the path,
 *   the anchor included, is ::GCERT_ERR_MISMATCH. The two rules are one:
 *   when the extension is present it must have at least one of
 *   digitalSignature, nonRepudiation, keyCertSign and cRLSign, and none of
 *   keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and
 *   decipherOnly. ::gcert_x509_parse reads such a certificate.
 * - **The anchor's own validity period** is checked, though RFC 5280 §6.1
 *   treats the anchor as trusted input whose dates are not examined. An
 *   expired root is a thing that happens, and accepting one silently is
 *   worse than the interoperability it buys.
 *
 * @param unix_time The instant to test, as seconds since 1970-01-01 UTC.
 * @param purpose 0, or one ::GCERT_X509_EKU_* bit that the leaf's
 *   extendedKeyUsage must permit. 0 does not check it, which is the right
 *   answer only when the caller checks it with ::gcert_x509_purpose
 *   instead: a certificate issued for e-mail is otherwise a valid TLS
 *   server certificate as far as this function is concerned.
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, ::GCERT_ERR_CORRUPT,
 *   ::GCERT_ERR_UNSUPPORTED, ::GCERT_ERR_LIMIT, ::GCERT_ERR_OOM,
 *   ::GCERT_ERR_INVALID, or ::GCERT_ERR_INTERNAL if an internal bound (of
 *   the policy tree, or of the path's own storage) is found broken (a
 *   defect, never an answer).
 */
GCERT_API GCERT_Result gcert_x509_path(const void * leaf, size_t leaf_len,
    const void * const * mids, const size_t * mid_lens, size_t mid_count,
    const void * anchor, size_t anchor_len, int64_t unix_time,
    unsigned purpose);

/**
 * Most policies ::GCERT_PolicySet holds. A path whose user-constrained policy
 * set has more distinct policies than this is ::GCERT_ERR_LIMIT when the
 * caller asks for the set.
 */
#define GCERT_X509_POLICY_SET_MAX 64u

/**
 * @brief RFC 5280 section 6.1.1's policy inputs to path validation, and the
 * caller's other constraints on a path.
 *
 * A NULL pointer to this structure, or one that is all zero, means the
 * defaults: the user-initial-policy-set is any-policy and nothing is
 * required or inhibited. Those are the inputs ::gcert_x509_path and
 * ::gcert_chain_build use. A certificate's own policyConstraints and
 * inhibitAnyPolicy apply whatever the inputs say.
 *
 * Each initial policy is an OID's content octets, without the tag and
 * length, as ::gcert_x509_eku_next reports them (NIST-test-policy-1,
 * 2.16.840.1.101.3.2.1.48.1, is `60 86 48 01 65 03 02 01 30 01`). A set
 * of no policies, or one that names anyPolicy (2.5.29.32.0, `55 1D 20
 * 00`), is any-policy. Duplicates are allowed.
 */
typedef struct GCERT_PolicyInputs {
  const unsigned char * const * initial_policies; ///< user-initial-policy-set: OID content octets; NULL only when @p initial_policy_count is 0.
  const size_t * initial_policy_lens; ///< Length of each; NULL only when @p initial_policy_count is 0.
  size_t initial_policy_count;    ///< How many; 0 means any-policy.
  int initial_explicit_policy;    ///< Nonzero: the path must be valid for at least one policy in the set.
  int initial_policy_mapping_inhibit; ///< Nonzero: policy mapping is not permitted anywhere in the path.
  int initial_any_policy_inhibit; ///< Nonzero: anyPolicy in a certificate is not taken as matching every policy.
  /**
   * Nonzero: **no CA key on the path may be an ECDSA P-256 (secp256r1) key**.
   * A CA key is the public key of every certificate that stands as an issuer:
   * the trust anchor and every intermediate, a self-issued or cross-certified
   * one among them. The leaf's own key is not one and is not asked about,
   * even when the leaf says it is a CA; neither is the curve or hash of any
   * signature, except as the key that made it is a CA key.
   *
   * ::gcert_x509_path_policy refuses a path with such a key with
   * ::GCERT_ERR_UNSUPPORTED, as it does one with an RSA key below
   * ::GCERT_X509_RSA_MIN_BITS.
   *
   * ::gcert_chain_build_policy searches as without this setting, and refuses
   * the path it found when that has such a key (::GCERT_ERR_MISMATCH,
   * ::GCERT_CHAIN_REJECTED). **It does not go on to another path**, so it
   * only ever turns an acceptance into a refusal. A caller that wants a
   * cross-certified CA found by its other path sets @p avoid_p256_ca_keys as
   * well.
   *
   * 0, the default: P-256 CA keys are accepted. Chrome has announced that
   * from 2027-03-15 it stops trusting P-256 CA keys in chains to the roots it
   * ships, and leaves private PKIs alone. This setting does not tell a public
   * anchor from a private one: an application that wants the two treated
   * apart validates against two trust stores with two inputs.
   *
   * It says nothing about revocation evidence; that is
   * ::GCERT_RevocationPolicy::refuse_p256_ca_keys, and a caller that sets one
   * sets both.
   */
  int refuse_p256_ca_keys;
  /**
   * Nonzero: **choose a path with no P-256 CA key when there is one**. It is
   * read by ::gcert_chain_build_policy alone, the one function here that
   * chooses among paths: ::gcert_x509_path_policy is handed its path and
   * ignores it. 0, the default: the first path found is the answer.
   *
   * The search is made as with 0. When it finds no path, that is the result.
   * When the path it finds has a P-256 CA key, a second search, with its own
   * ::GCERT_Limits::max_chain_attempts, looks for a path without one, and the
   * first path is the answer if it finds none. So this setting changes which
   * path is returned and never whether one is; the work may be twice as
   * much. Beside ::refuse_p256_ca_keys it is what decides whether a path
   * without such a key is found when the first one has it.
   *
   * The path returned is the one to check for revocation, and its certificates
   * are not the other path's. One of them may be revoked, or have no evidence
   * to be had, where the other path's would not; and a revocation of a
   * certificate that is only on the other path is not seen. A caller to whom
   * either matters builds with 0.
   */
  int avoid_p256_ca_keys;
} GCERT_PolicyInputs;

/**
 * @brief The policies a validated path is valid for.
 *
 * This is the user-constrained-policy-set: the policies the path is valid
 * for (the authorities-constrained set) that the caller's initial set
 * also names, worked out from RFC 5280's valid_policy_tree after section
 * 6.1.5 (g) the way NIST PKITS section 4.8 describes. When @p any_policy is
 * 1 the set is any-policy, which happens only when the initial set was
 * any-policy and every certificate asserted anyPolicy (or inherited it);
 * @p count is then 0. Otherwise @p count policies follow, each named once,
 * in no particular order; @p count may be 0, which is a path valid for no
 * policy (accepted only when nothing required an explicit policy).
 *
 * @p explicit_policy is the explicit-policy-indicator: 1 when the inputs or
 * a certificate's requireExplicitPolicy made a non-empty set a condition
 * of the path. A path that was accepted with it set has @p any_policy 1
 * or @p count above 0.
 *
 * Each OID is its content octets, pointing into the certificates the
 * caller passed in or into the caller's initial policies, so the set is
 * valid as long as those are. Read it with ::gcert_policy_set_next.
 */
typedef struct GCERT_PolicySet {
  int any_policy;                 ///< 1 when the set is any-policy.
  int explicit_policy;            ///< 1 when the explicit-policy-indicator was set.
  size_t count;                   ///< Policies in @p oid; 0 when @p any_policy is 1.
  const unsigned char * oid[GCERT_X509_POLICY_SET_MAX]; ///< Each policy's OID content octets.
  size_t oid_len[GCERT_X509_POLICY_SET_MAX];            ///< Length of each.
} GCERT_PolicySet;

/**
 * @brief ::gcert_x509_path, with RFC 5280 section 6.1's policy inputs and
 * the policies the path is valid for.
 *
 * Everything ::gcert_x509_path checks is checked the same way and first;
 * then the certificate policies are processed as section 6.1.2 to 6.1.5
 * say, over the intermediates and the leaf (the anchor is not part of the
 * path for this, as section 6.1 has it, and its own policy extensions are
 * not used); then @p purpose. In outline:
 *
 * - **The valid_policy_tree** grows a level per certificate from that
 *   certificate's certificatePolicies, and a certificate without the
 *   extension ends it. anyPolicy in a certificate matches every expected
 *   policy while inhibit_anyPolicy has not run out, or, in an intermediate
 *   that is self-issued, regardless.
 * - **policyMappings** in an intermediate rewrites what the next
 *   certificate is expected to assert, unless mapping has been inhibited,
 *   in which case the mapped policies are deleted from the tree.
 * - **The counters** explicit_policy, policy_mapping and inhibit_anyPolicy
 *   start from the inputs, count down at every intermediate that is not
 *   self-issued, and are lowered by policyConstraints and inhibitAnyPolicy.
 *   A leaf whose requireExplicitPolicy is 0 sets the indicator.
 * - **The verdict:** the path is refused, ::GCERT_ERR_MISMATCH, when an
 *   explicit policy is required and the tree, intersected with the
 *   caller's initial set, is empty.
 *
 * The tree can grow exponentially with the path's length (each mapping can
 * double it), so every node created is counted against
 * ::GCERT_Limits::max_policy_nodes and passing it is ::GCERT_ERR_LIMIT: the
 * tree is never cut short and answered from. Apart from the nodes the work
 * is a sort of the policy OIDs the path's certificates name, so it is
 * linear in their size up to a logarithm. A policy OID named twice in one
 * certificate's certificatePolicies is ::GCERT_ERR_CORRUPT here.
 *
 * Memory for the tree comes from @p alloc, and none is kept.
 *
 * @param policy The inputs, or NULL for the defaults.
 * @param limits NULL for the defaults; only ::GCERT_Limits::max_policy_nodes
 *   is read.
 * @param alloc NULL for ::gcert_allocator_default.
 * @param out NULL, or receives the policies the path is valid for. Written
 *   only on ::GCERT_OK; zeroed on any other result. A set of more than
 *   ::GCERT_X509_POLICY_SET_MAX policies is ::GCERT_ERR_LIMIT, and only when
 *   @p out is not NULL.
 * @return What ::gcert_x509_path returns, and ::GCERT_ERR_OOM; an initial
 *   policy that is not a well-formed OID is ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_path_policy(const void * leaf, size_t leaf_len,
    const void * const * mids, const size_t * mid_lens, size_t mid_count,
    const void * anchor, size_t anchor_len, int64_t unix_time,
    unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, const GCERT_Allocator * alloc,
    GCERT_PolicySet * out);

/**
 * @brief Step through the policies in a ::GCERT_PolicySet.
 *
 * Start with @p *cursor of 0 and call again with the same variable until
 * the result is ::GCERT_ERR_FORMAT, which means there are no more. A set
 * that is any-policy has no entries: tell it apart with
 * GCERT_PolicySet::any_policy. On any result but ::GCERT_OK, @p *cursor,
 * @p *oid and @p *len are left as they were.
 *
 * @param oid Receives the OID's content octets.
 * @param len Receives its length, at least 1.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end; ::GCERT_ERR_CORRUPT
 *   when @p set->count is above ::GCERT_X509_POLICY_SET_MAX, names an
 *   entry with no OID, or is not 0 in a set that is any-policy; or
 *   ::GCERT_ERR_INVALID for a null pointer.
 */
GCERT_API GCERT_Result gcert_policy_set_next(const GCERT_PolicySet * set,
    size_t * cursor, const unsigned char ** oid, size_t * len);

/**
 * @brief Report whether two distinguished names are the same name, as RFC
 * 5280 section 7.1 compares them.
 *
 * Each argument is a Name, the whole SEQUENCE (GCERT_X509::subject or
 * ::issuer, or a directoryName's value). Two names are the same when they
 * have as many RDNs and the RDNs match in order; two RDNs match when they
 * have as many attributes and each attribute of one matches a different
 * attribute of the other; two attributes match when their types are the
 * same OID and their values are equal.
 *
 * Values are equal when their encodings are identical, or when both are
 * UTF8String, PrintableString, IA5String, TeletexString, BMPString or
 * UniversalString and their RFC 4518 preparations are identical. That
 * preparation, with RFC 5280 7.1's clarifications, is: transcode to
 * Unicode; map RFC 4518 2.2's listed code points to nothing or to SPACE;
 * normalize to NFKC, case fold (full, not Turkic) and normalize to NFKC
 * again; refuse unassigned code points (under the Unicode version the
 * unicode library implements), private use, noncharacters, U+FFFD and RFC
 * 3454's tables C.8 and C.9; and drop leading and trailing spaces and
 * collapse inner runs, so that `Foo  Bar`, ` foo bar` and `FOO BAR` are
 * one value and an all-space value equals an empty one. The preparation
 * applies by the value's string type, whatever the attribute: RFC 5280
 * requires caseIgnoreMatch and makes other matching rules optional. Any
 * other value type is equal only to an identical encoding.
 *
 * Refused as encodings rather than guessed at: a PrintableString byte
 * outside X.680's repertoire, an IA5String or TeletexString byte above
 * 0x7F (T.61 is not Latin-1), ill-formed UTF-8, a surrogate in a
 * BMPString or UniversalString, and a UniversalString value above U+10FFFF.
 *
 * Byte-identical names are settled by a check of their shape alone, and
 * values that are ASCII on both sides are compared as they are read. The
 * rest go through the unicode library in fixed buffers of
 * ::GCERT_X509_NAME_VALUE_MAX code points; nothing allocates. Every pair of
 * attributes in two RDNs is compared once, so the work is linear in the
 * names' lengths plus at most ::GCERT_X509_NAME_RDN_ATTRS_MAX squared
 * attribute comparisons per RDN.
 *
 * Path validation, ::gcert_chain_build, the trust store's issuer search and
 * the revocation checks all compare names with this.
 *
 * @return ::GCERT_OK when they are the same name; ::GCERT_ERR_MISMATCH when
 *   they are certainly not; ::GCERT_ERR_CORRUPT when either is not a
 *   well-formed Name (a SEQUENCE of non-empty SETs of SEQUENCE { OID, value }
 *   with nothing after it); ::GCERT_ERR_UNSUPPORTED when a value that would
 *   decide it is refused by the preparation; ::GCERT_ERR_LIMIT when a bound
 *   above was passed; ::GCERT_ERR_INVALID for a null pointer. Only
 *   ::GCERT_OK means equal. A definite difference anywhere is
 *   ::GCERT_ERR_MISMATCH even when something else could not be decided
 *   (in an RDN, an attribute that can pair with nothing on the other side,
 *   even counting the pairs that could not be decided). When several
 *   undecided results meet, the most serious is reported: CORRUPT, then
 *   UNSUPPORTED, then LIMIT. The answer is the same with the arguments
 *   swapped.
 */
GCERT_API GCERT_Result gcert_x509_name_equal(const void * a, size_t a_len,
    const void * b, size_t b_len);

/**
 * @brief Report whether @p cert's extendedKeyUsage permits @p purpose.
 *
 * A certificate with no extendedKeyUsage permits every purpose, which is
 * what RFC 5280 says. So does one that names anyExtendedKeyUsage. A
 * certificate that names purposes none of which is @p purpose is
 * ::GCERT_ERR_MISMATCH, and that includes the case where the only purposes
 * it names are ones this parser has no bit for.
 *
 * @param purpose One ::GCERT_X509_EKU_* bit.
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_purpose(const GCERT_X509 * cert,
    unsigned purpose);

/**
 * @brief Step through the purposes extendedKeyUsage names, as OIDs.
 *
 * Start with @p *cursor of 0 and call again with the same variable until the
 * result is ::GCERT_ERR_FORMAT, which here means there are no more. The
 * cursor is the walk's position in the extension, not a count of purposes:
 * pass back what the last call left there, and do not make one up. Every
 * purpose is reported as it is encoded: in order, duplicates included, and
 * the ones that have a `GCERT_X509_EKU_*` bit (anyExtendedKeyUsage among
 * them) as well as the ones that do not. Nothing is expanded:
 * anyExtendedKeyUsage is reported as itself, not as every purpose.
 *
 * This reports and does not decide. A certificate with no extendedKeyUsage
 * has no entries here and permits every purpose (RFC 5280 4.2.1.12), so an
 * empty walk is not "permits nothing": tell the two apart with
 * GCERT_X509::eku_set. ::gcert_x509_purpose is the verdict for the purposes
 * that have a bit. Whether a certificate matches a TLS 1.3 `oid_filters`
 * entry (RFC 8446 4.2.5), which this exists for, is the caller's policy.
 *
 * The call that starts a walk checks the extension whole. A malformed one
 * is ::GCERT_ERR_CORRUPT there and yields no purposes, never the ones before
 * the defect; later calls read one purpose each, so a whole walk is linear
 * in the extension's size. ::gcert_x509_parse already refuses a malformed
 * extension; the check matters for a view the caller filled in itself, which
 * must not change during a walk. A view whose @p eku_set and @p eku_value
 * disagree (one says there is an extension and the other does not) is
 * ::GCERT_ERR_CORRUPT, and so is a cursor past the end of the extension. A
 * cursor inside it that no call left there is not detected: it is read as if
 * a purpose started there, which can report one that is not in the
 * extension.
 *
 * On any result but ::GCERT_OK, @p *cursor, @p *oid and @p *len are left as
 * they were.
 *
 * @param oid Receives the OID's content octets, without the tag and length,
 *   as ::GCERT_SAN_REGISTERED_ID gives them (id-kp-clientAuth is
 *   `2B 06 01 05 05 07 03 02`). It points into the certificate's DER.
 * @param len Receives its length, at least 1.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end, and at once when there
 *   is no extendedKeyUsage; ::GCERT_ERR_CORRUPT when the extension is
 *   malformed or the cursor is past its end; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_eku_next(const GCERT_X509 * cert,
    size_t * cursor, const unsigned char ** oid, size_t * len);

/*
 * The iterators below read the extensions revocation needs. Each one walks
 * as ::gcert_x509_eku_next does, and says so rather than repeating it:
 *
 * - Start with @p *cursor of 0 and call again with the same variable until the
 *   result is ::GCERT_ERR_FORMAT, which means there are no more entries, and
 *   is also the answer at once when the certificate has no such extension.
 *   The cursor is a position in the extension, not a count: pass back what
 *   the last call left there.
 * - The call that starts a walk checks the extension whole, with the same
 *   check ::gcert_x509_parse applies. A malformed extension is
 *   ::GCERT_ERR_CORRUPT there and yields no entries, never the ones before the
 *   defect. Later calls read one entry each, so a whole walk is linear in the
 *   extension's size. The check matters only for a view the caller filled in
 *   itself, which must not change during a walk.
 * - A cursor past the end of the extension is ::GCERT_ERR_CORRUPT, and so is
 *   a view that disagrees with itself (a NULL value with a nonzero length,
 *   or, for the TLS feature extension, GCERT_X509::tls_feature_set and
 *   GCERT_X509::tls_feature disagreeing). A cursor inside the extension that
 *   no call left there is not detected unless what is read there is not an
 *   entry.
 * - A null pointer argument is ::GCERT_ERR_INVALID. On any result but
 *   ::GCERT_OK, the cursor and the outputs are left as they were.
 *
 * Every entry is reported as it is encoded, in order, duplicates included.
 * Nothing is interpreted: a URL is reported as its bytes, whatever its
 * scheme, and is not checked beyond being ASCII.
 *
 * GeneralName rules, the same everywhere in these extensions (and stricter
 * than ::gcert_x509_san_next, which is not changed): a context-specific tag
 * 0 to 8, the `GCERT_SAN_*` choices in identity.h; otherName, x400Address,
 * directoryName and ediPartyName constructed and the rest primitive;
 * directoryName's content exactly one SEQUENCE (a Name, which is not
 * otherwise decoded), whole, with nothing after it; rfc822Name, dNSName and
 * uniformResourceIdentifier not empty and ASCII (every byte below 0x80); an
 * iPAddress 4 or 16 octets; a registeredID a well-formed OID. otherName,
 * x400Address and ediPartyName are not checked beyond their tag. A
 * GeneralNames holds at least one. Walk one with
 * ::gcert_general_names_next.
 */

/** authorityInfoAccess accessMethod: id-ad-ocsp, 1.3.6.1.5.5.7.48.1. */
#define GCERT_AIA_OCSP 1u
/** authorityInfoAccess accessMethod: id-ad-caIssuers, 1.3.6.1.5.5.7.48.2. */
#define GCERT_AIA_CA_ISSUERS 2u
/** authorityInfoAccess accessMethod: any other; see GCERT_AccessDescription::method_oid. */
#define GCERT_AIA_OTHER 3u

/**
 * @brief One AccessDescription of authorityInfoAccess (RFC 5280 4.2.2.1).
 *
 * The pointers address the certificate's DER.
 */
typedef struct GCERT_AccessDescription {
  unsigned method;                ///< ::GCERT_AIA_OCSP, ::GCERT_AIA_CA_ISSUERS or ::GCERT_AIA_OTHER.
  const unsigned char * method_oid; ///< accessMethod's OID content octets, without the tag and length, whatever @p method is.
  size_t method_oid_len;          ///< Length of @p method_oid, at least 1.
  unsigned location_choice;       ///< accessLocation's GeneralName choice, a `GCERT_SAN_*` number (identity.h); a URL is ::GCERT_SAN_URI (6).
  const unsigned char * location; ///< accessLocation's content octets, as ::gcert_general_names_next reports a value.
  size_t location_len;            ///< Length of @p location; 0 only for an otherName, x400Address or ediPartyName.
} GCERT_AccessDescription;

/**
 * @brief Step through authorityInfoAccess, one AccessDescription at a time.
 *
 * The extension is `SEQUENCE SIZE (1..MAX) OF AccessDescription`, each
 * `SEQUENCE { accessMethod OBJECT IDENTIFIER, accessLocation GeneralName }`
 * with nothing after; anything else is malformed. The walk follows the
 * rules above this function. An accessMethod this library has no constant
 * for is reported as ::GCERT_AIA_OTHER with its OID, not skipped.
 *
 * @param out Receives the entry; left as it was on any other result.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end, and at once when there
 *   is no authorityInfoAccess; ::GCERT_ERR_CORRUPT for a malformed
 *   extension, a cursor past its end or a view that disagrees with itself;
 *   or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_aia_next(const GCERT_X509 * cert,
    size_t * cursor, GCERT_AccessDescription * out);

/** ::gcert_x509_crl_dp_next: walk cRLDistributionPoints (GCERT_X509::crl_dp). */
#define GCERT_X509_CDP 1u
/** ::gcert_x509_crl_dp_next: walk freshestCRL (GCERT_X509::freshest_crl). */
#define GCERT_X509_FRESHEST_CRL 2u

/** GCERT_DistPoint::name_kind: the DistributionPoint has no distributionPoint name. */
#define GCERT_DP_NAME_NONE 0u
/** GCERT_DistPoint::name_kind: fullName, a GeneralNames. */
#define GCERT_DP_NAME_FULL 1u
/** GCERT_DistPoint::name_kind: nameRelativeToCRLIssuer, one RDN. */
#define GCERT_DP_NAME_RELATIVE 2u

/*
 * ReasonFlags bits as GCERT_DistPoint::reasons holds them: bit n of the
 * field is ReasonFlags bit n (RFC 5280 4.2.1.13), so `unused` is 1 << 0 and
 * aACompromise 1 << 8. This is not the layout of GCERT_X509::key_usage,
 * which keeps the encoded bytes.
 */

/** ReasonFlags: unused (bit 0). */
#define GCERT_DP_REASON_UNUSED 0x001u
/** ReasonFlags: keyCompromise (bit 1). */
#define GCERT_DP_REASON_KEY_COMPROMISE 0x002u
/** ReasonFlags: cACompromise (bit 2). */
#define GCERT_DP_REASON_CA_COMPROMISE 0x004u
/** ReasonFlags: affiliationChanged (bit 3). */
#define GCERT_DP_REASON_AFFILIATION_CHANGED 0x008u
/** ReasonFlags: superseded (bit 4). */
#define GCERT_DP_REASON_SUPERSEDED 0x010u
/** ReasonFlags: cessationOfOperation (bit 5). */
#define GCERT_DP_REASON_CESSATION_OF_OPERATION 0x020u
/** ReasonFlags: certificateHold (bit 6). */
#define GCERT_DP_REASON_CERTIFICATE_HOLD 0x040u
/** ReasonFlags: privilegeWithdrawn (bit 7). */
#define GCERT_DP_REASON_PRIVILEGE_WITHDRAWN 0x080u
/** ReasonFlags: aACompromise (bit 8). */
#define GCERT_DP_REASON_AA_COMPROMISE 0x100u

/**
 * @brief One DistributionPoint of cRLDistributionPoints or freshestCRL (RFC
 * 5280 4.2.1.13 and 4.2.1.15, which share the syntax).
 *
 * The pointers address the certificate's DER.
 */
typedef struct GCERT_DistPoint {
  unsigned name_kind;             ///< ::GCERT_DP_NAME_NONE, ::GCERT_DP_NAME_FULL or ::GCERT_DP_NAME_RELATIVE.
  const unsigned char * name;     ///< FULL: the GeneralNames' contents, for ::gcert_general_names_next. RELATIVE: the RDN's whole TLV, whose tag is the implicit [1] (`A1`) standing where the SET's (`31`) would be. NONE: NULL.
  size_t name_len;                ///< Length of @p name.
  int reasons_set;                ///< 1 when the DistributionPoint carries reasons.
  unsigned reasons;               ///< The `GCERT_DP_REASON_*` bits; 0 when @p reasons_set is 0.
  const unsigned char * crl_issuer; ///< cRLIssuer's GeneralNames contents, for ::gcert_general_names_next, or NULL.
  size_t crl_issuer_len;          ///< Length of @p crl_issuer.
} GCERT_DistPoint;

/**
 * @brief Step through cRLDistributionPoints or freshestCRL, one
 * DistributionPoint at a time.
 *
 * The extension is `SEQUENCE SIZE (1..MAX) OF DistributionPoint`, each
 * `SEQUENCE { distributionPoint [0] OPTIONAL, reasons [1] OPTIONAL,
 * cRLIssuer [2] OPTIONAL }`, the fields in that order and each at most once.
 * distributionPoint is a CHOICE of fullName [0] (a GeneralNames) and
 * nameRelativeToCRLIssuer [1] (an RDN: at least one AttributeTypeAndValue,
 * in DER's SET OF order), exactly one, with nothing after. reasons is a
 * BIT STRING, a named bit list in DER: no more than two octets, the
 * unused bits zero, and the last octet's lowest used bit set (X.690 11.2.2),
 * except for the empty list, the single octet 00. A bit above 8 set is
 * malformed. GCERT_DistPoint::reasons of 0 with GCERT_DistPoint::reasons_set
 * of 1 is that empty list: a point that names no reasons. A DistributionPoint with
 * neither a distributionPoint nor a cRLIssuer is malformed: section
 * 4.2.1.13 says it MUST hold one of them. The walk follows the rules above
 * ::gcert_x509_aia_next.
 *
 * @param which ::GCERT_X509_CDP or ::GCERT_X509_FRESHEST_CRL; anything else
 *   is ::GCERT_ERR_INVALID.
 * @param out Receives the entry; left as it was on any other result.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end, and at once when there
 *   is no such extension; ::GCERT_ERR_CORRUPT for a malformed extension, a
 *   cursor past its end or a view that disagrees with itself; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_crl_dp_next(const GCERT_X509 * cert,
    unsigned which, size_t * cursor, GCERT_DistPoint * out);

/**
 * @brief Step through the features the TLS feature extension lists (RFC
 * 7633).
 *
 * The extension is `SEQUENCE OF INTEGER`, each a TLS extension number: a
 * minimally encoded, non-negative INTEGER no larger than 65535; anything
 * else is malformed. An empty SEQUENCE is well formed and lists nothing, so
 * its walk ends at once; GCERT_X509::tls_feature_set tells it apart from no
 * extension. `status_request` (5) is must-staple. The walk follows the
 * rules above ::gcert_x509_aia_next. ::gcert_x509_path applies RFC 7633
 * 4.2.2's constraint between a certificate and its issuer.
 *
 * @param feature Receives the feature; left as it was on any other result.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT at the end, and at once when there
 *   is no extension or it lists nothing; ::GCERT_ERR_CORRUPT for a malformed
 *   extension, a cursor past its end or a view that disagrees with itself;
 *   or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_tls_feature_next(const GCERT_X509 * cert,
    size_t * cursor, uint16_t * feature);

/**
 * @brief Match a DNS name against the certificate, with the common-name fallback.
 *
 * This is ::gcert_x509_verify_dns with the defaults and
 * ::GCERT_NameOptions::common_name_fallback set, kept for callers that
 * predate names.h: subjectAltName dNSName entries are tried when any are
 * present, and otherwise the common name. A wildcard is only the entire
 * leftmost label and needs at least ::GCERT_NAME_WILDCARD_MIN_LABELS labels
 * after it. New code calls ::gcert_x509_verify_host.
 *
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_hostname(const GCERT_X509 * cert,
    const char * name, size_t name_len);

/**
 * @brief What to put in a certificate, apart from the issuer's key.
 *
 * @p issuer and @p subject are Name values, the whole SEQUENCE. @p serial
 * is the unsigned magnitude, 1 to 20 bytes. @p point is x then y for a
 * curve, the 32-byte Ed25519 public key, or the 57-byte Ed448 one. An RSA key is certified under
 * rsaEncryption (::GCERT_X509_RSA), which limits it to nothing, or under
 * id-RSASSA-PSS (::GCERT_X509_RSA_PSS), which limits it to RSASSA-PSS and,
 * when @p subject_pss names a digest, to that digest, that MGF1 digest and a
 * salt at least that long (RFC 4055 1.2 and 3.3). @p dns, when @p dns_len is
 * not 0, is one dNSName. @p ca emits a critical basicConstraints.
 */
typedef struct GCERT_X509_Tbs {
  const void * issuer;     ///< The issuer Name, whole SEQUENCE.
  size_t issuer_len;       ///< Length of @p issuer.
  const void * subject;    ///< The subject Name, whole SEQUENCE.
  size_t subject_len;      ///< Length of @p subject.
  int64_t not_before;      ///< notBefore, as seconds since 1970-01-01 UTC.
  int64_t not_after;       ///< notAfter, in the same units.
  const void * serial;     ///< The serial number, unsigned magnitude.
  size_t serial_len;       ///< Length of @p serial, 1 to 20 bytes.
  uint32_t subject_key;    ///< Subject key kind, a ::GCERT_X509_RSA or other key constant.
  const void * n;          ///< RSA modulus, when the subject key is RSA.
  size_t n_len;            ///< Length of @p n.
  const void * e;          ///< RSA public exponent, when the subject key is RSA.
  size_t e_len;            ///< Length of @p e.
  const void * point;      ///< x then y for a curve key, or the 32-byte Ed25519 public key.
  size_t point_len;        ///< Length of @p point.
  int ca;                  ///< Nonzero to emit a critical basicConstraints with cA set.
  int path_len_set;        ///< Nonzero to include @p path_len in it.
  uint32_t path_len;       ///< pathLenConstraint.
  const void * dns;        ///< One dNSName, when @p dns_len is not 0.
  size_t dns_len;          ///< Length of @p dns.
  const void * ip;         ///< One iPAddress, 4 or 16 bytes, when @p ip_len is not 0.
  size_t ip_len;           ///< Length of @p ip.
  const void * uri;        ///< One uniformResourceIdentifier (ASCII), when @p uri_len is not 0.
  size_t uri_len;          ///< Length of @p uri.
  const void * email;      ///< One rfc822Name (ASCII), when @p email_len is not 0.
  size_t email_len;        ///< Length of @p email.
  const void * ski;        ///< subjectKeyIdentifier's key identifier, when @p ski_len is not 0.
  size_t ski_len;          ///< Length of @p ski.
  const void * aki;        ///< authorityKeyIdentifier's keyIdentifier, when @p aki_len is not 0.
  size_t aki_len;          ///< Length of @p aki.
  const void * extensions; ///< Zero or more whole Extension TLVs, appended verbatim after the extensions written from the fields above; NULL only when @p extensions_len is 0.
  size_t extensions_len;   ///< Length of @p extensions.
  GCERT_PssParams subject_pss; ///< What a ::GCERT_X509_RSA_PSS subject key is limited to; @c hash 0, with the rest 0, writes no parameters. All zeros for every other kind.
} GCERT_X509_Tbs;

/**
 * @brief The issuer's private key.
 *
 * @p hash selects the RSA digest. An ::GCERT_X509_RSA key signs with
 * RSASSA-PKCS1-v1_5, or, when @p sig_pss names a digest, with RSASSA-PSS under
 * those parameters. An ::GCERT_X509_RSA_PSS key signs only with RSASSA-PSS.
 * Give @p key_pss what the key is limited to (::GCERT_Pkcs8 and
 * ::GCERT_KeyPublic have it, and so does the issuer's certificate): a
 * signature outside it does not verify against that certificate, and this
 * library cannot learn the limit any other way. With @p sig_pss zero the
 * parameters are chosen within the limit: the digest @p hash, or the limit's
 * when @p hash is 0; MGF1 over the same digest, or the limit's mask digest;
 * and a salt of the digest's length, or the limit's when that is longer.
 *
 * The digests signed with are SHA-224 to SHA-512 and SHA-3, for MGF1 too:
 * MD5 and SHA-1 are refused. A salt must fit the modulus: with @c hLen the
 * digest's length and @c emLen the modulus's bits less one, in bytes,
 * rounded up, it is at most @c emLen - @c hLen - 2 (RFC 8017 9.1.1). When both
 * @p hash and @p sig_pss name a digest, they must name the same one.
 *
 * P-256 signs with SHA-256, P-384 with
 * SHA-384 and P-521 with SHA-512. Ed25519, ML-DSA and SLH-DSA ignore @p hash: each SLH-DSA kind
 * fixes its own. @p d is the private exponent, the scalar, the Ed25519 seed,
 * for ML-DSA either the 32-byte seed or the expanded private key of FIPS 204
 * (2560, 4032 or 4896 bytes), or for SLH-DSA the 4n-byte private key of
 * FIPS 205 (64, 96 or 128 bytes), which is what ::gcert_pkcs8_parse gives in
 * @c scalar. An ML-DSA or SLH-DSA signature is made with the empty context and
 * with fresh randomness.
 */
typedef struct GCERT_X509_Signer {
  uint32_t key;        ///< Issuer key kind, a ::GCERT_X509_RSA or other key constant.
  uint32_t hash;       ///< RSA digest id; ignored for every other kind of key.
  const void * n;      ///< RSA modulus, when @p key is RSA.
  size_t n_len;        ///< Length of @p n.
  const void * e;      ///< RSA public exponent, when @p key is RSA.
  size_t e_len;        ///< Length of @p e.
  const void * d;      ///< The private exponent, scalar, Ed25519 or Ed448 seed, ML-DSA seed or expanded key, or SLH-DSA private key.
  size_t d_len;        ///< Length of @p d.
  GCERT_PssParams key_pss; ///< What an ::GCERT_X509_RSA_PSS signing key is limited to; @c hash 0 for no limit. All zeros for every other kind.
  GCERT_PssParams sig_pss; ///< The RSASSA-PSS parameters to sign with; @c hash 0, with the rest 0, for the choice above. All zeros for a key that is not RSA.
} GCERT_X509_Signer;

/**
 * @brief Build a certificate and sign it.
 *
 * Extensions are a critical basicConstraints when @p tbs->ca is set; a
 * subjectAltName holding one entry of each of dNSName, iPAddress,
 * uniformResourceIdentifier and rfc822Name whose length is not 0; the
 * subject and authority key identifiers when theirs are; and then
 * @p tbs->extensions, as given. Nothing else is written.
 *
 * A certificate with an id-RSASSA-PSS, ML-DSA or SLH-DSA subject key whose
 * keyUsage its RFC forbids (see ::gcert_x509_path) is ::GCERT_ERR_INVALID.
 *
 * An RSASSA-PSS signature is identified by id-RSASSA-PSS with its parameters
 * written out, in DER, a value that is the default being left out (RFC 4055
 * 3.1; RFC 5756 requires the parameters in every signature identifier). Also
 * ::GCERT_ERR_INVALID are: parameters the signing key's limit does not allow;
 * a digest or salt ::GCERT_X509_Signer does not allow; a subject key limited
 * to a salt its modulus cannot hold; @p subject_pss or the signer's two on a
 * kind of key that takes none; and a certificate whose subject key is the
 * signing key, certified under id-RSASSA-PSS, signed in a way that very limit
 * forbids.
 *
 * The certificate is parsed with ::gcert_x509_parse before it is returned,
 * and a certificate that parse refuses is ::GCERT_ERR_INVALID with the
 * output wiped, whatever parse returned: a malformed extension, any
 * extension present twice (known or not, critical or not), a critical
 * extension parse does not recognize, and anything parse reports as
 * ::GCERT_ERR_LIMIT or ::GCERT_ERR_UNSUPPORTED. So a result of ::GCERT_OK
 * always parses.
 *
 * @param out The certificate. Wiped on failure. ::GCERT_X509_DER_MAX bytes
 *   holds any; one signed by ML-DSA-87 with an ML-DSA-87 key is about 7.5 KiB,
 *   and one signed with SLH-DSA-SHA2-256f about 50 KiB. Signing with a small
 *   SLH-DSA set ("s") takes up to seconds.
 * @param out_len Receives the certificate length.
 * @return ::GCERT_OK, ::GCERT_ERR_INVALID, ::GCERT_ERR_LIMIT, ::GCERT_ERR_OOM,
 *   ::GCERT_ERR_IO, or ::GCERT_ERR_INTERNAL.
 */
GCERT_API GCERT_Result gcert_x509_issue(const GCERT_X509_Tbs * tbs,
    const GCERT_X509_Signer * signer, void * out, size_t out_cap,
    size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_X509_H */
