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
 * @file key.h
 *
 * A private key you can sign with, and the matching check on a certificate.
 *
 * The one place the handshake and this library share a type. A caller loads
 * a key from a file once; the handshake asks it to sign a transcript with a
 * named scheme and never learns whether the key is RSA, ECDSA, Ed25519,
 * ML-DSA or SLH-DSA.
 * The other direction is ::gcert_x509_verify_signature: a peer's
 * CertificateVerify is checked against the certificate's key by scheme, with
 * the key kind dispatched here.
 *
 * Schemes are named by the SignatureScheme code points TLS 1.3 gives them
 * (RFC 8446 section 4.2.3) because those are the names everything else
 * already uses; the numbers mean nothing to this library beyond being
 * distinct. RSA-PSS comes twice, as TLS 1.3 has it: the rsae schemes are for a
 * key under the rsaEncryption identifier (::GCERT_X509_RSA), which is what
 * certificates usually carry, and the pss schemes for a key under
 * id-RSASSA-PSS (::GCERT_X509_RSA_PSS). Neither takes the other's schemes,
 * and an id-RSASSA-PSS key never signs or verifies PKCS#1 v1.5. Both use a
 * salt of the digest's length and MGF1 over the digest.
 *
 * TLS 1.2 reads the same code points differently for ECDSA, so it has its
 * own three functions (::gcert_key_scheme_fits_tls12, ::gcert_key_sign_tls12,
 * ::gcert_x509_verify_signature_tls12) over the same table. Under TLS 1.3 an
 * ECDSA code point names a curve and a hash: 0x0403 is P-256 with SHA-256,
 * 0x0503 is P-384 with SHA-384 and 0x0603 is P-521 with SHA-512.
 * Under TLS 1.2 (RFC 5246 section 7.4.1.4.1, as updated by RFC 8446 section
 * 4.2.3 and RFC 8422 section 5.1.3) it names the hash only, and the key may be
 * on any of the three curves: 0x0403 is SHA-256 with a P-256, P-384 or P-521
 * key. The other
 * schemes mean the same thing in both versions.
 *
 * An RSA key that carries its CRT values (prime1 to coefficient, RFC 8017
 * appendix A.1.2), as the files of OpenSSL and every common tool do, signs
 * with them, which is several times faster than with the private exponent
 * alone. Loading it checks that they are one key with the modulus and public
 * exponent, and refuses it (::GCERT_ERR_MISMATCH) when they are not. A key
 * that lacks them, or gives one as zero, signs with the private exponent. The
 * private exponent is checked at load in either case.
 *
 * A key also signs a digest the caller made (::gcert_key_sign_digest), for an
 * RSA or elliptic-curve key, and can be written back as PKCS#8
 * (::gcert_key_to_pkcs8, then ::gcert_pkcs8_encrypt to put it under a
 * password).
 *
 * A loaded key holds secret bytes. ::gcert_key_free wipes them. The key
 * object is not thread-safe to free while another thread signs; signing
 * with one key from several threads is.
 */

#ifndef GHOTI_IO_GCERT_KEY_H
#define GHOTI_IO_GCERT_KEY_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief A signature algorithm, by its TLS SignatureScheme code point.
 *
 * The key each one names is the TLS 1.3 reading. Under TLS 1.2 an ECDSA code
 * point names only its hash, and the key is P-256, P-384 or P-521 (see the
 * file comment).
 */
typedef enum GCERT_SigScheme {
  GCERT_SIG_RSA_PKCS1_SHA256 = 0x0401,   ///< RSASSA-PKCS1-v1_5 with SHA-256; an RSA key.
  GCERT_SIG_ECDSA_P256_SHA256 = 0x0403,  ///< ECDSA with SHA-256; a P-256 key (TLS 1.2: either curve).
  GCERT_SIG_RSA_PKCS1_SHA384 = 0x0501,   ///< RSASSA-PKCS1-v1_5 with SHA-384; an RSA key.
  GCERT_SIG_ECDSA_P384_SHA384 = 0x0503,  ///< ECDSA with SHA-384; a P-384 key (TLS 1.2: either curve).
  GCERT_SIG_RSA_PKCS1_SHA512 = 0x0601,   ///< RSASSA-PKCS1-v1_5 with SHA-512; an RSA key.
  GCERT_SIG_ECDSA_P521_SHA512 = 0x0603,  ///< ECDSA with SHA-512; a P-521 key (TLS 1.2: any curve here).
  GCERT_SIG_RSA_PSS_SHA256 = 0x0804,     ///< RSASSA-PSS (salt = digest length) with SHA-256; an RSA key.
  GCERT_SIG_RSA_PSS_SHA384 = 0x0805,     ///< RSASSA-PSS with SHA-384; an RSA key.
  GCERT_SIG_RSA_PSS_SHA512 = 0x0806,     ///< RSASSA-PSS with SHA-512; an RSA key.
  GCERT_SIG_ED25519 = 0x0807,            ///< Ed25519; an Ed25519 key.
  GCERT_SIG_RSA_PSS_PSS_SHA256 = 0x0809, ///< ::GCERT_SIG_RSA_PSS_SHA256 by a ::GCERT_X509_RSA_PSS key.
  GCERT_SIG_RSA_PSS_PSS_SHA384 = 0x080a, ///< ::GCERT_SIG_RSA_PSS_SHA384 by a ::GCERT_X509_RSA_PSS key.
  GCERT_SIG_RSA_PSS_PSS_SHA512 = 0x080b, ///< ::GCERT_SIG_RSA_PSS_SHA512 by a ::GCERT_X509_RSA_PSS key.
  /** ML-DSA-44 (FIPS 204) with the empty context; an ML-DSA-44 key. TLS 1.3
   * only: draft-ietf-tls-mldsa gives TLS 1.2 no such scheme, and the TLS 1.2
   * functions refuse this and the two below. */
  GCERT_SIG_MLDSA44 = 0x0904,
  GCERT_SIG_MLDSA65 = 0x0905,            ///< ML-DSA-65; an ML-DSA-65 key. TLS 1.3 only.
  GCERT_SIG_MLDSA87 = 0x0906,            ///< ML-DSA-87; an ML-DSA-87 key. TLS 1.3 only.
  /** Pure SLH-DSA-SHA2-128s (FIPS 205) with the empty context; a key of that
   * set. This and the eleven below are the code points
   * draft-reddy-tls-slhdsa takes from the TLS SignatureScheme registry, where
   * they are not marked recommended; the draft is not an RFC and may change.
   * TLS 1.3 only: the TLS 1.2 functions refuse all twelve. A HashSLH-DSA key
   * signs under none of them. */
  GCERT_SIG_SLHDSA_SHA2_128S = 0x0911,
  GCERT_SIG_SLHDSA_SHA2_128F = 0x0912,   ///< SLH-DSA-SHA2-128f. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHA2_192S = 0x0913,   ///< SLH-DSA-SHA2-192s. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHA2_192F = 0x0914,   ///< SLH-DSA-SHA2-192f. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHA2_256S = 0x0915,   ///< SLH-DSA-SHA2-256s. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHA2_256F = 0x0916,   ///< SLH-DSA-SHA2-256f. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_128S = 0x0917,  ///< SLH-DSA-SHAKE-128s. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_128F = 0x0918,  ///< SLH-DSA-SHAKE-128f. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_192S = 0x0919,  ///< SLH-DSA-SHAKE-192s. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_192F = 0x091a,  ///< SLH-DSA-SHAKE-192f. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_256S = 0x091b,  ///< SLH-DSA-SHAKE-256s. TLS 1.3 only.
  GCERT_SIG_SLHDSA_SHAKE_256F = 0x091c   ///< SLH-DSA-SHAKE-256f. TLS 1.3 only.
} GCERT_SigScheme;

/** Largest signature ::gcert_key_sign produces with a key that is not
 * SLH-DSA, in bytes: ML-DSA-87's. SLH-DSA's signatures are far longer, so a
 * caller that may hold such a key sizes its buffer with
 * ::gcert_key_signature_max, or ::GCERT_SIG_SLHDSA_MAX. */
#define GCERT_SIG_MAX 4627u

/** Largest signature of any SLH-DSA set, in bytes: that of the 256f sets. */
#define GCERT_SIG_SLHDSA_MAX 49856u

/** @brief An opaque private key. Holds secret bytes; free it with ::gcert_key_free. */
typedef struct GCERT_Key GCERT_Key;

/**
 * @brief Make a key from an unencrypted PKCS#8 PrivateKeyInfo.
 *
 * Copies what it needs, so @p der can be wiped afterwards, and the caller
 * should. An RSA key is checked by signing a fixed message and verifying it,
 * because a PKCS#8 file that was altered can still parse (see
 * ::gcert_pkcs8_decrypt); the ECDSA and Ed25519 keys cannot be checked on
 * their own and are checked against their certificate by
 * ::gcert_key_matches. RSA moduli above 4096 bits and public exponents above
 * 8 bytes are ::GCERT_ERR_UNSUPPORTED.
 *
 * An ML-DSA key may hold its seed, its expanded private key, or both
 * (RFC 9881 section 6). A seed is expanded here. An expanded key given with
 * its seed must be the one the seed gives, and a public key carried in the
 * file must be the key's own; a disagreement is ::GCERT_ERR_CORRUPT, as is an
 * expanded key alone that is not a well-formed one.
 *
 * An SLH-DSA key (RFC 9909 section 7) is checked as it is loaded: its public
 * root is computed again from its seeds (FIPS 205 section 3.1), which costs
 * what generating the key did, up to a few hundred milliseconds for a small
 * set, and a key that disagrees, with its own root or with a public key
 * carried beside it, is ::GCERT_ERR_CORRUPT. A pure SLH-DSA key signs under
 * the one ::GCERT_SigScheme of its set, ::GCERT_SIG_SLHDSA_SHA2_128S and its
 * siblings. No scheme names HashSLH-DSA, so such a key signs under none: it is
 * matched, published and written. ::gcert_x509_issue takes the private key
 * bytes of either from ::gcert_pkcs8_parse.
 *
 * @param allocator NULL for cutil's default. Kept; it must outlive the key.
 *   The key object made for an RSA key with CRT values, which holds its
 *   primes, comes from `security`'s default allocator instead: that object
 *   takes none of the caller's.
 * @param out Receives the key. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED,
 *   ::GCERT_ERR_MISMATCH (an RSA key whose numbers are not one key),
 *   ::GCERT_ERR_OOM, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_key_from_pkcs8(const GCERT_Allocator * allocator,
    const void * der, size_t len, GCERT_Key ** out);

/**
 * @brief Make a key from the first private key in a PEM file.
 *
 * Blocks that are not private keys (the certificate in a combined file) are
 * skipped. The labels read are PRIVATE KEY, ENCRYPTED PRIVATE KEY (opened
 * with @p password), RSA PRIVATE KEY (PKCS#1) and EC PRIVATE KEY (SEC1,
 * P-256, P-384 and P-521). The decoded bytes are wiped before returning.
 *
 * @param password For an encrypted key; NULL only when @p password_len is 0.
 *   An encrypted key with no password is ::GCERT_ERR_INVALID.
 * @param limits NULL for the defaults; caps the work a password-based
 *   encryption may ask for.
 * @return As ::gcert_key_from_pkcs8, and ::GCERT_ERR_FORMAT when the file
 *   holds no private key, ::GCERT_ERR_MISMATCH for a wrong password.
 */
GCERT_API GCERT_Result gcert_key_from_pem(const GCERT_Allocator * allocator,
    const void * pem, size_t len, const void * password, size_t password_len,
    const GCERT_Limits * limits, GCERT_Key ** out);

/**
 * @brief Make a key from its numbers.
 *
 * @p parts is the view ::gcert_pkcs8_parse fills, filled here by the caller:
 * set @c kind, set the fields that kind uses, and leave the rest NULL with a
 * length of 0, which zeroing the structure first does.
 * - ::GCERT_PKCS8_RSA: @c n, @c e and @c d, and either all five of @c p,
 *   @c q, @c dp, @c dq and @c qinv or none of them. Numbers are big-endian;
 *   leading zeros are allowed. A key without the five signs with @c d and
 *   cannot be written with ::gcert_key_to_pkcs8, so give them when they are
 *   known. @c pub, when set, is the DER RSAPublicKey and must be @c n's and
 *   @c e's.
 * - ::GCERT_PKCS8_RSA_PSS: the same numbers, and @c pss for what the key is
 *   limited to; leave @c pss.hash 0 for no limit.
 * - ::GCERT_PKCS8_P256, P384, P521: @c scalar, at the curve's full width.
 * - ::GCERT_PKCS8_BRAINPOOLP256R1, P384R1, P512R1: @c scalar, likewise. Such
 *   a key signs under no ::GCERT_SigScheme: it signs CMS messages and issues
 *   certificates.
 * - ::GCERT_PKCS8_ED25519: @c scalar, the 32-byte seed.
 * - ::GCERT_PKCS8_ED448: @c scalar, the 57-byte seed. No scheme, as above.
 * - ML-DSA: @c scalar, the 32-byte seed, or @c expanded, or both. A key made
 *   from the seed is written with the seed.
 * - SLH-DSA and HashSLH-DSA: @c scalar, the 4n bytes of FIPS 205.
 * @c pss must be zero for every other kind.
 * For every kind but the two RSA ones, @c pub, when set, is the public key's octets and
 * must be the private key's.
 *
 * The numbers are checked exactly as ::gcert_key_from_pkcs8 checks a file's,
 * and are copied, so the caller can wipe them on return.
 *
 * @param allocator As ::gcert_key_from_pkcs8 takes it.
 * @param parts The numbers. Not NULL.
 * @param out Receives the key. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for a NULL argument, a NULL field
 *   with a length, a field the kind needs that is absent, or a @c pss that the
 *   kind does not take or that names a digest or salt length not done;
 *   ::GCERT_ERR_UNSUPPORTED for a kind that is not one of these, or an RSA
 *   number longer than the largest modulus or exponent taken;
 *   ::GCERT_ERR_CORRUPT for numbers that are not a key of the kind;
 *   ::GCERT_ERR_MISMATCH for RSA numbers that are not one key, which includes
 *   one too large for the modulus; or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_key_from_parts(const GCERT_Allocator * allocator,
    const GCERT_Pkcs8 * parts, GCERT_Key ** out);

/**
 * @brief Make a key from a `security` RSA key object, such as a generated one.
 *
 * The numbers are copied; @p rsa stays the caller's, who may free it at once.
 *
 * @param allocator As ::gcert_key_from_pkcs8 takes it.
 * @param rsa The key. Not NULL.
 * @param out Receives the key. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_INVALID or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_key_from_rsa(const GCERT_Allocator * allocator,
    const GSEC_RsaPrivateKey * rsa, GCERT_Key ** out);

/** Room for the PKCS#8 form of any key ::gcert_key_to_pkcs8 writes: an
 * ML-DSA-87 expanded key is the longest. */
#define GCERT_PKCS8_DER_MAX 5120u

/**
 * @brief Write a key as an unencrypted PKCS#8 PrivateKeyInfo, in DER.
 *
 * Version 0, with no attributes and no publicKey (RFC 5208 section 5, and
 * OneAsymmetricKey v1 of RFC 5958). The privateKey is:
 * - RSA: a two-prime RSAPrivateKey (RFC 8017 appendix A.1.2). A key that was
 *   loaded without its CRT values cannot be written
 *   (::GCERT_ERR_UNSUPPORTED): the form has no place for d alone.
 * - P-256, P-384, P-521: an ECPrivateKey with the curve and the uncompressed
 *   public key (RFC 5915).
 * - Ed25519: the seed in an OCTET STRING (RFC 8410 section 7). No public key
 *   is added, which keeps the form every reader of version 0 takes.
 * - ML-DSA: the seed, as RFC 9881 section 6 recommends, when the key was made
 *   from one; otherwise the expanded key, from which a seed cannot be had.
 * - SLH-DSA and HashSLH-DSA: the 4n bytes (RFC 9909 section 7).
 *
 * The output is a private key in the clear: wipe it with ::gsec_wipe when
 * done, or give it to ::gcert_pkcs8_encrypt. ::gcert_pem_encode armors it
 * under the label PRIVATE KEY, and ::gcert_key_from_pem reads that back.
 *
 * @param key The key.
 * @param out Receives the DER. Wiped on any failure. NULL only when @p cap is
 *   0.
 * @param cap Its capacity. ::GCERT_PKCS8_DER_MAX always suffices.
 * @param out_len Receives the length. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_LIMIT when @p cap is too small,
 *   ::GCERT_ERR_UNSUPPORTED as above, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_key_to_pkcs8(const GCERT_Key * key, void * out,
    size_t cap, size_t * out_len);

/**
 * @brief Whether a key of @p kind signs a digest under @p scheme.
 *
 * True for an RSA key with an RSA scheme, and for a P-256, P-384 or P-521 key
 * with an ECDSA scheme, which here names the hash only, as under TLS 1.2: a
 * digest carries no curve. False for Ed25519, ML-DSA and SLH-DSA keys and
 * schemes, which sign the message itself. Pure Ed25519 has no digest form
 * (RFC 8032's Ed25519ph is another algorithm, whose signatures do not verify
 * as Ed25519); the same holds of ML-DSA against HashML-DSA and SLH-DSA
 * against HashSLH-DSA.
 *
 * @return 1 if so, 0 if not.
 */
GCERT_API int gcert_key_scheme_fits_digest(GCERT_SigScheme scheme, uint32_t kind);

/**
 * @brief Sign a digest the caller made.
 *
 * For a document hashed in pieces, or a format that hands over the hash. The
 * signature is what ::gcert_key_sign gives for a message with this digest
 * (for an elliptic curve, what ::gcert_key_sign_tls12 gives, which is the
 * same where both are defined): equal byte for byte for PKCS#1 v1.5 and
 * ECDSA, and a PSS signature with a fresh salt of the digest's length. It
 * verifies with ::gcert_x509_verify_signature, or for an ECDSA scheme whose
 * curve is not the key's with ::gcert_x509_verify_signature_tls12. The library
 * cannot tell which hash made a digest, so @p scheme must name the one that
 * did.
 *
 * Output, buffer and wipe rules are ::gcert_key_sign's.
 *
 * @param digest The digest. Not NULL.
 * @param digest_len Its length, which must be that of @p scheme's hash.
 * @return As ::gcert_key_sign; ::GCERT_ERR_UNSUPPORTED is
 *   ::gcert_key_scheme_fits_digest being 0; a wrong @p digest_len is
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_key_sign_digest(const GCERT_Key * key,
    GCERT_SigScheme scheme, const void * digest, size_t digest_len, void * out,
    size_t cap, size_t * out_len);

/** @brief Wipe and free a key. NULL is allowed. */
GCERT_API void gcert_key_free(GCERT_Key * key);

/** @brief The key kind, a ::GCERT_X509_RSA or other key constant; 0 for NULL. */
GCERT_API uint32_t gcert_key_kind(const GCERT_Key * key);

/**
 * @brief A key's public half, as views into the key.
 *
 * The fields are named as ::GCERT_X509_Tbs names them, so they can be copied
 * into a certificate to be issued for the key. The pointers are valid until
 * the key is freed.
 */
typedef struct GCERT_KeyPublic {
  uint32_t kind;                 ///< A ::GCERT_X509_RSA or other key constant.
  const unsigned char * n;       ///< RSA modulus, no leading zero bytes; NULL for the others.
  size_t n_len;                  ///< Length of @p n; 0 for the others.
  const unsigned char * e;       ///< RSA public exponent, no leading zero bytes; NULL for the others.
  size_t e_len;                  ///< Length of @p e; 0 for the others.
  const unsigned char * point;   ///< x then y for a curve key, or the Ed25519, ML-DSA or SLH-DSA public key; NULL for RSA.
  size_t point_len;              ///< Length of @p point: 64, 96, 32, 1312, 1952 or 2592, or SLH-DSA's 32, 48 or 64; 0 for RSA.
  GCERT_PssParams pss;           ///< What a ::GCERT_X509_RSA_PSS key is limited to; @c hash is 0 when it is not, and for other keys.
} GCERT_KeyPublic;

/**
 * @brief The public half of @p key.
 *
 * For RSA it is the modulus and exponent the key was loaded with; for the
 * curve and Ed25519 keys it is the point derived from the private scalar or
 * seed when the key was loaded.
 *
 * @param out Receives the views. Not NULL. Zeroed on failure.
 * @return ::GCERT_OK, or ::GCERT_ERR_INVALID when @p key or @p out is NULL.
 */
GCERT_API GCERT_Result gcert_key_public(const GCERT_Key * key, GCERT_KeyPublic * out);

/**
 * @brief Does @p key belong to @p cert.
 *
 * The public key is derived from the private one and compared with the
 * certificate's: modulus and exponent for RSA, the point for the others.
 *
 * Where the certificate limits an ::GCERT_X509_RSA_PSS key by parameters, the
 * private key must be limited at least as far: the same digests, and a salt no
 * shorter. Otherwise it could sign what the certificate does not verify, so a
 * key without parameters does not match such a certificate. A limited key
 * matches a certificate without them. ::gcert_cms_sign is not held to this: it
 * chooses its parameters within the certificate's.
 *
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_key_matches(const GCERT_Key * key, const GCERT_X509 * cert);

/**
 * @brief Does @p scheme sign with a key of kind @p kind.
 *
 * @return 1 if so, 0 if not.
 */
GCERT_API int gcert_key_scheme_fits(GCERT_SigScheme scheme, uint32_t kind);

/**
 * @brief Sign @p msg with @p scheme.
 *
 * ECDSA signatures are the DER ECDSA-Sig-Value TLS puts on the wire. RSA-PSS
 * draws its salt, and ML-DSA and SLH-DSA their randomizers, from the kernel
 * generator. Signing with a small ("s") SLH-DSA set takes up to seconds.
 *
 * @param out Signature. At most ::gcert_key_signature_max bytes; NULL only when
 *   @p cap is 0. Wiped on every failure but
 *   ::GCERT_ERR_INVALID.
 * @param out_len Receives the length. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_UNSUPPORTED when @p scheme does not fit
 *   the key; ::GCERT_ERR_LIMIT when @p cap is too small; ::GCERT_ERR_IO when
 *   the generator failed; ::GCERT_ERR_OOM (ML-DSA allocates while it signs);
 *   ::GCERT_ERR_INTERNAL; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_key_sign(const GCERT_Key * key, GCERT_SigScheme scheme,
    const void * msg, size_t msg_len, void * out, size_t cap, size_t * out_len);

/**
 * @brief The longest signature @p key can produce, in bytes.
 *
 * The buffer size that ::gcert_key_sign and ::gcert_key_sign_tls12 never
 * find too small: the modulus length for RSA, the longest DER
 * ECDSA-Sig-Value for a curve key, and the one length of an Ed25519, ML-DSA
 * or SLH-DSA signature.
 *
 * @return The length; 0 for NULL and for a key no scheme signs with (a
 *   HashSLH-DSA key).
 */
GCERT_API size_t gcert_key_signature_max(const GCERT_Key * key);

/**
 * @brief Check a signature over @p msg against @p cert's public key.
 *
 * This is the check on a peer's CertificateVerify, once the certificate has
 * been validated. ECDSA signatures are the DER form; one with a trailing
 * byte, a wrong-width integer or a negative integer is
 * ::GCERT_ERR_MISMATCH, not accepted as the nearest valid one.
 *
 * @return ::GCERT_OK; ::GCERT_ERR_MISMATCH when it does not verify;
 *   ::GCERT_ERR_UNSUPPORTED when @p scheme does not fit the certificate's
 *   key; ::GCERT_ERR_OOM, which says nothing about the signature; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_verify_signature(const GCERT_X509 * cert,
    GCERT_SigScheme scheme, const void * msg, size_t msg_len, const void * sig,
    size_t sig_len);

/**
 * @brief Does @p scheme sign with a key of kind @p kind, under TLS 1.2.
 *
 * As ::gcert_key_scheme_fits, except that an ECDSA scheme (0x0403, 0x0503,
 * 0x0603) fits a P-256, a P-384 and a P-521 key alike. The schemes that fit anything
 * are RSA PKCS#1 v1.5 and RSA-PSS (rsae and pss) with SHA-256, SHA-384 and SHA-512;
 * ECDSA with the same three; and Ed25519. Every other code point fits
 * nothing:
 * - MD5 and SHA-1 (0x0101, 0x0102, 0x0103, 0x0201, 0x0202, 0x0203), which
 *   RFC 9155 forbids in TLS 1.2 signatures;
 * - SHA-224 (0x0301, 0x0302, 0x0303) and DSA (0x0402, 0x0502, 0x0602), which
 *   no TLS profile this library serves allows (RFC 8446 section 4.2.3 does not
 *   define them);
 * - Ed448, whose keys sign CMS messages and certificates and no handshake;
 * - the ML-DSA and SLH-DSA schemes, which are TLS 1.3 only.
 *
 * @return 1 if so, 0 if not.
 */
GCERT_API int gcert_key_scheme_fits_tls12(GCERT_SigScheme scheme, uint32_t kind);

/**
 * @brief Sign @p msg with @p scheme as TLS 1.2 reads it.
 *
 * The TLS 1.2 ServerKeyExchange and CertificateVerify signature. An ECDSA
 * scheme hashes @p msg with the hash its code point names and signs that
 * digest on the key's own curve, so a P-384 key signs with SHA-256 under
 * 0x0403. The other schemes sign as ::gcert_key_sign does. Output, buffer
 * and wipe rules are ::gcert_key_sign's.
 *
 * Whether the key's curve is one the peer offered in supported_groups
 * (RFC 8422 section 5.1.3) is the caller's to check: this function signs on
 * whichever curve the key is on.
 *
 * @return As ::gcert_key_sign; ::GCERT_ERR_UNSUPPORTED is
 *   ::gcert_key_scheme_fits_tls12 being 0, which includes every MD5 and SHA-1
 *   scheme.
 */
GCERT_API GCERT_Result gcert_key_sign_tls12(const GCERT_Key * key, GCERT_SigScheme scheme,
    const void * msg, size_t msg_len, void * out, size_t cap, size_t * out_len);

/**
 * @brief Check a TLS 1.2 signature over @p msg against @p cert's public key.
 *
 * The check on a peer's ServerKeyExchange or CertificateVerify under TLS 1.2.
 * An ECDSA scheme hashes @p msg with the hash its code point names and
 * verifies on the certificate's curve; a signature made with another hash
 * does not verify. The ECDSA signature is the DER form with
 * ::gcert_x509_verify_signature's strictness, and the other schemes verify as
 * there.
 *
 * Whether the certificate's curve is one this side offered in
 * supported_groups (RFC 8422 section 5.1.3) is the caller's to check: this
 * function verifies on whichever curve the certificate's key is on.
 *
 * @return ::GCERT_OK; ::GCERT_ERR_MISMATCH when it does not verify;
 *   ::GCERT_ERR_UNSUPPORTED when ::gcert_key_scheme_fits_tls12 is 0 for
 *   @p scheme and the certificate's key; or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_x509_verify_signature_tls12(const GCERT_X509 * cert,
    GCERT_SigScheme scheme, const void * msg, size_t msg_len, const void * sig,
    size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_KEY_H */
