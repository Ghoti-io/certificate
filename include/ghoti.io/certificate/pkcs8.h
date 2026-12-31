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
 * @file pkcs8.h
 *
 * PKCS#8 private keys: reading one, and decrypting one that a password
 * protects (::gcert_pkcs8_decrypt).
 *
 * The pointers in the result of ::gcert_pkcs8_parse address the caller's
 * buffer. They are the key, so the caller wipes that buffer. PKCS#12 is a
 * different encoding: see pkcs12.h.
 *
 * RSA yields the modulus, the public exponent, and the private exponent, and
 * prime1 to coefficient when the RSAPrivateKey has all five and none is zero.
 * A field there that is not a non-negative INTEGER, or anything after
 * coefficient, is ::GCERT_ERR_CORRUPT; a key of more than two primes is
 * ::GCERT_ERR_UNSUPPORTED.
 * P-256, P-384 and P-521 yield the scalar, at
 * the curve's full width of 32, 48 or 66 bytes (RFC 5915 section 3); a
 * shorter one, leading zeros left out, is refused. After the scalar an
 * ECPrivateKey may give its curve and its public key, in that order, and
 * nothing else: a curve other than the AlgorithmIdentifier's is
 * ::GCERT_ERR_CORRUPT, and a public key, uncompressed or compressed, is
 * @p pub, the point's octets. Ed25519 yields the 32-byte seed, which the file
 * holds in an OCTET STRING inside privateKey (RFC 8410 section 7).
 *
 * After the private key, RFC 5958 section 2 allows attributes and, in a
 * version 2 structure, a publicKey, in that order; anything else, or a
 * publicKey in a version 1 structure, is ::GCERT_ERR_CORRUPT. Attributes are
 * checked to be a DER SET OF Attribute and are not otherwise read; one whose
 * values nest more than 16 deep is ::GCERT_ERR_LIMIT. publicKey is implicitly
 * tagged; for Ed25519 alone an explicit [1] around the BIT STRING, which
 * ring 0.16 writes, is read too. A publicKey must
 * be the private key's: for RSA the DER of its RSAPublicKey, for an elliptic
 * curve the point (agreeing with the one inside the ECPrivateKey, when there
 * are both), for Ed25519, ML-DSA and SLH-DSA the public key's octets. An RSA
 * one is compared here; the others need the private key's public half, so
 * ::gcert_key_from_pkcs8 compares them and this function judges only their
 * form.
 *
 * ML-DSA is read as RFC 9881 section 6 writes it, in any of its three forms:
 * the 32-byte seed, the expanded private key, or both. Which of them a key
 * holds shows in the result: @p scalar is the seed and @p expanded the
 * expanded key, and one that is absent is NULL. The public key of an
 * RFC 5958 version 2 structure, when there, is @p pub. Parsing does not
 * check that the parts belong to one key; loading the key does
 * (::gcert_key_from_pkcs8).
 *
 * SLH-DSA is read as RFC 9909 section 7 writes it: the privateKey is the
 * standard's 4n bytes with nothing around them, given in @p scalar. A public
 * key carried beside it is @p pub, as for ML-DSA.
 */

#ifndef GHOTI_IO_GCERT_PKCS8_H
#define GHOTI_IO_GCERT_PKCS8_H

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** RSA modulus, public exponent, private exponent, and the CRT values when
 * the file has them. */
#define GCERT_PKCS8_RSA 1u

/** P-256 scalar, 32 bytes. */
#define GCERT_PKCS8_P256 2u

/** P-384 scalar, 48 bytes. */
#define GCERT_PKCS8_P384 3u

/** Ed25519 seed, 32 bytes. */
#define GCERT_PKCS8_ED25519 4u

/** ML-DSA-44: a 32-byte seed, a 2560-byte expanded key, or both. */
#define GCERT_PKCS8_MLDSA44 5u

/** ML-DSA-65: a 32-byte seed, a 4032-byte expanded key, or both. */
#define GCERT_PKCS8_MLDSA65 6u

/** ML-DSA-87: a 32-byte seed, a 4896-byte expanded key, or both. */
#define GCERT_PKCS8_MLDSA87 7u

/*
 * SLH-DSA private keys (RFC 9909 section 7): the standard's 4n bytes, SK.seed,
 * SK.prf, PK.seed and PK.root, given in the view's @c scalar. Pure SLH-DSA
 * here and HashSLH-DSA below; the key bytes are the same kind of thing, and the
 * identifier says which signatures the key is for.
 */
/** SLH-DSA-SHA2-128s. */
#define GCERT_PKCS8_SLHDSA_SHA2_128S 8u
/** SLH-DSA-SHA2-128f. */
#define GCERT_PKCS8_SLHDSA_SHA2_128F 9u
/** SLH-DSA-SHA2-192s. */
#define GCERT_PKCS8_SLHDSA_SHA2_192S 10u
/** SLH-DSA-SHA2-192f. */
#define GCERT_PKCS8_SLHDSA_SHA2_192F 11u
/** SLH-DSA-SHA2-256s. */
#define GCERT_PKCS8_SLHDSA_SHA2_256S 12u
/** SLH-DSA-SHA2-256f. */
#define GCERT_PKCS8_SLHDSA_SHA2_256F 13u
/** SLH-DSA-SHAKE-128s. */
#define GCERT_PKCS8_SLHDSA_SHAKE_128S 14u
/** SLH-DSA-SHAKE-128f. */
#define GCERT_PKCS8_SLHDSA_SHAKE_128F 15u
/** SLH-DSA-SHAKE-192s. */
#define GCERT_PKCS8_SLHDSA_SHAKE_192S 16u
/** SLH-DSA-SHAKE-192f. */
#define GCERT_PKCS8_SLHDSA_SHAKE_192F 17u
/** SLH-DSA-SHAKE-256s. */
#define GCERT_PKCS8_SLHDSA_SHAKE_256S 18u
/** SLH-DSA-SHAKE-256f. */
#define GCERT_PKCS8_SLHDSA_SHAKE_256F 19u

/** HashSLH-DSA, SLH-DSA-SHA2-128s with SHA-256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_128S 20u
/** HashSLH-DSA, SLH-DSA-SHA2-128f with SHA-256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_128F 21u
/** HashSLH-DSA, SLH-DSA-SHA2-192s with SHA-512. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_192S 22u
/** HashSLH-DSA, SLH-DSA-SHA2-192f with SHA-512. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_192F 23u
/** HashSLH-DSA, SLH-DSA-SHA2-256s with SHA-512. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_256S 24u
/** HashSLH-DSA, SLH-DSA-SHA2-256f with SHA-512. */
#define GCERT_PKCS8_HASH_SLHDSA_SHA2_256F 25u
/** HashSLH-DSA, SLH-DSA-SHAKE-128s with SHAKE128. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_128S 26u
/** HashSLH-DSA, SLH-DSA-SHAKE-128f with SHAKE128. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_128F 27u
/** HashSLH-DSA, SLH-DSA-SHAKE-192s with SHAKE256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_192S 28u
/** HashSLH-DSA, SLH-DSA-SHAKE-192f with SHAKE256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_192F 29u
/** HashSLH-DSA, SLH-DSA-SHAKE-256s with SHAKE256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_256S 30u
/** HashSLH-DSA, SLH-DSA-SHAKE-256f with SHAKE256. */
#define GCERT_PKCS8_HASH_SLHDSA_SHAKE_256F 31u

/** P-521 scalar, 66 bytes. */
#define GCERT_PKCS8_P521 32u

/** An RSA key under id-RSASSA-PSS (RFC 4055 1.2): the numbers of
 * ::GCERT_PKCS8_RSA, for RSASSA-PSS signatures only, within @c pss. */
#define GCERT_PKCS8_RSA_PSS 33u
/** Ed448 (RFC 8410): the 57-byte seed. */
#define GCERT_PKCS8_ED448 34u
/** brainpoolP256r1 (RFC 5639). */
#define GCERT_PKCS8_BRAINPOOLP256R1 35u
/** brainpoolP384r1. */
#define GCERT_PKCS8_BRAINPOOLP384R1 36u
/** brainpoolP512r1. */
#define GCERT_PKCS8_BRAINPOOLP512R1 37u

/**
 * @brief Key material viewed inside the PKCS#8 buffer.
 *
 * Unused pointers are NULL and the matching length is 0. The view is
 * valid while the buffer passed to ::gcert_pkcs8_parse is.
 */
typedef struct GCERT_Pkcs8 {
  uint32_t kind;                  ///< ::GCERT_PKCS8_RSA and the others.
  const unsigned char * n;        ///< RSA modulus.
  size_t n_len;                   ///< Length of @p n.
  const unsigned char * e;        ///< RSA public exponent.
  size_t e_len;                   ///< Length of @p e.
  const unsigned char * d;        ///< RSA private exponent.
  size_t d_len;                   ///< Length of @p d.
  const unsigned char * scalar;   ///< Elliptic-curve scalar, Ed25519 or ML-DSA seed, or SLH-DSA private key.
  size_t scalar_len;              ///< Length of @p scalar.
  const unsigned char * expanded; ///< ML-DSA expanded private key.
  size_t expanded_len;            ///< Length of @p expanded.
  const unsigned char * pub;      ///< The public key the file carries: an RSAPublicKey's DER, an elliptic-curve point's octets, or an Ed25519, ML-DSA or SLH-DSA public key.
  size_t pub_len;                 ///< Length of @p pub.
  /* The five CRT values of an RSA key (RFC 8017 appendix A.1.2): all set, or
   * all NULL when the file lacks any of them or gives one as zero. */
  const unsigned char * p;        ///< RSA prime1.
  size_t p_len;                   ///< Length of @p p.
  const unsigned char * q;        ///< RSA prime2.
  size_t q_len;                   ///< Length of @p q.
  const unsigned char * dp;       ///< RSA exponent1, d mod (p - 1).
  size_t dp_len;                  ///< Length of @p dp.
  const unsigned char * dq;       ///< RSA exponent2, d mod (q - 1).
  size_t dq_len;                  ///< Length of @p dq.
  const unsigned char * qinv;     ///< RSA coefficient, 1 / q mod p.
  size_t qinv_len;                ///< Length of @p qinv.
  GCERT_PssParams pss;            ///< What a ::GCERT_PKCS8_RSA_PSS key is limited to; @c hash is 0 when it is not, and for other keys.
} GCERT_Pkcs8;

/**
 * @brief Parse an unencrypted PrivateKeyInfo.
 *
 * @param der DER bytes. NULL only when @p len is 0.
 * @param len Length of @p der.
 * @param out View. Not NULL. Wiped of its own pointers on failure, which
 *   does not wipe the caller's key buffer.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED, or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_pkcs8_parse(const void * der, size_t len,
    GCERT_Pkcs8 * out);

/**
 * @brief Decrypt an EncryptedPrivateKeyInfo.
 *
 * PBES2 and PBES1 use @p password as given. A PKCS#12 PBE object
 * identifier turns it into UTF-16BE with two trailing zero bytes first.
 * PBES1 and a PKCS#12 PBE are here so an old key can be opened. A new
 * encrypted key is PBES2 with AES.
 * On success @p out holds a PrivateKeyInfo, which ::gcert_pkcs8_parse can
 * read. A wrong password is ::GCERT_ERR_MISMATCH and @p out is wiped. An
 * algorithm this library does not implement is ::GCERT_ERR_UNSUPPORTED.
 *
 * @param der EncryptedPrivateKeyInfo. NULL only when @p len is 0.
 * @param len Length of @p der.
 * @param password Password. NULL only when @p password_len is 0.
 * @param password_len Length of @p password.
 * @param out Buffer for the PrivateKeyInfo. Wiped on failure.
 * @param out_cap Capacity of @p out. It must hold the ciphertext.
 * @param out_len Receives the PrivateKeyInfo length. Not written on failure.
 *
 * **A successful decrypt is not an integrity check.** PBES2 with a CBC
 * cipher, and every PBES1 scheme, carries no MAC. A flipped bit in the
 * ciphertext garbles one block of the plaintext, and when that garbling
 * lands inside a big integer rather than in a tag, a length or the
 * padding, the result still parses and this function returns
 * ::GCERT_OK on a key that is not the key. What ::GCERT_OK means here is
 * that the password was right and the bytes decoded - not that nobody
 * altered the file. A caller that needs the stronger statement wants
 * PKCS#12, whose MAC covers the archive.
 *
 * @param limits NULL for ::gcert_limits_default. An iteration count above
 *   @p limits->max_pbe_iterations is ::GCERT_ERR_LIMIT before any
 *   derivation runs: the count is in the file, so it is an attacker's
 *   number whenever the file is, and the work it asks for is unbounded
 *   otherwise.
 * @return ::GCERT_OK, ::GCERT_ERR_MISMATCH, ::GCERT_ERR_UNSUPPORTED,
 *   ::GCERT_ERR_CORRUPT, ::GCERT_ERR_LIMIT, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_pkcs8_decrypt(const void * der, size_t len,
    const void * password, size_t password_len, void * out, size_t out_cap,
    size_t * out_len, const GCERT_Limits * limits);

/** AES-256-CBC, the default. */
#define GCERT_PKCS8_AES256_CBC 1u
/** AES-192-CBC. */
#define GCERT_PKCS8_AES192_CBC 2u
/** AES-128-CBC. */
#define GCERT_PKCS8_AES128_CBC 3u

/** PBKDF2 with HMAC-SHA-256, the default. */
#define GCERT_PKCS8_PBKDF2_SHA256 1u
/** PBKDF2 with HMAC-SHA-384. */
#define GCERT_PKCS8_PBKDF2_SHA384 2u
/** PBKDF2 with HMAC-SHA-512. */
#define GCERT_PKCS8_PBKDF2_SHA512 3u

/** The PBKDF2 iteration count ::gcert_pkcs8_encrypt uses when none is
 * given. */
#define GCERT_PKCS8_ITERATIONS_DEFAULT 600000u

/** The most ::gcert_pkcs8_encrypt's output exceeds its input by. */
#define GCERT_PKCS8_ENCRYPT_OVERHEAD 144u

/**
 * @brief How ::gcert_pkcs8_encrypt protects a key. A field of 0 means the
 * default, so a zeroed structure is the default.
 */
typedef struct GCERT_Pkcs8Encryption {
  uint32_t cipher;     ///< ::GCERT_PKCS8_AES256_CBC and its siblings.
  uint32_t prf;        ///< ::GCERT_PKCS8_PBKDF2_SHA256 and its siblings.
  /** PBKDF2 iterations, at most ::GCERT_PBE_ITERATIONS_DEFAULT, so that the
   * default limits can open the result. Default
   * ::GCERT_PKCS8_ITERATIONS_DEFAULT. A small count makes a password cheap to
   * guess. */
  uint32_t iterations;
} GCERT_Pkcs8Encryption;

/**
 * @brief Encrypt a PrivateKeyInfo under a password.
 *
 * The result is a DER EncryptedPrivateKeyInfo (RFC 5958 section 3) with
 * PBES2 (RFC 8018 section 6.2): PBKDF2 over a fresh 16-byte salt, and AES in
 * CBC with the padding of RFC 8018 section 6.1.1 under a fresh 16-byte IV.
 * ::gcert_pkcs8_decrypt opens it, ::gcert_pem_encode armors it under the
 * label ENCRYPTED PRIVATE KEY, and ::gcert_key_from_pem reads that.
 *
 * The form carries no MAC, so it hides the key and does not show whether it
 * was altered (see ::gcert_pkcs8_decrypt).
 *
 * @param der The PrivateKeyInfo, such as ::gcert_key_to_pkcs8 writes. It
 *   must be one ::gcert_pkcs8_parse reads, so that ::gcert_pkcs8_decrypt can
 *   give it back. It may not overlap @p out.
 * @param len Length of @p der.
 * @param password The password's bytes, used as they are. NULL only when
 *   @p password_len is 0.
 * @param password_len Length of @p password.
 * @param options NULL for the defaults.
 * @param out Receives the DER. Wiped on any failure. NULL only when @p cap is
 *   0.
 * @param cap Its capacity. @p len + ::GCERT_PKCS8_ENCRYPT_OVERHEAD always
 *   suffices.
 * @param out_len Receives the length. Not NULL.
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for a NULL argument;
 *   ::GCERT_ERR_CORRUPT when @p der is not a PrivateKeyInfo;
 *   ::GCERT_ERR_UNSUPPORTED for an unknown cipher or PRF, or a key
 *   ::gcert_pkcs8_parse does not read;
 *   ::GCERT_ERR_LIMIT for a @p cap too small, an input longer than
 *   ::gcert_pkcs8_decrypt takes, or too many iterations; or ::GCERT_ERR_IO
 *   when the kernel generator failed.
 */
GCERT_API GCERT_Result gcert_pkcs8_encrypt(const void * der, size_t len,
    const void * password, size_t password_len,
    const GCERT_Pkcs8Encryption * options, void * out, size_t cap,
    size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_PKCS8_H */
