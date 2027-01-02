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
 * @file envelope.h
 *
 * CMS encrypted messages: EnvelopedData (RFC 5652 section 6) and
 * AuthEnvelopedData (RFC 5083) with AES-GCM and AES-CCM (RFC 5084) and with
 * ChaCha20-Poly1305 (RFC 8103), read, decrypted and built.
 *
 * **What the recipient types are.** Key transport with RSA, PKCS #1 v1.5 and
 * OAEP (RFC 3370, RFC 3560); key agreement with ECDH on P-256, P-384, P-521
 * and brainpoolP256r1, P384r1 and P512r1 (RFC 5753) and with X25519 and X448
 * (RFC 8418); a symmetric key-encryption key
 * the two sides already share (KEKRecipientInfo); and ML-KEM (RFC 9629,
 * RFC 9936); and a password (PasswordRecipientInfo, RFC 3211, with PBKDF2).
 *
 * **Reading decrypts nothing.** ::gcert_cms_envelope_parse takes the message
 * apart, BER or DER, within the bounds of ::GCERT_Limits, as
 * ::gcert_cms_parse does a signed one. ::gcert_cms_decrypt does at most one
 * private-key operation, for the one recipient that public information picks.
 *
 * **A decryption that fails says one thing.** Every failure that depends on a
 * secret, whether the key was wrong, the recipient's encrypted key was altered,
 * a key would not unwrap, a tag did not match or the padding was bad, is
 * ::GCERT_ERR_MISMATCH with no output. RSA PKCS #1 v1.5 never reports a bad
 * padding: a content key of the expected length that only the key's holder can
 * compute, the same every time for the same ciphertext, takes its place
 * (implicit rejection), and the content then fails as under any wrong key.
 *
 * **What that cannot do for EnvelopedData.** Its content is encrypted in CBC or
 * with a stream cipher and nothing authenticates it. Whether a message
 * decrypts is then itself information: with CBC, a party who may submit altered
 * messages and learns only success or failure can recover the content (the
 * padding oracle), and can change the content without knowing it. No
 * implementation of the format removes this. A program that decrypts what
 * others send and lets them see the outcome should require AuthEnvelopedData
 * (::GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY). Nothing in the format binds a
 * content key to its cipher (RFC 9709, which does, is not done), so an
 * AuthEnvelopedData can be rewritten as a CBC EnvelopedData around the same
 * wrapped key; requiring AuthEnvelopedData is what stops that.
 *
 * A wrong key also decrypts to
 * meaningless octets that pass the padding check about once in 256 times, and
 * always with a stream cipher, so ::GCERT_OK from unauthenticated content is
 * not proof that the content is right.
 *
 * **The content algorithm is not authenticated.** Only the authenticated
 * attributes enter the tag's computation, so anyone who can alter an
 * AuthEnvelopedData can name another content algorithm over the same wrapped
 * key: an AES-GCM or ChaCha20-Poly1305 message can be relabeled as AES-CCM of
 * the same key length with a tag of 4 octets. The content that then comes out
 * is not the sender's and is not of the forger's choosing, but it is reported
 * as authenticated once in 2^32 tries. ::gcert_cms_decrypt therefore refuses
 * a tag shorter than GCERT_Limits::min_cms_tag_len, 8 octets by default, with
 * ::GCERT_ERR_LIMIT. The default keeps a forgery at one in 2^64 tries or
 * better, which is still less than the 12 or 16 octets the sender may have
 * used; set 12 or 16 to allow no such loss. RFC 5084 allows CCM tags of 4 and
 * 6 octets: a caller that must open them lowers the limit, and then a program
 * that lets others submit messages and see the outcome should bound the
 * number of failures (NIST SP 800-38C appendix B). A tag under 8 octets is
 * reported in the `weaknesses` bits, ::GCERT_CMS_ENVELOPE_WEAK_TAG, whether or
 * not it is accepted. What is built here has 16.
 *
 * **Old algorithms.** Triple DES, DES, RC2 and RC4 content, and the Triple DES
 * key wrap, are decrypted, because old documents use them, and are reported in
 * the `weaknesses` bits. Nothing here encrypts with them.
 *
 * Object identifiers are given as their content octets, without the tag and
 * length.
 */

#ifndef GHOTI_IO_GCERT_ENVELOPE_H
#define GHOTI_IO_GCERT_ENVELOPE_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/pkcs8.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A parsed encrypted message. */
typedef struct GCERT_CmsEnvelope GCERT_CmsEnvelope;

/** Which RecipientInfo choice a recipient came from (RFC 5652 6.2). */
typedef enum GCERT_CmsRecipientKind {
  GCERT_CMS_RECIPIENT_OTHER = 0,     ///< Not one that is read; nothing but `info_index` is set.
  GCERT_CMS_RECIPIENT_KEY_TRANSPORT, ///< KeyTransRecipientInfo.
  GCERT_CMS_RECIPIENT_KEY_AGREEMENT, ///< KeyAgreeRecipientInfo, one for each encrypted key in it.
  GCERT_CMS_RECIPIENT_KEK,           ///< KEKRecipientInfo.
  GCERT_CMS_RECIPIENT_PASSWORD,      ///< PasswordRecipientInfo.
  GCERT_CMS_RECIPIENT_KEM            ///< KEMRecipientInfo (RFC 9629).
} GCERT_CmsRecipientKind;

/* The bits of the `weaknesses` members. */
/** The content cipher is Triple DES, DES, RC2 or RC4. */
#define GCERT_CMS_ENVELOPE_WEAK_CIPHER 0x01u
/** Nothing authenticates the content: EnvelopedData. */
#define GCERT_CMS_ENVELOPE_UNAUTHENTICATED 0x02u
/** RSA PKCS #1 v1.5 key transport, or the Triple DES key wrap. */
#define GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT 0x04u
/** A content tag shorter than 8 octets, which only AES-CCM parameters can name
 * (see "The content algorithm is not authenticated" above). */
#define GCERT_CMS_ENVELOPE_WEAK_TAG 0x08u

/** One recipient. Members that its kind has not are zero. */
typedef struct GCERT_CmsRecipient {
  GCERT_CmsRecipientKind kind;    ///< Which.
  size_t info_index;              ///< Which RecipientInfo of the message, from 0.
  GCERT_CmsSignerIdKind id_kind;  ///< How the recipient's certificate is named; none for a KEK or password recipient.
  const unsigned char * issuer;   ///< Issuer Name in DER, when named by issuer and serial number.
  size_t issuer_len;              ///< Length of `issuer`.
  const unsigned char * serial;   ///< Serial number, as GCERT_CmsSigner::serial gives one.
  size_t serial_len;              ///< Length of `serial`.
  int serial_negative;            ///< 1 when the INTEGER is negative.
  const unsigned char * key_id;   ///< Subject key identifier, or the KEK's identifier.
  size_t key_id_len;              ///< Length of `key_id`.
  GCERT_CmsAlgorithm algorithm;   ///< keyEncryptionAlgorithm, or for a KEM recipient the KEM.
  GCERT_CmsAlgorithm kdf;         ///< KEM and password recipients: the key derivation; a password recipient may name none.
  GCERT_CmsAlgorithm wrap;        ///< Key agreement, KEK and KEM: the key-wrap algorithm. Password: the cipher id-alg-PWRI-KEK uses.
  const unsigned char * encrypted_key; ///< The content key, encrypted or wrapped.
  size_t encrypted_key_len;       ///< Length of `encrypted_key`.
  GCERT_CmsAlgorithm originator_algorithm; ///< Key agreement: the ephemeral key's algorithm.
  const unsigned char * originator_key;    ///< Key agreement: the ephemeral public key; NULL when the originator is named by certificate, which is not opened.
  size_t originator_key_len;      ///< Length of `originator_key`.
  const unsigned char * ukm;      ///< User keying material; NULL when absent.
  size_t ukm_len;                 ///< Length of `ukm`.
  const unsigned char * kem_ciphertext; ///< KEM recipient: the encapsulation.
  size_t kem_ciphertext_len;      ///< Length of `kem_ciphertext`.
  uint32_t kek_length;            ///< KEM recipient: kekLength.
  unsigned weaknesses;            ///< `GCERT_CMS_ENVELOPE_WEAK_*` of the key management.
} GCERT_CmsRecipient;

/** The parts of an encrypted message. */
typedef struct GCERT_CmsEnvelopedData {
  int authenticated;              ///< 1 for AuthEnvelopedData.
  uint32_t version;               ///< The version field.
  const GCERT_CmsRecipient * recipients; ///< In the order received.
  size_t recipient_count;         ///< How many, at least 1.
  const unsigned char * content_type; ///< contentType of the encrypted content.
  size_t content_type_len;        ///< Length of `content_type`.
  GCERT_CmsAlgorithm content_algorithm; ///< contentEncryptionAlgorithm.
  int detached;                   ///< 1 when the encrypted content is not in the message.
  const unsigned char * encrypted_content; ///< Joined if it came in segments; NULL when detached.
  size_t encrypted_content_len;   ///< Length of `encrypted_content`.
  const unsigned char * auth_attributes; ///< authAttrs as the DER SET OF that is authenticated; NULL when absent.
  size_t auth_attributes_len;     ///< Length of `auth_attributes`.
  const unsigned char * mac;      ///< AuthEnvelopedData: the tag.
  size_t mac_len;                 ///< Length of `mac`.
  unsigned weaknesses;            ///< `GCERT_CMS_ENVELOPE_*` bits of the content encryption.
  size_t encoded_len;             ///< Octets of the input the message took.
} GCERT_CmsEnvelopedData;

/**
 * @brief Read a ContentInfo holding an EnvelopedData or AuthEnvelopedData.
 *
 * The bounds, the flags and the handling of BER are ::gcert_cms_parse's; each
 * recipient counts against GCERT_Limits::max_cms_entries.
 * GCERT_Limits::max_pbe_iterations and GCERT_Limits::min_cms_tag_len are kept
 * with the message, for ::gcert_cms_decrypt to hold a password recipient's
 * count and the content's tag to.
 *
 * @param allocator NULL for the default.
 * @param data The message.
 * @param len Length of `data`.
 * @param flags 0 or ::GCERT_CMS_ZERO_PADDED.
 * @param limits NULL for the defaults.
 * @param out Receives the message, to be freed with
 *   ::gcert_cms_envelope_free; NULL on any failure.
 * @return As ::gcert_cms_parse: ::GCERT_ERR_FORMAT for a ContentInfo of another
 *   type, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_UNSUPPORTED for a version that is
 *   not defined, ::GCERT_ERR_LIMIT, ::GCERT_ERR_OOM or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_cms_envelope_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_CmsEnvelope ** out);

/** @brief The parts of a message; NULL when `envelope` is NULL. */
GCERT_API const GCERT_CmsEnvelopedData * gcert_cms_enveloped_data(
    const GCERT_CmsEnvelope * envelope);

/** @brief Wipe and free a message. NULL is allowed. */
GCERT_API void gcert_cms_envelope_free(GCERT_CmsEnvelope * envelope);

/* ---- Decrypting ----------------------------------------------------- */

/** For GCERT_CmsDecryptInput::flags: refuse unauthenticated content, that is
 * EnvelopedData, with ::GCERT_ERR_UNSUPPORTED before any key is used. */
#define GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY 0x01u

/** For ::gcert_cms_decrypt: pick the recipient from what is given. */
#define GCERT_CMS_ANY_RECIPIENT SIZE_MAX

/**
 * @brief What the recipient holds. Zero it, then set exactly one of `key`,
 * `private_key`, `kek` and `password`, and what else applies.
 */
typedef struct GCERT_CmsDecryptInput {
  const GCERT_Key * key;       ///< An RSA key (not id-RSASSA-PSS), or a P-256, P-384, P-521 or brainpool r1 key.
  const void * private_key;    ///< An X25519, X448 or ML-KEM private key, unencrypted PKCS #8 in DER. An ML-KEM key must carry the expanded form; a seed alone is ::GCERT_ERR_UNSUPPORTED.
  size_t private_key_len;      ///< Length of `private_key`.
  const void * kek;            ///< A shared key-encryption key.
  size_t kek_len;              ///< 16, 24 or 32 for AES; 24 for Triple DES.
  const void * kek_id;         ///< Its identifier, to pick the recipient; NULL when not known.
  size_t kek_id_len;           ///< Length of `kek_id`.
  const void * certificate;    ///< The recipient's certificate in DER, to pick the recipient; NULL when not at hand.
  size_t certificate_len;      ///< Length of `certificate`.
  const void * content;        ///< The encrypted content of a detached message.
  size_t content_len;          ///< Length of `content`.
  size_t content_key_len;      ///< 0 for the length the content algorithm implies (RC4: 16); otherwise the content key's length, for a sender that used another with RC2 or RC4.
  unsigned flags;              ///< 0 or ::GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY.
  const void * password;       ///< A password, as the octets the sender used (RFC 3211 recommends UTF-8). Not NULL even when empty.
  size_t password_len;         ///< Length of `password`.
} GCERT_CmsDecryptInput;

/**
 * @brief Decrypt the content for one recipient.
 *
 * With ::GCERT_CMS_ANY_RECIPIENT the recipient is the one whose kind fits what
 * was given and, where given, whose identifier matches `certificate` or
 * `kek_id`. Only public values are compared. Password recipients have no
 * identifier, so a message with several needs the index.
 *
 * A password recipient costs one PBKDF2 derivation, of as many iterations as
 * the message asks, up to the GCERT_Limits::max_pbe_iterations it was parsed
 * with (::GCERT_PBE_ITERATIONS_DEFAULT, which can be tens of seconds of CPU; a program
 * that opens what others send wants it lower). Its check is a few octets, so
 * a wrong password may, about once in 2^32, unwrap to a wrong key and fail at
 * the content, with the same result.
 *
 * @param allocator NULL for the default. The content comes from it.
 * @param envelope The message.
 * @param recipient An index into GCERT_CmsEnvelopedData::recipients, or
 *   ::GCERT_CMS_ANY_RECIPIENT.
 * @param input The recipient's key.
 * @param out Receives the content, to be freed with
 *   ::gcert_cms_encoding_free; NULL on any failure.
 * @param out_len Receives its length, 0 on any failure.
 * @return ::GCERT_OK; ::GCERT_ERR_MISMATCH for every failure that depends on a
 *   secret (see the file comment); ::GCERT_ERR_FORMAT when no recipient fits;
 *   ::GCERT_ERR_INVALID for arguments that do not go together, including
 *   several recipients that fit and nothing to choose among them;
 *   ::GCERT_ERR_UNSUPPORTED for an algorithm not done here;
 *   ::GCERT_ERR_CORRUPT for parameters or lengths that are wrong as anyone
 *   can see; ::GCERT_ERR_LIMIT, including an iteration count above the limit,
 *   before anything is derived, and a content tag shorter than the limit,
 *   before any key is used; ::GCERT_ERR_IO or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_cms_decrypt(const GCERT_Allocator * allocator,
    const GCERT_CmsEnvelope * envelope, size_t recipient,
    const GCERT_CmsDecryptInput * input, unsigned char ** out, size_t * out_len);

/* ---- Building ------------------------------------------------------- */

/** The content ciphers this encrypts with. */
typedef enum GCERT_CmsCipher {
  GCERT_CMS_AES_128_CBC = 1, ///< EnvelopedData.
  GCERT_CMS_AES_192_CBC,     ///< EnvelopedData.
  GCERT_CMS_AES_256_CBC,     ///< EnvelopedData.
  GCERT_CMS_AES_128_GCM,     ///< AuthEnvelopedData.
  GCERT_CMS_AES_192_GCM,     ///< AuthEnvelopedData.
  GCERT_CMS_AES_256_GCM,     ///< AuthEnvelopedData.
  GCERT_CMS_CHACHA20_POLY1305, ///< AuthEnvelopedData (RFC 8103).
  GCERT_CMS_AES_128_CCM,     ///< AuthEnvelopedData.
  GCERT_CMS_AES_192_CCM,     ///< AuthEnvelopedData.
  GCERT_CMS_AES_256_CCM      ///< AuthEnvelopedData.
} GCERT_CmsCipher;

/** RSA: PKCS #1 v1.5 rather than OAEP, for old readers. */
#define GCERT_CMS_ENCRYPT_PKCS1_V15 0x01u
/** Name the recipient by subject key identifier, not issuer and serial. */
#define GCERT_CMS_ENCRYPT_BY_KEY_ID 0x02u
/** Encrypt to an RSA key shorter than ::GCERT_X509_RSA_MIN_BITS. */
#define GCERT_CMS_ENCRYPT_WEAK_RSA 0x04u

/**
 * @brief One recipient of a message to be built. Zero it, then give one of
 * `certificate`, `kek` with `kek_id`, and `password`.
 *
 * The certificate's key says what is done: RSA key transport (OAEP with
 * SHA-256 unless said otherwise), ECDH, X25519 or X448 key agreement with a
 * fresh ephemeral key, the X9.63 derivation and AES key wrap, or ML-KEM with
 * HKDF-SHA256 and AES key wrap. A password gets PBKDF2 with a fresh salt and
 * HMAC-SHA-256 unless said otherwise, and id-alg-PWRI-KEK with AES-256-CBC.
 * **The certificate is not validated**: whether
 * it is to be trusted, is in its validity period and permits this use is the
 * caller's to check.
 */
typedef struct GCERT_CmsNewRecipient {
  const void * certificate;  ///< The recipient's certificate, in DER.
  size_t certificate_len;    ///< Length of `certificate`.
  const void * kek;          ///< An AES key-encryption key.
  size_t kek_len;            ///< 16, 24 or 32.
  const void * kek_id;       ///< Its identifier, not empty.
  size_t kek_id_len;         ///< Length of `kek_id`.
  uint32_t hash;             ///< RSA-OAEP's digest and mask digest, a ::GSEC_RSA_SHA256 or other SHA-1 or SHA-2 id; or the digest of PBKDF2's HMAC, SHA-2 only; 0 for SHA-256.
  unsigned flags;            ///< `GCERT_CMS_ENCRYPT_*` bits.
  const void * password;     ///< A password, taken as it is; RFC 3211 recommends UTF-8. Not NULL even when empty.
  size_t password_len;       ///< Length of `password`.
  uint32_t iterations;       ///< PBKDF2's, at most ::GCERT_PBE_ITERATIONS_DEFAULT; 0 for ::GCERT_PKCS8_ITERATIONS_DEFAULT. A small count makes a password cheap to guess.
} GCERT_CmsNewRecipient;

/** A message to be built. Zero it, then set what applies. */
typedef struct GCERT_CmsNewEnvelope {
  const void * content_type;  ///< Content octets of the content type; NULL for id-data.
  size_t content_type_len;    ///< Length of `content_type`.
  const void * content;       ///< The content; NULL only when `content_len` is 0.
  size_t content_len;         ///< Length of `content`.
  GCERT_CmsCipher cipher;     ///< The content cipher.
  const GCERT_CmsNewRecipient * recipients; ///< The recipients.
  size_t recipient_count;     ///< At least 1.
} GCERT_CmsNewEnvelope;

/**
 * @brief Encrypt content to its recipients, in DER, under a fresh random
 * content key.
 *
 * @param allocator NULL for the default.
 * @param envelope What to build.
 * @param out Receives the ContentInfo, to be freed with
 *   ::gcert_cms_encoding_free; NULL on any failure.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID; ::GCERT_ERR_UNSUPPORTED for a key or
 *   digest not encrypted to, including a short RSA key without
 *   ::GCERT_CMS_ENCRYPT_WEAK_RSA; ::GCERT_ERR_CORRUPT for a certificate that
 *   cannot be read; ::GCERT_ERR_LIMIT; ::GCERT_ERR_IO when the random
 *   generator fails; or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_cms_encrypt(const GCERT_Allocator * allocator,
    const GCERT_CmsNewEnvelope * envelope, unsigned char ** out,
    size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_ENVELOPE_H */
