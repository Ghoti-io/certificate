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
 * @file cms.h
 *
 * A CMS SignedData message (RFC 5652 section 5), as S/MIME, document
 * signatures and time-stamp tokens carry it, read into its parts. **Nothing
 * here verifies anything**: a message that parses says nothing about who
 * made it or whether its signatures are good.
 *
 * **BER.** RFC 5652 permits BER, and signatures in PDF files use it: lengths
 * may be indefinite and strings may come in segments. Both are read, within
 * the bounds of ::GCERT_Limits. der.h stays strict and does not read them.
 * The whole message is checked to be BER, down to every primitive value, but
 * what this view does not take apart (a certificate, a CRL, an attribute
 * value) is handed over as the octets that were received: whether it means
 * anything is for whoever reads it, with ::gcert_x509_parse or
 * ::gcert_crl_parse for example.
 *
 * **What arrives as BER.** Attribute values, certificates, CRLs and the other
 * whole values are as received, so der.h may refuse one. The signed attributes
 * are also given in DER, in ::GCERT_CmsSigner::signed_input, and that is where
 * their values are to be read. Algorithm parameters are rewritten as DER.
 *
 * **Bytes after the message.** A signature in a PDF file sits in a space of
 * fixed size, padded with zero octets. ::GCERT_CMS_ZERO_PADDED accepts that,
 * and only that: any other octet after the message is refused, as every octet
 * after it is without the flag. ::GCERT_CmsSignedData::encoded_len says where
 * the message ended.
 *
 * **What padding can hide.** A message that was cut short and then filled out
 * with zeros cannot always be told from a whole one, so with this flag a
 * message that parses is not known to be complete:
 *
 * - In a DER message, a cut inside the last primitive value leaves that value
 *   with zeros where its end was, at the same length: normally the last
 *   signer's signature, or the last of its unsigned attributes. A cut anywhere
 *   before it is refused.
 * - Where lengths are indefinite, two zero octets are how a value ends, so
 *   the padding closes whatever was open: everything that had not arrived is
 *   simply absent. Signers, unsigned attributes, certificates and CRLs can
 *   all be missing, from a message that then has fewer signers or none. A
 *   primitive value cut inside such a message may also read with zeros at its
 *   end.
 *
 * No signature covers which signers a message has, so this gives an attacker
 * nothing that writing the octets would not. But **a verifier must refuse a
 * message with ::GCERT_CmsSignedData::signer_count 0 or
 * ::GCERT_CmsSignedData::signers_not_understood not 0**, never take it as
 * having nothing to check, and must not read meaning into an unsigned
 * attribute, certificate or CRL that is absent.
 *
 * **What a signature covers.** With signed attributes, the signature is over
 * their DER encoding as a SET OF (RFC 5652 5.4), also when the rest of the
 * message is BER, and ::GCERT_CmsSigner::signed_input is that encoding,
 * rebuilt from what was received: definite lengths, strings in one piece and
 * the members of each SET in X.690's order. RFC 5652 5.3 requires a signer to
 * send them that way. When one did not, ::GCERT_CmsSigner::signed_attributes_der
 * is 0, and ::GCERT_CmsSigner::signed_received holds the attributes in the
 * order and form they arrived in, under the same SET OF tag, which is what a
 * signer that did not sort them may have signed. Both are encodings of the
 * same attributes; neither lets one be added, removed or changed without
 * breaking a good signature. Without signed attributes the signature is over
 * the content itself.
 *
 * **Lifetime.** ::gcert_cms_parse copies what it needs. Every pointer in the
 * view is into memory the ::GCERT_Cms owns and is good until
 * ::gcert_cms_free, which wipes it; the caller's buffer may be released as
 * soon as the parse returns.
 *
 * Object identifiers are given as their content octets, without the tag and
 * length.
 */

#ifndef GHOTI_IO_GCERT_CMS_H
#define GHOTI_IO_GCERT_CMS_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** For ::gcert_cms_parse: zero octets may follow the message. */
#define GCERT_CMS_ZERO_PADDED 0x01u

/** A parsed message. */
typedef struct GCERT_Cms GCERT_Cms;

/** An AlgorithmIdentifier. */
typedef struct GCERT_CmsAlgorithm {
  const unsigned char * oid;        ///< The algorithm.
  size_t oid_len;                   ///< Length of @p oid.
  const unsigned char * parameters; ///< The parameters, one whole value in DER, or NULL when there are none.
  size_t parameters_len;            ///< Length of @p parameters.
} GCERT_CmsAlgorithm;

/** One value, as received: it may be BER. */
typedef struct GCERT_CmsValue {
  const unsigned char * encoding; ///< Tag, length and contents.
  size_t encoding_len;            ///< Length of @p encoding.
} GCERT_CmsValue;

/** An Attribute. */
typedef struct GCERT_CmsAttribute {
  const unsigned char * type;    ///< Its object identifier.
  size_t type_len;               ///< Length of @p type.
  const GCERT_CmsValue * values; ///< Its values, in the order received; NULL when there are none.
  size_t value_count;            ///< How many.
} GCERT_CmsAttribute;

/** The CertificateChoices (RFC 5652 10.2.2). */
typedef enum GCERT_CmsCertificateKind {
  GCERT_CMS_CERTIFICATE = 0,       ///< An X.509 certificate.
  GCERT_CMS_EXTENDED_CERTIFICATE,  ///< PKCS #6, obsolete.
  GCERT_CMS_ATTRIBUTE_CERT_V1,     ///< Obsolete.
  GCERT_CMS_ATTRIBUTE_CERT_V2,     ///< An attribute certificate.
  GCERT_CMS_OTHER_CERTIFICATE      ///< OtherCertificateFormat.
} GCERT_CmsCertificateKind;

/** One member of the certificates field. */
typedef struct GCERT_CmsCertificate {
  GCERT_CmsCertificateKind kind;  ///< Which choice.
  const unsigned char * encoding; ///< The member as received; for ::GCERT_CMS_CERTIFICATE this is the certificate. The others keep their context tag.
  size_t encoding_len;            ///< Length of @p encoding.
} GCERT_CmsCertificate;

/** What one member of the crls field is. */
typedef enum GCERT_CmsRevocationKind {
  GCERT_CMS_CRL = 0,         ///< A CertificateList.
  GCERT_CMS_OCSP_RESPONSE,   ///< An OCSPResponse (RFC 5940).
  GCERT_CMS_OTHER_REVOCATION ///< Another OtherRevocationInfoFormat.
} GCERT_CmsRevocationKind;

/** One member of the crls field (RFC 5652 10.2.1). */
typedef struct GCERT_CmsRevocation {
  GCERT_CmsRevocationKind kind; ///< Which.
  const unsigned char * value;  ///< The CRL, the OCSPResponse or the other information, as received.
  size_t value_len;             ///< Length of @p value.
  const unsigned char * format; ///< otherRevInfoFormat, or NULL for a CRL.
  size_t format_len;            ///< Length of @p format.
} GCERT_CmsRevocation;

/** How a SignerInfo names its signer (RFC 5652 5.3). */
typedef enum GCERT_CmsSignerIdKind {
  GCERT_CMS_SIGNER_ID_NONE = 0,      ///< The SignerInfo was not understood.
  GCERT_CMS_SIGNER_ISSUER_AND_SERIAL, ///< issuerAndSerialNumber.
  GCERT_CMS_SIGNER_SUBJECT_KEY_ID    ///< subjectKeyIdentifier.
} GCERT_CmsSignerIdKind;

/*
 * The bits of ::GCERT_CmsSigner::faults: what RFC 5652 requires of the
 * attributes that this signer did not do. The message still parses, so that
 * one signer's fault does not hide the others, and a verifier must not accept
 * the signature of a signer that has one.
 */
/** Signed attributes are required, the content type not being id-data, and there are none (5.3). */
#define GCERT_CMS_FAULT_NO_SIGNED_ATTRIBUTES 0x01u
/** Signed attributes without a content-type attribute (11.1). */
#define GCERT_CMS_FAULT_NO_CONTENT_TYPE 0x02u
/** A content-type attribute that is not the eContentType (5.6). */
#define GCERT_CMS_FAULT_CONTENT_TYPE_MISMATCH 0x04u
/** Signed attributes without a message-digest attribute (11.2). */
#define GCERT_CMS_FAULT_NO_MESSAGE_DIGEST 0x08u
/**
 * A signed attribute that is allowed once is there more than once:
 * content-type, message-digest, signing-time (11.1 to 11.3), signingCertificate,
 * signingCertificateV2 (RFC 5035) or CMSAlgorithmProtection (RFC 6211).
 */
#define GCERT_CMS_FAULT_REPEATED_ATTRIBUTE 0x10u
/** One of those without exactly one value of its type. */
#define GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE 0x20u
/** One of those unsigned, or a countersignature signed (11). */
#define GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE 0x40u
/** A version that is not 1 with issuerAndSerialNumber or 3 with subjectKeyIdentifier (5.3). */
#define GCERT_CMS_FAULT_VERSION_MISMATCH 0x80u

/** One SignerInfo. */
typedef struct GCERT_CmsSigner {
  const unsigned char * encoding; ///< The SignerInfo as received.
  size_t encoding_len;            ///< Length of @p encoding.
  uint32_t version;               ///< 1 with issuerAndSerialNumber and 3 with subjectKeyIdentifier; anything else is in @p faults.
  int understood;                 ///< 0 for a version that is neither 1 nor 3 and a layout that is not this one: then every member below is zero.
  GCERT_CmsSignerIdKind id_kind;  ///< How the signer is named.
  const unsigned char * issuer;   ///< The issuer Name, in DER, to compare with ::gcert_x509_name_equal; NULL unless named by issuer and serial.
  size_t issuer_len;              ///< Length of @p issuer.
  const unsigned char * serial;   ///< The serial number; NULL unless named by issuer and serial. A positive one is its magnitude without leading zeros, as ::GCERT_X509::serial holds it. A negative one, which no certificate that ::gcert_x509_parse reads has, is a zero octet and then its two's complement octets, so different numbers are always different octets.
  size_t serial_len;              ///< Length of @p serial.
  int serial_negative;            ///< 1 when the INTEGER is negative.
  const unsigned char * key_id;   ///< The subject key identifier, never empty; NULL unless named by one.
  size_t key_id_len;              ///< Length of @p key_id.
  GCERT_CmsAlgorithm digest_algorithm;    ///< digestAlgorithm.
  GCERT_CmsAlgorithm signature_algorithm; ///< signatureAlgorithm.
  const unsigned char * signature; ///< The signature, joined if it came in segments.
  size_t signature_len;            ///< Length of @p signature.
  const GCERT_CmsAttribute * signed_attributes; ///< In the order received; NULL when there are none.
  size_t signed_attribute_count;   ///< 0 when signedAttrs is absent: it cannot be present and empty.
  const unsigned char * signed_input; ///< The DER SET OF encoding of the signed attributes: what the signature covers. NULL without them.
  size_t signed_input_len;         ///< Length of @p signed_input.
  const unsigned char * signed_received; ///< The signed attributes as received under a SET OF tag and a definite length. NULL without them.
  size_t signed_received_len;      ///< Length of @p signed_received.
  int signed_attributes_der;       ///< 1 when signedAttrs arrived as DER, so that only its tag differs from @p signed_input.
  const unsigned char * content_type; ///< The content-type attribute's value; NULL when there is not exactly one good one.
  size_t content_type_len;         ///< Length of @p content_type.
  const unsigned char * message_digest; ///< The message-digest attribute's value; NULL when there is not exactly one good one.
  size_t message_digest_len;       ///< Length of @p message_digest.
  int has_signing_time;            ///< 1 when @p signing_time was read.
  int64_t signing_time;            ///< The signing-time attribute, seconds since 1970-01-01 UTC. It is the signer's claim and proves nothing.
  unsigned faults;                 ///< The `GCERT_CMS_FAULT_*` bits.
  const GCERT_CmsAttribute * unsigned_attributes; ///< In the order received; NULL when there are none.
  size_t unsigned_attribute_count; ///< How many.
} GCERT_CmsSigner;

/** The SignedData of a message. */
typedef struct GCERT_CmsSignedData {
  uint32_t version;          ///< 1, 3, 4 or 5.
  uint32_t version_expected; ///< The version RFC 5652 5.1 gives these contents. Producers get it wrong; a difference is not an error here.
  const GCERT_CmsAlgorithm * digest_algorithms; ///< digestAlgorithms, in the order received.
  size_t digest_algorithm_count; ///< How many, possibly 0.
  const unsigned char * content_type; ///< eContentType.
  size_t content_type_len;   ///< Length of @p content_type.
  int detached;              ///< 1 when eContent is absent: the signed content travels separately.
  const unsigned char * content; ///< The content: the octets that are digested, joined if they came in segments. NULL when detached.
  size_t content_len;        ///< Length of @p content.
  int content_not_octets;    ///< 1 when eContent is not an OCTET STRING, as PKCS #7 allowed: @p content is then the contents octets of the value there (RFC 5652 5.2.1).
  const GCERT_CmsCertificate * certificates; ///< The certificates field.
  size_t certificate_count;  ///< How many.
  const GCERT_CmsRevocation * revocations; ///< The crls field.
  size_t revocation_count;   ///< How many.
  const GCERT_CmsSigner * signers; ///< The signerInfos, in the order received.
  size_t signer_count;       ///< How many; 0 in a message that only carries certificates or CRLs. A verifier must treat 0 as nothing verified.
  size_t signers_not_understood; ///< How many of them have @p understood 0. A verifier must not pass over them.
  size_t encoded_len;        ///< How many octets of the input the message took; the rest was padding.
} GCERT_CmsSignedData;

/**
 * @brief Read a ContentInfo holding a SignedData.
 *
 * The bounds are ::GCERT_Limits::max_cms_bytes, ::GCERT_Limits::max_cms_depth,
 * ::GCERT_Limits::max_cms_elements and ::GCERT_Limits::max_cms_entries, and
 * the time taken and the memory held are each at most proportional to the
 * input and those bounds.
 *
 * @param allocator NULL for the default.
 * @param data The message, BER or DER. NULL only when @p len is 0.
 * @param len Length of @p data.
 * @param flags 0 or ::GCERT_CMS_ZERO_PADDED.
 * @param limits NULL for the defaults.
 * @param out Receives the message, to be freed with ::gcert_cms_free; NULL on
 *   any failure.
 * @return ::GCERT_OK; ::GCERT_ERR_CORRUPT for octets that are not BER or not
 *   a SignedData, and for octets after the message that the flags do not
 *   allow; ::GCERT_ERR_FORMAT for a ContentInfo of another content type;
 *   ::GCERT_ERR_UNSUPPORTED for a SignedData version that is not 1, 3, 4 or
 *   5, and for content that is neither an OCTET STRING nor of definite
 *   length; ::GCERT_ERR_LIMIT past a bound; ::GCERT_ERR_OOM; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_cms_parse(const GCERT_Allocator * allocator,
    const void * data, size_t len, unsigned flags, const GCERT_Limits * limits,
    GCERT_Cms ** out);

/**
 * @brief The parts of a message.
 *
 * @return The view, good until ::gcert_cms_free; NULL when @p cms is NULL.
 */
GCERT_API const GCERT_CmsSignedData * gcert_cms_signed_data(const GCERT_Cms * cms);

/** @brief Wipe and free a message. NULL is allowed. */
GCERT_API void gcert_cms_free(GCERT_Cms * cms);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CMS_H */
