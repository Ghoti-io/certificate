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
 * signatures and time-stamp tokens carry it: read into its parts, verified one
 * signer at a time, and built.
 *
 * **Reading verifies nothing.** A message that ::gcert_cms_parse accepts says
 * nothing about who made it or whether its signatures are good; that is
 * ::gcert_cms_verify_signer.
 *
 * **Three questions, three answers.** Whether the content is what was signed
 * (::GCERT_CmsSignerReport::integrity), whether the signature verifies with the
 * signer's certificate (::GCERT_CmsSignerReport::signature), and whether that
 * certificate is to be trusted. The first two are reported here and are never
 * folded into one. **The third is not answered here**: the caller runs
 * ::gcert_chain_build on the certificate the report names, with the
 * certificates and revocation information the message carries, at the time it
 * chooses. A signature that verifies under a certificate nobody vouches for
 * proves only that whoever made it held the key.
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
 * Encrypted messages, EnvelopedData and AuthEnvelopedData, are envelope.h.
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
 * breaking a good signature. ::gcert_cms_verify_signer tries the first, then
 * the second, and says when it was the second
 * (::GCERT_CMS_NOTE_SIGNED_AS_SENT). Without signed attributes the signature
 * is over the content itself.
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
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/x509.h>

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
  const unsigned char * revocation_archival; ///< The value of the signed Adobe revocationInfoArchival attribute, in DER within @p signed_input; NULL unless it is there once with one value. Read it with ::gcert_cms_archived_revocation_next.
  size_t revocation_archival_len;  ///< Length of @p revocation_archival.
  int revocation_archival_bad;     ///< 1 when the attribute is repeated or has not one value.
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

/* ---- Verification --------------------------------------------------- */

/** Whether the content is the content that was signed. */
typedef enum GCERT_CmsIntegrity {
  GCERT_CMS_INTEGRITY_NOT_CHECKABLE = 0, ///< There was nothing to compare; the problem bits say why.
  GCERT_CMS_INTEGRITY_INTACT,            ///< The content's digest is the signed message-digest attribute, or, without signed attributes, the signature over the content verifies.
  GCERT_CMS_INTEGRITY_ALTERED            ///< The content's digest is not the message-digest attribute.
} GCERT_CmsIntegrity;

/**
 * Whether the signature verifies with the signer's certificate.
 *
 * ::GCERT_CMS_SIGNATURE_VERIFIES alone never means that the caller's content
 * was signed: a signature over signed attributes verifies over another
 * content, or over none given. Ask for GCERT_CmsSignerReport::integrity to be
 * ::GCERT_CMS_INTEGRITY_INTACT as well.
 */
typedef enum GCERT_CmsSignature {
  GCERT_CMS_SIGNATURE_NOT_CHECKED = 0, ///< No answer: no one certificate, no content where the signature is over it, or content or a digest given that could not be what is asked about (::GCERT_CMS_PROBLEM_CONTENT_CONFLICT, ::GCERT_CMS_PROBLEM_CONTENT_OTHER_DIGEST).
  GCERT_CMS_SIGNATURE_VERIFIES,        ///< It verifies, and nothing the standards require of the signer is wrong.
  GCERT_CMS_SIGNATURE_FAILS,           ///< It does not verify, or a rule that makes it invalid was broken.
  GCERT_CMS_SIGNATURE_UNSUPPORTED      ///< An algorithm or a structure this library does not do: it says nothing about the signature.
} GCERT_CmsSignature;

/*
 * The bits of GCERT_CmsSignerReport::problems. Where one of them applies, the
 * signature is not reported as verifying, except for
 * ::GCERT_CMS_PROBLEM_CONTENT_MISSING, where nothing was given to pass over
 * and a signature over signed attributes can still be checked.
 */
/** The SignerInfo was not understood: unsupported (::GCERT_CmsSigner::understood). */
#define GCERT_CMS_PROBLEM_NOT_UNDERSTOOD 0x00000001u
/** ::GCERT_CmsSigner::faults is not 0: fails. */
#define GCERT_CMS_PROBLEM_FAULTS 0x00000002u
/** The signature algorithm, or its parameters, or the key's size, is not one this verifies: unsupported. */
#define GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED 0x00000004u
/** The digest algorithm is not one this computes: unsupported. */
#define GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED 0x00000008u
/** signatureAlgorithm names another digest than digestAlgorithm, or digestAlgorithm is not the one the signature algorithm requires: fails. */
#define GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH 0x00000010u
/** signatureAlgorithm is not one the certificate's key makes: fails. */
#define GCERT_CMS_PROBLEM_KEY_MISMATCH 0x00000020u
/** No certificate offered is the one the signer names: not checked. */
#define GCERT_CMS_PROBLEM_NO_CERTIFICATE 0x00000040u
/** More than one certificate is named by the signer identifier and the signed attributes do not say which: not checked. Give the right one in GCERT_CmsVerifyInput::signer_certificate. */
#define GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE 0x00000080u
/** GCERT_CmsVerifyInput::signer_certificate is not the one the signer names: not checked. */
#define GCERT_CMS_PROBLEM_WRONG_CERTIFICATE 0x00000100u
/** The signature is empty or all zero octets, as a placeholder is: fails. */
#define GCERT_CMS_PROBLEM_ZERO_SIGNATURE 0x00000200u
/** The signature does not verify: fails. */
#define GCERT_CMS_PROBLEM_BAD_SIGNATURE 0x00000400u
/** signingCertificate or signingCertificateV2 (RFC 5035) names another certificate than the one used: fails. */
#define GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE 0x00000800u
/** One of those attributes is not of its ASN.1 type: fails. */
#define GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_MALFORMED 0x00001000u
/** One of those attributes uses a certificate hash this does not compute, so what it requires cannot be checked: unsupported. */
#define GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_UNSUPPORTED 0x00002000u
/** CMSAlgorithmProtection (RFC 6211) is malformed or does not hold the SignerInfo's algorithms: fails. */
#define GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION 0x00004000u
/**
 * A signer without signed attributes whose content is itself a SET of
 * attributes, in DER or any other BER form, with content-type and
 * message-digest: what a signature over signed
 * attributes looks like once they are stripped and passed off as the content.
 * Fails. It is looked for where the content itself is at hand; a caller that
 * gives only a digest has to know what it hashed.
 */
#define GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES 0x00008000u
/** The message is detached and neither the content nor its digest was given. */
#define GCERT_CMS_PROBLEM_CONTENT_MISSING 0x00010000u
/** The content or a digest was given for a message that carries its content: which was meant is not guessed. */
#define GCERT_CMS_PROBLEM_CONTENT_CONFLICT 0x00020000u
/** The digest given is of another algorithm than the signer's. */
#define GCERT_CMS_PROBLEM_CONTENT_OTHER_DIGEST 0x00040000u

/*
 * The bits of GCERT_CmsSignerReport::weaknesses. A weak signature still
 * verifies, so that an old one can be told from a forged one; whether to rely
 * on it is the caller's to decide. The path check refuses the same weaknesses
 * in a certificate chain.
 */
/** The digest is MD5 or SHA-1. */
#define GCERT_CMS_WEAK_DIGEST 0x01u
/** The digest is MD5, for which collisions cost nothing (RFC 6151): set
 *  beside ::GCERT_CMS_WEAK_DIGEST, to tell it from SHA-1. */
#define GCERT_CMS_WEAK_MD5 0x08u
/** The RSA modulus is shorter than ::GCERT_X509_RSA_MIN_BITS. */
#define GCERT_CMS_WEAK_RSA_KEY 0x02u
/** The digest is too short for an ML-DSA or SLH-DSA key's security level (RFC 9882 3.3, RFC 9814 4). */
#define GCERT_CMS_WEAK_DIGEST_FOR_KEY 0x04u

/* The bits of GCERT_CmsSignerReport::notes: worth knowing, and none of them
 * changes an answer unless a flag asks. */
/** The signature is over the signed attributes as they were sent, not their DER encoding, which RFC 5652 5.4 requires. */
#define GCERT_CMS_NOTE_SIGNED_AS_SENT 0x01u
/** digestAlgorithms does not list the signer's digest algorithm (RFC 5652 5.3 says it SHOULD). */
#define GCERT_CMS_NOTE_DIGEST_NOT_LISTED 0x02u
/** The certificate has a keyUsage with neither digitalSignature nor nonRepudiation (RFC 5280 4.2.1.3). */
#define GCERT_CMS_NOTE_KEY_USAGE 0x04u
/** More than one certificate matched the signer identifier, and a signing certificate attribute said which one. */
#define GCERT_CMS_NOTE_SEVERAL_CERTIFICATES 0x08u

/** For GCERT_CmsVerifyInput::flags: verify over GCERT_CmsSigner::signed_input only, as RFC 5652 has it. */
#define GCERT_CMS_VERIFY_STRICT_DER 0x01u

/** What ::gcert_cms_verify_signer is given beside the message. Zero it, then set what applies. */
typedef struct GCERT_CmsVerifyInput {
  const void * content;          ///< The content of a detached message; NULL when not given. For empty content, any non-NULL pointer and a length of 0.
  size_t content_len;            ///< Length of @p content.
  const void * content_digest;   ///< Instead of @p content, its digest, for a caller that hashed it in pieces; NULL when not given.
  size_t content_digest_len;     ///< Length of @p content_digest, which must be that of @p content_hash.
  uint32_t content_hash;         ///< The digest's algorithm, a ::GSEC_RSA_SHA256 or other id; 0 without a digest.
  const void * signer_certificate; ///< The one certificate to consider, in DER; NULL to search the message's and @p certificates.
  size_t signer_certificate_len; ///< Length of @p signer_certificate.
  const GCERT_CmsValue * certificates; ///< Further certificates to search, in DER; NULL when there are none.
  size_t certificate_count;      ///< How many.
  unsigned flags;                ///< 0 or ::GCERT_CMS_VERIFY_STRICT_DER.
} GCERT_CmsVerifyInput;

/** What ::gcert_cms_verify_signer found. */
typedef struct GCERT_CmsSignerReport {
  GCERT_CmsIntegrity integrity;  ///< The content.
  GCERT_CmsSignature signature;  ///< The signature. Integrity means nothing unless this is ::GCERT_CMS_SIGNATURE_VERIFIES: the digest it compares with is only signed if the signature is good.
  unsigned problems;             ///< `GCERT_CMS_PROBLEM_*` bits.
  unsigned weaknesses;           ///< `GCERT_CMS_WEAK_*` bits.
  unsigned notes;                ///< `GCERT_CMS_NOTE_*` bits.
  uint32_t hash;                 ///< digestAlgorithm as a ::GSEC_RSA_SHA256 or other id; 0 when not one of those.
  uint32_t key;                  ///< The certificate's key kind, a ::GCERT_X509_RSA or other constant; 0 without a certificate.
  int pss;                       ///< 1 for an RSASSA-PSS signature.
  const unsigned char * certificate; ///< The signer's certificate, in DER, in the message or in what was passed in; NULL when none was chosen. This is what to build a path from.
  size_t certificate_len;        ///< Length of @p certificate.
  size_t unreadable_certificates; ///< Certificates searched that ::gcert_x509_parse does not read, and so could not be considered.
  int has_signing_certificate;   ///< 1 with a signingCertificate attribute (SHA-1).
  int has_signing_certificate_v2; ///< 1 with a signingCertificateV2 attribute.
  int has_algorithm_protection;  ///< 1 with a CMSAlgorithmProtection attribute.
  size_t further_signing_certificates; ///< Certificates a signing certificate attribute lists after the signer's, which RFC 5035 says limit the ones a path may use. The path check does not apply them; the attribute is in GCERT_CmsSigner::signed_input.
} GCERT_CmsSignerReport;

/**
 * @brief Check one signer's signature and the content's digest.
 *
 * The signer's certificate is the one its identifier names (RFC 5652 5.3):
 * by issuer, compared as ::gcert_x509_name_equal does, and serial number, or
 * by subject key identifier. It is looked for in the message's certificates
 * and in GCERT_CmsVerifyInput::certificates, identical copies counting once.
 *
 * The signature algorithms are RSA with PKCS #1 v1.5 and with PSS, ECDSA on
 * P-256, P-384, P-521 and the Brainpool curves P256r1, P384r1 and P512r1,
 * Ed25519, Ed448 (with SHAKE256, RFC 8419), ML-DSA and SLH-DSA; the digests MD5, SHA-1,
 * SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224 to SHA3-512, SHAKE128 and
 * SHAKE256. MD5, SHA-1 and short RSA keys verify and are
 * reported in GCERT_CmsSignerReport::weaknesses. A signer without signed
 * attributes under Ed25519, Ed448, ML-DSA or SLH-DSA signs the content itself, which
 * a digest cannot stand in for. A certificate whose key is under
 * id-RSASSA-PSS (::GCERT_X509_RSA_PSS) verifies only an RSASSA-PSS signature
 * within what that key is limited to.
 *
 * **A message's signers are independent**: each is asked about separately, and
 * a caller that requires all of them, or any of them, says so by what it does
 * with the answers. A message with no signers verifies nothing and is
 * ::GCERT_ERR_FORMAT here, so that a loop over none does not pass for success
 * when the first signer is asked for.
 *
 * @param cms The message.
 * @param index Which signer, below GCERT_CmsSignedData::signer_count.
 * @param input NULL for a message that carries its content and certificates.
 * @param report Receives the answers. Zeroed, so that nothing reads as good,
 *   on every result but ::GCERT_OK.
 * @return ::GCERT_OK when the report was made, **whatever it says**;
 *   ::GCERT_ERR_FORMAT for a message with no signer; ::GCERT_ERR_OOM; or
 *   ::GCERT_ERR_INVALID for a NULL or out-of-range argument, content and a
 *   digest both given, or a digest of the wrong length or unknown algorithm.
 */
GCERT_API GCERT_Result gcert_cms_verify_signer(const GCERT_Cms * cms,
    size_t index, const GCERT_CmsVerifyInput * input,
    GCERT_CmsSignerReport * report);

/**
 * @brief The signer's signature time-stamp attributes (RFC 3161 appendix A,
 * id-aa-signatureTimeStampToken), one attribute a call.
 *
 * Each value is a TimeStampToken, itself a CMS message over a TSTInfo, whose
 * imprint is of GCERT_CmsSigner::signature. **Nothing here verifies it.**
 * RFC 5652 puts no signature over it, so it is evidence only once verified.
 *
 * @param signer The signer.
 * @param cursor 0 to start; pass back what the last call left.
 * @param out Receives the attribute.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT when there are no more; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_cms_signature_timestamp_next(
    const GCERT_CmsSigner * signer, size_t * cursor,
    const GCERT_CmsAttribute ** out);

/**
 * @brief The revocation information of the signer's Adobe
 * revocationInfoArchival signed attribute (1.2.840.113583.1.1.8, ISO 32000-1
 * 12.8.3.3.2), one item a call.
 *
 * The CRLs and OCSP responses come with the message's own in
 * GCERT_CmsSignedData::revocations as evidence a path check can be given;
 * each is signed by its issuer and is worth what that check makes of it. For
 * ::GCERT_CMS_OTHER_REVOCATION, @c format is the OtherRevInfo type and
 * @c value the contents of its OCTET STRING.
 *
 * The first call reads the whole attribute, and each later one only the item
 * at the cursor, so going through all of them is linear in its length.
 *
 * @param signer The signer.
 * @param cursor 0 to start; pass back what the last call left. Another value
 *   is not a position in the attribute, and gives an error or an item that is
 *   not one of its.
 * @param out Receives the item, which points into the signer's signed_input.
 * @return ::GCERT_OK; ::GCERT_ERR_FORMAT when there are no more, and at once
 *   without the attribute; ::GCERT_ERR_CORRUPT when the attribute is not a
 *   RevocationInfoArchival, from the first call on, or appears twice; or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_cms_archived_revocation_next(
    const GCERT_CmsSigner * signer, size_t * cursor, GCERT_CmsRevocation * out);

/* ---- Building ------------------------------------------------------- */

/** One attribute with one value, to be put into a message. */
typedef struct GCERT_CmsNewAttribute {
  const void * type;  ///< Its object identifier's content octets.
  size_t type_len;    ///< Length of @p type.
  const void * value; ///< One whole value: in DER for a signed attribute.
  size_t value_len;   ///< Length of @p value.
} GCERT_CmsNewAttribute;

/** What is to be signed, when a caller's function does the signing. */
typedef struct GCERT_CmsSignRequest {
  uint32_t key;                  ///< The certificate's key kind, ::GCERT_X509_RSA or another.
  uint32_t hash;                 ///< The digest algorithm, a ::GSEC_RSA_SHA256 or other id.
  int pss;                       ///< 1 to sign with RSASSA-PSS, with @p mgf_hash and @p salt_len.
  const unsigned char * digest;  ///< The digest of @p message under @p hash: what an RSA or ECDSA signer signs.
  size_t digest_len;             ///< Length of @p digest.
  const unsigned char * message; ///< What an Ed25519, Ed448, ML-DSA or SLH-DSA signer signs: the signed attributes, or the content without them.
  size_t message_len;            ///< Length of @p message.
  uint32_t mgf_hash;             ///< With @p pss, the digest MGF1 is built on (a SHAKE is its own mask function): @p hash, unless the certificate's ::GCERT_X509_RSA_PSS key names another.
  size_t salt_len;               ///< With @p pss, the salt's length: the digest's, or the longer one such a key asks for.
} GCERT_CmsSignRequest;

/**
 * @brief Sign for ::gcert_cms_sign: a smart card, a hardware module or a
 * signing service.
 *
 * Write the signature as the message is to carry it: for ECDSA the DER
 * ECDSA-Sig-Value.
 *
 * @return ::GCERT_OK, or any other result, which ::gcert_cms_sign returns.
 */
typedef GCERT_Result (*GCERT_CmsSignFunction)(void * context,
    const GCERT_CmsSignRequest * request, void * signature, size_t capacity,
    size_t * signature_len);

/** Sign with RSASSA-PSS rather than PKCS #1 v1.5. */
#define GCERT_CMS_SIGN_PSS 0x01u
/** Name the signer by subject key identifier, not issuer and serial number. */
#define GCERT_CMS_SIGN_BY_KEY_ID 0x02u
/** No signed attributes: the signature is over the content. Only for id-data. */
#define GCERT_CMS_SIGN_NO_ATTRIBUTES 0x04u
/** Leave out signingCertificateV2, which CAdES and PAdES require. */
#define GCERT_CMS_SIGN_NO_SIGNING_CERTIFICATE 0x08u
/** Leave out CMSAlgorithmProtection, which RFC 8933 recommends. */
#define GCERT_CMS_SIGN_NO_ALGORITHM_PROTECTION 0x10u
/**
 * For an Ed448 signer with signed attributes: name the digest id-shake256,
 * with no parameters. RFC 8419 section 3.1 requires id-shake256-len with 512,
 * which is what is written without this; OpenSSL 3.5 reads only id-shake256.
 * The digest and the signature are the same. Ignored for every other signer.
 */
#define GCERT_CMS_SIGN_SHAKE256_WITHOUT_LENGTH 0x20u

/**
 * @brief One signer of a message to be built. Zero it, then set what applies.
 *
 * The signature comes from exactly one of @p key, @p sign and @p signature.
 *
 * The signed attributes are content-type, message-digest,
 * signingCertificateV2 and CMSAlgorithmProtection, signing-time when asked
 * for, and the caller's own: CAdES baseline B-B wants a signing time, and
 * PAdES, which records it elsewhere, forbids one.
 */
typedef struct GCERT_CmsNewSigner {
  const void * certificate;   ///< The signer's certificate, in DER. Required; it is put into the message.
  size_t certificate_len;     ///< Length of @p certificate.
  uint32_t hash;              ///< A ::GSEC_RSA_SHA224 to ::GSEC_RSA_SHAKE256 id (SHA-2, SHA-3 or SHAKE), or 0 for the key's usual one.
  unsigned flags;             ///< `GCERT_CMS_SIGN_*` bits.
  int has_signing_time;       ///< 1 to add the signing-time attribute.
  int64_t signing_time;       ///< Seconds since 1970-01-01 UTC; this library has no clock.
  const GCERT_CmsNewAttribute * signed_attributes; ///< Further signed attributes. Those this library writes itself are refused.
  size_t signed_attribute_count; ///< How many.
  const GCERT_CmsNewAttribute * unsigned_attributes; ///< Unsigned attributes, such as a time-stamp already had.
  size_t unsigned_attribute_count; ///< How many.
  const GCERT_Key * key;      ///< The private key, or NULL.
  GCERT_CmsSignFunction sign; ///< A function that signs, or NULL.
  void * sign_context;        ///< Passed to @p sign.
  const void * signature;     ///< A signature already made, or NULL: the second phase of ::gcert_cms_signed_attributes.
  size_t signature_len;       ///< Length of @p signature.
} GCERT_CmsNewSigner;

/** The content a message is to be built over. Zero it, then set what applies. */
typedef struct GCERT_CmsNewContent {
  const void * type;     ///< eContentType's content octets; NULL for id-data.
  size_t type_len;       ///< Length of @p type.
  const void * data;     ///< The content, or NULL when only its digest is given.
  size_t data_len;       ///< Length of @p data.
  const void * digest;   ///< Instead of @p data, its digest, for a detached message.
  size_t digest_len;     ///< Length of @p digest.
  uint32_t digest_hash;  ///< The digest's algorithm, which every signer must then use.
  int detached;          ///< 1 to leave the content out of the message.
} GCERT_CmsNewContent;

/** A message to be built. */
typedef struct GCERT_CmsNewMessage {
  GCERT_CmsNewContent content;        ///< What is signed.
  const GCERT_CmsNewSigner * signers; ///< The signers.
  size_t signer_count;                ///< At least 1.
  const GCERT_CmsValue * certificates; ///< Certificates to carry beside the signers', in DER: the rest of their chains.
  size_t certificate_count;           ///< How many.
  const GCERT_CmsValue * crls;        ///< CRLs, in DER.
  size_t crl_count;                   ///< How many.
  const GCERT_CmsValue * ocsp_responses; ///< OCSPResponses, in DER, carried as RFC 5940 says.
  size_t ocsp_response_count;         ///< How many.
} GCERT_CmsNewMessage;

/**
 * @brief Build and sign a SignedData message, in DER.
 *
 * The result is a ContentInfo, the SETs in X.690's order, so **the order of
 * the signers in it need not be the order given**. Each certificate is carried
 * once. The version numbers are RFC 5652's.
 *
 * Before it is returned the message is read back and every signer verified as
 * ::gcert_cms_verify_signer does, under ::GCERT_CMS_VERIFY_STRICT_DER: a
 * signature that does not verify, whoever made it, is not handed out.
 *
 * MD5 and SHA-1 are not signed with. SHA-224, SHA-256, SHA-384, SHA-512,
 * SHA3-224 to SHA3-512, SHAKE128 (32 octets) and SHAKE256 (64) are. An RSA
 * key takes a SHAKE only with ::GCERT_CMS_SIGN_PSS, as RSASSA-PSS-SHAKE, and
 * Ed25519 takes SHA-512 only and Ed448 SHAKE256 only. The default is SHA-256
 * for RSA, P-256 and brainpoolP256r1, SHAKE256 for Ed448,
 * SHA-384 for P-384 and brainpoolP384r1, SHA-512 for P-521, brainpoolP512r1,
 * Ed25519 and ML-DSA, and for SLH-DSA
 * the hash of its set: SHA-256 or SHA-512, SHAKE128 or SHAKE256. A callback is
 * given a digest under any of these. Under ML-DSA and SLH-DSA a digest too
 * short for the key is refused, and ML-DSA without signed attributes takes
 * SHA-512 only (RFC 9882 3.3).
 *
 * A key under id-RSASSA-PSS signs with RSASSA-PSS, with or without
 * ::GCERT_CMS_SIGN_PSS. One limited to SHA-1, as the digest or for the mask,
 * is not signed with. One limited by parameters signs under their digest,
 * which is its default, with their mask digest and no shorter a salt than
 * they ask; another digest is refused, and so is a SHAKE.
 *
 * Every certificate, CRL and OCSPResponse given is read as
 * ::gcert_x509_parse, gcert_crl_parse (under the default limits) and
 * gcert_ocsp_parse read one, and must be DER.
 *
 * @param allocator NULL for the default. The result comes from it.
 * @param message What to build.
 * @param out Receives the message, to be freed with
 *   ::gcert_cms_encoding_free; NULL on any failure.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for arguments that do not go
 *   together, or a certificate, CRL, OCSPResponse or attribute that is not
 *   what it has to be; ::GCERT_ERR_UNSUPPORTED for a key or digest this does
 *   not sign with, or a certificate, CRL or response its parser does not
 *   read (an OCSPResponse that is not a successful basic one);
 *   ::GCERT_ERR_CORRUPT and others as ::gcert_x509_parse gives them for a
 *   signer's certificate; ::GCERT_ERR_MISMATCH when the key is not the
 *   certificate's or a signature does not verify; ::GCERT_ERR_LIMIT;
 *   ::GCERT_ERR_IO; ::GCERT_ERR_OOM; or what the signing function returned.
 */
GCERT_API GCERT_Result gcert_cms_sign(const GCERT_Allocator * allocator,
    const GCERT_CmsNewMessage * message, unsigned char ** out, size_t * out_len);

/**
 * @brief The first phase of signing elsewhere: the signed attributes, to be
 * signed.
 *
 * Sign the digest (RSA, ECDSA), or the returned octets themselves (Ed25519,
 * Ed448, ML-DSA, SLH-DSA), at any later time; then call ::gcert_cms_sign with the
 * same content and signer and the signature in
 * GCERT_CmsNewSigner::signature. The attributes are made again from the same
 * inputs, octet for octet, so nothing else is kept between the two: a
 * signature over anything else is ::GCERT_ERR_MISMATCH.
 *
 * @param allocator NULL for the default.
 * @param content What will be signed.
 * @param signer The signer; its source of a signature is not looked at, and
 *   ::GCERT_CMS_SIGN_NO_ATTRIBUTES is ::GCERT_ERR_INVALID.
 * @param out Receives the DER SET OF encoding, to be freed with
 *   ::gcert_cms_encoding_free.
 * @param out_len Receives its length.
 * @param digest Receives its digest; room for 64 octets. NULL if not wanted.
 * @param digest_len Receives the digest's length. NULL exactly when @p digest
 *   is.
 * @return As ::gcert_cms_sign.
 */
GCERT_API GCERT_Result gcert_cms_signed_attributes(
    const GCERT_Allocator * allocator, const GCERT_CmsNewContent * content,
    const GCERT_CmsNewSigner * signer, unsigned char ** out, size_t * out_len,
    unsigned char * digest, size_t * digest_len);

/**
 * @brief Add an unsigned attribute to one signer of a message already made:
 * a time-stamp over its signature, for one.
 *
 * Only the encodings that enclose the change are rewritten, with definite
 * lengths and their SETs in order; everything else, the signed attributes
 * among it, is copied octet for octet, so no signature is disturbed, and a
 * DER message stays DER when the value given is DER. A BER value is taken,
 * since a time-stamp token may be one, and is carried as it is. Zero padding after the message is dropped. **The
 * signers may come out in another order.**
 *
 * @param allocator NULL for the default.
 * @param message The message.
 * @param len Its length.
 * @param signer Which signer, by its place in @p message as
 *   ::gcert_cms_parse lists it.
 * @param attribute The attribute; its value is put in as given. A type that
 *   may only be signed (content-type, message-digest, signing-time, the two
 *   signing certificate attributes, CMSAlgorithmProtection,
 *   revocationInfoArchival) is ::GCERT_ERR_INVALID.
 * @param limits NULL for the defaults, as ::gcert_cms_parse takes them.
 * @param out Receives the new message, to be freed with
 *   ::gcert_cms_encoding_free; NULL on any failure.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; what ::gcert_cms_parse returns for a message it does
 *   not read; ::GCERT_ERR_INVALID; ::GCERT_ERR_LIMIT; or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_cms_add_unsigned_attribute(
    const GCERT_Allocator * allocator, const void * message, size_t len,
    size_t signer, const GCERT_CmsNewAttribute * attribute,
    const GCERT_Limits * limits, unsigned char ** out, size_t * out_len);

/**
 * @brief Write the value of an Adobe revocationInfoArchival attribute, to be
 * given as a signed attribute of type 1.2.840.113583.1.1.8.
 *
 * @param allocator NULL for the default.
 * @param crls CRLs in DER; NULL when there are none.
 * @param crl_count How many.
 * @param ocsp_responses OCSPResponses in DER; NULL when there are none.
 * @param ocsp_response_count How many.
 * @param out Receives the value, to be freed with ::gcert_cms_encoding_free.
 * @param out_len Receives its length.
 * @return ::GCERT_OK; ::GCERT_ERR_INVALID for one that is not DER or not what
 *   it is given as; ::GCERT_ERR_UNSUPPORTED, as ::gcert_cms_sign;
 *   ::GCERT_ERR_LIMIT or ::GCERT_ERR_OOM.
 */
GCERT_API GCERT_Result gcert_cms_revocation_archival(
    const GCERT_Allocator * allocator, const GCERT_CmsValue * crls,
    size_t crl_count, const GCERT_CmsValue * ocsp_responses,
    size_t ocsp_response_count, unsigned char ** out, size_t * out_len);

/**
 * @brief Free what the building functions returned.
 *
 * @param allocator The one that call was given.
 * @param data What it returned. NULL is allowed.
 */
GCERT_API void gcert_cms_encoding_free(const GCERT_Allocator * allocator,
    unsigned char * data);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CMS_H */
