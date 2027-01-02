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
 * @file core.h
 *
 * Result codes, limits, and the version this build reports.
 *
 * No function here, and no function in this library, formats key material
 * into a string. ::gcert_result_string returns one of a fixed set of static
 * strings. There is no `_dump` for a key, a private scalar, or a derived
 * secret: that would be a disclosure primitive with a test suite guaranteeing
 * it works. See documentation/design.md.
 *
 * This is the result vocabulary of the certificate library. The primitives
 * under it return `GSEC_Result`, and nothing here converts one to the other
 * implicitly: a verification that fails is `GCERT_ERR_MISMATCH` whichever
 * library said so.
 */

#ifndef GHOTI_IO_GCERT_CORE_H
#define GHOTI_IO_GCERT_CORE_H

#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of an operation.
 *
 * Zero is success. ::GCERT_RESULT_COUNT closes the enum so a test can check
 * the string table is complete.
 *
 * ::GCERT_ERR_MISMATCH is the one addition to the suite's fixed vocabulary.
 * A tag, a MAC, or a signature that does not match is the answer a
 * cryptographic check exists to give. Folding it into ::GCERT_ERR_INVALID
 * would make "the caller passed NULL" and "the tag is wrong" one result,
 * and a missing `!` on a boolean would make the wrong tag look like success.
 * Verification returns this status. It does not return a boolean.
 */
typedef enum {
  GCERT_OK = 0,          ///< The operation succeeded.
  GCERT_ERR_IO,          ///< A read, write, or the entropy source failed.
  GCERT_ERR_FORMAT,      ///< Well-formed bytes, but not a format handled here.
  GCERT_ERR_UNSUPPORTED, ///< The format is known and the feature is not
                        ///< implemented.
  GCERT_ERR_LIMIT,       ///< A ::GCERT_Limits field was exceeded.
  GCERT_ERR_CORRUPT,     ///< The bytes are not a valid encoding of this format.
  GCERT_ERR_OOM,         ///< The allocator returned NULL.
  GCERT_ERR_INVALID,     ///< A caller-supplied argument is wrong.
  GCERT_ERR_INTERNAL,    ///< The library's own invariant failed.
  GCERT_ERR_MISMATCH,    ///< A comparison, MAC, tag, or signature did not match.
  GCERT_RESULT_COUNT
} GCERT_Result;

/**
 * @brief Static description of a result code.
 *
 * The string is never NULL, never allocated, and never contains caller data.
 *
 * @param result The result code, including values outside the enum.
 * @return A static string.
 */
GCERT_API const char * gcert_result_string(GCERT_Result result);

/** Default ceiling on password-based derivation iterations. */
#define GCERT_PBE_ITERATIONS_DEFAULT 10000000u

/** Default for ::GCERT_Limits::max_policy_nodes. */
#define GCERT_POLICY_NODES_DEFAULT 1024u

/** Default for ::GCERT_Limits::max_trust_anchors. */
#define GCERT_TRUST_ANCHORS_DEFAULT 4096u

/** Default for ::GCERT_Limits::max_ocsp_singles. */
#define GCERT_OCSP_SINGLES_DEFAULT 256u

/** Default for ::GCERT_Limits::max_ocsp_certs. */
#define GCERT_OCSP_CERTS_DEFAULT 4u

/** Default for ::GCERT_Limits::max_crl_bytes: 64 MiB. */
#define GCERT_CRL_BYTES_DEFAULT (64u * 1024u * 1024u)

/** Default for ::GCERT_Limits::max_crl_entries. */
#define GCERT_CRL_ENTRIES_DEFAULT 4000000u

/** Default for ::GCERT_Limits::max_crl_weak_work. */
#define GCERT_CRL_WEAK_WORK_DEFAULT (1u << 16)

/** Default for ::GCERT_Limits::max_store_bytes: 256 MiB. */
#define GCERT_STORE_BYTES_DEFAULT (256u * 1024u * 1024u)

/** Default for ::GCERT_Limits::max_store_entries. */
#define GCERT_STORE_ENTRIES_DEFAULT 65536u

/** Default for ::GCERT_Limits::max_pkcs12_decryptions: the eight certificates
 * ::GCERT_Pkcs12 holds, each in an encrypted part of its own, and the key. */
#define GCERT_PKCS12_DECRYPTIONS_DEFAULT 9u

/** Default for ::GCERT_Limits::max_cms_bytes: 64 MiB. */
#define GCERT_CMS_BYTES_DEFAULT (64u * 1024u * 1024u)

/** Default for ::GCERT_Limits::max_cms_depth. */
#define GCERT_CMS_DEPTH_DEFAULT 64u

/** The most ::GCERT_Limits::max_cms_depth is taken as: a larger value is this
 * one, so that no setting lets a message exhaust the stack. */
#define GCERT_CMS_DEPTH_MAX 128u

/** Default for ::GCERT_Limits::max_cms_elements. */
#define GCERT_CMS_ELEMENTS_DEFAULT 16000000u

/** Default for ::GCERT_Limits::max_cms_entries. */
#define GCERT_CMS_ENTRIES_DEFAULT 16384u

/** Default for ::GCERT_Limits::min_cms_tag_len. */
#define GCERT_CMS_MIN_TAG_LEN_DEFAULT 8u

/**
 * @brief Caps on quantities a file can ask the library to spend, and the floor
 * under what it may ask to be trusted with.
 *
 * NULL at a call means these defaults.
 */
typedef struct GCERT_Limits {
  /**
   * Most password-based derivation iterations a file may ask for, for
   * ::gcert_pkcs8_decrypt and ::gcert_pkcs12_open. Default
   * ::GCERT_PBE_ITERATIONS_DEFAULT.
   *
   * The iteration count comes out of the file, so it is an attacker's
   * number when the file is. One PBKDF2-HMAC-SHA256 iteration is a little
   * under a microsecond on a current x86-64 core, so the default ceiling is
   * eight to ten seconds of CPU for one derivation of one block. The file
   * also picks the digest and, through the key's length, the number of
   * blocks: HMAC-SHA-1 and HMAC-SHA3-224 need two for a 32-octet key, and
   * the slowest of them takes about 25 seconds at the ceiling. An encrypted
   * message's password recipients (::gcert_cms_decrypt, which takes the
   * ceiling given to the parse) are held to it one recipient at a time: a
   * caller that tries a password on each in turn pays it once for each, and
   * a message holds up to @p max_cms_entries of them. A caller that opens
   * files it did not create -
   * a server, anything unattended - wants this much lower; a few hundred
   * thousand covers every file a tool in this decade writes.
   */
  uint32_t max_pbe_iterations;
  /**
   * Most parts of one archive ::gcert_pkcs12_open decrypts: its encrypted
   * SafeContents and its shrouded key bag, each of which names a derivation
   * of its own, up to @p max_pbe_iterations. Without this the iteration cap
   * bounds each and not the call. The MAC, checked first, is one derivation
   * beside these. Default ::GCERT_PKCS12_DECRYPTIONS_DEFAULT; 0 means the
   * default. An archive with more is ::GCERT_ERR_LIMIT, before the one past
   * the cap is derived.
   */
  uint32_t max_pkcs12_decryptions;
  /**
   * Most anchors a ::GCERT_TrustStore holds. Default
   * ::GCERT_TRUST_ANCHORS_DEFAULT, which is several times the size of any
   * operating system's root list. A caller that loads a file it did not
   * write wants this no higher than it needs. 0 means the default.
   */
  uint32_t max_trust_anchors;
  /**
   * Largest file ::gcert_trust_add_file reads, in bytes. Default 16 MiB;
   * 0 means the default.
   */
  uint32_t max_trust_file_bytes;
  /**
   * Most certificates ::gcert_chain_build takes in its pool, the ones a peer
   * sent. More is ::GCERT_ERR_LIMIT, not a silent truncation. Default 32;
   * 0 means the default.
   */
  uint32_t max_chain_pool;
  /**
   * Most signature verifications and path validations one
   * ::gcert_chain_build may spend looking for a path. A pool of
   * cross-signed certificates has exponentially many candidate paths, and
   * each step costs a public-key operation; this is what bounds a hostile
   * peer. Default 256; 0 means the default. Exceeding it is
   * ::GCERT_ERR_LIMIT.
   */
  uint32_t max_chain_attempts;
  /**
   * Most nodes one certificate policy tree (RFC 5280 section 6.1's
   * valid_policy_tree) may create, for ::gcert_x509_path_policy and every
   * function that validates a path. Policy mappings can double the tree at
   * each certificate, so a hostile CA can ask for an exponential one; every
   * node created counts, including ones later pruned. Default
   * ::GCERT_POLICY_NODES_DEFAULT, many times what a bridged federal PKI
   * needs; 0 means the default. Exceeding it is ::GCERT_ERR_LIMIT.
   */
  uint32_t max_policy_nodes;
  /**
   * Most SingleResponses ::gcert_ocsp_check walks in one OCSP response.
   * Every entry is read, because two entries for one certificate that
   * disagree make the response unusable, so the walk cannot stop at the
   * first match. Walking past this many is ::GCERT_ERR_LIMIT from the check,
   * and the response unusable; the entries are walked only once the signer,
   * the responder's revocation and the nonce have passed, and a check that
   * decides before then reads no further. Default ::GCERT_OCSP_SINGLES_DEFAULT; 0 means the default.
   */
  uint32_t max_ocsp_singles;
  /**
   * Most certificates ::gcert_ocsp_check reads from an OCSP response's
   * `certs` field, each a candidate delegated responder that costs a parse
   * and a signature check. The field is counted before any is parsed, and
   * more than this many is ::GCERT_ERR_LIMIT from the check, and the
   * response unusable; it is reached only when no local responder, the
   * issuer or the caller's responder signed, and a check that decides
   * before then reads no further. RFC 5019 2.2.2 asks for the responder's own
   * certificate there; real responses carry one or two. Default
   * ::GCERT_OCSP_CERTS_DEFAULT; 0 means the default.
   */
  uint32_t max_ocsp_certs;
  /**
   * Largest CRL ::gcert_crl_parse accepts, in bytes. Default
   * ::GCERT_CRL_BYTES_DEFAULT; 0 means the default. Larger is
   * ::GCERT_ERR_LIMIT. A CRL is not a certificate: the lists of large
   * public CAs run to megabytes, and since 2023 the CA/Browser Forum's
   * Baseline Requirements make CRLs, not OCSP, the mandatory source for
   * publicly trusted TLS certificates. Parsing is a view and costs nothing
   * per byte; what this bounds is the walk ::gcert_crl_index_build and an
   * unindexed ::gcert_crl_check make over the entries.
   */
  uint32_t max_crl_bytes;
  /**
   * Most entries ::gcert_crl_index_build puts in one index. Default
   * ::GCERT_CRL_ENTRIES_DEFAULT; 0 means the default. More is
   * ::GCERT_ERR_LIMIT, not a truncated index. The index holds 24 bytes per
   * entry on a 64-bit build, so the default bounds one at about 96 MB.
   */
  uint32_t max_crl_entries;
  /**
   * Most bytes one ::GCERT_RevocationStore holds: each entry's DER, and a
   * CRL's index beside it. Default ::GCERT_STORE_BYTES_DEFAULT; 0 means the
   * default. An entry that does not fit makes room by evicting others, in the
   * order ::GCERT_RevocationStore gives; a loaded entry in force is never
   * evicted, nor a permanent revocation that has verified. When what may go is
   * not enough, adding is ::GCERT_ERR_LIMIT.
   */
  uint32_t max_store_bytes;
  /**
   * Most entries one ::GCERT_RevocationStore holds, a CRL or an OCSP
   * response each. Default ::GCERT_STORE_ENTRIES_DEFAULT; 0 means the
   * default. Reached, it is enforced as @p max_store_bytes is.
   */
  uint32_t max_store_entries;
  /**
   * Largest input ::gcert_cms_parse takes, in bytes, padding included.
   * Default ::GCERT_CMS_BYTES_DEFAULT; 0 means the default. Larger is
   * ::GCERT_ERR_LIMIT.
   */
  uint32_t max_cms_bytes;
  /**
   * Deepest nesting ::gcert_cms_parse reads in a CMS message, the outermost
   * value being 1: the values it takes apart, and those of indefinite length
   * it walks to find their end. Default ::GCERT_CMS_DEPTH_DEFAULT; 0 means
   * the default; more than ::GCERT_CMS_DEPTH_MAX means that. Deeper is
   * ::GCERT_ERR_LIMIT.
   */
  uint32_t max_cms_depth;
  /**
   * Most value headers ::gcert_cms_parse reads, counting each time one is
   * read: the whole message is walked once, and an indefinite length is found
   * by walking what it holds, so nested ones are walked more than once. This is what bounds the time a hostile
   * message can take. Default ::GCERT_CMS_ELEMENTS_DEFAULT; 0 means the
   * default. More is ::GCERT_ERR_LIMIT.
   */
  uint32_t max_cms_elements;
  /**
   * Most list members ::gcert_cms_parse keeps, all lists together: digest
   * algorithms, certificates, CRLs, signers, attributes and attribute
   * values. This is what bounds the memory a message of many small members
   * can take. Default ::GCERT_CMS_ENTRIES_DEFAULT; 0 means the default. More
   * is ::GCERT_ERR_LIMIT.
   */
  uint32_t max_cms_entries;
  /**
   * The most work ::gcert_crl_check does reading again for lists signed with
   * SHA-1 that the policy does not allow. Each such list that could matter is
   * read together with all the others (see "Weak signatures" there). With n
   * the number of those others plus one, p the certificates of the pool and b
   * the signed bytes of the n lists, one such reading costs
   * (n + n*n/256) * (p + 1) + b/4096.
   * Default ::GCERT_CRL_WEAK_WORK_DEFAULT; 0 means the default. One such
   * reading is always made. Past the bound the lists are read in a fixed
   * order until it is reached: a revocation found by then is the answer, and
   * otherwise the check ends in ::GCERT_ERR_LIMIT and calls nothing good. It
   * bounds no other check: ::gcert_revocation_check_path has
   * GCERT_RevocationCheck::max_revocation_checks.
   */
  uint32_t max_crl_weak_work;
  /**
   * Shortest content tag, in octets, ::gcert_cms_decrypt accepts of an
   * AuthEnvelopedData, taken from the limits given to the parse. Default
   * ::GCERT_CMS_MIN_TAG_LEN_DEFAULT; 0 means the default. A shorter one is
   * ::GCERT_ERR_LIMIT, before any key is used. RFC 5084 allows AES-CCM tags of
   * 4 and 6 octets; set 4 to open them, and see "The content algorithm is not
   * authenticated" in envelope.h before doing so. A larger value holds the
   * sender to more: 16 takes only full tags.
   */
  uint32_t min_cms_tag_len;
} GCERT_Limits;

/**
 * @brief RSASSA-PSS-params (RFC 4055 3.1, RFC 8017 appendix A.2.3): what an
 * RSASSA-PSS signature was made with, or what a key allows.
 *
 * The mask generation function is MGF1, the only one the parameters name, and
 * the trailer field is 1. The digests are SHA-1, SHA-2 and SHA-3, as
 * ::GSEC_RSA_SHA256 and its siblings. In a signature @p salt_len is the salt's
 * length; in a key it is the shortest salt the key allows. A key whose
 * identifier has no parameters allows any, and is written here with @p hash 0.
 */
typedef struct GCERT_PssParams {
  uint32_t hash;     ///< The digest of the message; 0 for no parameters.
  uint32_t mgf_hash; ///< The digest MGF1 is built on.
  size_t salt_len;   ///< The salt's length in bytes, at most 512.
} GCERT_PssParams;

/**
 * @brief Fill in the default limits.
 *
 * @param limits Structure to populate. NULL is ignored.
 */
GCERT_API void gcert_limits_default(GCERT_Limits * limits);

/**
 * @brief This build's version, as the string the Makefile generated.
 *
 * @return A static string, never NULL. "0.0.0", or "0.0.0-dev" when BRANCH
 *   was overridden.
 */
GCERT_API const char * gcert_version_string(void);

/**
 * @brief This build's version, packed as ::GCERT_MAKE_VERSION packs it.
 *
 * @return `(major << 16) | (minor << 8) | patch`.
 */
GCERT_API unsigned gcert_version_number(void);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CORE_H */
