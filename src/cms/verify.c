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
 * Verifying one signer of a CMS message. See cms.h.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/identity.h>
#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include "../core/sec_result.h"
#include "../core/digest_int.h"
#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../pqsig/pqsig_int.h"
#include "../x509/signed.h"
#include "cms_int.h"
#include "../core/pss_int.h"

#include <string.h>

#define SEQUENCE 16u
#define INTEGER 2u
#define OCTET_STRING 4u

/* The problems that make a signature invalid, and those that leave it
 * unanswered. */
#define FAILS_ON (GCERT_CMS_PROBLEM_FAULTS | \
    GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH | GCERT_CMS_PROBLEM_KEY_MISMATCH | \
    GCERT_CMS_PROBLEM_ZERO_SIGNATURE | GCERT_CMS_PROBLEM_BAD_SIGNATURE | \
    GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE | \
    GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_MALFORMED | \
    GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION | \
    GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES)
#define UNSUPPORTED_ON (GCERT_CMS_PROBLEM_NOT_UNDERSTOOD | \
    GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED | \
    GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED | \
    GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_UNSUPPORTED)

/* ---- a Name from the message -------------------------------------------- */

/* A Name the message gives, with its digest, so that comparing it with each of
 * many certificates reads it once: the message may give a long one, and carry
 * many certificates. A long name can equal a short one (RFC 4518 ignores some
 * characters altogether), so the certificates that share its digest are read
 * against the shortest issuer already found equal to it, not against it: what
 * that costs is then bounded by the certificates' own sizes. */
typedef struct {
  const unsigned char * p;
  size_t len;
  unsigned char digest[32];
  int comparable; /* 0 for octets that are not a Name, which equals nothing */
  const unsigned char * same; /* the shortest issuer found equal to it, */
  size_t same_len;            /* or NULL */
} Name;

static void name_read(Name * n, const unsigned char * p, size_t len) {
  n->p = p;
  n->len = len;
  n->same = NULL;
  n->same_len = 0;
  n->comparable = gcert_dn_digest(p, len, n->digest) == GCERT_OK;
}

/* ::GCERT_OK when the Name is this certificate's issuer, as
 * ::gcert_x509_name_equal has it; else what that says. */
static GCERT_Result name_is_issuer(Name * n, const GCERT_X509 * cert) {
  unsigned char digest[32];
  GCERT_Result result;

  if (!n->comparable) {
    return GCERT_ERR_MISMATCH;
  }
  /* Names that are equal share a digest, so most that differ go no further. */
  if (!gcert_der_eq(n->p, n->len, cert->issuer, cert->issuer_len) &&
      (gcert_dn_digest(cert->issuer, cert->issuer_len, digest) != GCERT_OK ||
          !gcert_der_eq(digest, sizeof digest, n->digest,
              sizeof n->digest))) {
    return GCERT_ERR_MISMATCH;
  }
  result = gcert_x509_name_equal(n->same != NULL ? n->same : n->p,
      n->same != NULL ? n->same_len : n->len, cert->issuer, cert->issuer_len);
  if (result == GCERT_OK &&
      (n->same != NULL ? cert->issuer_len < n->same_len
                       : cert->issuer_len < n->len)) {
    n->same = cert->issuer;
    n->same_len = cert->issuer_len;
  }
  return result;
}

/* ---- RFC 5035 ----------------------------------------------------------- */

typedef enum {
  ESS_ABSENT,
  ESS_MATCH,
  ESS_MISMATCH,
  ESS_MALFORMED,
  ESS_UNSUPPORTED
} Ess;

/* One version of the attribute, read once for however many certificates are
 * held against it. */
typedef struct {
  Ess state; /* ESS_MATCH: there is something to compare */
  uint32_t hash;
  const unsigned char * digest;
  size_t digest_len;
  int has_issuer_serial;
  const unsigned char * serial; /* NULL for one no certificate has */
  size_t serial_len;
  Name issuer;
  size_t further; /* certificates listed after the signer's */
} SigningCertificate;

/* IssuerSerial: GeneralNames with the issuer as its one directoryName, and the
 * serial number. */
static Ess issuer_serial_read(const GCERT_Der * v, SigningCertificate * out) {
  const unsigned char * p = v->value;
  size_t left = v->value_len;
  GCERT_Der names;
  GCERT_Der name;
  GCERT_Der number;

  if (gcert_der_next(&p, &left, &names) != GCERT_OK ||
      !gcert_der_is(&names, GCERT_DER_UNIVERSAL, 1, SEQUENCE) ||
      gcert_der_next(&p, &left, &number) != GCERT_OK || left != 0 ||
      !gcert_der_is(&number, GCERT_DER_UNIVERSAL, 0, INTEGER)) {
    return ESS_MALFORMED;
  }
  p = names.value;
  left = names.value_len;
  if (gcert_der_next(&p, &left, &name) != GCERT_OK || left != 0 ||
      !gcert_der_is(&name, GCERT_DER_CONTEXT, 1, 4)) {
    return ESS_MALFORMED;
  }
  out->has_issuer_serial = 1;
  if (gcert_der_unsigned(&number, &out->serial, &out->serial_len) !=
      GCERT_OK) {
    out->serial = NULL;
  }
  name_read(&out->issuer, name.value, name.value_len);
  return ESS_MATCH;
}

/* One ESSCertID or ESSCertIDv2. */
static Ess cert_id_read(const GCERT_Der * v, int v2, SigningCertificate * out) {
  const unsigned char * p = v->value;
  size_t left = v->value_len;
  GCERT_Der item;

  out->hash = v2 ? GSEC_RSA_SHA256 : GSEC_RSA_SHA1;
  if (!gcert_der_is(v, GCERT_DER_UNIVERSAL, 1, SEQUENCE) ||
      gcert_der_next(&p, &left, &item) != GCERT_OK) {
    return ESS_MALFORMED;
  }
  if (v2 && gcert_der_is(&item, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    GCERT_CmsAlgorithm algorithm;
    const unsigned char * a = item.value;
    size_t n = item.value_len;
    GCERT_Der oid;
    if (gcert_der_next(&a, &n, &oid) != GCERT_OK) {
      return ESS_MALFORMED;
    }
    algorithm.oid = oid.value;
    algorithm.oid_len = oid.value_len;
    algorithm.parameters = n != 0 ? a : NULL;
    algorithm.parameters_len = n;
    out->hash = gcert_cms_hash_of(&algorithm);
    if (gcert_der_next(&p, &left, &item) != GCERT_OK) {
      return ESS_MALFORMED;
    }
  }
  if (!gcert_der_is(&item, GCERT_DER_UNIVERSAL, 0, OCTET_STRING)) {
    return ESS_MALFORMED;
  }
  out->digest = item.value;
  out->digest_len = item.value_len;
  if (left != 0) {
    if (gcert_der_next(&p, &left, &item) != GCERT_OK || left != 0 ||
        !gcert_der_is(&item, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      return ESS_MALFORMED;
    }
    if (issuer_serial_read(&item, out) != ESS_MATCH) {
      return ESS_MALFORMED;
    }
  }
  return out->hash != 0 ? ESS_MATCH : ESS_UNSUPPORTED;
}

static Ess signing_certificate_parse(const GCERT_CmsSigner * s, int v2,
    SigningCertificate * out) {
  GCERT_Der value;
  GCERT_Der certs;
  GCERT_Der first;
  const unsigned char * p;
  size_t left;
  int found = gcert_cms_attribute_value(s->signed_input, s->signed_input_len,
      v2 ? gcert_cms_oid_signing_certificate_v2
         : gcert_cms_oid_signing_certificate, &value);
  size_t n = 0;
  Ess result;

  if (found == 0) {
    return ESS_ABSENT;
  }
  if (found < 0 || !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return ESS_MALFORMED;
  }
  p = value.value;
  left = value.value_len;
  if (gcert_der_next(&p, &left, &certs) != GCERT_OK ||
      !gcert_der_is(&certs, GCERT_DER_UNIVERSAL, 1, SEQUENCE) ||
      certs.value_len == 0) {
    return ESS_MALFORMED;
  }
  if (left != 0) { /* policies */
    GCERT_Der policies;
    if (gcert_der_next(&p, &left, &policies) != GCERT_OK || left != 0 ||
        !gcert_der_is(&policies, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      return ESS_MALFORMED;
    }
  }
  p = certs.value;
  left = certs.value_len;
  if (gcert_der_next(&p, &left, &first) != GCERT_OK) {
    return ESS_MALFORMED;
  }
  result = cert_id_read(&first, v2, out);
  while (left != 0) {
    GCERT_Der another;
    if (gcert_der_next(&p, &left, &another) != GCERT_OK ||
        !gcert_der_is(&another, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      return ESS_MALFORMED;
    }
    n++;
  }
  out->further = n;
  return result;
}

/* Both versions, [0] with SHA-1 and [1] the v2. */
static void signing_certificates_read(const GCERT_CmsSigner * s,
    SigningCertificate out[2]) {
  int v2;

  memset(out, 0, 2u * sizeof *out);
  for (v2 = 0; v2 <= 1; v2++) {
    out[v2].state = signing_certificate_parse(s, v2, &out[v2]);
  }
}

/* Whether the attribute's first certificate is this one, in @p out. */
static GCERT_Result signing_certificate_match(SigningCertificate * a,
    const GCERT_X509 * cert, Ess * out) {
  unsigned char digest[GCERT_CMS_DIGEST_MAX];
  GCERT_Result result;

  *out = a->state;
  if (a->state != ESS_MATCH) {
    return GCERT_OK;
  }
  if (gcert_cms_hash(a->hash, cert->der, cert->der_len, digest) != GCERT_OK) {
    *out = ESS_UNSUPPORTED;
    return GCERT_OK;
  }
  if (!gcert_der_eq(a->digest, a->digest_len, digest,
          gcert_cms_hash_len(a->hash))) {
    *out = ESS_MISMATCH;
    return GCERT_OK;
  }
  if (!a->has_issuer_serial) {
    return GCERT_OK;
  }
  if (a->serial == NULL || !gcert_der_eq(a->serial, a->serial_len,
          cert->serial, cert->serial_len)) {
    *out = ESS_MISMATCH;
    return GCERT_OK;
  }
  result = name_is_issuer(&a->issuer, cert);
  if (result == GCERT_ERR_OOM) {
    return result;
  }
  if (result != GCERT_OK) {
    *out = ESS_MISMATCH;
  }
  return GCERT_OK;
}

/* Whether no signing certificate attribute speaks against this certificate,
 * and at least one speaks for it, in @p out. */
static GCERT_Result endorsed(SigningCertificate attributes[2],
    const GCERT_X509 * cert, int * out) {
  Ess v1 = ESS_ABSENT;
  Ess v2 = ESS_ABSENT;
  GCERT_Result result = signing_certificate_match(&attributes[0], cert, &v1);

  if (result == GCERT_OK) {
    result = signing_certificate_match(&attributes[1], cert, &v2);
  }
  *out = (v1 == ESS_MATCH || v2 == ESS_MATCH) &&
      (v1 == ESS_MATCH || v1 == ESS_ABSENT) &&
      (v2 == ESS_MATCH || v2 == ESS_ABSENT);
  return result;
}

/* ---- the signer's certificate ------------------------------------------- */

void gcert_cms_pick_add(GCERT_CmsPick * pick, const unsigned char * der,
    size_t len, int is_endorsed) {
  if (pick->first == NULL) {
    pick->first = der;
    pick->first_len = len;
  } else if (!gcert_der_eq(pick->first, pick->first_len, der, len)) {
    pick->several = 1;
  }
  if (is_endorsed) {
    if (pick->chosen == NULL) {
      pick->chosen = der;
      pick->chosen_len = len;
    } else if (!gcert_der_eq(pick->chosen, pick->chosen_len, der, len)) {
      /* Two certificates the attributes name equally: two under one digest,
       * which for SHA-1 can be made. */
      pick->several_chosen = 1;
    }
  }
}

/* The search for the signer's certificate. */
typedef struct {
  const GCERT_CmsSigner * signer;
  SigningCertificate * attributes;
  Name issuer; /* of a signer named by issuer and serial */
  GCERT_CmsPick pick;
  size_t unreadable;
} Search;

/* Whether the signer identifier names this certificate. */
static GCERT_Result named(Search * search, const GCERT_X509 * cert,
    int * out) {
  const GCERT_CmsSigner * s = search->signer;
  GCERT_Result result;

  *out = 0;
  if (s->id_kind == GCERT_CMS_SIGNER_SUBJECT_KEY_ID) {
    *out = cert->ski_len != 0 &&
        gcert_der_eq(s->key_id, s->key_id_len, cert->ski, cert->ski_len);
    return GCERT_OK;
  }
  /* A negative serial is held with a leading zero octet, as no certificate's
   * magnitude longer than one octet is, so it names none. */
  if (!gcert_der_eq(s->serial, s->serial_len, cert->serial,
          cert->serial_len)) {
    return GCERT_OK;
  }
  result = name_is_issuer(&search->issuer, cert);
  if (result == GCERT_ERR_OOM) {
    return result;
  }
  /* A comparison that cannot be decided is not equality. */
  *out = result == GCERT_OK;
  return GCERT_OK;
}

static GCERT_Result consider(Search * search, const unsigned char * der,
    size_t len) {
  GCERT_X509 cert;
  GCERT_Result result;
  int is_named = 0;
  int is_endorsed = 0;

  if (gcert_x509_parse(der, len, &cert) != GCERT_OK) {
    search->unreadable++;
    return GCERT_OK;
  }
  result = named(search, &cert, &is_named);
  if (result != GCERT_OK || !is_named) {
    return result;
  }
  result = endorsed(search->attributes, &cert, &is_endorsed);
  if (result == GCERT_OK) {
    gcert_cms_pick_add(&search->pick, der, len, is_endorsed);
  }
  return result;
}

/* The one certificate to verify with, in @p cert, whose der is NULL when
 * there is none to be had. */
static GCERT_Result find_certificate(const GCERT_CmsSignedData * data,
    const GCERT_CmsSigner * s, SigningCertificate * attributes,
    const GCERT_CmsVerifyInput * input, GCERT_CmsSignerReport * report,
    GCERT_X509 * cert) {
  Search search;
  GCERT_Result result = GCERT_OK;
  const unsigned char * picked = NULL;
  size_t picked_len = 0;
  size_t i;

  memset(&search, 0, sizeof search);
  memset(cert, 0, sizeof *cert);
  search.signer = s;
  search.attributes = attributes;
  if (s->id_kind == GCERT_CMS_SIGNER_ISSUER_AND_SERIAL) {
    name_read(&search.issuer, s->issuer, s->issuer_len);
  }
  if (input->signer_certificate != NULL) {
    result = consider(&search,
        (const unsigned char *)input->signer_certificate,
        input->signer_certificate_len);
    if (result != GCERT_OK) {
      return result;
    }
    report->unreadable_certificates = search.unreadable;
    if (search.pick.first == NULL) {
      report->problems |= search.unreadable != 0
          ? GCERT_CMS_PROBLEM_NO_CERTIFICATE
          : GCERT_CMS_PROBLEM_WRONG_CERTIFICATE;
      return GCERT_OK;
    }
    return gcert_x509_parse(search.pick.first, search.pick.first_len, cert);
  }
  for (i = 0; result == GCERT_OK && i < data->certificate_count; i++) {
    if (data->certificates[i].kind == GCERT_CMS_CERTIFICATE) {
      result = consider(&search, data->certificates[i].encoding,
          data->certificates[i].encoding_len);
    }
  }
  for (i = 0; result == GCERT_OK && i < input->certificate_count; i++) {
    result = consider(&search, input->certificates[i].encoding,
        input->certificates[i].encoding_len);
  }
  if (result != GCERT_OK) {
    return result;
  }
  report->unreadable_certificates = search.unreadable;
  if (search.pick.first == NULL) {
    report->problems |= GCERT_CMS_PROBLEM_NO_CERTIFICATE;
  } else if (!search.pick.several) {
    picked = search.pick.first;
    picked_len = search.pick.first_len;
  } else if (search.pick.chosen != NULL && !search.pick.several_chosen) {
    report->notes |= GCERT_CMS_NOTE_SEVERAL_CERTIFICATES;
    picked = search.pick.chosen;
    picked_len = search.pick.chosen_len;
  } else {
    report->problems |= GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE;
  }
  return picked != NULL
      ? gcert_x509_parse(picked, picked_len, cert) : GCERT_OK;
}

/* ---- the signature ------------------------------------------------------ */

/* The signature over a message, or over its digest where the algorithm signs
 * one. ::GCERT_OK, ::GCERT_ERR_MISMATCH, ::GCERT_ERR_UNSUPPORTED for a key
 * this cannot use, or a failure that says nothing about the signature. */
static GCERT_Result check(const GCERT_X509 * cert, const GCERT_CmsSigAlg * alg,
    uint32_t hash, const unsigned char * digest, const unsigned char * msg,
    size_t msg_len, const unsigned char * sig, size_t sig_len) {
  size_t digest_len = gcert_cms_hash_len(hash);
  GSEC_Result made;

  if (gcert_key_is_rsa(cert->key)) {
    /* An id-RSASSA-PSS key makes RSASSA-PSS signatures within its
     * parameters, and nothing else (RFC 4055 1.2 and 3.3, RFC 4056). */
    if (cert->key == GCERT_X509_RSA_PSS) {
      GCERT_PssParams used = {alg->hash, alg->mgf_hash, alg->salt_len};
      if (!alg->pss || alg->hash != hash || gcert_digest_is_shake(hash) ||
          !gcert_pss_allows(&cert->key_pss, &used)) {
        return GCERT_ERR_MISMATCH;
      }
    }
    /* A SHAKE is signed under RSA only as RSASSA-PSS-SHAKE, which says so. */
    if (!alg->pss && gcert_digest_is_shake(hash)) {
      return GCERT_ERR_UNSUPPORTED;
    }
    size_t k = (gcert_cms_modulus_bits(cert->n, cert->n_len) + 7u) / 8u;
    if (sig_len != k) {
      return GCERT_ERR_MISMATCH;
    }
    made = alg->pss
        ? gsec_rsa_pss_verify_digest(hash, alg->mgf_hash, cert->n, cert->n_len,
              cert->e, cert->e_len, digest, digest_len, sig, sig_len,
              alg->salt_len)
        : gsec_rsa_pkcs1_v15_verify_digest(hash, cert->n, cert->n_len, cert->e,
              cert->e_len, digest, digest_len, sig, sig_len);
  } else if (cert->key == GCERT_X509_P256 || cert->key == GCERT_X509_P384 ||
      cert->key == GCERT_X509_P521) {
    unsigned char raw[132];
    const unsigned char * rs = NULL;
    size_t rs_len = 0;
    /* An ECDSA digest is from 20 octets up: there is no ECDSA with MD5. */
    if (digest_len < 20u) {
      return GCERT_ERR_UNSUPPORTED;
    }
    if (x509_sig_bits(cert->key, sig, sig_len, &rs, &rs_len, raw) != GCERT_OK) {
      return GCERT_ERR_MISMATCH;
    }
    made = cert->key == GCERT_X509_P256
        ? gsec_ecdsa_p256_verify_digest(cert->point, digest, digest_len, rs)
        : cert->key == GCERT_X509_P384
        ? gsec_ecdsa_p384_verify_digest(cert->point, digest, digest_len, rs)
        : gsec_ecdsa_p521_verify_digest(cert->point, digest, digest_len, rs);
  } else if (cert->key == GCERT_X509_ED25519) {
    if (sig_len != 64u) {
      return GCERT_ERR_MISMATCH;
    }
    made = gsec_ed25519_verify(cert->point, msg, msg_len, sig);
  } else {
    const GCERT_PqSig * pq = gcert_pqsig_by_kind(cert->key);
    if (pq == NULL) {
      return GCERT_ERR_UNSUPPORTED;
    }
    return x509_pqsig_verify(pq, cert->point, cert->point_len, msg, msg_len,
        sig, sig_len);
  }
  switch (made) {
    case GSEC_ERR_LIMIT:
    case GSEC_ERR_UNSUPPORTED:
      return GCERT_ERR_UNSUPPORTED;
    case GSEC_ERR_INVALID: /* a key that is not one: an even exponent, say */
      return GCERT_ERR_MISMATCH;
    default:
      return gcert_from_gsec(made);
  }
}

/* Whether the certificate's key is of the kind the algorithm names. */
static int key_fits(uint32_t algorithm, uint32_t key) {
  if (algorithm == GCERT_X509_ECDSA) {
    return key == GCERT_X509_P256 || key == GCERT_X509_P384 ||
        key == GCERT_X509_P521;
  }
  return algorithm == key ||
      (algorithm == GCERT_X509_RSA && key == GCERT_X509_RSA_PSS);
}

/* Whether the algorithm signs a digest, and not the message itself. */
static int signs_digest(uint32_t algorithm) {
  return algorithm == GCERT_X509_RSA || algorithm == GCERT_X509_ECDSA;
}

static int all_zero(const unsigned char * p, size_t n) {
  unsigned char any = 0;
  size_t i;

  for (i = 0; i < n; i++) {
    any |= p[i];
  }
  return any == 0;
}

/* CMSAlgorithmProtection (RFC 6211): the SignerInfo's two algorithms, under
 * the signature. */
static void algorithm_protection(const GCERT_CmsSigner * s,
    GCERT_CmsSignerReport * report) {
  GCERT_CmsAlgorithm digest;
  GCERT_CmsAlgorithm signature;
  GCERT_Der value;
  GCERT_Der item;
  GCERT_Der oid;
  const unsigned char * p;
  const unsigned char * a;
  size_t left;
  size_t n;
  int found = gcert_cms_attribute_value(s->signed_input, s->signed_input_len,
      gcert_cms_oid_algorithm_protection, &value);

  if (found == 0) {
    return;
  }
  report->has_algorithm_protection = 1;
  if (found < 0 || !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    goto wrong;
  }
  p = value.value;
  left = value.value_len;
  if (gcert_der_next(&p, &left, &item) != GCERT_OK ||
      !gcert_der_is(&item, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    goto wrong;
  }
  a = item.value;
  n = item.value_len;
  if (gcert_der_next(&a, &n, &oid) != GCERT_OK) {
    goto wrong;
  }
  digest.oid = oid.value;
  digest.oid_len = oid.value_len;
  digest.parameters = n != 0 ? a : NULL;
  digest.parameters_len = n;
  /* signatureAlgorithm [1], and no macAlgorithm: this is a signature. */
  if (gcert_der_next(&p, &left, &item) != GCERT_OK || left != 0 ||
      !gcert_der_is(&item, GCERT_DER_CONTEXT, 1, 1)) {
    goto wrong;
  }
  a = item.value;
  n = item.value_len;
  if (gcert_der_next(&a, &n, &oid) != GCERT_OK) {
    goto wrong;
  }
  signature.oid = oid.value;
  signature.oid_len = oid.value_len;
  signature.parameters = n != 0 ? a : NULL;
  signature.parameters_len = n;
  if (gcert_cms_same_algorithm(&digest, &s->digest_algorithm) &&
      gcert_cms_same_algorithm(&signature, &s->signature_algorithm)) {
    return;
  }
wrong:
  report->problems |= GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION;
}

static GCERT_Result signing_certificates(
    SigningCertificate attributes[2], const GCERT_X509 * cert,
    GCERT_CmsSignerReport * report) {
  int v2;

  for (v2 = 0; v2 <= 1; v2++) {
    Ess ess = ESS_ABSENT;
    GCERT_Result result = signing_certificate_match(&attributes[v2], cert,
        &ess);
    if (result != GCERT_OK) {
      return result;
    }
    if (ess == ESS_ABSENT) {
      continue;
    }
    if (v2) {
      report->has_signing_certificate_v2 = 1;
    } else {
      report->has_signing_certificate = 1;
    }
    if (ess != ESS_MALFORMED &&
        attributes[v2].further > report->further_signing_certificates) {
      report->further_signing_certificates = attributes[v2].further;
    }
    report->problems |= ess == ESS_MISMATCH
        ? GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE
        : ess == ESS_MALFORMED
        ? GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_MALFORMED
        : ess == ESS_UNSUPPORTED
        ? GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_UNSUPPORTED : 0u;
  }
  return GCERT_OK;
}

static GCERT_Result input_ok(const GCERT_CmsVerifyInput * in) {
  if ((in->content == NULL && in->content_len != 0) ||
      (in->content != NULL && in->content_digest != NULL) ||
      (in->signer_certificate == NULL && in->signer_certificate_len != 0) ||
      (in->certificates == NULL && in->certificate_count != 0) ||
      (in->flags & ~GCERT_CMS_VERIFY_STRICT_DER) != 0) {
    return GCERT_ERR_INVALID;
  }
  if (in->content_digest == NULL) {
    return in->content_digest_len == 0 && in->content_hash == 0
        ? GCERT_OK : GCERT_ERR_INVALID;
  }
  return gcert_cms_hash_len(in->content_hash) != 0 &&
          in->content_digest_len == gcert_cms_hash_len(in->content_hash)
      ? GCERT_OK : GCERT_ERR_INVALID;
}

/* Everything but the last step, which turns what was found into the one
 * answer about the signature. */
static GCERT_Result examine(const GCERT_CmsSignedData * data,
    const GCERT_CmsSigner * s, const GCERT_CmsVerifyInput * input,
    GCERT_CmsSignerReport * report, int * verified) {
  unsigned char content_digest[GCERT_CMS_DIGEST_MAX];
  unsigned char attribute_digest[GCERT_CMS_DIGEST_MAX] = {0};
  const unsigned char * message = NULL;
  const unsigned char * digest = NULL;
  size_t message_len = 0;
  SigningCertificate attributes[2];
  GCERT_CmsSigAlg alg;
  GCERT_X509 cert;
  GCERT_Result result;
  uint32_t hash;
  int has_attributes = s->signed_attribute_count != 0;
  int known;
  size_t i;

  if (s->faults != 0) {
    report->problems |= GCERT_CMS_PROBLEM_FAULTS;
  }
  hash = gcert_cms_hash_of(&s->digest_algorithm);
  report->hash = hash;
  known = gcert_cms_sig_alg(&s->signature_algorithm, &alg) == GCERT_OK;
  if (!known) {
    report->problems |= GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED;
  }
  report->pss = known && alg.pss;

  for (i = 0; i < data->digest_algorithm_count; i++) {
    if (gcert_der_eq(data->digest_algorithms[i].oid,
            data->digest_algorithms[i].oid_len, s->digest_algorithm.oid,
            s->digest_algorithm.oid_len)) {
      break;
    }
  }
  if (i == data->digest_algorithm_count) {
    report->notes |= GCERT_CMS_NOTE_DIGEST_NOT_LISTED;
  }

  /* What the content is. */
  if (!data->detached) {
    if (input->content != NULL || input->content_digest != NULL) {
      report->problems |= GCERT_CMS_PROBLEM_CONTENT_CONFLICT;
    } else {
      message = data->content;
      message_len = data->content_len;
    }
  } else if (input->content != NULL) {
    message = (const unsigned char *)input->content;
    message_len = input->content_len;
  } else if (input->content_digest == NULL) {
    report->problems |= GCERT_CMS_PROBLEM_CONTENT_MISSING;
  } else if (hash != 0 && input->content_hash != hash) {
    report->problems |= GCERT_CMS_PROBLEM_CONTENT_OTHER_DIGEST;
  } else if (hash != 0) {
    digest = (const unsigned char *)input->content_digest;
  }
  if (message != NULL && hash != 0) {
    result = gcert_cms_hash(hash, message, message_len, content_digest);
    if (result != GCERT_OK) {
      return result;
    }
    digest = content_digest;
  }

  /* A digest is needed for the message-digest attribute, and for an algorithm
   * that signs one. An ML-DSA or SLH-DSA signature over the content itself
   * uses none, whatever digestAlgorithm says (RFC 9882 3.3, RFC 9814 4). */
  if (hash == 0 && (has_attributes || (known && signs_digest(alg.key)))) {
    report->problems |= GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED;
  }
  if (known && ((alg.hash != 0 && hash != 0 && alg.hash != hash) ||
          (alg.key == GCERT_X509_ED25519 && hash != GSEC_RSA_SHA512))) {
    report->problems |= GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH;
  }
  if (hash == GSEC_RSA_MD5 || hash == GSEC_RSA_SHA1) {
    if (has_attributes || (known && signs_digest(alg.key))) {
      report->weaknesses |= GCERT_CMS_WEAK_DIGEST;
      report->weaknesses |= hash == GSEC_RSA_MD5 ? GCERT_CMS_WEAK_MD5 : 0u;
    }
  }
  if (known && (alg.hash == GSEC_RSA_MD5 || alg.mgf_hash == GSEC_RSA_MD5)) {
    report->weaknesses |= GCERT_CMS_WEAK_MD5;
  }
  if (known && (alg.hash == GSEC_RSA_MD5 || alg.hash == GSEC_RSA_SHA1 ||
          alg.mgf_hash == GSEC_RSA_SHA1)) {
    report->weaknesses |= GCERT_CMS_WEAK_DIGEST;
  }

  if (has_attributes && s->message_digest != NULL && digest != NULL) {
    report->integrity = gcert_der_eq(s->message_digest, s->message_digest_len,
            digest, gcert_cms_hash_len(hash))
        ? GCERT_CMS_INTEGRITY_INTACT : GCERT_CMS_INTEGRITY_ALTERED;
  }
  if (has_attributes) {
    algorithm_protection(s, report);
  } else if (gcert_cms_looks_like_attributes(message, message_len)) {
    report->problems |= GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES;
  }
  if (all_zero(s->signature, s->signature_len)) {
    report->problems |= GCERT_CMS_PROBLEM_ZERO_SIGNATURE;
  }

  signing_certificates_read(s, attributes);
  result = find_certificate(data, s, attributes, input, report, &cert);
  if (result != GCERT_OK || cert.der == NULL) {
    return result;
  }
  report->certificate = cert.der;
  report->certificate_len = cert.der_len;
  report->key = cert.key;
  if (gcert_key_is_rsa(cert.key) &&
      gcert_cms_modulus_bits(cert.n, cert.n_len) < GCERT_X509_RSA_MIN_BITS) {
    report->weaknesses |= GCERT_CMS_WEAK_RSA_KEY;
  }
  if (has_attributes && hash != 0 &&
      gcert_cms_hash_len(hash) < gcert_cms_pq_digest_min(cert.key)) {
    report->weaknesses |= GCERT_CMS_WEAK_DIGEST_FOR_KEY;
  }
  if (cert.key_usage_set && (cert.key_usage &
          (GCERT_X509_KU_DIGITAL_SIGNATURE |
              GCERT_X509_KU_CONTENT_COMMITMENT)) == 0) {
    report->notes |= GCERT_CMS_NOTE_KEY_USAGE;
  }
  result = signing_certificates(attributes, &cert, report);
  if (result != GCERT_OK) {
    return result;
  }
  if (!known) {
    return GCERT_OK;
  }
  if (!key_fits(alg.key, cert.key)) {
    report->problems |= GCERT_CMS_PROBLEM_KEY_MISMATCH;
    return GCERT_OK;
  }
  if ((report->problems & (GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH |
          GCERT_CMS_PROBLEM_ZERO_SIGNATURE)) != 0 ||
      (signs_digest(alg.key) && hash == 0)) {
    return GCERT_OK;
  }

  if (has_attributes) {
    const unsigned char * input_bytes = s->signed_input;
    size_t input_len = s->signed_input_len;
    int as_sent = !s->signed_attributes_der &&
        (input->flags & GCERT_CMS_VERIFY_STRICT_DER) == 0;
    for (;;) {
      if (signs_digest(alg.key)) {
        result = gcert_cms_hash(hash, input_bytes, input_len, attribute_digest);
        if (result != GCERT_OK) {
          return result;
        }
      }
      result = check(&cert, &alg, hash, attribute_digest, input_bytes,
          input_len, s->signature, s->signature_len);
      if (result != GCERT_ERR_MISMATCH || !as_sent ||
          input_bytes == s->signed_received) {
        break;
      }
      input_bytes = s->signed_received;
      input_len = s->signed_received_len;
    }
    if (result == GCERT_OK && input_bytes == s->signed_received) {
      report->notes |= GCERT_CMS_NOTE_SIGNED_AS_SENT;
    }
  } else {
    if (signs_digest(alg.key) ? digest == NULL : message == NULL) {
      /* A digest does not stand in for a message that is signed itself. */
      if (data->detached && input->content_digest != NULL &&
          !signs_digest(alg.key)) {
        report->problems |= GCERT_CMS_PROBLEM_CONTENT_MISSING;
      }
      return GCERT_OK;
    }
    result = check(&cert, &alg, hash, digest, message, message_len,
        s->signature, s->signature_len);
  }

  if (result == GCERT_OK) {
    *verified = 1;
  } else if (result == GCERT_ERR_MISMATCH) {
    report->problems |= GCERT_CMS_PROBLEM_BAD_SIGNATURE;
  } else if (result == GCERT_ERR_UNSUPPORTED) {
    report->problems |= GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED;
  } else {
    return result;
  }
  if (!has_attributes && *verified &&
      (report->problems & GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES) == 0) {
    report->integrity = GCERT_CMS_INTEGRITY_INTACT;
  }
  return GCERT_OK;
}

GCERT_Result gcert_cms_verify_signer(const GCERT_Cms * cms, size_t index,
    const GCERT_CmsVerifyInput * input, GCERT_CmsSignerReport * report) {
  static const GCERT_CmsVerifyInput nothing = {0};
  const GCERT_CmsSignedData * data;
  const GCERT_CmsSigner * s;
  GCERT_Result result;
  int verified = 0;

  if (report == NULL) {
    return GCERT_ERR_INVALID;
  }
  memset(report, 0, sizeof *report);
  if (cms == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (input == NULL) {
    input = &nothing;
  }
  result = input_ok(input);
  if (result != GCERT_OK) {
    return result;
  }
  data = gcert_cms_signed_data(cms);
  if (data->signer_count == 0) {
    return GCERT_ERR_FORMAT;
  }
  if (index >= data->signer_count) {
    return GCERT_ERR_INVALID;
  }
  s = &data->signers[index];
  if (!s->understood) {
    report->problems = GCERT_CMS_PROBLEM_NOT_UNDERSTOOD;
  } else {
    result = examine(data, s, input, report, &verified);
    if (result != GCERT_OK) {
      memset(report, 0, sizeof *report);
      return result;
    }
  }
  report->signature = (report->problems & FAILS_ON) != 0
      ? GCERT_CMS_SIGNATURE_FAILS
      : (report->problems & UNSUPPORTED_ON) != 0
      ? GCERT_CMS_SIGNATURE_UNSUPPORTED
      /* What the caller gave was passed over, so whatever does verify is not
       * an answer about it. */
      : (report->problems & (GCERT_CMS_PROBLEM_CONTENT_CONFLICT |
          GCERT_CMS_PROBLEM_CONTENT_OTHER_DIGEST)) != 0
      ? GCERT_CMS_SIGNATURE_NOT_CHECKED
      : verified ? GCERT_CMS_SIGNATURE_VERIFIES
      : GCERT_CMS_SIGNATURE_NOT_CHECKED;
  return GCERT_OK;
}

/* ---- what is carried for later ------------------------------------------ */

GCERT_Result gcert_cms_signature_timestamp_next(const GCERT_CmsSigner * signer,
    size_t * cursor, const GCERT_CmsAttribute ** out) {
  size_t i;

  if (signer == NULL || cursor == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  for (i = *cursor; i < signer->unsigned_attribute_count; i++) {
    const GCERT_CmsAttribute * a = &signer->unsigned_attributes[i];
    if (gcert_cms_oid_is(a->type, a->type_len,
            gcert_cms_oid_signature_timestamp)) {
      *out = a;
      *cursor = i + 1u;
      return GCERT_OK;
    }
  }
  return GCERT_ERR_FORMAT;
}

/* One item of the group with this context tag. */
static GCERT_Result archived_item(unsigned group, const GCERT_Der * item,
    const unsigned char * encoding, GCERT_CmsRevocation * out) {
  GCERT_CmsRevocation r;
  const unsigned char * p = item->value;
  size_t left = item->value_len;
  GCERT_Der type;
  GCERT_Der value;

  memset(&r, 0, sizeof r);
  if (!gcert_der_is(item, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  if (group < 2) {
    r.kind = group == 0 ? GCERT_CMS_CRL : GCERT_CMS_OCSP_RESPONSE;
    r.value = encoding;
    r.value_len = item->total_len;
  } else {
    if (gcert_der_next(&p, &left, &type) != GCERT_OK ||
        gcert_der_oid_ok(&type) != GCERT_OK ||
        gcert_der_next(&p, &left, &value) != GCERT_OK || left != 0 ||
        !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 0, OCTET_STRING)) {
      return GCERT_ERR_CORRUPT;
    }
    r.kind = GCERT_CMS_OTHER_REVOCATION;
    r.format = type.value;
    r.format_len = type.value_len;
    r.value = value.value;
    r.value_len = value.value_len;
  }
  *out = r;
  return GCERT_OK;
}

/* Walk RevocationInfoArchival (ISO 32000-1 12.8.3.3.2) for the first item at
 * or past offset @p from of the attribute's value. With @p check, every item
 * is read; without, only the one wanted is: at most three lists are stepped
 * over, and the item is read where the cursor says. */
static GCERT_Result archived_walk(const GCERT_Der * value, size_t from,
    int check, size_t * next, GCERT_CmsRevocation * out) {
  const unsigned char * start = value->value;
  const unsigned char * p = value->value;
  size_t left = value->value_len;
  unsigned expected = 0;

  while (left != 0) {
    GCERT_Der tagged;
    GCERT_Der list;
    const unsigned char * q;
    size_t n;

    if (gcert_der_next(&p, &left, &tagged) != GCERT_OK ||
        tagged.tag_class != GCERT_DER_CONTEXT || !tagged.constructed ||
        tagged.number < expected || tagged.number > 2 ||
        gcert_der_tlv(tagged.value, tagged.value_len, &list) != GCERT_OK ||
        list.total_len != tagged.value_len ||
        !gcert_der_is(&list, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
      return GCERT_ERR_CORRUPT;
    }
    expected = tagged.number + 1u;
    q = list.value;
    n = list.value_len;
    if (!check) {
      size_t begins = (size_t)(q - start);
      if (from >= begins + n) {
        continue; /* the list ends before what is wanted */
      }
      if (from > begins) {
        q += from - begins;
        n -= from - begins;
      }
    }
    while (n != 0) {
      const unsigned char * encoding = q;
      GCERT_Der item;
      GCERT_CmsRevocation entry;
      GCERT_Result result;

      if (gcert_der_next(&q, &n, &item) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      result = archived_item(tagged.number, &item, encoding, &entry);
      if (result != GCERT_OK) {
        return result;
      }
      if (!check) {
        *out = entry;
        *next = (size_t)(q - start);
        return GCERT_OK;
      }
    }
  }
  return check ? GCERT_OK : GCERT_ERR_FORMAT;
}

GCERT_Result gcert_cms_archived_revocation_next(const GCERT_CmsSigner * signer,
    size_t * cursor, GCERT_CmsRevocation * out) {
  GCERT_Der value;

  if (signer == NULL || cursor == NULL || out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (signer->revocation_archival_bad) {
    return GCERT_ERR_CORRUPT;
  }
  if (signer->revocation_archival == NULL) {
    return GCERT_ERR_FORMAT;
  }
  if (gcert_der_tlv(signer->revocation_archival,
          signer->revocation_archival_len, &value) != GCERT_OK ||
      !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 1, SEQUENCE)) {
    return GCERT_ERR_CORRUPT;
  }
  if (*cursor == 0) {
    GCERT_Result result = archived_walk(&value, 0, 1, NULL, NULL);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return archived_walk(&value, *cursor, 0, cursor, out);
}
