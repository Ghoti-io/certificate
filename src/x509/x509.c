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
 * X.509 parse and path validation. Certificate bytes are public. The
 * signature is checked with the primitives already in this library.
 */

#include <ghoti.io/certificate/macros.h>
#include "../core/sec_result.h"

#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/certificate/x509.h>

#include "../chain/chain_int.h"
#include "../der/der_int.h"
#include "../pqsig/pqsig_int.h"
#include "../names/dn_int.h"
#include "constraints_int.h"
#include "extensions_int.h"
#include "policy_int.h"
#include "signed.h"
#include "../core/pss_int.h"

#include <string.h>

static const unsigned char OID_RSA[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
};
static const unsigned char OID_EC[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
};
static const unsigned char OID_P256[] = {
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
static const unsigned char OID_P384[] = {
  0x2b, 0x81, 0x04, 0x00, 0x22
};
static const unsigned char OID_P521[] = {0x2b, 0x81, 0x04, 0x00, 0x23};
static const unsigned char OID_ED25519[] = {0x2b, 0x65, 0x70};
static const unsigned char OID_ED448[] = {0x2b, 0x65, 0x71};
/* brainpoolP256r1, P384r1 and P512r1: 1.3.36.3.3.2.8.1.1.7, 11 and 13
 * (RFC 5639 section 4.1). */
static const unsigned char OID_BRAINPOOLP256R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
static const unsigned char OID_BRAINPOOLP384R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b};
static const unsigned char OID_BRAINPOOLP512R1[] = {
  0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d};
static const unsigned char OID_BC[] = {0x55, 0x1d, 0x13};
static const unsigned char OID_KU[] = {0x55, 0x1d, 0x0f};
static const unsigned char OID_SAN[] = {0x55, 0x1d, 0x11};
static const unsigned char OID_NC[] = {0x55, 0x1d, 0x1e};
static const unsigned char OID_SKI[] = {0x55, 0x1d, 0x0e};
static const unsigned char OID_AKI[] = {0x55, 0x1d, 0x23};
static const unsigned char OID_EKU[] = {0x55, 0x1d, 0x25};
static const unsigned char OID_CP[] = {0x55, 0x1d, 0x20};
static const unsigned char OID_PM[] = {0x55, 0x1d, 0x21};
static const unsigned char OID_PCONS[] = {0x55, 0x1d, 0x24};
static const unsigned char OID_IAP[] = {0x55, 0x1d, 0x36};
static const unsigned char OID_CDP[] = {0x55, 0x1d, 0x1f};
static const unsigned char OID_FRESHEST[] = {0x55, 0x1d, 0x2e};
/* id-pe-authorityInfoAccess and id-pe-tlsfeature, under id-pe
 * (1.3.6.1.5.5.7.1), and id-pkix-ocsp-nocheck (1.3.6.1.5.5.7.48.1.5). */
static const unsigned char OID_AIA[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01
};
static const unsigned char OID_TLS_FEATURE[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18
};
static const unsigned char OID_NOCHECK[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05
};
/* id-kp-* under 1.3.6.1.5.5.7.3, and anyExtendedKeyUsage at 2.5.29.37.0. */
static const unsigned char OID_KP_SERVER[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01
};
static const unsigned char OID_KP_CLIENT[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02
};
static const unsigned char OID_KP_CODE[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03
};
static const unsigned char OID_KP_EMAIL[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04
};
static const unsigned char OID_KP_TIME[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08
};
static const unsigned char OID_KP_OCSP[] = {
  0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09
};
static const unsigned char OID_KP_ANY[] = {0x55, 0x1d, 0x25, 0x00};

enum {
  SEEN_BC = 1u,
  SEEN_KU = 2u,
  SEEN_SAN = 4u,
  SEEN_NC = 8u,
  SEEN_SKI = 16u,
  SEEN_AKI = 32u,
  SEEN_EKU = 64u,
  SEEN_CP = 128u,
  SEEN_PM = 256u,
  SEEN_PCONS = 512u,
  SEEN_IAP = 1024u,
  SEEN_AIA = 2048u,
  SEEN_CDP = 4096u,
  SEEN_FRESHEST = 8192u,
  SEEN_TLS_FEATURE = 16384u,
  SEEN_NOCHECK = 32768u
};

static void clear_cert(GCERT_X509 * out) {
  memset(out, 0, sizeof *out);
}

static GCERT_Result whole(const unsigned char * p, size_t n, GCERT_Der * out) {
  GCERT_Result result = gcert_der_tlv(p, n, out);
  if (result != GCERT_OK) {
    return result;
  }
  if (out->total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

static GCERT_Result null_param(const unsigned char ** p, size_t * left) {
  GCERT_Der param;
  GCERT_Result result;

  if (*left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_next(p, left, &param);
  if (result != GCERT_OK || *left != 0 ||
      !gcert_der_is(&param, GCERT_DER_UNIVERSAL, 0, 5) || param.value_len != 0) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

static GCERT_Result parse_spki(const GCERT_Der * spki, GCERT_X509 * out) {
  const unsigned char * p;
  size_t left;
  GCERT_Der field;
  GCERT_Der oid;
  GCERT_Result result;
  const unsigned char * bits;
  size_t bits_len;

  if (!gcert_der_is(spki, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = spki->value;
  left = spki->value_len;
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  {
    const unsigned char * alg = field.value;
    size_t alg_left = field.value_len;
    result = gcert_der_next(&alg, &alg_left, &oid);
    if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_bit_payload(&field, &bits, &bits_len);
    if (result != GCERT_OK) {
      return result;
    }
    out->key_bits = bits;
    out->key_bits_len = bits_len;
    int pss = gcert_der_oid_is(&oid, gcert_oid_rsa_pss,
        sizeof gcert_oid_rsa_pss);
    if (pss || gcert_der_oid_is(&oid, OID_RSA, sizeof OID_RSA)) {
      GCERT_Der key;
      GCERT_Der n;
      GCERT_Der e;
      const unsigned char * kp;
      size_t kleft;
      /* RFC 4055 1.2: rsaEncryption takes NULL, id-RSASSA-PSS nothing or the
       * parameters the key is limited to. */
      if (!pss) {
        result = null_param(&alg, &alg_left);
      } else {
        result = alg_left == 0 ? GCERT_OK
            : gcert_pss_params_read(alg, alg_left, &out->key_pss);
      }
      if (result != GCERT_OK) {
        return result;
      }
      result = whole(bits, bits_len, &key);
      if (result != GCERT_OK || !gcert_der_is(&key, GCERT_DER_UNIVERSAL, 1, 16)) {
        return GCERT_ERR_CORRUPT;
      }
      kp = key.value;
      kleft = key.value_len;
      result = gcert_der_next(&kp, &kleft, &n);
      if (result != GCERT_OK) {
        return result;
      }
      result = gcert_der_unsigned(&n, &out->n, &out->n_len);
      if (result != GCERT_OK || out->n_len == 0 || out->n_len > 512) {
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_next(&kp, &kleft, &e);
      if (result != GCERT_OK || kleft != 0) {
        return GCERT_ERR_CORRUPT;
      }
      result = gcert_der_unsigned(&e, &out->e, &out->e_len);
      if (result != GCERT_OK || out->e_len == 0) {
        return GCERT_ERR_CORRUPT;
      }
      out->key = pss ? GCERT_X509_RSA_PSS : GCERT_X509_RSA;
      return GCERT_OK;
    }
    if (gcert_der_oid_is(&oid, OID_EC, sizeof OID_EC)) {
      GCERT_Der curve;
      size_t want;
      uint32_t kind;
      result = gcert_der_next(&alg, &alg_left, &curve);
      if (result != GCERT_OK || alg_left != 0) {
        return GCERT_ERR_CORRUPT;
      }
      if (gcert_der_oid_is(&curve, OID_P256, sizeof OID_P256)) {
        kind = GCERT_X509_P256;
        want = 32;
      } else if (gcert_der_oid_is(&curve, OID_P384, sizeof OID_P384)) {
        kind = GCERT_X509_P384;
        want = 48;
      } else if (gcert_der_oid_is(&curve, OID_P521, sizeof OID_P521)) {
        kind = GCERT_X509_P521;
        want = 66;
      } else if (gcert_der_oid_is(&curve, OID_BRAINPOOLP256R1,
                     sizeof OID_BRAINPOOLP256R1)) {
        kind = GCERT_X509_BRAINPOOLP256R1;
        want = 32;
      } else if (gcert_der_oid_is(&curve, OID_BRAINPOOLP384R1,
                     sizeof OID_BRAINPOOLP384R1)) {
        kind = GCERT_X509_BRAINPOOLP384R1;
        want = 48;
      } else if (gcert_der_oid_is(&curve, OID_BRAINPOOLP512R1,
                     sizeof OID_BRAINPOOLP512R1)) {
        kind = GCERT_X509_BRAINPOOLP512R1;
        want = 64;
      } else {
        return GCERT_ERR_UNSUPPORTED;
      }
      if (bits_len != 1u + want * 2u || bits[0] != 0x04) {
        return bits_len > 0 && (bits[0] == 0x02 || bits[0] == 0x03)
            ? GCERT_ERR_UNSUPPORTED : GCERT_ERR_CORRUPT;
      }
      out->point = bits + 1;
      out->point_len = want * 2u;
      out->key = kind;
      return GCERT_OK;
    }
    if (gcert_der_oid_is(&oid, OID_ED25519, sizeof OID_ED25519)) {
      if (alg_left != 0 || bits_len != 32) {
        return GCERT_ERR_CORRUPT;
      }
      out->point = bits;
      out->point_len = 32;
      out->key = GCERT_X509_ED25519;
      return GCERT_OK;
    }
    if (gcert_der_oid_is(&oid, OID_ED448, sizeof OID_ED448)) {
      if (alg_left != 0 || bits_len != 57) {
        return GCERT_ERR_CORRUPT;
      }
      out->point = bits;
      out->point_len = 57;
      out->key = GCERT_X509_ED448;
      return GCERT_OK;
    }
    {
      /* RFC 9881 section 4 and RFC 9909 section 5: the parameters are absent,
       * and the BIT STRING is the raw public key, with nothing around it. */
      const GCERT_PqSig * m = gcert_pqsig_by_oid(&oid);
      if (m != NULL) {
        if (alg_left != 0 || bits_len != m->pk_len) {
          return GCERT_ERR_CORRUPT;
        }
        out->point = bits;
        out->point_len = m->pk_len;
        out->key = m->kind;
        return GCERT_OK;
      }
    }
  }
  return GCERT_ERR_UNSUPPORTED;
}

static GCERT_Result parse_sig_alg(const GCERT_Der * alg, GCERT_X509 * out) {
  return x509_sig_alg(alg, &out->sig_key, &out->sig_hash, &out->sig_pss);
}

/* The one test of an extendedKeyUsage value's shape, shared by the parser
 * and by gcert_x509_eku_next so the two cannot disagree about what is
 * well formed: a whole SEQUENCE, SIZE (1..MAX) as RFC 5280 4.2.1.12
 * writes it, of OIDs that are well formed themselves. On success *body
 * and *body_len are the SEQUENCE's content, every element of which is an
 * OID the caller can step over with gcert_der_next without a failure. */
static GCERT_Result eku_body(const unsigned char * p, size_t n,
    const unsigned char ** body, size_t * body_len) {
  GCERT_Der seq;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = whole(p, n, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) ||
      seq.value_len == 0) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der oid;
    result = gcert_der_next(&cursor, &left, &oid);
    if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
  }
  *body = seq.value;
  *body_len = seq.value_len;
  return GCERT_OK;
}

/* The purposes, not just the syntax. An OID with no bit of its own sets
 * eku_unknown, so gcert_x509_purpose can refuse a certificate whose only
 * stated purposes are ones this parser cannot evaluate. The value itself is
 * kept too, for gcert_x509_eku_next: a TLS client matching a server's
 * oid_filters has to see the purposes that have no bit. */
static GCERT_Result parse_eku(const unsigned char * p, size_t n, int critical,
    GCERT_X509 * out) {
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = eku_body(p, n, &cursor, &left);
  if (result != GCERT_OK) {
    return result;
  }
  out->eku_set = 1;
  out->eku_critical = critical;
  out->eku_value = p;
  out->eku_value_len = n;
  while (left != 0) {
    GCERT_Der oid;
    result = gcert_der_next(&cursor, &left, &oid);
    if (result != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    if (gcert_der_oid_is(&oid, OID_KP_ANY, sizeof OID_KP_ANY)) {
      out->eku |= GCERT_X509_EKU_ANY;
    } else if (gcert_der_oid_is(&oid, OID_KP_SERVER, sizeof OID_KP_SERVER)) {
      out->eku |= GCERT_X509_EKU_SERVER_AUTH;
    } else if (gcert_der_oid_is(&oid, OID_KP_CLIENT, sizeof OID_KP_CLIENT)) {
      out->eku |= GCERT_X509_EKU_CLIENT_AUTH;
    } else if (gcert_der_oid_is(&oid, OID_KP_CODE, sizeof OID_KP_CODE)) {
      out->eku |= GCERT_X509_EKU_CODE_SIGNING;
    } else if (gcert_der_oid_is(&oid, OID_KP_EMAIL, sizeof OID_KP_EMAIL)) {
      out->eku |= GCERT_X509_EKU_EMAIL_PROTECTION;
    } else if (gcert_der_oid_is(&oid, OID_KP_TIME, sizeof OID_KP_TIME)) {
      out->eku |= GCERT_X509_EKU_TIME_STAMPING;
    } else if (gcert_der_oid_is(&oid, OID_KP_OCSP, sizeof OID_KP_OCSP)) {
      out->eku |= GCERT_X509_EKU_OCSP_SIGNING;
    } else {
      out->eku_unknown = 1;
    }
  }
  return GCERT_OK;
}

static GCERT_Result walk_ok(const unsigned char * p, size_t n) {
  while (n != 0) {
    GCERT_Der field;
    GCERT_Result result = gcert_der_next(&p, &n, &field);
    if (result != GCERT_OK) {
      return result;
    }
  }
  return GCERT_OK;
}

static GCERT_Result parse_bc(const unsigned char * p, size_t n, GCERT_X509 * out) {
  GCERT_Der seq;
  GCERT_Der field;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = whole(p, n, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  out->ca = 0;
  out->basic_constraints = 1;
  out->path_len_set = 0;
  if (left == 0) {
    return GCERT_OK;
  }
  result = gcert_der_next(&cursor, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_der_is(&field, GCERT_DER_UNIVERSAL, 0, 1)) {
    if (field.value_len != 1 || (field.value[0] != 0 && field.value[0] != 0xff)) {
      return GCERT_ERR_CORRUPT;
    }
    out->ca = field.value[0] == 0xff;
    if (left == 0) {
      return GCERT_OK;
    }
    result = gcert_der_next(&cursor, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (!out->ca) {
    return GCERT_ERR_CORRUPT;
  }
  {
    const unsigned char * be;
    size_t be_len;
    size_t i;
    uint32_t value;
    result = gcert_der_unsigned(&field, &be, &be_len);
    if (result != GCERT_OK || be_len == 0 || be_len > 4 || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    value = 0;
    for (i = 0; i < be_len; i++) {
      value = (value << 8) | be[i];
    }
    out->path_len = value;
    out->path_len_set = 1;
  }
  return GCERT_OK;
}

static GCERT_Result parse_ku(const unsigned char * p, size_t n, GCERT_X509 * out) {
  GCERT_Der bits;
  const unsigned char * payload;
  size_t payload_len;
  GCERT_Result result;

  result = whole(p, n, &bits);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_bit_payload(&bits, &payload, &payload_len);
  if (result != GCERT_OK || payload_len == 0 || payload_len > 2) {
    return GCERT_ERR_CORRUPT;
  }
  /* Kept as encoded, the layout the GCERT_X509_KU_* masks describe. */
  out->key_usage = payload[0];
  if (payload_len > 1) {
    out->key_usage |= (unsigned)payload[1] << 8;
  }
  out->key_usage_set = 1;
  return GCERT_OK;
}

/* AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OCTET STRING OPTIONAL,
 * authorityCertIssuer [1] ..., authorityCertSerialNumber [2] ... }. Only the
 * key identifier is kept, which is what a chain builder matches on. The
 * sequence has already been walked for shape. */
static GCERT_Result parse_aki(const unsigned char * p, size_t n, GCERT_X509 * out) {
  GCERT_Der seq;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;

  result = whole(p, n, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der field;
    result = gcert_der_next(&cursor, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
    if (field.tag_class == GCERT_DER_CONTEXT && field.number == 0 &&
        field.constructed == 0 && field.value_len != 0) {
      out->aki = field.value;
      out->aki_len = field.value_len;
    }
  }
  return GCERT_OK;
}

/* RFC 5280 4.2: "A certificate MUST NOT include more than one instance of
 * a particular extension." True when an extension before @p end in the
 * Extensions contents @p body has the extnID @p oid. Every extension before
 * this one has already been read whole by parse_extensions, so the walk
 * cannot fail.
 *
 * The bound: this compares each extension's OID with every earlier one, so
 * a certificate is quadratic in its extension count. parse_extensions
 * refuses more than GCERT_X509_EXTENSIONS_MAX (256) before calling this, so
 * there are at most 256 * 255 / 2 = 32,640 comparisons of a few bytes each.
 * A real certificate carries well under 30. */
static int extension_repeated(const unsigned char * body, const unsigned char * end,
    const GCERT_Der * oid) {
  const unsigned char * cursor = body;
  size_t left = (size_t)(end - body);

  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der earlier;
    const unsigned char * ep;
    size_t eleft;
    if (gcert_der_next(&cursor, &left, &ext) != GCERT_OK) {
      return 1;
    }
    ep = ext.value;
    eleft = ext.value_len;
    if (gcert_der_next(&ep, &eleft, &earlier) != GCERT_OK) {
      return 1;
    }
    if (gcert_der_eq(earlier.value, earlier.value_len, oid->value, oid->value_len)) {
      return 1;
    }
  }
  return 0;
}

static GCERT_Result parse_extensions(const unsigned char * p, size_t n,
    GCERT_X509 * out) {
  GCERT_Der seq;
  GCERT_Result result;
  const unsigned char * cursor;
  size_t left;
  unsigned seen;

  result = whole(p, n, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  cursor = seq.value;
  left = seq.value_len;
  seen = 0;
  if (left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  /* Count first, so a certificate over the cap costs one linear pass and no
   * comparisons. A malformed element ends the count; the walk below reports
   * it. */
  {
    const unsigned char * count_cursor = cursor;
    size_t count_left = left;
    size_t count = 0;
    GCERT_Der any;
    while (count_left != 0 &&
        gcert_der_next(&count_cursor, &count_left, &any) == GCERT_OK) {
      if (++count > GCERT_X509_EXTENSIONS_MAX) {
        return GCERT_ERR_LIMIT;
      }
    }
  }
  while (left != 0) {
    GCERT_Der ext;
    GCERT_Der oid;
    GCERT_Der value;
    const unsigned char * ep;
    size_t eleft;
    int critical;
    unsigned flag;
    const unsigned char * here = cursor;
    result = gcert_der_next(&cursor, &left, &ext);
    if (result != GCERT_OK || !gcert_der_is(&ext, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    ep = ext.value;
    eleft = ext.value_len;
    result = gcert_der_next(&ep, &eleft, &oid);
    if (result != GCERT_OK || gcert_der_oid_ok(&oid) != GCERT_OK ||
        extension_repeated(seq.value, here, &oid)) {
      return GCERT_ERR_CORRUPT;
    }
    critical = 0;
    if (eleft != 0) {
      GCERT_Der maybe;
      const unsigned char * save = ep;
      size_t save_left = eleft;
      result = gcert_der_next(&ep, &eleft, &maybe);
      if (result != GCERT_OK) {
        return result;
      }
      if (gcert_der_is(&maybe, GCERT_DER_UNIVERSAL, 0, 1)) {
        if (maybe.value_len != 1 || (maybe.value[0] != 0 && maybe.value[0] != 0xff)) {
          return GCERT_ERR_CORRUPT;
        }
        critical = maybe.value[0] == 0xff;
      } else {
        ep = save;
        eleft = save_left;
      }
    }
    result = gcert_der_next(&ep, &eleft, &value);
    if (result != GCERT_OK || eleft != 0 ||
        !gcert_der_is(&value, GCERT_DER_UNIVERSAL, 0, 4)) {
      return GCERT_ERR_CORRUPT;
    }
    flag = 0;
    if (gcert_der_oid_is(&oid, OID_BC, sizeof OID_BC)) {
      flag = SEEN_BC;
      result = parse_bc(value.value, value.value_len, out);
    } else if (gcert_der_oid_is(&oid, OID_KU, sizeof OID_KU)) {
      flag = SEEN_KU;
      result = parse_ku(value.value, value.value_len, out);
    } else if (gcert_der_oid_is(&oid, OID_SAN, sizeof OID_SAN)) {
      flag = SEEN_SAN;
      out->san = value.value;
      out->san_len = value.value_len;
      result = whole(value.value, value.value_len, &ext);
      if (result == GCERT_OK && !gcert_der_is(&ext, GCERT_DER_UNIVERSAL, 1, 16)) {
        result = GCERT_ERR_CORRUPT;
      }
      if (result == GCERT_OK) {
        GCERT_Der names;
        const unsigned char * np;
        size_t nleft;
        result = whole(value.value, value.value_len, &names);
        if (result != GCERT_OK) {
          return result;
        }
        np = names.value;
        nleft = names.value_len;
        while (nleft != 0) {
          GCERT_Der gn;
          result = gcert_der_next(&np, &nleft, &gn);
          if (result != GCERT_OK) {
            return result;
          }
          if (gn.tag_class == GCERT_DER_CONTEXT && gn.number == 2 &&
              gn.constructed == 0) {
            out->dns_san = 1;
          }
        }
        result = GCERT_OK;
      }
    } else if (gcert_der_oid_is(&oid, OID_NC, sizeof OID_NC)) {
      flag = SEEN_NC;
      out->name_constraints = value.value;
      out->name_constraints_len = value.value_len;
      result = GCERT_OK;
    } else if (gcert_der_oid_is(&oid, OID_SKI, sizeof OID_SKI)) {
      flag = SEEN_SKI;
      result = whole(value.value, value.value_len, &ext);
      if (result == GCERT_OK && !gcert_der_is(&ext, GCERT_DER_UNIVERSAL, 0, 4)) {
        result = GCERT_ERR_CORRUPT;
      }
      if (result == GCERT_OK && ext.value_len != 0) {
        out->ski = ext.value;
        out->ski_len = ext.value_len;
      }
    } else if (gcert_der_oid_is(&oid, OID_AKI, sizeof OID_AKI)) {
      flag = SEEN_AKI;
      result = walk_ok(value.value, value.value_len);
      if (result == GCERT_OK) {
        result = parse_aki(value.value, value.value_len, out);
      }
    } else if (gcert_der_oid_is(&oid, OID_EKU, sizeof OID_EKU)) {
      flag = SEEN_EKU;
      result = parse_eku(value.value, value.value_len, critical, out);
    } else if (gcert_der_oid_is(&oid, OID_CP, sizeof OID_CP)) {
      flag = SEEN_CP;
      result = gcert_policy_check_policies(value.value, value.value_len);
      out->policies = value.value;
      out->policies_len = value.value_len;
    } else if (gcert_der_oid_is(&oid, OID_PM, sizeof OID_PM)) {
      flag = SEEN_PM;
      result = gcert_policy_check_mappings(value.value, value.value_len);
      out->policy_mappings = value.value;
      out->policy_mappings_len = value.value_len;
    } else if (gcert_der_oid_is(&oid, OID_PCONS, sizeof OID_PCONS)) {
      flag = SEEN_PCONS;
      result = gcert_policy_parse_constraints(value.value, value.value_len, out);
    } else if (gcert_der_oid_is(&oid, OID_IAP, sizeof OID_IAP)) {
      flag = SEEN_IAP;
      result = gcert_policy_parse_inhibit_any(value.value, value.value_len, out);
    } else if (gcert_der_oid_is(&oid, OID_AIA, sizeof OID_AIA)) {
      /* The five extensions revocation reads. Each is understood, so a
       * critical one is accepted like any other (RFC 5280 4.2 refuses only
       * what it cannot process) and its criticality recorded. */
      flag = SEEN_AIA;
      result = gcert_ext_parse_aia(value.value, value.value_len, critical, out);
    } else if (gcert_der_oid_is(&oid, OID_CDP, sizeof OID_CDP)) {
      flag = SEEN_CDP;
      result = gcert_ext_parse_crl_dp(value.value, value.value_len, critical,
          GCERT_X509_CDP, out);
    } else if (gcert_der_oid_is(&oid, OID_FRESHEST, sizeof OID_FRESHEST)) {
      flag = SEEN_FRESHEST;
      result = gcert_ext_parse_crl_dp(value.value, value.value_len, critical,
          GCERT_X509_FRESHEST_CRL, out);
    } else if (gcert_der_oid_is(&oid, OID_TLS_FEATURE, sizeof OID_TLS_FEATURE)) {
      flag = SEEN_TLS_FEATURE;
      result = gcert_ext_parse_tls_feature(value.value, value.value_len, critical, out);
    } else if (gcert_der_oid_is(&oid, OID_NOCHECK, sizeof OID_NOCHECK)) {
      flag = SEEN_NOCHECK;
      result = gcert_ext_parse_ocsp_nocheck(value.value, value.value_len, critical, out);
    } else if (critical) {
      return GCERT_ERR_UNSUPPORTED;
    } else {
      result = walk_ok(value.value, value.value_len);
    }
    if (result != GCERT_OK) {
      return result;
    }
    if (flag != 0) {
      if ((seen & flag) != 0) {
        return GCERT_ERR_CORRUPT;
      }
      seen |= flag;
    }
  }
  return GCERT_OK;
}

static GCERT_Result parse_tbs(const GCERT_Der * tbs, const unsigned char * tbs_bytes,
    size_t tbs_len, GCERT_X509 * out, const unsigned char ** algorithm,
    size_t * algorithm_len) {
  const unsigned char * p;
  size_t left;
  GCERT_Der field;
  GCERT_Result result;
  unsigned version;
  const unsigned char * alg_bytes;
  size_t alg_len;

  p = tbs->value;
  left = tbs->value_len;
  version = 0;
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  if (field.tag_class == GCERT_DER_CONTEXT && field.constructed == 1 &&
      field.number == 0) {
    GCERT_Der ver;
    const unsigned char * be;
    size_t be_len;
    result = whole(field.value, field.value_len, &ver);
    if (result != GCERT_OK) {
      return result;
    }
    result = gcert_der_unsigned(&ver, &be, &be_len);
    if (result != GCERT_OK || be_len != 1 || be[0] > 2) {
      return GCERT_ERR_CORRUPT;
    }
    version = be[0];
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
  }
  {
    const unsigned char * be;
    size_t be_len;
    result = gcert_der_unsigned(&field, &be, &be_len);
    if (result != GCERT_OK || be_len == 0 || be_len > 20) {
      return GCERT_ERR_CORRUPT;
    }
    out->serial = be;
    out->serial_len = be_len;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  alg_bytes = p - field.total_len;
  alg_len = field.total_len;
  *algorithm = alg_bytes;
  *algorithm_len = alg_len;
  result = parse_sig_alg(&field, out);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->issuer = p - field.total_len;
  out->issuer_len = field.total_len;
  {
    const unsigned char * np = field.value;
    size_t nleft = field.value_len;
    while (nleft != 0) {
      GCERT_Der rdn;
      result = gcert_der_next(&np, &nleft, &rdn);
      if (result != GCERT_OK) {
        return result;
      }
      result = gcert_der_set_sorted(&rdn);
      if (result != GCERT_OK || rdn.value_len == 0) {
        return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
      }
    }
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  {
    const unsigned char * vp = field.value;
    size_t vleft = field.value_len;
    GCERT_Der t0;
    GCERT_Der t1;
    result = gcert_der_next(&vp, &vleft, &t0);
    if (result != GCERT_OK) {
      return result;
    }
    result = gcert_der_time(&t0, &out->not_before);
    if (result != GCERT_OK) {
      return result;
    }
    result = gcert_der_next(&vp, &vleft, &t1);
    if (result != GCERT_OK || vleft != 0) {
      return GCERT_ERR_CORRUPT;
    }
    result = gcert_der_time(&t1, &out->not_after);
    if (result != GCERT_OK) {
      return result;
    }
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK || !gcert_der_is(&field, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  out->subject = p - field.total_len;
  out->subject_len = field.total_len;
  {
    const unsigned char * np = field.value;
    size_t nleft = field.value_len;
    while (nleft != 0) {
      GCERT_Der rdn;
      result = gcert_der_next(&np, &nleft, &rdn);
      if (result != GCERT_OK) {
        return result;
      }
      result = gcert_der_set_sorted(&rdn);
      if (result != GCERT_OK || rdn.value_len == 0) {
        return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
      }
    }
  }
  result = gcert_der_next(&p, &left, &field);
  if (result != GCERT_OK) {
    return result;
  }
  out->spki = p - field.total_len;
  out->spki_len = field.total_len;
  result = parse_spki(&field, out);
  if (result != GCERT_OK) {
    return result;
  }
  while (left != 0) {
    result = gcert_der_next(&p, &left, &field);
    if (result != GCERT_OK) {
      return result;
    }
    if (field.tag_class == GCERT_DER_CONTEXT && field.number == 1) {
      if (version < 1) {
        return GCERT_ERR_CORRUPT;
      }
      continue;
    }
    if (field.tag_class == GCERT_DER_CONTEXT && field.number == 2) {
      if (version < 1) {
        return GCERT_ERR_CORRUPT;
      }
      continue;
    }
    if (field.tag_class == GCERT_DER_CONTEXT && field.constructed == 1 &&
        field.number == 3) {
      GCERT_Der ext;
      if (version != 2) {
        return GCERT_ERR_CORRUPT;
      }
      result = whole(field.value, field.value_len, &ext);
      if (result != GCERT_OK || !gcert_der_is(&ext, GCERT_DER_UNIVERSAL, 1, 16)) {
        return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
      }
      result = parse_extensions(field.value, field.value_len, out);
      if (result != GCERT_OK) {
        return result;
      }
      continue;
    }
    return GCERT_ERR_CORRUPT;
  }
  (void)alg_bytes;
  (void)alg_len;
  (void)tbs_bytes;
  (void)tbs_len;
  out->tbs = tbs_bytes;
  out->tbs_len = tbs_len;
  return GCERT_OK;
}

GCERT_Result gcert_x509_parse(const void * der, size_t len, GCERT_X509 * out) {
  GCERT_Der seq;
  GCERT_Der tbs;
  GCERT_Der alg;
  GCERT_Der sig;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  const unsigned char * tbs_bytes;
  const unsigned char * bits;
  size_t bits_len;
  uint32_t inner_key;
  uint32_t inner_hash;
  const unsigned char * inner_alg = NULL;
  size_t inner_alg_len = 0;
  const unsigned char * outer_alg;

  if (out == NULL || (der == NULL && len != 0)) {
    return GCERT_ERR_INVALID;
  }
  clear_cert(out);
  if (len == 0 || len > GCERT_X509_DER_MAX) {
    return len == 0 ? GCERT_ERR_CORRUPT : GCERT_ERR_LIMIT;
  }
  result = whole((const unsigned char *)der, len, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  result = gcert_der_next(&p, &left, &tbs);
  if (result != GCERT_OK || !gcert_der_is(&tbs, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  tbs_bytes = p - tbs.total_len;
  result = gcert_der_next(&p, &left, &alg);
  if (result != GCERT_OK) {
    return result;
  }
  outer_alg = p - alg.total_len;
  result = gcert_der_next(&p, &left, &sig);
  if (result != GCERT_OK || left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_signature_payload(&sig, &bits, &bits_len);
  if (result != GCERT_OK) {
    return result;
  }
  result = parse_tbs(&tbs, tbs_bytes, tbs.total_len, out, &inner_alg,
      &inner_alg_len);
  if (result != GCERT_OK) {
    clear_cert(out);
    return result;
  }
  inner_key = out->sig_key;
  inner_hash = out->sig_hash;
  /* Only the algorithm fields, and only so that parse_sig_alg's answer for
   * the outer AlgorithmIdentifier can be compared with the inner one. The
   * rest of the certificate has already been parsed; clear_cert is where
   * fields start at zero. */
  out->sig_key = 0;
  out->sig_hash = 0;
  result = parse_sig_alg(&alg, out);
  /* RFC 5280 4.1.1.2: the same identifier. With parameters to differ in, that
   * is compared byte for byte. */
  if (result != GCERT_OK || out->sig_key != inner_key ||
      out->sig_hash != inner_hash ||
      (inner_key == GCERT_X509_RSA_PSS &&
          !gcert_der_eq(outer_alg, alg.total_len, inner_alg, inner_alg_len))) {
    clear_cert(out);
    return result != GCERT_OK ? result : GCERT_ERR_CORRUPT;
  }
  result = x509_sig_bits(out->sig_key, bits, bits_len, &out->sig, &out->sig_len,
      out->ecdsa_raw);
  if (result != GCERT_OK) {
    clear_cert(out);
    return result;
  }
  out->der = (const unsigned char *)der;
  out->der_len = len;
  return GCERT_OK;
}

GCERT_Result gcert_x509_signed_by(const GCERT_X509 * cert, const GCERT_X509 * issuer) {
  if (cert == NULL || issuer == NULL || cert->tbs == NULL || issuer->key == 0) {
    return GCERT_ERR_INVALID;
  }
  /* x509_sig_verify refuses a certificate whose signature kind is not the
   * issuer's. Every mismatch that catches would also fail the verification it
   * skips, because a signature for one key kind is never a valid signature for
   * another, so no answer tells the check from its absence. What differs is
   * the read: the other kind's verifier is handed signature bytes it was not
   * sized for. test_x509_policy.cpp pairs a 3-byte "RSA signature" with an EC
   * issuer, which `make test-asan` reports as an overflow without it.
   * Dispatching on the issuer's key while ignoring what the certificate says
   * it was signed with is the shape that algorithm-confusion bugs are made
   * of. An ECDSA identifier names a hash and no curve, so there it is the
   * issuer's curve that is used, with the hash the certificate names.
   * parse_tbs separately requires the inner and outer AlgorithmIdentifiers to
   * agree. */
  return x509_sig_verify(cert->sig_key, cert->sig_hash, &cert->sig_pss,
      cert->sig, cert->sig_len, cert->tbs, cert->tbs_len, issuer);
}

static int names_eq(const GCERT_X509 * a_subject, const GCERT_X509 * b_issuer) {
  return gcert_dn_same(a_subject->subject, a_subject->subject_len,
      b_issuer->issuer, b_issuer->issuer_len);
}

static int in_force(const GCERT_X509 * cert, int64_t unix_time) {
  return cert->not_before <= unix_time && unix_time <= cert->not_after;
}

/* RFC 5280 6.1: issuer and subject are the same name. A comparison that
 * cannot be decided is "not self-issued", which counts against
 * pathLenConstraint and keeps name constraints applied. */
static int self_issued(const GCERT_X509 * cert) {
  return gcert_dn_same(cert->subject, cert->subject_len, cert->issuer,
      cert->issuer_len);
}

/* MD5 and SHA-1 are refused for a link in a chain. Both have practical
 * chosen-prefix collisions - Flame in 2012, SHA-1 in 2020 - so a signature
 * over a digest either of them produced is not evidence of anything.
 * gcert_x509_signed_by still verifies them on purpose: identifying an old
 * certificate is how a caller comes to refuse it. */
static GCERT_Result strong_enough(const GCERT_X509 * cert) {
  /* In RSASSA-PSS the mask's digest counts too: SHA-1 is its default. */
  if (cert->sig_hash == GSEC_RSA_MD5 || cert->sig_hash == GSEC_RSA_SHA1 ||
      cert->sig_pss.mgf_hash == GSEC_RSA_SHA1) {
    return GCERT_ERR_UNSUPPORTED;
  }
  return GCERT_OK;
}

/* A 1024-bit RSA key in a certificate is not a key. The primitives allow
 * smaller, because a self-test signs with a 512-bit key deliberately; a
 * trust decision does not get that latitude. */
static GCERT_Result key_big_enough(const GCERT_X509 * cert) {
  if ((cert->key == GCERT_X509_RSA || cert->key == GCERT_X509_RSA_PSS) &&
      cert->n_len * 8u < GCERT_X509_RSA_MIN_BITS) {
    return GCERT_ERR_UNSUPPORTED;
  }
  return GCERT_OK;
}

/* RFC 9881 section 5 and RFC 9909 section 6, which say the same: what the
 * keyUsage of a certificate with an ML-DSA or SLH-DSA key may and must say,
 * when the extension is present. A signature key that also
 * claims to encipher or agree keys is misissued, and is not trusted. */
GCERT_Result gcert_x509_usage_fits_key(const GCERT_X509 * cert, int anchor) {
  unsigned sign = GCERT_X509_KU_DIGITAL_SIGNATURE | GCERT_X509_KU_CONTENT_COMMITMENT |
      GCERT_X509_KU_KEY_CERT_SIGN | GCERT_X509_KU_CRL_SIGN;
  unsigned other = GCERT_X509_KU_KEY_ENCIPHERMENT | GCERT_X509_KU_DATA_ENCIPHERMENT |
      GCERT_X509_KU_KEY_AGREEMENT | GCERT_X509_KU_ENCIPHER_ONLY |
      GCERT_X509_KU_DECIPHER_ONLY;
  if (!cert->key_usage_set) {
    return GCERT_OK;
  }
  /* RFC 4055 1.2: an RSASSA-PSS key's usage names a way of signing: for an end
   * entity digitalSignature or nonRepudiation, for a certification authority
   * keyCertSign or cRLSign too. An anchor without basicConstraints is taken
   * as an authority. */
  if (cert->key == GCERT_X509_RSA_PSS) {
    if (!cert->ca && !(anchor && !cert->basic_constraints)) {
      sign = GCERT_X509_KU_DIGITAL_SIGNATURE | GCERT_X509_KU_CONTENT_COMMITMENT;
    }
    return (cert->key_usage & sign) != 0 ? GCERT_OK : GCERT_ERR_MISMATCH;
  }
  if (gcert_pqsig_by_kind(cert->key) == NULL) {
    return GCERT_OK;
  }
  return (cert->key_usage & sign) != 0 && (cert->key_usage & other) == 0
      ? GCERT_OK : GCERT_ERR_MISMATCH;
}

static GCERT_Result check_link(const GCERT_X509 * cert, const GCERT_X509 * parent,
    int64_t unix_time, const GCERT_X509 * const * prior, size_t prior_n,
    int require_ca, int constrained, GCERT_ChainSigFn sig, void * sig_ctx) {
  GCERT_Result result;
  size_t i;

  if (!names_eq(parent, cert)) {
    return GCERT_ERR_MISMATCH;
  }
  result = strong_enough(cert);
  if (result != GCERT_OK) {
    return result;
  }
  result = key_big_enough(cert);
  if (result != GCERT_OK) {
    return result;
  }
  result = gcert_x509_usage_fits_key(cert, 0);
  if (result != GCERT_OK) {
    return result;
  }
  if (sig != NULL) {
    /* Anything but a verified signature refuses the link, and only running
     * out of memory is told apart: that says nothing about the signature. */
    result = sig(sig_ctx, cert, parent);
    if (result != GCERT_OK && result != GCERT_ERR_OOM) {
      result = GCERT_ERR_MISMATCH;
    }
  } else {
    result = gcert_x509_signed_by(cert, parent);
  }
  if (result != GCERT_OK) {
    return result;
  }
  if (!in_force(cert, unix_time)) {
    return GCERT_ERR_MISMATCH;
  }
  /* RFC 7633 4.2.2: the features an issuer lists bind what it issues. Only
   * the issuer's own list, not every ancestor's: each link holding makes
   * the constraint hold down the whole path. A self-issued certificate is
   * not exempt, as it is from name constraints; RFC 7633 makes no
   * exception. */
  result = gcert_ext_tls_feature_covers(cert, parent);
  if (result != GCERT_OK) {
    return result;
  }
  for (i = 0; constrained && i < prior_n; i++) {
    if (prior[i]->name_constraints_len == 0) {
      continue;
    }
    result = gcert_nc_apply(cert, prior[i]->name_constraints,
        prior[i]->name_constraints_len, !require_ca);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (require_ca) {
    if (!cert->ca) {
      return GCERT_ERR_MISMATCH;
    }
    if (cert->key_usage_set && (cert->key_usage & GCERT_X509_KU_KEY_CERT_SIGN) == 0) {
      return GCERT_ERR_MISMATCH;
    }
  }
  return GCERT_OK;
}

GCERT_Result gcert_x509_path(const void * leaf, size_t leaf_len,
    const void * const * mids, const size_t * mid_lens, size_t mid_count,
    const void * anchor, size_t anchor_len, int64_t unix_time,
    unsigned purpose) {
  return gcert_x509_path_policy(leaf, leaf_len, mids, mid_lens, mid_count, anchor,
      anchor_len, unix_time, purpose, NULL, NULL, NULL, NULL);
}

/* Slots for a whole path: the anchor, GCERT_X509_CHAIN_MAX intermediates
 * and the leaf. */
#define PATH_SLOTS (GCERT_X509_CHAIN_MAX + 2u)

GCERT_Result gcert_x509_path_policy(const void * leaf, size_t leaf_len,
    const void * const * mids, const size_t * mid_lens, size_t mid_count,
    const void * anchor, size_t anchor_len, int64_t unix_time,
    unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, const GCERT_Allocator * alloc,
    GCERT_PolicySet * out) {
  return gcert_x509_path_sig(leaf, leaf_len, mids, mid_lens, mid_count, anchor, anchor_len,
      unix_time, purpose, policy, limits, alloc, out, NULL, NULL);
}

GCERT_Result gcert_x509_path_sig(const void * leaf, size_t leaf_len, const void * const * mids,
    const size_t * mid_lens, size_t mid_count, const void * anchor, size_t anchor_len,
    int64_t unix_time, unsigned purpose, const GCERT_PolicyInputs * policy,
    const GCERT_Limits * limits, const GCERT_Allocator * alloc, GCERT_PolicySet * out,
    GCERT_ChainSigFn sig, void * sig_ctx) {
  GCERT_X509 trust;
  GCERT_X509 chain[GCERT_X509_CHAIN_MAX];
  GCERT_X509 end;
  GCERT_Result result;
  /* The anchor, every intermediate, and the leaf, which the policy
   * processing below needs in the same array as the rest. */
  const GCERT_X509 * prior[PATH_SLOTS];
  int prior_si[PATH_SLOTS];
  uint32_t max_nodes;
  size_t prior_n;
  size_t i;
  int room;
  int si;

  if (out != NULL) {
    memset(out, 0, sizeof *out);
  }
  if (leaf == NULL || anchor == NULL || (mids == NULL && mid_count != 0) ||
      (mid_lens == NULL && mid_count != 0)) {
    return GCERT_ERR_INVALID;
  }
  if (gcert_policy_inputs_ok(policy) != GCERT_OK) {
    return GCERT_ERR_INVALID;
  }
  if (mid_count > GCERT_X509_CHAIN_MAX) {
    return GCERT_ERR_LIMIT;
  }
  max_nodes = limits != NULL ? limits->max_policy_nodes : 0u;
  if (max_nodes == 0) {
    max_nodes = GCERT_POLICY_NODES_DEFAULT;
  }
  if (alloc == NULL) {
    alloc = gcert_allocator_default();
  }
  result = gcert_x509_parse(anchor, anchor_len, &trust);
  if (result != GCERT_OK) {
    return result;
  }
  if (trust.basic_constraints && !trust.ca) {
    return GCERT_ERR_MISMATCH;
  }
  if (trust.key_usage_set && (trust.key_usage & GCERT_X509_KU_KEY_CERT_SIGN) == 0) {
    return GCERT_ERR_MISMATCH;
  }
  result = key_big_enough(&trust);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_ca_key_refused(&trust, policy != NULL && policy->refuse_p256_ca_keys)) {
    return GCERT_ERR_UNSUPPORTED;
  }
  result = gcert_x509_usage_fits_key(&trust, 1);
  if (result != GCERT_OK) {
    return result;
  }
  /* RFC 5280 section 6.1 does not examine the anchor's dates: it is trusted
   * input. Checked anyway. An expired root is a thing that happens, and a
   * caller that is told the chain is good has no way to notice. */
  if (!in_force(&trust, unix_time)) {
    return GCERT_ERR_MISMATCH;
  }
  prior[0] = &trust;
  prior_n = 1;
  room = trust.path_len_set ? (int)trust.path_len : -1;
  for (i = 0; i < mid_count; i++) {
    result = gcert_x509_parse(mids[i], mid_lens[i], &chain[i]);
    if (result != GCERT_OK) {
      return result;
    }
    /* RFC 5280 6.1.4 (l): only a certificate that is not self-issued needs
     * room left under pathLenConstraint, and only it uses some up. And
     * 6.1.3 (b) and (c): a self-issued intermediate is exempt from the name
     * constraints above it. The leaf never is. */
    si = self_issued(&chain[i]);
    if (!si && room == 0) {
      return GCERT_ERR_MISMATCH;
    }
    result = check_link(&chain[i], prior[prior_n - 1u], unix_time, prior,
        prior_n, 1, !si, sig, sig_ctx);
    if (result != GCERT_OK) {
      return result;
    }
    if (gcert_ca_key_refused(&chain[i], policy != NULL && policy->refuse_p256_ca_keys)) {
      return GCERT_ERR_UNSUPPORTED;
    }
    if (!si && room > 0) {
      room--;
    }
    if (chain[i].path_len_set && (room < 0 || (int)chain[i].path_len < room)) {
      room = (int)chain[i].path_len;
    }
    prior_si[prior_n] = si;
    prior[prior_n++] = &chain[i];
  }
  result = gcert_x509_parse(leaf, leaf_len, &end);
  if (result != GCERT_OK) {
    return result;
  }
  result = check_link(&end, prior[prior_n - 1u], unix_time, prior, prior_n, 0, 1, sig,
      sig_ctx);
  if (result != GCERT_OK) {
    return result;
  }
  /* RFC 5280 section 6.1's policy processing runs over the certificates
   * below the anchor: prior[1..] and the leaf. With GCERT_X509_CHAIN_MAX
   * intermediates the leaf is the last slot; an array one short of that
   * was written past its end by every such path. */
  if (prior_n >= PATH_SLOTS) {
    return GCERT_ERR_INTERNAL;
  }
  prior_si[prior_n] = 0;
  prior[prior_n] = &end;
  result = gcert_policy_process(&prior[1], &prior_si[1], prior_n, policy, max_nodes,
      alloc, out);
  if (result != GCERT_OK) {
    return result;
  }
  if (purpose != 0) {
    result = gcert_x509_purpose(&end, purpose);
    if (result != GCERT_OK && out != NULL) {
      memset(out, 0, sizeof *out);
    }
  }
  return result;
}

GCERT_Result gcert_policy_set_next(const GCERT_PolicySet * set, size_t * cursor,
    const unsigned char ** oid, size_t * len) {
  if (set == NULL || cursor == NULL || oid == NULL || len == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (set->count > GCERT_X509_POLICY_SET_MAX || (set->any_policy && set->count != 0)) {
    return GCERT_ERR_CORRUPT;
  }
  if (*cursor >= set->count) {
    return GCERT_ERR_FORMAT;
  }
  if (set->oid[*cursor] == NULL || set->oid_len[*cursor] == 0) {
    return GCERT_ERR_CORRUPT;
  }
  *oid = set->oid[*cursor];
  *len = set->oid_len[*cursor];
  (*cursor)++;
  return GCERT_OK;
}

GCERT_Result gcert_x509_purpose(const GCERT_X509 * cert, unsigned purpose) {
  if (cert == NULL || purpose == 0) {
    return GCERT_ERR_INVALID;
  }
  if (!cert->eku_set) {
    return GCERT_OK;
  }
  if ((cert->eku & GCERT_X509_EKU_ANY) != 0) {
    return GCERT_OK;
  }
  if ((cert->eku & purpose) != 0) {
    return GCERT_OK;
  }
  return GCERT_ERR_MISMATCH;
}

GCERT_Result gcert_x509_eku_next(const GCERT_X509 * cert, size_t * cursor,
    const unsigned char ** oid, size_t * len) {
  const unsigned char * body;
  const unsigned char * p;
  size_t left;
  GCERT_Der v;
  GCERT_Result result;

  if (cert == NULL || cursor == NULL || oid == NULL || len == NULL) {
    return GCERT_ERR_INVALID;
  }
  if ((cert->eku_value == NULL) != (cert->eku_set == 0)) {
    return GCERT_ERR_CORRUPT;  /* a view that disagrees with itself */
  }
  if (cert->eku_value == NULL) {
    return GCERT_ERR_FORMAT;
  }
  if (*cursor == 0) {
    /* A walk starts by checking the extension whole, not as far as the
     * first purpose: a malformed extension yields no purposes, never the
     * ones before the defect. A caller matching a filter against a prefix
     * would match what the certificate does not say. */
    result = eku_body(cert->eku_value, cert->eku_value_len, &body, &left);
    if (result != GCERT_OK) {
      return result;
    }
  } else {
    /* Later calls read one purpose from where the last left off, so a whole
     * walk is linear in the extension's size. Checking it whole on every
     * call made a walk quadratic: 21,510 three-byte purposes, which a
     * certificate under GCERT_X509_DER_MAX can carry, took 7.8 seconds. */
    GCERT_Der seq;
    result = whole(cert->eku_value, cert->eku_value_len, &seq);
    if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16) ||
        *cursor > seq.value_len) {
      return GCERT_ERR_CORRUPT;
    }
    body = seq.value;
    left = seq.value_len - *cursor;
  }
  p = body + *cursor;
  if (left == 0) {
    return GCERT_ERR_FORMAT;
  }
  result = gcert_der_next(&p, &left, &v);
  if (result != GCERT_OK || gcert_der_oid_ok(&v) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  *oid = v.value;
  *len = v.value_len;
  *cursor = (size_t)(p - body);
  return GCERT_OK;
}
