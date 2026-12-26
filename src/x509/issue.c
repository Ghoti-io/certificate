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
 * A certificate, built and signed. The time encoding is the inverse of
 * the reader: UTCTime through 2049, GeneralizedTime after that.
 */

#include <ghoti.io/certificate/macros.h>
#include "../core/sec_result.h"
#include "../pqsig/pqsig_int.h"
#include "signed.h"

#include <ghoti.io/certificate/allocator.h>

#include <ghoti.io/security/ecdsa_p256.h>
#include <ghoti.io/security/ecdsa_p384.h>
#include <ghoti.io/security/ecdsa_p521.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/certificate/x509.h>

#include <string.h>

/* The one buffer a certificate is composed in. A value is written where it
 * stays: its contents first, between open_tlv() and close_tlv(), which puts
 * the tag and length in front of them. So a key or a signature of any size is
 * copied once, and nothing is held on the stack. */
typedef struct {
  unsigned char * b;  /* GCERT_X509_DER_MAX bytes: no parser reads more */
  size_t n;
  int bad;            /* it did not fit, or a field cannot be written */
} Buf;

static void add(Buf * o, const void * p, size_t n) {
  if (o->bad || n > GCERT_X509_DER_MAX - o->n) {
    o->bad = 1;
    return;
  }
  if (n != 0) {
    memcpy(o->b + o->n, p, n);
  }
  o->n += n;
}

static void add_byte(Buf * o, unsigned char byte) {
  add(o, &byte, 1);
}

/* The tag and definite length for @p n bytes of contents; the header's size. */
static size_t tlv_header(unsigned char h[4], unsigned char tag, size_t n) {
  h[0] = tag;
  if (n < 128u) {
    h[1] = (unsigned char)n;
    return 2;
  }
  if (n < 256u) {
    h[1] = 0x81;
    h[2] = (unsigned char)n;
    return 3;
  }
  h[1] = 0x82;
  h[2] = (unsigned char)(n >> 8);
  h[3] = (unsigned char)n;
  return 4;
}

static size_t open_tlv(const Buf * o) {
  return o->n;
}

/* Make everything written since @p mark the contents of a @p tag value. */
static void close_tlv(Buf * o, size_t mark, unsigned char tag) {
  unsigned char h[4] = {0};
  size_t n;
  size_t size;

  if (o->bad) {
    return;
  }
  n = o->n - mark;
  size = tlv_header(h, tag, n);
  if (n > 0xffffu || size > GCERT_X509_DER_MAX - o->n) {
    o->bad = 1;
    return;
  }
  memmove(o->b + mark + size, o->b + mark, n);
  memcpy(o->b + mark, h, size);
  o->n += size;
}

static void add_tlv(Buf * o, unsigned char tag, const void * p, size_t n) {
  unsigned char h[4] = {0};
  if (n > 0xffffu) {
    o->bad = 1;
    return;
  }
  add(o, h, tlv_header(h, tag, n));
  add(o, p, n);
}

static void add_uint(Buf * o, const unsigned char * be, size_t n) {
  size_t i = 0;
  unsigned char zero = 0;

  while (i < n && be[i] == 0) {
    i++;
  }
  if (i == n) {
    add_tlv(o, 0x02, &zero, 1);
    return;
  }
  if ((be[i] & 0x80u) != 0) {
    size_t mark = open_tlv(o);
    add(o, &zero, 1);
    add(o, be + i, n - i);
    close_tlv(o, mark, 0x02);
    return;
  }
  add_tlv(o, 0x02, be + i, n - i);
}

static void two_digits(unsigned char * p, int v) {
  p[0] = (unsigned char)('0' + v / 10);
  p[1] = (unsigned char)('0' + v % 10);
}

static void civil_from_days(int64_t z, int * year, int * month, int * day) {
  int64_t era;
  unsigned doe;
  unsigned yoe;
  unsigned doy;
  unsigned mp;
  int64_t y;

  z += 719468;
  era = (z >= 0 ? z : z - 146096) / 146097;
  doe = (unsigned)(z - era * 146097);
  yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
  y = (int64_t)yoe + era * 400;
  doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
  mp = (5u * doy + 2u) / 153u;
  *day = (int)(doy - (153u * mp + 2u) / 5u + 1u);
  *month = (int)(mp < 10u ? mp + 3u : mp - 9u);
  y += (*month <= 2);
  *year = (int)y;
}

static void add_time(Buf * o, int64_t unix_time) {
  int64_t days;
  int64_t rem;
  int year;
  int month;
  int day;
  int hour;
  int minute;
  int second;
  unsigned char text[16];
  size_t n;
  unsigned char tag;

  days = unix_time / 86400;
  rem = unix_time % 86400;
  if (rem < 0) {
    rem += 86400;
    days -= 1;
  }
  civil_from_days(days, &year, &month, &day);
  hour = (int)(rem / 3600);
  minute = (int)((rem % 3600) / 60);
  second = (int)(rem % 60);
  if (year < 1950 || year > 9999) {
    o->bad = 1;
    return;
  }
  if (year <= 2049) {
    tag = 0x17;
    two_digits(text, year % 100);
    n = 2;
  } else {
    tag = 0x18;
    two_digits(text, year / 100);
    two_digits(text + 2, year % 100);
    n = 4;
  }
  two_digits(text + n, month);
  two_digits(text + n + 2, day);
  two_digits(text + n + 4, hour);
  two_digits(text + n + 6, minute);
  two_digits(text + n + 8, second);
  text[n + 10] = 'Z';
  add_tlv(o, tag, text, n + 11u);
}

static void add_oid(Buf * o, const unsigned char * oid, size_t n) {
  add_tlv(o, 0x06, oid, n);
}

static const unsigned char ALG_ECDSA_SHA256[] = {
  0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
};
static const unsigned char ALG_ECDSA_SHA384[] = {
  0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03
};
static const unsigned char ALG_ECDSA_SHA512[] = {
  0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04
};
static const unsigned char ALG_ED25519[] = {
  0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70
};
static const unsigned char ALG_RSA_SHA256[] = {
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
  0x0b, 0x05, 0x00
};
static const unsigned char ALG_RSA_SHA384[] = {
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
  0x0c, 0x05, 0x00
};
static const unsigned char ALG_RSA_SHA512[] = {
  0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
  0x0d, 0x05, 0x00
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
static const unsigned char OID_P521[] = {
  0x2b, 0x81, 0x04, 0x00, 0x23
};
static const unsigned char OID_RSA[] = {
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
};
static const unsigned char OID_ED25519[] = {0x2b, 0x65, 0x70};
static const unsigned char OID_BC[] = {0x55, 0x1d, 0x13};
static const unsigned char OID_SAN[] = {0x55, 0x1d, 0x11};
static const unsigned char OID_SKI[] = {0x55, 0x1d, 0x0e};
static const unsigned char OID_AKI[] = {0x55, 0x1d, 0x23};
static const unsigned char NULL_TLV[] = {0x05, 0x00};

static int alg_for(const GCERT_X509_Signer * signer, const unsigned char ** alg,
    size_t * alg_len) {
  if (signer->key == GCERT_X509_P256) {
    *alg = ALG_ECDSA_SHA256;
    *alg_len = sizeof ALG_ECDSA_SHA256;
    return 1;
  }
  if (signer->key == GCERT_X509_P384) {
    *alg = ALG_ECDSA_SHA384;
    *alg_len = sizeof ALG_ECDSA_SHA384;
    return 1;
  }
  if (signer->key == GCERT_X509_P521) {
    *alg = ALG_ECDSA_SHA512;
    *alg_len = sizeof ALG_ECDSA_SHA512;
    return 1;
  }
  if (signer->key == GCERT_X509_ED25519) {
    *alg = ALG_ED25519;
    *alg_len = sizeof ALG_ED25519;
    return 1;
  }
  if (signer->key != GCERT_X509_RSA) {
    const GCERT_PqSig * m = gcert_pqsig_by_kind(signer->key);
    if (m == NULL) {
      return 0;
    }
    *alg = m->alg;
    *alg_len = sizeof m->alg;
    return 1;
  }
  if (signer->hash == GSEC_RSA_SHA256) {
    *alg = ALG_RSA_SHA256;
    *alg_len = sizeof ALG_RSA_SHA256;
  } else if (signer->hash == GSEC_RSA_SHA384) {
    *alg = ALG_RSA_SHA384;
    *alg_len = sizeof ALG_RSA_SHA384;
  } else if (signer->hash == GSEC_RSA_SHA512) {
    *alg = ALG_RSA_SHA512;
    *alg_len = sizeof ALG_RSA_SHA512;
  } else {
    return 0;
  }
  return 1;
}

static int is_ec(uint32_t key) {
  return key == GCERT_X509_P256 || key == GCERT_X509_P384 ||
      key == GCERT_X509_P521;
}

static void add_spki(Buf * o, const GCERT_X509_Tbs * tbs) {
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(tbs->subject_key);
  size_t spki = open_tlv(o);
  size_t mark;

  if (is_ec(tbs->subject_key)) {
    size_t want = 32u;
    const unsigned char * curve = OID_P256;
    size_t curve_len = sizeof OID_P256;
    if (tbs->subject_key == GCERT_X509_P384) {
      want = 48u;
      curve = OID_P384;
      curve_len = sizeof OID_P384;
    } else if (tbs->subject_key == GCERT_X509_P521) {
      want = 66u;
      curve = OID_P521;
      curve_len = sizeof OID_P521;
    }
    if (tbs->point == NULL || tbs->point_len != want * 2u) {
      o->bad = 1;
      return;
    }
    mark = open_tlv(o);
    add_oid(o, OID_EC, sizeof OID_EC);
    add_oid(o, curve, curve_len);
    close_tlv(o, mark, 0x30);
    mark = open_tlv(o);
    add_byte(o, 0x00);
    add_byte(o, 0x04);
    add(o, tbs->point, tbs->point_len);
    close_tlv(o, mark, 0x03);
  } else if (tbs->subject_key == GCERT_X509_ED25519 || pq != NULL) {
    size_t want = pq != NULL ? pq->pk_len : 32u;
    if (tbs->point == NULL || tbs->point_len != want) {
      o->bad = 1;
      return;
    }
    if (pq != NULL) {
      add(o, pq->alg, sizeof pq->alg);
    } else {
      mark = open_tlv(o);
      add_oid(o, OID_ED25519, sizeof OID_ED25519);
      close_tlv(o, mark, 0x30);
    }
    mark = open_tlv(o);
    add_byte(o, 0x00);
    add(o, tbs->point, want);
    close_tlv(o, mark, 0x03);
  } else if (tbs->subject_key == GCERT_X509_RSA) {
    size_t key;
    if (tbs->n == NULL || tbs->e == NULL || tbs->n_len == 0 || tbs->e_len == 0 ||
        tbs->n_len > 512u) {
      o->bad = 1;
      return;
    }
    mark = open_tlv(o);
    add_oid(o, OID_RSA, sizeof OID_RSA);
    add(o, NULL_TLV, sizeof NULL_TLV);
    close_tlv(o, mark, 0x30);
    mark = open_tlv(o);
    add_byte(o, 0x00);
    key = open_tlv(o);
    add_uint(o, tbs->n, tbs->n_len);
    add_uint(o, tbs->e, tbs->e_len);
    close_tlv(o, key, 0x30);
    close_tlv(o, mark, 0x03);
  } else {
    o->bad = 1;
    return;
  }
  close_tlv(o, spki, 0x30);
}

/* An Extension is begun, its value written, and then ended. */
typedef struct {
  size_t extension;
  size_t value;
} Extension;

static Extension open_extension(Buf * o, const unsigned char * oid, size_t oid_len,
    int critical) {
  Extension e;
  unsigned char yes = 0xff;

  e.extension = open_tlv(o);
  add_oid(o, oid, oid_len);
  if (critical) {
    add_tlv(o, 0x01, &yes, 1);
  }
  e.value = open_tlv(o);
  return e;
}

static void close_extension(Buf * o, Extension e) {
  close_tlv(o, e.value, 0x04);
  close_tlv(o, e.extension, 0x30);
}

static void add_extensions(Buf * o, const GCERT_X509_Tbs * tbs) {
  size_t all = open_tlv(o);
  size_t list = open_tlv(o);
  size_t mark;
  Extension e;
  int any = 0;

  if (tbs->ca) {
    unsigned char yes = 0xff;
    e = open_extension(o, OID_BC, sizeof OID_BC, 1);
    mark = open_tlv(o);
    add_tlv(o, 0x01, &yes, 1);
    if (tbs->path_len_set) {
      unsigned char path_byte;
      if (tbs->path_len > 255u) {
        o->bad = 1;
        return;
      }
      path_byte = (unsigned char)tbs->path_len;
      add_uint(o, &path_byte, 1);
    }
    close_tlv(o, mark, 0x30);
    close_extension(o, e);
    any = 1;
  }
  if (tbs->dns_len != 0 || tbs->ip_len != 0 || tbs->uri_len != 0 || tbs->email_len != 0) {
    size_t i;
    const unsigned char * dns = tbs->dns;
    const unsigned char * uri = tbs->uri;
    const unsigned char * email = tbs->email;
    if ((tbs->dns_len != 0 && tbs->dns == NULL) || (tbs->uri_len != 0 && uri == NULL) ||
        (tbs->email_len != 0 && email == NULL) ||
        (tbs->ip_len != 0 && (tbs->ip == NULL || (tbs->ip_len != 4 && tbs->ip_len != 16)))) {
      o->bad = 1;
      return;
    }
    for (i = 0; i < tbs->dns_len; i++) {
      if (dns[i] >= 0x80u) {
        o->bad = 1;
        return;
      }
    }
    for (i = 0; i < tbs->uri_len; i++) {
      if (uri[i] >= 0x80u) {
        o->bad = 1;
        return;
      }
    }
    for (i = 0; i < tbs->email_len; i++) {
      if (email[i] >= 0x80u) {
        o->bad = 1;
        return;
      }
    }
    e = open_extension(o, OID_SAN, sizeof OID_SAN, 0);
    mark = open_tlv(o);
    if (tbs->email_len != 0) {
      add_tlv(o, 0x81, email, tbs->email_len);
    }
    if (tbs->dns_len != 0) {
      add_tlv(o, 0x82, dns, tbs->dns_len);
    }
    if (tbs->uri_len != 0) {
      add_tlv(o, 0x86, uri, tbs->uri_len);
    }
    if (tbs->ip_len != 0) {
      add_tlv(o, 0x87, tbs->ip, tbs->ip_len);
    }
    close_tlv(o, mark, 0x30);
    close_extension(o, e);
    any = 1;
  }
  if (tbs->ski_len != 0) {
    if (tbs->ski == NULL) {
      o->bad = 1;
      return;
    }
    e = open_extension(o, OID_SKI, sizeof OID_SKI, 0);
    add_tlv(o, 0x04, tbs->ski, tbs->ski_len);
    close_extension(o, e);
    any = 1;
  }
  if (tbs->aki_len != 0) {
    if (tbs->aki == NULL) {
      o->bad = 1;
      return;
    }
    e = open_extension(o, OID_AKI, sizeof OID_AKI, 0);
    mark = open_tlv(o);
    add_tlv(o, 0x80, tbs->aki, tbs->aki_len);
    close_tlv(o, mark, 0x30);
    close_extension(o, e);
    any = 1;
  }
  /* The caller's own, verbatim. Whether they are well formed is the parse
   * of the finished certificate's to say. */
  if (tbs->extensions_len != 0) {
    if (tbs->extensions == NULL) {
      o->bad = 1;
      return;
    }
    add(o, tbs->extensions, tbs->extensions_len);
    any = 1;
  }
  if (!any) {
    /* No [3] at all: what was begun is taken back. Nothing was written. */
    return;
  }
  close_tlv(o, list, 0x30);
  close_tlv(o, all, 0xa3);
}

static GCERT_Result issue_fail(void * out, size_t out_cap, GCERT_Result result) {
  gsec_wipe(out, out_cap);
  return result;
}

/* What one call needs beside the certificate itself, in one allocation: an
 * ML-DSA key is thousands of bytes, and an SLH-DSA signature tens of
 * thousands. */
typedef struct {
  unsigned char cert[GCERT_X509_DER_MAX];
  unsigned char sig[GSEC_SLHDSA_SIGNATURE_MAX];  /* the longest of any kind */
  unsigned char pk[GSEC_MLDSA87_PK_LEN];
  unsigned char sk[GSEC_MLDSA87_SK_LEN];
} Work;

/* Sign @p msg with the issuer's key. ECDSA leaves r then s; @p sig_len says
 * how many bytes were written. */
static GCERT_Result sign_tbs(Work * work, const GCERT_X509_Signer * signer,
    const void * msg, size_t msg_len, size_t * sig_len) {
  const GCERT_PqSig * pq = gcert_pqsig_by_kind(signer->key);
  unsigned char * sig = work->sig;

  if (signer->key == GCERT_X509_P256) {
    if (signer->d_len != GSEC_ECDSA_P256_LEN) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = 64;
    return gcert_from_gsec(gsec_ecdsa_p256_sign(signer->d, msg, msg_len, sig));
  }
  if (signer->key == GCERT_X509_P384) {
    if (signer->d_len != GSEC_ECDSA_P384_LEN) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = 96;
    return gcert_from_gsec(gsec_ecdsa_p384_sign(signer->d, msg, msg_len, sig));
  }
  if (signer->key == GCERT_X509_P521) {
    if (signer->d_len != GSEC_ECDSA_P521_LEN) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = GSEC_ECDSA_P521_SIG_LEN;
    return gcert_from_gsec(gsec_ecdsa_p521_sign(signer->d, msg, msg_len, sig));
  }
  if (signer->key == GCERT_X509_ED25519) {
    if (signer->d_len != 32u) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = 64;
    return gcert_from_gsec(gsec_ed25519_sign(signer->d, msg, msg_len, sig));
  }
  if (pq != NULL) {
    const void * sk = signer->d;
    GSEC_Result made;
    if (pq->mldsa != NULL && signer->d_len == GSEC_MLDSA_SEED_LEN) {
      made = pq->mldsa->keygen_from_seed(signer->d, work->pk, work->sk);
      if (made != GSEC_OK) {
        return gcert_from_gsec(made);
      }
      sk = work->sk;
    } else if (signer->d_len != pq->sk_len) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = pq->sig_len;
    made = gcert_pqsig_sign(pq, sk, msg, msg_len, sig);
    /* A key the primitive finds malformed is a bad argument here. */
    return made == GSEC_ERR_CORRUPT ? GCERT_ERR_INVALID : gcert_from_gsec(made);
  }
  {
    size_t k = signer->n_len;
    const unsigned char * n = signer->n;
    if (signer->n == NULL || signer->e == NULL || k == 0) {
      return GCERT_ERR_INVALID;
    }
    while (k > 0 && n[0] == 0x00) {
      n++;
      k--;
    }
    if (k == 0 || k > 512u) {
      return GCERT_ERR_INVALID;
    }
    *sig_len = k;
    return gcert_from_gsec(gsec_rsa_private_pkcs1_v15_sign(signer->hash, signer->n,
        signer->n_len, signer->e, signer->e_len, signer->d, signer->d_len,
        msg, msg_len, sig, k));
  }
}

/* The TBSCertificate, the algorithm and the signature, composed in @p work. */
static GCERT_Result compose(Work * work, const GCERT_X509_Tbs * tbs,
    const GCERT_X509_Signer * signer, const unsigned char * alg, size_t alg_len,
    size_t * cert_len) {
  static const unsigned char version[3] = {0x02, 0x01, 0x02};
  Buf o = {work->cert, 0, 0};
  size_t cert = open_tlv(&o);
  size_t mark = open_tlv(&o);
  size_t validity;
  size_t sig_len = 0;
  GCERT_Result result;

  add_tlv(&o, 0xa0, version, sizeof version);
  add_uint(&o, tbs->serial, tbs->serial_len);
  add(&o, alg, alg_len);
  add(&o, tbs->issuer, tbs->issuer_len);
  validity = open_tlv(&o);
  add_time(&o, tbs->not_before);
  add_time(&o, tbs->not_after);
  close_tlv(&o, validity, 0x30);
  add(&o, tbs->subject, tbs->subject_len);
  add_spki(&o, tbs);
  add_extensions(&o, tbs);
  close_tlv(&o, mark, 0x30);
  if (o.bad) {
    return GCERT_ERR_LIMIT;
  }
  result = sign_tbs(work, signer, o.b + mark, o.n - mark, &sig_len);
  if (result != GCERT_OK) {
    return result;
  }
  add(&o, alg, alg_len);
  mark = open_tlv(&o);
  add_byte(&o, 0x00);
  if (is_ec(signer->key)) {
    size_t seq = open_tlv(&o);
    add_uint(&o, work->sig, sig_len / 2u);
    add_uint(&o, work->sig + sig_len / 2u, sig_len / 2u);
    close_tlv(&o, seq, 0x30);
  } else {
    add(&o, work->sig, sig_len);
  }
  close_tlv(&o, mark, 0x03);
  close_tlv(&o, cert, 0x30);
  if (o.bad) {
    return GCERT_ERR_LIMIT;
  }
  *cert_len = o.n;
  return GCERT_OK;
}

GCERT_Result gcert_x509_issue(const GCERT_X509_Tbs * tbs,
    const GCERT_X509_Signer * signer, void * out, size_t out_cap,
    size_t * out_len) {
  const GCERT_Allocator * alloc = gcert_allocator_default();
  const unsigned char * alg = NULL;
  size_t alg_len = 0;
  size_t cert_len = 0;
  Work * work;
  GCERT_Result result;

  if (out == NULL) {
    return GCERT_ERR_INVALID;
  }
  if (tbs == NULL || signer == NULL || out_len == NULL ||
      (tbs->extensions == NULL && tbs->extensions_len != 0) ||
      tbs->issuer == NULL || tbs->subject == NULL || tbs->serial == NULL ||
      tbs->issuer_len == 0 || tbs->subject_len == 0 || tbs->serial_len == 0 ||
      tbs->serial_len > 20u || signer->d == NULL || signer->d_len == 0) {
    return issue_fail(out, out_cap, GCERT_ERR_INVALID);
  }
  if (!alg_for(signer, &alg, &alg_len)) {
    return issue_fail(out, out_cap, GCERT_ERR_INVALID);
  }
  work = (Work *)alloc->calloc_fn(alloc->ctx, 1, sizeof *work);
  if (work == NULL) {
    return issue_fail(out, out_cap, GCERT_ERR_OOM);
  }
  result = compose(work, tbs, signer, alg, alg_len, &cert_len);
  if (result == GCERT_OK) {
    /* What was built is what a reader will see, so it is read before it is
     * handed back. The caller's extensions are copied in unchecked, and a
     * malformed or repeated one makes a certificate no parser accepts; one
     * that gives an ML-DSA or SLH-DSA key a usage its RFC forbids is not issued. */
    GCERT_X509 check;
    if (gcert_x509_parse(work->cert, cert_len, &check) != GCERT_OK ||
        gcert_x509_usage_fits_key(&check) != GCERT_OK) {
      result = GCERT_ERR_INVALID;
    } else if (cert_len > out_cap) {
      result = GCERT_ERR_LIMIT;
    } else {
      memcpy(out, work->cert, cert_len);
      *out_len = cert_len;
    }
  }
  gsec_wipe(work, sizeof *work);
  alloc->free_fn(alloc->ctx, work);
  return result == GCERT_OK ? result : issue_fail(out, out_cap, result);
}
