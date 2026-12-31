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
 * Issue a self-signed CA certificate for a private key.
 *
 * `issue <key.pem> <out.der> [pss]` reads an unencrypted PKCS#8 key of any
 * kind gcert_x509_issue signs with and writes the certificate. RSA signs with
 * PKCS#1 v1.5 and SHA-256, or with RSASSA-PSS when `pss` is given. An
 * id-RSASSA-PSS key signs with RSASSA-PSS either way, within the limit its
 * file gives it, and the certificate states that limit. `make check-oracle`
 * has OpenSSL verify what this issues.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/certificate.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

/* CN=issue */
static const unsigned char NAME[] = {
  0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03,
  0x0c, 0x05, 'i', 's', 's', 'u', 'e'};
static const unsigned char SERIAL[] = {0x01};

static unsigned char file[1 << 16];
static unsigned char der[1 << 16];
static unsigned char cert[GCERT_X509_DER_MAX];

/* The issuer's side of the key in @p v, whose kind is @p kind. */
static void signer_of(const GCERT_Pkcs8 * v, uint32_t kind, int pss,
    GCERT_X509_Signer * s) {
  memset(s, 0, sizeof *s);
  s->key = kind;
  if (v->kind == GCERT_PKCS8_RSA || v->kind == GCERT_PKCS8_RSA_PSS) {
    /* A limited key names its own digest. */
    s->key_pss = v->pss;
    s->hash = v->pss.hash != 0 ? v->pss.hash : GSEC_RSA_SHA256;
    if (pss && v->kind == GCERT_PKCS8_RSA) {
      s->sig_pss.hash = GSEC_RSA_SHA256;
      s->sig_pss.mgf_hash = GSEC_RSA_SHA256;
      s->sig_pss.salt_len = 32;
    }
    s->n = v->n;
    s->n_len = v->n_len;
    s->e = v->e;
    s->e_len = v->e_len;
    s->d = v->d;
    s->d_len = v->d_len;
  } else if (v->scalar != NULL) {
    s->d = v->scalar;
    s->d_len = v->scalar_len;
  } else {
    s->d = v->expanded;
    s->d_len = v->expanded_len;
  }
}

int main(int argc, char ** argv) {
  FILE * f;
  size_t n;
  size_t pos = 0;
  size_t der_len = 0;
  size_t cert_len = 0;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  GCERT_Pkcs8 view;
  GCERT_Key * key = NULL;
  GCERT_KeyPublic pub;
  GCERT_X509_Tbs tbs;
  GCERT_X509_Signer signer;
  GCERT_Result r;

  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc != 3 && (argc != 4 || strcmp(argv[3], "pss") != 0)) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "usage: issue <key.pem> <out.der> [pss]\n");
    return 2;
  }
  f = fopen(argv[1], "rb");
  if (f == NULL) {
    return 2;
  }
  n = fread(file, 1, sizeof file, f);
  if (!feof(f)) {
    fclose(f);
    gsec_wipe(file, sizeof file);
    return 2;
  }
  fclose(f);
  r = gcert_pem_next(file, n, &pos, der, sizeof der, &der_len, label, sizeof label);
  if (r == GCERT_OK) {
    r = gcert_pkcs8_parse(der, der_len, &view);
  }
  if (r == GCERT_OK) {
    r = gcert_key_from_pkcs8(NULL, der, der_len, &key);
  }
  if (r == GCERT_OK) {
    r = gcert_key_public(key, &pub);
  }
  if (r == GCERT_OK) {
    memset(&tbs, 0, sizeof tbs);
    tbs.issuer = NAME;
    tbs.issuer_len = sizeof NAME;
    tbs.subject = NAME;
    tbs.subject_len = sizeof NAME;
    tbs.serial = SERIAL;
    tbs.serial_len = sizeof SERIAL;
    tbs.not_before = 1700000000;
    tbs.not_after = 4000000000;
    tbs.ca = 1;
    tbs.subject_key = pub.kind;
    tbs.subject_pss = pub.pss;
    tbs.n = pub.n;
    tbs.n_len = pub.n_len;
    tbs.e = pub.e;
    tbs.e_len = pub.e_len;
    tbs.point = pub.point;
    tbs.point_len = pub.point_len;
    signer_of(&view, pub.kind, argc == 4, &signer);
    r = gcert_x509_issue(&tbs, &signer, cert, sizeof cert, &cert_len);
  }
  gcert_key_free(key);
  gsec_wipe(file, sizeof file);
  gsec_wipe(der, sizeof der);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "issue: %s\n", gcert_result_string(r));
    return 1;
  }
  f = fopen(argv[2], "wb");
  /* check-secret: allow write -- writes the converted public certificate or signature, the example's output */
  if (f == NULL || fwrite(cert, 1, cert_len, f) != cert_len) {
    return 2;
  }
  fclose(f);
  return 0;
}
