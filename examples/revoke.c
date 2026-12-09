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
 * Check a certificate against a CRL or an OCSP response, and build an OCSP
 * request.
 *
 * `revoke crl <list.der> <issuer.der> <cert.der> <now>` or `revoke ocsp
 * <response.der> <issuer.der> <cert.der> <now> [options]`, where the options
 * are `--responder <cert.der>` (a delegated responder's certificate),
 * `--responder-crl <list.der>` (a CRL that may cover the responder; up to
 * four), `--local <cert.der>` (a responder trusted for every CA; once),
 * `--nonce <64 hex digits>` (the nonce the request carried) and `--require-nonce`.
 * Prints `good`, `revoked` or `unusable <reason>` and exits 0, 1 or 2. These
 * read each file into a buffer of GCERT_X509_DER_MAX bytes; `revoke path`
 * reads a list of any size.
 *
 * `revoke path <now> <anchor.der> <cert.der>... [--crl <list.der>]... [--pool
 * <cert.der>]... [--no-deltas]` validates the path (the certificates from the
 * one the anchor issued down to the end entity) and then checks every
 * certificate on it but the anchor against all the CRLs, with the path and
 * the pool as the certificates a CRL issuer may be found among. It prints
 * `good`, `revoked <reason code>` (for the first certificate from the
 * anchor's end that is not good; -1 for no reason given), `unusable
 * <reason>` (likewise), or `invalid-path <result>`, and exits 0 for good, 1
 * for revoked and 2 otherwise. `--no-deltas` sets the policy's use_deltas to
 * ignore delta CRLs.
 *
 * `revoke request <issuer.der> <cert.der> <out.der> [--hash sha1|sha256|
 * sha384|sha512] [--nonce <64 hex digits>]` writes a request; `revoke url
 * <base-url> <request.der>` prints the URL for an HTTP GET.
 *
 * `make check-oracle` compares it with `openssl ocsp` and `openssl verify
 * -crl_check` and `-crl_check_all -use_deltas`, and has `openssl ocsp`
 * answer a request it built.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/certificate.h>
#include <ghoti.io/security/hmac.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_CRLS 4

static unsigned char evidence_buf[GCERT_X509_DER_MAX];
static unsigned char issuer_buf[GCERT_X509_DER_MAX];
static unsigned char cert_buf[GCERT_X509_DER_MAX];
static unsigned char responder_buf[GCERT_X509_DER_MAX];
static unsigned char local_buf[GCERT_X509_DER_MAX];
static unsigned char crl_buf[MAX_CRLS][GCERT_X509_DER_MAX];

static int read_file(const char * path, unsigned char * b, size_t * n) {
  FILE * in = fopen(path, "rb");
  if (in == NULL) {
    return 0;
  }
  *n = fread(b, 1, GCERT_X509_DER_MAX, in);
  if (!feof(in)) {
    fclose(in);
    return 0;
  }
  fclose(in);
  return 1;
}

static int hex_digit(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

/* Exactly @p cap octets as 2 * @p cap hex digits: a nonce is
 * GCERT_OCSP_NONCE_LEN octets, which is what the builder writes. */
static int parse_hex(const char * text, unsigned char * out, size_t cap, size_t * len) {
  size_t n = strlen(text);
  size_t i;
  if (n != 2 * cap) {
    /* check-secret: allow printf -- a usage message about a public nonce, never a secret */
    fprintf(stderr, "revoke: a nonce is exactly %u hex digits\n", (unsigned)(2 * cap));
    return 0;
  }
  for (i = 0; i < n / 2; i++) {
    int hi = hex_digit(text[2 * i]);
    int lo = hex_digit(text[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[i] = (unsigned char)(hi * 16 + lo);
  }
  *len = n / 2;
  return 1;
}

static const char * why(GCERT_RevocationReason r) {
  switch (r) {
    case GCERT_REVOCATION_NONE:
      return "none";
    case GCERT_REVOCATION_WRONG_ISSUER:
      return "wrong-issuer";
    case GCERT_REVOCATION_CANNOT_SIGN:
      return "cannot-sign";
    case GCERT_REVOCATION_BAD_SIGNATURE:
      return "bad-signature";
    case GCERT_REVOCATION_NOT_YET_VALID:
      return "not-yet-valid";
    case GCERT_REVOCATION_STALE:
      return "stale";
    case GCERT_REVOCATION_UNKNOWN_CERT:
      return "unknown-cert";
    case GCERT_REVOCATION_RESPONDER:
      return "responder";
    case GCERT_REVOCATION_MALFORMED:
      return "malformed";
    case GCERT_REVOCATION_RESPONDER_UNCHECKED:
      return "responder-unchecked";
    case GCERT_REVOCATION_CONFLICT:
      return "conflict";
    case GCERT_REVOCATION_NONCE:
      return "nonce";
    case GCERT_REVOCATION_REASONS:
      return "reasons";
    case GCERT_REVOCATION_SCOPE:
      return "scope";
    case GCERT_REVOCATION_SIGNER:
      return "signer";
    case GCERT_REVOCATION_SIGNER_UNCHECKED:
      return "signer-unchecked";
  }
  return "?";
}

static int usage(void) {
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  fprintf(stderr, "usage: revoke crl|ocsp <evidence.der> <issuer.der> <cert.der> <now> [options]\n"
                  "       revoke path <now> <anchor.der> <cert.der>... [--crl <list.der>]...\n"
                  "                   [--pool <cert.der>]... [--no-deltas]\n"
                  "       revoke request <issuer.der> <cert.der> <out.der> [--hash H] [--nonce HEX]\n"
                  "       revoke url <base-url> <request.der>\n");
  return 3;
}

/* `revoke request` and `revoke url`. */
static int request(int argc, char ** argv) {
  GCERT_X509 issuer;
  GCERT_X509 cert;
  unsigned char req[GCERT_OCSP_REQUEST_MAX];
  unsigned char nonce[GCERT_OCSP_NONCE_LEN];
  size_t nonce_len = 0;
  size_t n[2] = {0, 0};
  size_t len = 0;
  uint32_t hash = 0;
  int i;
  FILE * out;
  GCERT_Result r;

  if (argc < 5) {
    return usage();
  }
  for (i = 5; i < argc; i++) {
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (strcmp(argv[i], "--hash") == 0 && i + 1 < argc) {
      static const char * const names[4] = {"sha1", "sha256", "sha384", "sha512"};
      static const uint32_t ids[4] = {GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,
          GSEC_HMAC_SHA512};
      int k;
      i++;
      hash = 0xffffu;
      for (k = 0; k < 4; k++) {
        /* check-secret: allow strcmp -- command-line words, never a secret */
        if (strcmp(argv[i], names[k]) == 0) {
          hash = ids[k];
        }
      }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
      if (!parse_hex(argv[++i], nonce, sizeof nonce, &nonce_len)) {
        return usage();
      }
    } else {
      return usage();
    }
  }
  if (!read_file(argv[2], issuer_buf, &n[0]) || !read_file(argv[3], cert_buf, &n[1]) ||
      gcert_x509_parse(issuer_buf, n[0], &issuer) != GCERT_OK ||
      gcert_x509_parse(cert_buf, n[1], &cert) != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: cannot read the inputs\n");
    return 3;
  }
  r = gcert_ocsp_request_build(&cert, &issuer, hash, nonce_len != 0 ? nonce : NULL,
      nonce_len, req, sizeof req, &len);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
    return 3;
  }
  out = fopen(argv[4], "wb");
  /* check-secret: allow write -- an OCSP request, public by design */
  if (out == NULL || fwrite(req, 1, len, out) != len) {
    if (out != NULL) {
      fclose(out);
    }
    return 3;
  }
  return fclose(out) == 0 ? 0 : 3;
}

static int url(int argc, char ** argv) {
  static char text[4 * GCERT_OCSP_REQUEST_MAX];
  size_t n = 0;
  size_t len = 0;
  GCERT_Result r;

  if (argc != 4 || !read_file(argv[3], evidence_buf, &n)) {
    return usage();
  }
  r = gcert_ocsp_request_url(argv[2], strlen(argv[2]), evidence_buf, n, text,
      sizeof text, &len);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
    return 3;
  }
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("%.*s\n", (int)len, text);
  return 0;
}

/* A whole file, allocated: a CRL is bounded by GCERT_Limits::max_crl_bytes,
 * not by the static buffers above. */
static unsigned char * read_all(const char * path, size_t * n) {
  FILE * in = fopen(path, "rb");
  unsigned char * buf = NULL;
  size_t cap = 0;
  size_t len = 0;
  if (in == NULL) {
    return NULL;
  }
  for (;;) {
    size_t got;
    if (len == cap) {
      unsigned char * next;
      cap = cap == 0 ? 65536 : cap * 2;
      next = (unsigned char *)realloc(buf, cap);
      if (next == NULL) {
        free(buf);
        fclose(in);
        return NULL;
      }
      buf = next;
    }
    got = fread(buf + len, 1, cap - len, in);
    len += got;
    if (got == 0) {
      break;
    }
  }
  fclose(in);
  *n = len;
  return buf;
}

#define PATH_MAX_CERTS 16
#define PATH_MAX_CRLS 64
#define PATH_MAX_POOL 32

/* `revoke path`. */
static int path(int argc, char ** argv) {
  unsigned char * certs[PATH_MAX_CERTS + 1];
  size_t cert_lens[PATH_MAX_CERTS + 1];
  GCERT_X509 parsed[PATH_MAX_CERTS + 1];
  unsigned char * lists[PATH_MAX_CRLS];
  size_t list_lens[PATH_MAX_CRLS];
  GCERT_Crl crl_views[PATH_MAX_CRLS];
  GCERT_CrlCandidate cands[PATH_MAX_CRLS];
  const void * pool[PATH_MAX_POOL];
  size_t pool_lens[PATH_MAX_POOL];
  unsigned char * extra[PATH_MAX_POOL];
  const void * mids[PATH_MAX_CERTS];
  size_t mid_lens[PATH_MAX_CERTS];
  size_t ncert = 0;
  size_t nlist = 0;
  size_t npool = 0;
  size_t nextra = 0;
  size_t k;
  int i;
  int code = 0;
  int64_t now;
  GCERT_RevocationPolicy policy;
  GCERT_CrlOptions copt;
  GCERT_Result r;

  if (argc < 5) {
    return usage();
  }
  now = atoll(argv[2]);
  gcert_revocation_policy_default(&policy);
  for (i = 3; i < argc; i++) {
    size_t len = 0;
    unsigned char * b;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (strcmp(argv[i], "--no-deltas") == 0) {
      policy.use_deltas = -1;
      continue;
    }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if ((strcmp(argv[i], "--crl") == 0 || strcmp(argv[i], "--pool") == 0) && i + 1 < argc) {
      /* check-secret: allow strcmp -- command-line words, never a secret */
      int is_list = strcmp(argv[i], "--crl") == 0;
      b = read_all(argv[++i], &len);
      if (b == NULL || (is_list ? nlist == PATH_MAX_CRLS : nextra == PATH_MAX_POOL)) {
        /* check-secret: allow printf -- a usage message, never a secret */
        fprintf(stderr, "revoke: cannot read %s, or too many\n", argv[i]);
        free(b);
        return 3;
      }
      if (is_list) {
        lists[nlist] = b;
        list_lens[nlist] = len;
        nlist++;
      } else {
        extra[nextra++] = b;
        pool_lens[npool] = len;
        pool[npool++] = b;
      }
      continue;
    }
    b = read_all(argv[i], &len);
    if (b == NULL || ncert == PATH_MAX_CERTS + 1 || npool == PATH_MAX_POOL) {
      /* check-secret: allow printf -- a usage message, never a secret */
      fprintf(stderr, "revoke: cannot read the certificate %s, or too many\n", argv[i]);
      free(b);
      return 3;
    }
    certs[ncert] = b;
    cert_lens[ncert] = len;
    pool[npool] = b;
    pool_lens[npool++] = len;
    ncert++;
  }
  if (ncert < 2) {
    return usage();
  }
  for (k = 1; k + 1 < ncert; k++) {
    mids[k - 1] = certs[k];
    mid_lens[k - 1] = cert_lens[k];
  }
  r = gcert_x509_path(certs[ncert - 1], cert_lens[ncert - 1], mids, mid_lens, ncert - 2,
      certs[0], cert_lens[0], now, 0);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("invalid-path %s\n", gcert_result_string(r));
    code = 2;
  }
  /* Validated, so every certificate parses; parsed for the checks below. */
  for (k = 0; code == 0 && k < ncert; k++) {
    r = gcert_x509_parse(certs[k], cert_lens[k], &parsed[k]);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("invalid-path %s\n", gcert_result_string(r));
      code = 2;
    }
  }
  for (k = 0; code == 0 && k < nlist; k++) {
    r = gcert_crl_parse(lists[k], list_lens[k], NULL, &crl_views[k]);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("unusable malformed\n");
      code = 2;
    }
    cands[k].crl = &crl_views[k];
    cands[k].index = NULL;
  }
  memset(&copt, 0, sizeof copt);
  copt.policy = &policy;
  copt.anchor = certs[0];
  copt.anchor_len = cert_lens[0];
  copt.pool = pool;
  copt.pool_lens = pool_lens;
  copt.pool_count = npool;
  for (k = 1; code == 0 && k < ncert; k++) {
    GCERT_Revocation out;
    r = gcert_crl_check(&parsed[k], &parsed[k - 1], cands, nlist, &copt, now, &out);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
      code = 3;
    } else if (out.status == GCERT_REVOCATION_REVOKED) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("revoked %d\n", out.reason_code);
      code = 1;
    } else if (out.status != GCERT_REVOCATION_GOOD) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("unusable %s\n", why(out.reason));
      code = 2;
    }
  }
  if (code == 0) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("good\n");
  }
  for (k = 0; k < ncert; k++) {
    free(certs[k]);
  }
  for (k = 0; k < nlist; k++) {
    free(lists[k]);
  }
  for (k = 0; k < nextra; k++) {
    free(extra[k]);
  }
  return code;
}

int main(int argc, char ** argv) {
  size_t n[3] = {0, 0, 0};
  GCERT_X509 issuer;
  GCERT_X509 cert;
  GCERT_X509 responder;
  GCERT_X509 local;
  GCERT_OcspLocalResponder local_entry;
  GCERT_Crl crls[MAX_CRLS];
  const GCERT_Crl * crl_list[MAX_CRLS];
  GCERT_RevocationPolicy policy;
  GCERT_OcspOptions opt;
  unsigned char nonce[GCERT_OCSP_NONCE_LEN];
  GCERT_Revocation out;
  GCERT_Result r;
  int64_t now;
  int is_crl;
  int i;

  if (argc < 2) {
    return usage();
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (strcmp(argv[1], "request") == 0) {
    return request(argc, argv);
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (strcmp(argv[1], "url") == 0) {
    return url(argc, argv);
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (strcmp(argv[1], "path") == 0) {
    return path(argc, argv);
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc < 6 || (strcmp(argv[1], "crl") != 0 && strcmp(argv[1], "ocsp") != 0)) {
    return usage();
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  is_crl = strcmp(argv[1], "crl") == 0;
  now = atoll(argv[5]);
  if (!read_file(argv[2], evidence_buf, &n[0]) || !read_file(argv[3], issuer_buf, &n[1]) ||
      !read_file(argv[4], cert_buf, &n[2]) ||
      gcert_x509_parse(issuer_buf, n[1], &issuer) != GCERT_OK ||
      gcert_x509_parse(cert_buf, n[2], &cert) != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: cannot read the inputs\n");
    return 3;
  }
  if (is_crl) {
    GCERT_Crl crl;
    if (argc != 6) {
      return usage();
    }
    if (gcert_crl_parse(evidence_buf, n[0], NULL, &crl) != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("unusable malformed\n");
      return 2;
    }
    {
      GCERT_CrlCandidate one;
      one.crl = &crl;
      one.index = NULL;
      r = gcert_crl_check(&cert, &issuer, &one, 1, NULL, now, &out);
    }
  } else {
    GCERT_Ocsp ocsp;
    memset(&opt, 0, sizeof opt);
    gcert_revocation_policy_default(&policy);
    opt.policy = &policy;
    opt.responder_crls = crl_list;
    for (i = 6; i < argc; i++) {
      size_t len = 0;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      if (strcmp(argv[i], "--responder") == 0 && i + 1 < argc) {
        if (!read_file(argv[++i], responder_buf, &len) ||
            gcert_x509_parse(responder_buf, len, &responder) != GCERT_OK) {
          /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
          fprintf(stderr, "revoke: cannot read the responder\n");
          return 3;
        }
        opt.responder = &responder;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      } else if (strcmp(argv[i], "--responder-crl") == 0 && i + 1 < argc) {
        size_t k = opt.responder_crl_count;
        if (k == MAX_CRLS) {
          /* check-secret: allow printf -- a usage message, never a secret */
          fprintf(stderr, "revoke: at most %d --responder-crl\n", MAX_CRLS);
          return 3;
        }
        if (!read_file(argv[++i], crl_buf[k], &len) ||
            gcert_crl_parse(crl_buf[k], len, NULL, &crls[k]) != GCERT_OK) {
          /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
          fprintf(stderr, "revoke: cannot read the responder's CRL\n");
          return 3;
        }
        crl_list[k] = &crls[k];
        opt.responder_crl_count = k + 1;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      } else if (strcmp(argv[i], "--local") == 0 && i + 1 < argc) {
        if (opt.local_count != 0) {
          /* check-secret: allow printf -- a usage message, never a secret */
          fprintf(stderr, "revoke: --local may be given once\n");
          return 3;
        }
        if (!read_file(argv[++i], local_buf, &len) ||
            gcert_x509_parse(local_buf, len, &local) != GCERT_OK) {
          /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
          fprintf(stderr, "revoke: cannot read the local responder\n");
          return 3;
        }
        local_entry.responder = &local;
        local_entry.for_ca = NULL;
        opt.local_responders = &local_entry;
        opt.local_count = 1;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      } else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc) {
        if (!parse_hex(argv[++i], nonce, sizeof nonce, &len)) {
          return usage();
        }
        opt.nonce = nonce;
        opt.nonce_len = len;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      } else if (strcmp(argv[i], "--require-nonce") == 0) {
        policy.require_nonce = 1;
      } else {
        return usage();
      }
    }
    if (gcert_ocsp_parse(evidence_buf, n[0], &ocsp) != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("unusable malformed\n");
      return 2;
    }
    r = gcert_ocsp_check(&ocsp, &issuer, &cert, now, &opt, &out);
  }
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
    return 3;
  }
  if (out.status == GCERT_REVOCATION_GOOD) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("good\n");
    return 0;
  }
  if (out.status == GCERT_REVOCATION_REVOKED) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("revoked\n");
    return 1;
  }
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("unusable %s\n", why(out.reason));
  return 2;
}
