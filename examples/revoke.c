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
 * `revoke crl <list.der> <issuer.der> <cert.der> <now> [--allow-sha1]` or `revoke ocsp
 * <response.der> <issuer.der> <cert.der> <now> [options]`, where the options
 * are `--responder <cert.der>` (a delegated responder's certificate),
 * `--responder-crl <list.der>` (a CRL that may cover the responder; up to
 * four), `--local <cert.der>` (a responder trusted for every CA; once),
 * `--nonce <64 hex digits>` (the nonce the request carried), `--require-nonce`
 * and `--allow-sha1` (believe a SHA-1 signature about more than a revocation).
 * Prints `good`, `revoked` (`revoked stale` when the evidence has expired,
 * `revoked delta` when the CRL is a delta, `revoked weak` when only evidence
 * that may only revoke states it) or
 * `unusable <reason>` and exits 0, 1 or 2. These read each file into a buffer of GCERT_X509_DER_MAX bytes, the response or list being checked into one of GCERT_OCSP_DER_MAX; `revoke path`
 * reads a list of any size.
 *
 * `revoke path <now> <anchor.der> <cert.der>... [--crl <list.der>]... [--pool
 * <cert.der>]... [--no-deltas] [--allow-sha1]` validates the path (the certificates from the
 * one the anchor issued down to the end entity) and then checks every
 * certificate on it but the anchor against all the CRLs, with the path and
 * the pool as the certificates a CRL issuer may be found among. A list that
 * does not parse is reported on stderr and left out; one larger than
 * GCERT_Limits::max_crl_bytes is refused as it is read. It prints
 * `good`, `revoked <reason code>` (for the first certificate from the
 * anchor's end that is not good; -1 for no reason given; followed by `stale`
 * when the evidence has expired, and by `delta` when it is a delta CRL with
 * no complete list beside it, then by `weak` when only evidence that may only
 * revoke states it), `unusable
 * <reason>` (likewise), or `invalid-path <result>`, and exits 0 for good, 1
 * for revoked and 2 otherwise. `--no-deltas` sets the policy's use_deltas to
 * ignore delta CRLs.
 *
 * `revoke past <at> <now> <anchor.der> <cert.der>... [--crl <list.der>]...
 * [--ocsp <response.der>]... [--proven <time>] [--pool <cert.der>]...
 * [--after-at] [--no-deltas] [--allow-sha1]` asks whether the path was revoked
 * at the past instant <at>, say the time a time-stamp puts on a signature,
 * from the CRLs and OCSP responses supplied, those that travel with the
 * signature or the document (GCERT_RevocationCheck::at). <at> and <now> are
 * seconds since 1970-01-01 UTC. The path is validated at <at>.
 * `--proven <time>` says that the evidence named after it on the line is
 * proven to have existed by <time>, as a time-stamp over it shows, until the
 * next `--proven`; 0 is no proof. `--after-at` calls a certificate good only
 * from evidence issued at or after <at>. A `--pool` certificate is one the
 * caller chose for finding a CRL issuer, never one that came with the
 * signature. It prints `good`, `good revoked-later <reason code> <time>` (good
 * at <at>, and revoked from <time>, after it), `revoked <reason code> <time>`
 * (followed by `weak` when only evidence that may only revoke states it),
 * `unusable <reason>` or `invalid-path <result>`, and exits 0, 0, 1, 2 and 2.
 * What each piece of evidence could not settle is said on stderr, and so are
 * the URLs to fetch more from.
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

static unsigned char evidence_buf[GCERT_OCSP_DER_MAX];
static unsigned char issuer_buf[GCERT_X509_DER_MAX];
static unsigned char cert_buf[GCERT_X509_DER_MAX];
static unsigned char responder_buf[GCERT_X509_DER_MAX];
static unsigned char local_buf[GCERT_X509_DER_MAX];
static unsigned char crl_buf[MAX_CRLS][GCERT_X509_DER_MAX];

static int read_file_max(const char * path, unsigned char * b, size_t max, size_t * n) {
  FILE * in = fopen(path, "rb");
  if (in == NULL) {
    return 0;
  }
  *n = fread(b, 1, max, in);
  if (!feof(in)) {
    fclose(in);
    return 0;
  }
  fclose(in);
  return 1;
}

/* A certificate or a CRL, into one of the certificate-sized buffers. */
static int read_file(const char * path, unsigned char * b, size_t * n) {
  return read_file_max(path, b, GCERT_X509_DER_MAX, n);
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
    case GCERT_REVOCATION_LIMIT:
      /* The path check's reason only; named so that the switch is whole. */
      return "limit";
    case GCERT_REVOCATION_OWN_KEY:
      return "own-key";
    case GCERT_REVOCATION_KEY_REFUSED:
      return "key-refused";
    case GCERT_REVOCATION_WEAK_SIGNATURE:
      return "weak-signature";
    case GCERT_REVOCATION_EXPIRED_CERT:
      return "expired-cert";
    case GCERT_REVOCATION_UNPROVEN:
      return "unproven";
  }
  return "?";
}

static int usage(void) {
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  fprintf(stderr, "usage: revoke crl|ocsp <evidence.der> <issuer.der> <cert.der> <now> [options]\n"
                  "       revoke path <now> <anchor.der> <cert.der>... [--crl <list.der>]...\n"
                  "                   [--pool <cert.der>]... [--no-deltas] [--allow-sha1]\n"
                  "       revoke past <at> <now> <anchor.der> <cert.der>... [--crl <list.der>]...\n"
                  "                   [--ocsp <response.der>]... [--proven <time>] [--pool <cert.der>]...\n"
                  "                   [--after-at] [--no-deltas] [--allow-sha1]\n"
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

/* A whole file, allocated, of at most @p max bytes: a CRL is bounded by
 * GCERT_Limits::max_crl_bytes, not by the static buffers above. A larger
 * file is refused as it is read, and so is one that cannot be read to its
 * end. */
static unsigned char * read_all(const char * path, size_t max, size_t * n) {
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
      if (cap > max) {
        /* More than @p max bytes were read: one past it is enough to know. */
        break;
      }
      cap = cap == 0 ? 65536 : cap * 2;
      if (cap > max + 1) {
        cap = max + 1;
      }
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
  if (ferror(in) || len > max) {
    free(buf);
    fclose(in);
    return NULL;
  }
  fclose(in);
  *n = len;
  return buf;
}

#define PATH_MAX_CERTS 16
#define PATH_MAX_CRLS 64
#define PATH_MAX_POOL 32

/* What `revoke path` and `revoke past` hold, freed in one place. */
typedef struct Held {
  unsigned char * certs[PATH_MAX_CERTS + 1];
  size_t cert_lens[PATH_MAX_CERTS + 1];
  unsigned char * lists[PATH_MAX_CRLS];
  size_t list_lens[PATH_MAX_CRLS];
  const char * list_names[PATH_MAX_CRLS];
  unsigned list_kinds[PATH_MAX_CRLS];   /* `past`: a CRL or an OCSP response */
  int64_t list_proven[PATH_MAX_CRLS];   /* `past`: proven to exist by then */
  const char * cert_names[PATH_MAX_CERTS + 1];
  unsigned char * extra[PATH_MAX_POOL];
  size_t extra_lens[PATH_MAX_POOL];
  size_t ncert;
  size_t nlist;
  size_t nextra;
} Held;

static void release(Held * h) {
  size_t k;
  for (k = 0; k < h->ncert; k++) {
    free(h->certs[k]);
  }
  for (k = 0; k < h->nlist; k++) {
    free(h->lists[k]);
  }
  for (k = 0; k < h->nextra; k++) {
    free(h->extra[k]);
  }
}

/* `revoke past`, once the files are read and the path has been validated at
 * @p at: @p parsed is the path from the anchor down. */
static int check_past(const Held * h, const GCERT_X509 * parsed, int64_t at,
    int64_t now, const GCERT_RevocationPolicy * policy,
    const GCERT_Limits * limits, int after_at) {
  GCERT_X509 leaf_first[PATH_MAX_CERTS + 1];
  GCERT_RevocationEvidence evidence[PATH_MAX_CRLS];
  const void * pool[PATH_MAX_POOL];
  size_t pool_lens[PATH_MAX_POOL];
  GCERT_RevocationCheck in;
  GCERT_RevocationResult * out = NULL;
  const GCERT_RevocationOutcome * shown = NULL;
  size_t k;
  size_t u;
  int code;
  GCERT_Result r;

  /* The check takes the leaf first and the anchor last. */
  for (k = 0; k < h->ncert; k++) {
    leaf_first[k] = parsed[h->ncert - 1 - k];
  }
  for (k = 0; k < h->nlist; k++) {
    evidence[k].kind = h->list_kinds[k];
    evidence[k].der = h->lists[k];
    evidence[k].len = h->list_lens[k];
    evidence[k].proven_at = h->list_proven[k];
  }
  for (k = 0; k < h->nextra; k++) {
    pool[k] = h->extra[k];
    pool_lens[k] = h->extra_lens[k];
  }
  memset(&in, 0, sizeof in);
  in.path = leaf_first;
  in.path_len = h->ncert;
  in.policy = policy;
  in.limits = limits;
  in.at = at;
  in.evidence = h->nlist != 0 ? evidence : NULL;
  in.evidence_count = h->nlist;
  in.evidence_after_at = after_at;
  in.pool = h->nextra != 0 ? pool : NULL;
  in.pool_lens = h->nextra != 0 ? pool_lens : NULL;
  in.pool_count = h->nextra;
  r = gcert_revocation_check_path(&in, now, &out);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
    return 3;
  }
  /* The certificate to speak of: from the anchor's end, the first revoked,
   * or with none revoked the first that is not good. */
  for (k = out->outcome_count; k-- > 0;) {
    const GCERT_RevocationOutcome * o = &out->outcomes[k];
    if (o->status == GCERT_OUTCOME_NOT_CHECKED) {
      continue;
    }
    if (out->verdict == GCERT_PATH_REVOKED ? o->status == GCERT_OUTCOME_REVOKED
            : o->status != GCERT_OUTCOME_GOOD) {
      shown = o;
      break;
    }
  }
  if (out->verdict == GCERT_PATH_CHECKED) {
    for (k = out->outcome_count; k-- > 0;) {
      /* Good then, and revoked since. */
      if (out->outcomes[k].status == GCERT_OUTCOME_GOOD && out->outcomes[k].revoked_at != 0) {
        shown = &out->outcomes[k];
        break;
      }
    }
    if (shown != NULL) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("good revoked-later %d %lld\n", shown->reason_code, (long long)shown->revoked_at);
    } else {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("good\n");
    }
    code = 0;
  } else if (out->verdict == GCERT_PATH_REVOKED && shown != NULL) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("revoked %d %lld%s\n", shown->reason_code, (long long)shown->revoked_at,
        shown->weak ? " weak" : "");
    code = 1;
  } else {
    /* Unread for want of budget, or unchecked: not known to be good. */
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("unusable %s\n", out->verdict == GCERT_PATH_UNREAD_REVOCATION || shown == NULL
        ? "limit" : why(shown->reason));
    code = 2;
  }
  for (u = 0; u < out->unused_count; u++) {
    const GCERT_RevocationUnused * x = &out->unused[u];
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: %s does not settle %s: %s\n", h->list_names[x->evidence],
        h->cert_names[h->ncert - 1 - x->position], why(x->reason));
  }
  for (u = 0; u < out->target_count; u++) {
    const GCERT_RevocationTarget * t = &out->targets[u];
    for (k = 0; k < t->url_count; k++) {
      if (t->urls[k].fetchable) {
        /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
        fprintf(stderr, "revoke: more evidence at %.*s\n", (int)t->urls[k].len, t->urls[k].url);
      }
    }
  }
  gcert_revocation_result_free(out);
  return code;
}

/* `revoke path`, and with @p past `revoke past`. */
static int path(int argc, char ** argv, int past) {
  static Held h;
  GCERT_X509 parsed[PATH_MAX_CERTS + 1];
  GCERT_Crl crl_views[PATH_MAX_CRLS];
  GCERT_CrlCandidate cands[PATH_MAX_CRLS];
  const void * pool[PATH_MAX_POOL];
  size_t pool_lens[PATH_MAX_POOL];
  const void * mids[PATH_MAX_CERTS];
  size_t mid_lens[PATH_MAX_CERTS];
  size_t ncand = 0;
  size_t npool = 0;
  size_t k;
  int i;
  int code = 0;
  int64_t now;
  int64_t at = 0;
  int64_t proven = 0;
  int after_at = 0;
  GCERT_Limits limits;
  GCERT_RevocationPolicy policy;
  GCERT_CrlOptions copt;
  GCERT_Result r;

  if (argc < 5 + past) {
    return usage();
  }
  memset(&h, 0, sizeof h);
  if (past) {
    at = atoll(argv[2]);
    if (at == 0) {
      /* 0 asks about the present, which is `revoke path`. */
      return usage();
    }
  }
  now = atoll(argv[2 + past]);
  gcert_limits_default(&limits);
  gcert_revocation_policy_default(&policy);
  for (i = 3 + past; i < argc; i++) {
    size_t len = 0;
    unsigned char * b;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (past && strcmp(argv[i], "--after-at") == 0) {
      after_at = 1;
      continue;
    }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (past && strcmp(argv[i], "--proven") == 0 && i + 1 < argc) {
      proven = atoll(argv[++i]);
      continue;
    }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (strcmp(argv[i], "--no-deltas") == 0) {
      policy.use_deltas = -1;
      continue;
    }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (strcmp(argv[i], "--allow-sha1") == 0) {
      policy.allow_sha1 = 1;
      continue;
    }
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if ((strcmp(argv[i], "--crl") == 0 || strcmp(argv[i], "--pool") == 0 ||
            /* check-secret: allow strcmp -- command-line words, never a secret */
            (past && strcmp(argv[i], "--ocsp") == 0)) && i + 1 < argc) {
      /* check-secret: allow strcmp -- command-line words, never a secret */
      int is_ocsp = strcmp(argv[i], "--ocsp") == 0;
      /* check-secret: allow strcmp -- command-line words, never a secret */
      int is_list = is_ocsp || strcmp(argv[i], "--crl") == 0;
      i++;
      if (is_list ? h.nlist == PATH_MAX_CRLS : (h.nextra == PATH_MAX_POOL || npool == PATH_MAX_POOL)) {
        /* check-secret: allow printf -- a usage message, never a secret */
        fprintf(stderr, "revoke: too many, at %s\n", argv[i]);
        code = 3;
        goto done;
      }
      b = read_all(argv[i], is_ocsp ? GCERT_OCSP_DER_MAX
          : is_list ? limits.max_crl_bytes : GCERT_X509_DER_MAX, &len);
      if (b == NULL) {
        /* check-secret: allow printf -- a usage message, never a secret */
        fprintf(stderr, "revoke: cannot read %s, or it is too large\n", argv[i]);
        code = 3;
        goto done;
      }
      if (is_list) {
        h.lists[h.nlist] = b;
        h.list_lens[h.nlist] = len;
        h.list_names[h.nlist] = argv[i];
        h.list_kinds[h.nlist] = is_ocsp ? GCERT_EVIDENCE_OCSP : GCERT_EVIDENCE_CRL;
        h.list_proven[h.nlist] = proven;
        h.nlist++;
      } else {
        h.extra_lens[h.nextra] = len;
        h.extra[h.nextra++] = b;
        pool_lens[npool] = len;
        pool[npool++] = b;
      }
      continue;
    }
    if (h.ncert == PATH_MAX_CERTS + 1 || npool == PATH_MAX_POOL) {
      /* check-secret: allow printf -- a usage message, never a secret */
      fprintf(stderr, "revoke: too many certificates, at %s\n", argv[i]);
      code = 3;
      goto done;
    }
    b = read_all(argv[i], GCERT_X509_DER_MAX, &len);
    if (b == NULL) {
      /* check-secret: allow printf -- a usage message, never a secret */
      fprintf(stderr, "revoke: cannot read the certificate %s, or it is too large\n", argv[i]);
      code = 3;
      goto done;
    }
    h.certs[h.ncert] = b;
    h.cert_lens[h.ncert] = len;
    h.cert_names[h.ncert] = argv[i];
    pool[npool] = b;
    pool_lens[npool++] = len;
    h.ncert++;
  }
  if (h.ncert < 2) {
    code = usage();
    goto done;
  }
  for (k = 1; k + 1 < h.ncert; k++) {
    mids[k - 1] = h.certs[k];
    mid_lens[k - 1] = h.cert_lens[k];
  }
  r = gcert_x509_path(h.certs[h.ncert - 1], h.cert_lens[h.ncert - 1], mids, mid_lens,
      h.ncert - 2, h.certs[0], h.cert_lens[0], past ? at : now, 0);
  if (r != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("invalid-path %s\n", gcert_result_string(r));
    code = 2;
  }
  /* Validated, so every certificate parses; parsed for the checks below. */
  for (k = 0; code == 0 && k < h.ncert; k++) {
    r = gcert_x509_parse(h.certs[k], h.cert_lens[k], &parsed[k]);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("invalid-path %s\n", gcert_result_string(r));
      code = 2;
    }
  }
  if (past) {
    if (code == 0) {
      code = check_past(&h, parsed, at, now, &policy, &limits, after_at);
    }
    goto done;
  }
  /* A list that does not parse is no candidate: it is reported and the
   * others are checked, as gcert_crl_check would treat a list it cannot
   * use. */
  for (k = 0; code == 0 && k < h.nlist; k++) {
    r = gcert_crl_parse(h.lists[k], h.list_lens[k], &limits, &crl_views[ncand]);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      fprintf(stderr, "revoke: skipping %s: %s\n", h.list_names[k], gcert_result_string(r));
      continue;
    }
    cands[ncand].crl = &crl_views[ncand];
    cands[ncand].index = NULL;
    ncand++;
  }
  memset(&copt, 0, sizeof copt);
  copt.policy = &policy;
  copt.limits = &limits;
  copt.anchor = h.certs[0];
  copt.anchor_len = h.cert_lens[0];
  copt.pool = pool;
  copt.pool_lens = pool_lens;
  copt.pool_count = npool;
  for (k = 1; code == 0 && k < h.ncert; k++) {
    GCERT_Revocation out;
    r = gcert_crl_check(&parsed[k], &parsed[k - 1], cands, ncand, &copt, now, &out);
    if (r != GCERT_OK) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      fprintf(stderr, "revoke: %s\n", gcert_result_string(r));
    }
    if (out.status == GCERT_REVOCATION_REVOKED) {
      /* A revocation found before an error still stands. */
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("revoked %d%s%s%s\n", out.reason_code, out.stale ? " stale" : "",
          out.delta_only ? " delta" : "", out.weak ? " weak" : "");
      code = 1;
    } else if (r != GCERT_OK) {
      code = 3;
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
done:
  release(&h);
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
    return path(argc, argv, 0);
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (strcmp(argv[1], "past") == 0) {
    return path(argc, argv, 1);
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc < 6 || (strcmp(argv[1], "crl") != 0 && strcmp(argv[1], "ocsp") != 0)) {
    return usage();
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  is_crl = strcmp(argv[1], "crl") == 0;
  now = atoll(argv[5]);
  if (!read_file_max(argv[2], evidence_buf, sizeof evidence_buf, &n[0]) ||
      !read_file(argv[3], issuer_buf, &n[1]) ||
      !read_file(argv[4], cert_buf, &n[2]) ||
      gcert_x509_parse(issuer_buf, n[1], &issuer) != GCERT_OK ||
      gcert_x509_parse(cert_buf, n[2], &cert) != GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "revoke: cannot read the inputs\n");
    return 3;
  }
  if (is_crl) {
    GCERT_Crl crl;
    GCERT_CrlOptions copt;
    memset(&copt, 0, sizeof copt);
    gcert_revocation_policy_default(&policy);
    copt.policy = &policy;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (argc == 7 && strcmp(argv[6], "--allow-sha1") == 0) {
      policy.allow_sha1 = 1;
    } else if (argc != 6) {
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
      r = gcert_crl_check(&cert, &issuer, &one, 1, &copt, now, &out);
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
      /* check-secret: allow strcmp -- command-line words, never a secret */
      } else if (strcmp(argv[i], "--allow-sha1") == 0) {
        policy.allow_sha1 = 1;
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
    printf("revoked%s%s%s\n", out.stale ? " stale" : "", out.delta_only ? " delta" : "",
        out.weak ? " weak" : "");
    return 1;
  }
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("unusable %s\n", why(out.reason));
  return 2;
}
