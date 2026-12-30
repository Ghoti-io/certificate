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
 * Time-stamps (RFC 3161). The transport is the caller's: send the request this
 * writes as an HTTP POST of `application/timestamp-query`, for instance with
 * `curl --data-binary @query.tsq -H 'Content-Type: application/timestamp-query'`,
 * and give the answer to `verify`.
 *
 * `timestamp request <file> <out.tsq> [--no-cert]` asks for a stamp over the
 * SHA-256 digest of a file, with a random nonce.
 *
 * `timestamp verify <response-or-token> [--request <query.tsq>]
 * [--data <file>] [--signer <tsa.der>] [--anchor <file.pem|der>] [--padded]
 * [--allow-sha1]`
 * verifies a TimeStampResp or a TimeStampToken alone, such as the contents of a
 * PDF document time-stamp (`--padded`). At least one of `--request` and
 * `--data` says what it should stamp. Prints the problems found, or `verified`
 * with the time, then whether a path to `--anchor` was found at that time;
 * revocation is not checked. A token that rests on SHA-1 fails unless
 * `--allow-sha1` is given; one that rests on MD5 fails either way. Exits 0, 1
 * for a token that does not verify or is refused, or 2.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/certificate.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha256.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INPUT_MAX (16u * 1024u * 1024u)
#define POOL_MAX 16

static unsigned char * slurp(const char * path, size_t * len) {
  FILE * in = fopen(path, "rb");
  unsigned char * bytes = NULL;

  if (in == NULL) {
    return NULL;
  }
  bytes = (unsigned char *)malloc(INPUT_MAX);
  if (bytes != NULL) {
    *len = fread(bytes, 1, INPUT_MAX, in);
    if (ferror(in) || !feof(in)) {
      free(bytes);
      bytes = NULL;
    }
  }
  fclose(in);
  return bytes;
}

static int request(const char * path, const char * out_path, int cert_req) {
  unsigned char digest[32];
  unsigned char nonce[8];
  unsigned char der[GCERT_TSP_REQUEST_MAX];
  size_t der_len = 0;
  size_t len = 0;
  unsigned char * data = slurp(path, &len);
  GCERT_TspNewRequest in;
  FILE * out;
  int ok;

  if (data == NULL || gsec_sha256(data, len, digest) != GSEC_OK ||
      gsec_random_bytes(nonce, sizeof nonce, NULL) != GSEC_OK) {
    free(data);
    /* check-secret: allow printf -- a result about a public message */
    fprintf(stderr, "timestamp: cannot read the file or draw a nonce\n");
    return 2;
  }
  free(data);
  memset(&in, 0, sizeof in);
  in.hash = GSEC_RSA_SHA256;
  in.digest = digest;
  in.digest_len = sizeof digest;
  in.nonce = nonce;
  in.nonce_len = sizeof nonce;
  in.cert_req = cert_req;
  if (gcert_tsp_request_build(&in, der, sizeof der, &der_len) != GCERT_OK) {
    /* check-secret: allow printf -- a result about a public message */
    fprintf(stderr, "timestamp: cannot build the request\n");
    return 2;
  }
  out = fopen(out_path, "wb");
  if (out == NULL) {
    /* check-secret: allow printf -- a result about a public message */
    fprintf(stderr, "timestamp: cannot write %s\n", out_path);
    return 2;
  }
  /* check-secret: allow write -- a public time-stamp request */
  ok = fwrite(der, 1, der_len, out) == der_len;
  ok = fclose(out) == 0 && ok;
  return ok ? 0 : 2;
}

static const struct {
  unsigned bit;
  const char * name;
} problem_names[] = {
  {GCERT_TSP_PROBLEM_SIGNERS, "signers"},
  {GCERT_TSP_PROBLEM_SIGNATURE, "signature"},
  {GCERT_TSP_PROBLEM_NO_SIGNING_CERTIFICATE, "no-signing-certificate"},
  {GCERT_TSP_PROBLEM_KEY_PURPOSE, "key-purpose"},
  {GCERT_TSP_PROBLEM_KEY_USAGE, "key-usage"},
  {GCERT_TSP_PROBLEM_GEN_TIME, "gen-time"},
  {GCERT_TSP_PROBLEM_TSA_NAME, "tsa-name"},
  {GCERT_TSP_PROBLEM_CRITICAL_EXTENSION, "critical-extension"},
  {GCERT_TSP_PROBLEM_IMPRINT, "imprint"},
  {GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED, "imprint-unchecked"},
  {GCERT_TSP_PROBLEM_NONCE, "nonce"},
  {GCERT_TSP_PROBLEM_POLICY, "policy"},
  {GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT, "certificate-not-sent"},
  {GCERT_TSP_PROBLEM_WEAK_ALGORITHM, "weak-algorithm"},
};

/* Is there a path from the authority's certificate to an anchor, at the time
 * the token states? */
static int path_found(const char * anchors, const GCERT_TspToken * token,
    const GCERT_TspReport * report) {
  const GCERT_CmsSignedData * data =
      gcert_cms_signed_data(gcert_tsp_token_cms(token));
  const void * pool[POOL_MAX];
  size_t lens[POOL_MAX];
  size_t count = 0;
  size_t i;
  GCERT_TrustStore * store = NULL;
  GCERT_Chain chain;
  int found = 0;

  for (i = 0; i < data->certificate_count && count < POOL_MAX; i++) {
    if (data->certificates[i].kind == GCERT_CMS_CERTIFICATE) {
      pool[count] = data->certificates[i].encoding;
      lens[count] = data->certificates[i].encoding_len;
      count++;
    }
  }
  if (gcert_trust_new(NULL, NULL, &store) == GCERT_OK &&
      gcert_trust_add_file(store, anchors, NULL, NULL) == GCERT_OK) {
    found = gcert_chain_build(store, report->signer.certificate,
        report->signer.certificate_len, pool, lens, count,
        gcert_tsp_token_info(token)->gen_time, 0, NULL, &chain) == GCERT_OK;
  }
  gcert_trust_free(store);
  return found;
}

static int verify(int argc, char ** argv) {
  const char * anchors = NULL;
  unsigned char * input = NULL;
  unsigned char * query = NULL;
  unsigned char * data = NULL;
  unsigned char * signer = NULL;
  const unsigned char * der;
  size_t der_len = 0;
  unsigned flags = 0;
  GCERT_TspVerifyInput in;
  GCERT_TspResponse response;
  GCERT_TspToken * token = NULL;
  GCERT_TspReport report;
  int status = 2;
  int i;
  size_t k;

  memset(&in, 0, sizeof in);
  input = slurp(argv[0], &der_len);
  if (input == NULL) {
    /* check-secret: allow printf -- a result about a public message */
    fprintf(stderr, "timestamp: cannot read %s\n", argv[0]);
    goto done;
  }
  der = input;
  for (i = 1; i < argc; i++) {
    /* check-secret: allow strcmp -- command-line word, never secret */
    if (strcmp(argv[i], "--padded") == 0) {
      flags = GCERT_CMS_ZERO_PADDED;
    /* check-secret: allow strcmp -- command-line word, never secret */
    } else if (strcmp(argv[i], "--allow-sha1") == 0) {
      in.allow_sha1 = 1;
    /* check-secret: allow strcmp -- command-line word, never secret */
    } else if (i + 1 < argc && strcmp(argv[i], "--anchor") == 0) {
      anchors = argv[++i];
    /* check-secret: allow strcmp -- command-line word, never secret */
    } else if (i + 1 < argc && strcmp(argv[i], "--request") == 0) {
      free(query);
      query = slurp(argv[++i], &in.request_len);
      in.request = query;
      if (query == NULL) {
        goto done;
      }
    /* check-secret: allow strcmp -- command-line word, never secret */
    } else if (i + 1 < argc && strcmp(argv[i], "--data") == 0) {
      free(data);
      data = slurp(argv[++i], &in.data_len);
      in.data = data;
      if (data == NULL) {
        goto done;
      }
    /* check-secret: allow strcmp -- command-line word, never secret */
    } else if (i + 1 < argc && strcmp(argv[i], "--signer") == 0) {
      free(signer);
      signer = slurp(argv[++i], &in.signer_certificate_len);
      in.signer_certificate = signer;
      if (signer == NULL) {
        goto done;
      }
    } else {
      /* check-secret: allow printf -- a result about a public message */
      fprintf(stderr, "timestamp: unknown option %s\n", argv[i]);
      goto done;
    }
  }
  /* A response, or else a token alone. */
  if (gcert_tsp_response_parse(input, der_len, &response) == GCERT_OK) {
    if (response.token == NULL) {
      /* check-secret: allow printf -- a result about a public message */
      printf("refused status %d fail-info 0x%" PRIx32 "\n",
          (int)response.status, response.fail_info);
      status = 1;
      goto done;
    }
    der = response.token;
    der_len = response.token_len;
  }
  if (gcert_tsp_token_parse(NULL, der, der_len, flags, NULL, &token) !=
          GCERT_OK ||
      gcert_tsp_token_verify(token, &in, &report) != GCERT_OK) {
    /* check-secret: allow printf -- a result about a public message */
    printf("unreadable\n");
    status = 1;
    goto done;
  }
  status = report.problems == 0 ? 0 : 1;
  if (report.problems == 0) {
    /* check-secret: allow printf -- a result about a public message */
    printf("verified gen-time %" PRId64 "%s\n",
        gcert_tsp_token_info(token)->gen_time,
        report.weaknesses != 0 || report.signer.weaknesses != 0
            ? " weak-algorithm" : "");
  } else {
    /* check-secret: allow printf -- a result about a public message */
    printf("failed");
    for (k = 0; k < sizeof problem_names / sizeof *problem_names; k++) {
      if ((report.problems & problem_names[k].bit) != 0) {
        /* check-secret: allow printf -- a result about a public message */
        printf(" %s", problem_names[k].name);
      }
    }
    /* check-secret: allow printf -- a result about a public message */
    printf("\n");
  }
  if (anchors != NULL && report.signer.certificate != NULL) {
    /* check-secret: allow printf -- a result about a public message */
    printf("trust %s\n",
        path_found(anchors, token, &report) ? "path-found" : "no-path");
  }

done:
  gcert_tsp_token_free(token);
  free(input);
  free(query);
  free(data);
  free(signer);
  return status;
}

int main(int argc, char ** argv) {
  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc >= 4 && argc <= 5 && strcmp(argv[1], "request") == 0 &&
      /* check-secret: allow strcmp -- command-line word, never secret */
      (argc == 4 || strcmp(argv[4], "--no-cert") == 0)) {
    return request(argv[2], argv[3], argc == 4);
  }
  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc >= 3 && strcmp(argv[1], "verify") == 0) {
    return verify(argc - 2, argv + 2);
  }
  /* check-secret: allow printf -- a result about a public message */
  fprintf(stderr,
      "usage: timestamp request <file> <out.tsq> [--no-cert]\n"
      "       timestamp verify <response-or-token> [--request <tsq>]\n"
      "           [--data <file>] [--signer <der>] [--anchor <file>] [--padded]\n"
      "           [--allow-sha1]\n");
  return 2;
}
