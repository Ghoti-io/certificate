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
 * Build and validate a path.
 *
 * `chain [options] <unix-time> <purpose> <anchors.pem> <leaf.der>
 * [pool.der ...]` where purpose is 0, server or client. Prints `ok
 * <anchor-index> <intermediates>` and exits 0, or `fail <reason>` and exits
 * 1. `make check-oracle` compares it with `openssl verify`.
 *
 * The options are RFC 5280's policy inputs, spelled as `openssl verify`
 * spells them: `-policy <dotted-oid>` (repeatable; the user-initial-policy-
 * set, any-policy when absent), `-explicit_policy`, `-inhibit_map`,
 * `-inhibit_any`, and `-policy_print`, which adds two lines after `ok`:
 * `explicit 0|1` and `policies any` or `policies` followed by the
 * user-constrained set in dotted form, sorted.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/certificate.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char leaf[GCERT_X509_DER_MAX];
static unsigned char pool_buf[8][GCERT_X509_DER_MAX];

#define MAX_POLICIES 16
#define OID_MAX 64

static unsigned char policy_der[MAX_POLICIES][OID_MAX];

/* A dotted OID as content octets; 0 when it is not one. */
static size_t oid_encode(const char * text, unsigned char * out) {
  unsigned long long arcs[OID_MAX];
  size_t count = 0;
  size_t n = 0;
  const char * p = text;
  size_t i;
  while (*p != '\0') {
    unsigned long long v = 0;
    if (*p < '0' || *p > '9' || count == OID_MAX) {
      return 0;
    }
    while (*p >= '0' && *p <= '9') {
      if (v > (~0ULL - 9) / 10) {
        return 0;
      }
      v = v * 10 + (unsigned long long)(*p - '0');
      p++;
    }
    arcs[count++] = v;
    if (*p == '.') {
      p++;
      if (*p == '\0') {
        return 0;
      }
    } else if (*p != '\0') {
      return 0;
    }
  }
  if (count < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) || arcs[1] > ~0ULL - 80) {
    return 0;
  }
  arcs[1] += arcs[0] * 40;
  for (i = 1; i < count; i++) {
    unsigned char tmp[10];
    size_t k = 0;
    unsigned long long v = arcs[i];
    do {
      tmp[k++] = (unsigned char)(v & 0x7f);
      v >>= 7;
    } while (v != 0);
    if (n + k > OID_MAX) {
      return 0;
    }
    while (k > 0) {
      k--;
      out[n++] = (unsigned char)(tmp[k] | (k > 0 ? 0x80 : 0));
    }
  }
  return n;
}

/* Content octets in dotted form; 0 when an arc does not fit 64 bits. */
static int oid_decode(const unsigned char * oid, size_t len, char * out, size_t cap) {
  size_t at = 0;
  size_t i = 0;
  int first = 1;
  while (i < len) {
    unsigned long long v = 0;
    int w;
    do {
      if (v > (~0ULL >> 7)) {
        return 0;
      }
      v = (v << 7) | (oid[i] & 0x7f);
    } while ((oid[i++] & 0x80) != 0 && i < len);
    if (first) {
      unsigned long long top = v < 80 ? v / 40 : 2;
      /* check-secret: allow printf -- an OID from a certificate, public */
      w = snprintf(out + at, cap - at, "%llu.%llu", top, v - top * 40);
      first = 0;
    } else {
      /* check-secret: allow printf -- an OID from a certificate, public */
      w = snprintf(out + at, cap - at, ".%llu", v);
    }
    if (w < 0 || (size_t)w >= cap - at) {
      return 0;
    }
    at += (size_t)w;
  }
  return 1;
}

static int by_text(const void * a, const void * b) {
  /* check-secret: allow strcmp -- sorting printed OIDs, never a secret */
  return strcmp((const char *)a, (const char *)b);
}

static int read_file(const char * path, unsigned char * buf, size_t cap, size_t * n) {
  FILE * in = fopen(path, "rb");
  if (in == NULL) {
    return 0;
  }
  *n = fread(buf, 1, cap, in);
  if (!feof(in)) {
    fclose(in);
    return 0;
  }
  fclose(in);
  return 1;
}

static const char * reason(GCERT_ChainFailure f) {
  switch (f) {
    case GCERT_CHAIN_NONE:
      return "none";
    case GCERT_CHAIN_UNKNOWN_ISSUER:
      return "unknown-issuer";
    case GCERT_CHAIN_BAD_SIGNATURE:
      return "bad-signature";
    case GCERT_CHAIN_EXPIRED:
      return "expired";
    case GCERT_CHAIN_NOT_YET_VALID:
      return "not-yet-valid";
    case GCERT_CHAIN_REJECTED:
      return "rejected";
  }
  return "?";
}

int main(int argc, char ** argv) {
  GCERT_TrustStore * store = NULL;
  const void * pool[8];
  size_t lens[8];
  size_t leaf_len = 0;
  size_t pool_count = 0;
  GCERT_Chain chain;
  GCERT_Result r;
  unsigned purpose = 0;
  int i;
  int first;
  int print_policies = 0;
  GCERT_PolicyInputs in;
  GCERT_PolicySet set;
  const unsigned char * policy_ptrs[MAX_POLICIES];
  size_t policy_lens[MAX_POLICIES];
  size_t policy_count = 0;

  memset(&in, 0, sizeof in);
  for (first = 1; first < argc && argv[first][0] == '-'; first++) {
    /* check-secret: allow strcmp -- command-line words, never a secret */
    if (strcmp(argv[first], "-policy") == 0) {
      if (first + 1 >= argc || policy_count == MAX_POLICIES) {
        /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
        fprintf(stderr, "chain: -policy needs an OID, and at most %d of them\n", MAX_POLICIES);
        return 2;
      }
      policy_lens[policy_count] = oid_encode(argv[++first], policy_der[policy_count]);
      if (policy_lens[policy_count] == 0) {
        /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
        fprintf(stderr, "chain: not an OID: %s\n", argv[first]);
        return 2;
      }
      policy_ptrs[policy_count] = policy_der[policy_count];
      policy_count++;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    } else if (strcmp(argv[first], "-explicit_policy") == 0) {
      in.initial_explicit_policy = 1;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    } else if (strcmp(argv[first], "-inhibit_map") == 0) {
      in.initial_policy_mapping_inhibit = 1;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    } else if (strcmp(argv[first], "-inhibit_any") == 0) {
      in.initial_any_policy_inhibit = 1;
    /* check-secret: allow strcmp -- command-line words, never a secret */
    } else if (strcmp(argv[first], "-policy_print") == 0) {
      print_policies = 1;
    } else if (argv[first][1] >= '0' && argv[first][1] <= '9') {
      break;  /* a negative time */
    } else {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      fprintf(stderr, "chain: unknown option %s\n", argv[first]);
      return 2;
    }
  }
  in.initial_policies = policy_ptrs;
  in.initial_policy_lens = policy_lens;
  in.initial_policy_count = policy_count;
  argc -= first - 1;
  argv += first - 1;
  if (argc < 5 || argc - 5 > 8) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "usage: chain [-policy oid]... [-explicit_policy] [-inhibit_map] [-inhibit_any] [-policy_print]\n"
        "             <unix-time> <0|server|client> <anchors.pem> <leaf.der> [pool.der ...]\n");
    return 2;
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (strcmp(argv[2], "server") == 0) {
    purpose = GCERT_X509_EKU_SERVER_AUTH;
  /* check-secret: allow strcmp -- command-line words, never a secret */
  } else if (strcmp(argv[2], "client") == 0) {
    purpose = GCERT_X509_EKU_CLIENT_AUTH;
  }
  if (gcert_trust_new(NULL, NULL, &store) != GCERT_OK ||
      gcert_trust_add_file(store, argv[3], NULL, NULL) != GCERT_OK ||
      !read_file(argv[4], leaf, sizeof leaf, &leaf_len)) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "chain: cannot read the inputs\n");
    return 2;
  }
  for (i = 5; i < argc; i++) {
    if (!read_file(argv[i], pool_buf[pool_count], sizeof pool_buf[0], &lens[pool_count])) {
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      fprintf(stderr, "chain: cannot read %s\n", argv[i]);
      return 2;
    }
    pool[pool_count] = pool_buf[pool_count];
    pool_count++;
  }
  r = gcert_chain_build_policy(store, leaf, leaf_len, pool, lens, pool_count, atoll(argv[1]),
      purpose, &in, NULL, &chain, &set);
  if (r == GCERT_OK) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    printf("ok %zu %zu\n", chain.anchor, chain.mid_count);
    if (print_policies) {
      static char text[GCERT_X509_POLICY_SET_MAX][256];
      size_t cursor = 0;
      size_t count = 0;
      const unsigned char * oid;
      size_t len;
      size_t k;
      while (gcert_policy_set_next(&set, &cursor, &oid, &len) == GCERT_OK) {
        if (!oid_decode(oid, len, text[count], sizeof text[0])) {
          /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
          fprintf(stderr, "chain: a policy OID too long to print\n");
          gcert_trust_free(store);
          return 2;
        }
        count++;
      }
      qsort(text, count, sizeof text[0], by_text);
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("explicit %d\npolicies%s", set.explicit_policy, set.any_policy ? " any" : "");
      for (k = 0; k < count; k++) {
        /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
        printf(" %s", text[k]);
      }
      /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
      printf("\n");
    }
    gcert_trust_free(store);
    return 0;
  }
  gcert_trust_free(store);
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("fail %s\n", r == GCERT_ERR_MISMATCH ? reason(chain.failure) : gcert_result_string(r));
  return 1;
}
