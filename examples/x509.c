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
 * Read one certificate and print its key kind and validity.
 *
 * `x509 <file.der>` prints the kind and the inclusive Unix seconds of
 * notBefore and notAfter. For an RSASSA-PSS key limited to parameters, and for
 * an RSASSA-PSS signature, a line follows: `key-pss` or `signature-pss`, the
 * digest, the MGF1 digest and the salt length. A certificate this parser
 * rejects exits 1.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* "slhdsa-sha2-128s" or "hash-slhdsa-sha2-128s" for an SLH-DSA kind, the
 * twelve pure sets from @p pure and the twelve HashSLH-DSA ones after them;
 * NULL for any other kind. */
static const char * slhdsa_name(uint32_t kind, uint32_t pure) {
  static const char * const sets[12] = {"sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f",
    "sha2-256s", "sha2-256f", "shake-128s", "shake-128f", "shake-192s", "shake-192f",
    "shake-256s", "shake-256f"};
  static char name[32];
  if (kind < pure || kind >= pure + 24u) {
    return NULL;
  }
  /* check-secret: allow printf -- a key kind's public name */
  snprintf(name, sizeof name, "%sslhdsa-%s", kind >= pure + 12u ? "hash-" : "",
      sets[(kind - pure) % 12u]);
  return name;
}

static const char * hash_name(uint32_t hash) {
  switch (hash) {
    case GSEC_RSA_SHA1: return "sha1";
    case GSEC_RSA_SHA224: return "sha224";
    case GSEC_RSA_SHA256: return "sha256";
    case GSEC_RSA_SHA384: return "sha384";
    case GSEC_RSA_SHA512: return "sha512";
    case GSEC_RSA_SHA3_224: return "sha3-224";
    case GSEC_RSA_SHA3_256: return "sha3-256";
    case GSEC_RSA_SHA3_384: return "sha3-384";
    case GSEC_RSA_SHA3_512: return "sha3-512";
    default: return "?";
  }
}

static void print_pss(const char * what, const GCERT_PssParams * p) {
  if (p->hash != 0) {
    /* check-secret: allow printf -- a certificate's public parameters */
    printf("%s %s %s %zu\n", what, hash_name(p->hash), hash_name(p->mgf_hash),
        p->salt_len);
  }
}

int main(int argc, char ** argv) {
  FILE * in;
  unsigned char buf[GCERT_X509_DER_MAX];
  size_t n;
  GCERT_X509 cert;
  const char * name;

  if (argc != 2) {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "usage: x509 <file.der>\n");
    return 2;
  }
  in = fopen(argv[1], "rb");
  if (in == NULL) {
    return 2;
  }
  n = fread(buf, 1, sizeof buf, in);
  if (!feof(in)) {
    fclose(in);
    return 1;
  }
  fclose(in);
  if (gcert_x509_parse(buf, n, &cert) != GCERT_OK) {
    return 1;
  }
  if (cert.key == GCERT_X509_RSA) {
    name = "rsa";
  } else if (cert.key == GCERT_X509_RSA_PSS) {
    name = "rsa-pss";
  } else if (cert.key == GCERT_X509_P256) {
    name = "p256";
  } else if (cert.key == GCERT_X509_P384) {
    name = "p384";
  } else if (cert.key == GCERT_X509_P521) {
    name = "p521";
  } else if (cert.key == GCERT_X509_BRAINPOOLP256R1) {
    name = "brainpoolP256r1";
  } else if (cert.key == GCERT_X509_BRAINPOOLP384R1) {
    name = "brainpoolP384r1";
  } else if (cert.key == GCERT_X509_BRAINPOOLP512R1) {
    name = "brainpoolP512r1";
  } else if (cert.key == GCERT_X509_ED448) {
    name = "ed448";
  } else if (cert.key == GCERT_X509_ED25519) {
    name = "ed25519";
  } else if (cert.key == GCERT_X509_MLDSA44) {
    name = "mldsa44";
  } else if (cert.key == GCERT_X509_MLDSA65) {
    name = "mldsa65";
  } else if (cert.key == GCERT_X509_MLDSA87) {
    name = "mldsa87";
  } else if ((name = slhdsa_name(cert.key, GCERT_X509_SLHDSA_SHA2_128S)) == NULL) {
    return 1;
  }
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("%s %lld %lld\n", name, (long long)cert.not_before,
      (long long)cert.not_after);
  print_pss("key-pss", &cert.key_pss);
  print_pss("signature-pss", &cert.sig_pss);
  return 0;
}
