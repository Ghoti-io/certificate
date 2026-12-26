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
 * Read a PKCS#8 file and print the key kind.
 *
 * `pkcs8 <file>` reads an unencrypted key. `pkcs8 decrypt <password>
 * <file>` opens a PBES2 or PBES1 EncryptedPrivateKeyInfo first. The key
 * bytes are not printed. A password-encrypted file given to the first
 * form exits 1.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEY_MAX 8192u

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

int main(int argc, char ** argv) {
  FILE * in;
  unsigned char buf[KEY_MAX];
  size_t n;
  GCERT_Pkcs8 key;
  const char * name;

  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc == 4 && strcmp(argv[1], "decrypt") == 0) {
    unsigned char plain[KEY_MAX];
    size_t plain_len = 0;
    GCERT_Result opened;

    in = fopen(argv[3], "rb");
    if (in == NULL) {
      return 2;
    }
    n = fread(buf, 1, sizeof buf, in);
    if (!feof(in)) {
      fclose(in);
      gsec_wipe(buf, sizeof buf);
      return 1;
    }
    fclose(in);
    opened = gcert_pkcs8_decrypt(buf, n, argv[2], strlen(argv[2]), plain,
        sizeof plain, &plain_len, NULL);
    gsec_wipe(buf, sizeof buf);
    if (opened != GCERT_OK || gcert_pkcs8_parse(plain, plain_len, &key) != GCERT_OK) {
      gsec_wipe(plain, sizeof plain);
      return 1;
    }
    gsec_wipe(plain, sizeof plain);
  } else if (argc == 2) {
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
    if (gcert_pkcs8_parse(buf, n, &key) != GCERT_OK) {
      gsec_wipe(buf, sizeof buf);
      return 1;
    }
    gsec_wipe(buf, sizeof buf);
  } else {
    /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
    fprintf(stderr, "usage: pkcs8 <file> | pkcs8 decrypt <password> <file>\n");
    return 2;
  }
  if (key.kind == GCERT_PKCS8_RSA) {
    name = "rsa";
  } else if (key.kind == GCERT_PKCS8_P256) {
    name = "p256";
  } else if (key.kind == GCERT_PKCS8_P384) {
    name = "p384";
  } else if (key.kind == GCERT_PKCS8_P521) {
    name = "p521";
  } else if (key.kind == GCERT_PKCS8_ED25519) {
    name = "ed25519";
  } else if (key.kind == GCERT_PKCS8_MLDSA44) {
    name = "mldsa44";
  } else if (key.kind == GCERT_PKCS8_MLDSA65) {
    name = "mldsa65";
  } else if (key.kind == GCERT_PKCS8_MLDSA87) {
    name = "mldsa87";
  } else if ((name = slhdsa_name(key.kind, GCERT_PKCS8_SLHDSA_SHA2_128S)) == NULL) {
    return 1;
  }
  /* check-secret: allow printf -- what the example found in a public input (a name, a count, a verdict), never a private key */
  printf("%s\n", name);
  return 0;
}
