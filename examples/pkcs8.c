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
 * Read a PKCS#8 file and print the key kind, and write private keys.
 *
 * `pkcs8 <file>` reads an unencrypted key. `pkcs8 decrypt <password>
 * <file>` opens a PBES2 or PBES1 EncryptedPrivateKeyInfo first. The key
 * bytes are not printed. A password-encrypted file given to the first
 * form exits 1.
 *
 * The other forms read a PEM private key, encrypted or not; `-` is no
 * password.
 * - `pkcs8 write <in.pem> <password|-> <out.der>` writes it as an unencrypted
 *   PrivateKeyInfo.
 * - `pkcs8 seal <in.pem> <password|-> <out.pem> <new password> <cipher> <prf>`
 *   writes an ENCRYPTED PRIVATE KEY; cipher and prf are the numbers of
 *   GCERT_Pkcs8Encryption, 0 for the default.
 * - `pkcs8 generate <out.pem> <new password>` makes a 2048-bit RSA key and
 *   writes it encrypted.
 * - `pkcs8 sign-digest <in.pem> <password|-> <scheme> <hexdigest>` signs a
 *   digest under a TLS SignatureScheme code point and prints the signature in
 *   hex.
 *
 * Every file written holds a private key, so on POSIX it is made readable and
 * writable by its owner alone, also when it was there before. Windows has no
 * mode bits: a new file takes the access list of its folder.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L /* fchmod, fdopen, ftruncate */
#endif

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define KEY_MAX 8192u
/* A PEM file of the longest key, with room to spare. */
#define PEM_MAX 16384u

/* The private key in the PEM file @p path, or NULL. */
static GCERT_Key * load(const char * path, const char * password) {
  unsigned char pem[PEM_MAX];
  GCERT_Key * key = NULL;
  size_t n;
  FILE * in = fopen(path, "rb");

  if (in == NULL) {
    return NULL;
  }
  n = fread(pem, 1, sizeof pem, in);
  if (feof(in)) {
    /* check-secret: allow strcmp -- the word for no password, on the command line */
    int none = strcmp(password, "-") == 0;
    if (gcert_key_from_pem(NULL, pem, n, none ? NULL : password, none ? 0 : strlen(password),
            NULL, &key) != GCERT_OK) {
      key = NULL;
    }
  }
  fclose(in);
  gsec_wipe(pem, sizeof pem);
  return key;
}

/* @p path, empty and open for writing, with nobody but the owner let in before
 * the first byte is written. NULL if that cannot be had. */
static FILE * create_private(const char * path) {
#if defined(_WIN32)
  return fopen(path, "wb");
#else
  struct stat st;
  FILE * out;
  int fd = open(path, O_WRONLY | O_CREAT, S_IRUSR | S_IWUSR);

  if (fd < 0) {
    return NULL;
  }
  /* A file that was there keeps its mode unless it is changed. A pipe or a
   * device has no mode of ours to set. */
  if (fstat(fd, &st) != 0 || (S_ISREG(st.st_mode) &&
          (fchmod(fd, S_IRUSR | S_IWUSR) != 0 || ftruncate(fd, 0) != 0))) {
    close(fd);
    return NULL;
  }
  out = fdopen(fd, "wb");
  if (out == NULL) {
    close(fd);
  }
  return out;
#endif
}

static int store(const char * path, const void * p, size_t n) {
  FILE * out = create_private(path);
  int ok;

  if (out == NULL) {
    return 2;
  }
  /* check-secret: allow write -- the file the command was asked to make, which is the point of it */
  ok = fwrite(p, 1, n, out) == n;
  return fclose(out) == 0 && ok ? 0 : 2;
}

/* @p key as an ENCRYPTED PRIVATE KEY file under @p password. */
static int seal(const GCERT_Key * key, const char * path, const char * password,
    const GCERT_Pkcs8Encryption * options) {
  unsigned char der[GCERT_PKCS8_DER_MAX];
  unsigned char sealed[GCERT_PKCS8_DER_MAX + GCERT_PKCS8_ENCRYPT_OVERHEAD];
  unsigned char pem[PEM_MAX];
  size_t der_len = 0;
  size_t sealed_len = 0;
  size_t pem_len = 0;
  int status = 1;

  if (gcert_key_to_pkcs8(key, der, sizeof der, &der_len) == GCERT_OK &&
      gcert_pkcs8_encrypt(der, der_len, password, strlen(password), options, sealed,
          sizeof sealed, &sealed_len) == GCERT_OK &&
      gcert_pem_encode("ENCRYPTED PRIVATE KEY", sealed, sealed_len, pem, sizeof pem,
          &pem_len) == GCERT_OK) {
    status = store(path, pem, pem_len);
  }
  gsec_wipe(der, sizeof der);
  return status;
}

/* The value of one hexadecimal digit, or -1. */
static int hex_value(char c) {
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

/* All of @p text as at most @p cap bytes, or 0 if it is anything else. */
static int from_hex(const char * text, unsigned char * out, size_t cap, size_t * len) {
  size_t digits = strlen(text);
  size_t i;

  if (digits % 2u != 0 || digits / 2u > cap) {
    return 0;
  }
  for (i = 0; i < digits / 2u; i++) {
    int high = hex_value(text[2u * i]);
    int low = hex_value(text[2u * i + 1u]);
    if (high < 0 || low < 0) {
      return 0;
    }
    out[i] = (unsigned char)(high * 16 + low);
  }
  *len = digits / 2u;
  return 1;
}

static int write_keys(int argc, char ** argv) {
  GCERT_Key * key = NULL;
  int status = 1;

  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc == 4 && strcmp(argv[1], "generate") == 0) {
    GSEC_RsaPrivateKey * rsa = NULL;
    if (gsec_rsa_keygen(2048, NULL, 0, &rsa) == GSEC_OK &&
        gcert_key_from_rsa(NULL, rsa, &key) == GCERT_OK) {
      status = seal(key, argv[2], argv[3], NULL);
    }
    gsec_rsa_private_key_free(rsa);
    gcert_key_free(key);
    return status;
  }
  if (argc < 4) {
    return -1;
  }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  if (argc == 5 && strcmp(argv[1], "write") == 0) {
    unsigned char der[GCERT_PKCS8_DER_MAX];
    size_t n = 0;
    key = load(argv[2], argv[3]);
    if (gcert_key_to_pkcs8(key, der, sizeof der, &n) == GCERT_OK) {
      status = store(argv[4], der, n);
    }
    gsec_wipe(der, sizeof der);
  /* check-secret: allow strcmp -- command-line words, never a secret */
  } else if (argc == 8 && strcmp(argv[1], "seal") == 0) {
    GCERT_Pkcs8Encryption options = {0, 0, 0};
    options.cipher = (uint32_t)strtoul(argv[6], NULL, 10);
    options.prf = (uint32_t)strtoul(argv[7], NULL, 10);
    key = load(argv[2], argv[3]);
    if (key != NULL) {
      status = seal(key, argv[4], argv[5], &options);
    }
  /* check-secret: allow strcmp -- command-line words, never a secret */
  } else if (argc == 6 && strcmp(argv[1], "sign-digest") == 0) {
    unsigned char digest[64];
    unsigned char sig[512];
    size_t digest_len = 0;
    size_t n = 0;
    size_t i;

    if (!from_hex(argv[5], digest, sizeof digest, &digest_len)) {
      /* check-secret: allow printf -- says only that the argument is not hex */
      fprintf(stderr, "pkcs8: the digest is not hexadecimal, or is too long\n");
      return 2;
    }
    key = load(argv[2], argv[3]);
    if (gcert_key_sign_digest(key, (GCERT_SigScheme)strtoul(argv[4], NULL, 0), digest,
            digest_len, sig, sizeof sig, &n) == GCERT_OK) {
      for (i = 0; i < n; i++) {
        /* check-secret: allow printf -- a signature, which is published */
        printf("%02x", sig[i]);
      }
      /* check-secret: allow printf -- a newline */
      printf("\n");
      status = 0;
    }
  } else {
    return -1;
  }
  gcert_key_free(key);
  return status;
}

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

  {
    int status = write_keys(argc, argv);
    if (status >= 0) {
      return status;
    }
  }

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
  } else if (key.kind == GCERT_PKCS8_RSA_PSS) {
    name = "rsa-pss";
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
