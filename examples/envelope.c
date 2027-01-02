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
 * Encrypt to recipients, decrypt as one of them, and list what an encrypted
 * CMS message holds.
 *
 *   envelope show <file>
 *   envelope decrypt <file> <out> <key> [--certificate <der>]
 *            [--content <file>] [--authenticated-only] [--min-tag <octets>]
 *       where <key> is one of
 *            --key <pem>           an RSA or elliptic-curve private key
 *            --private-key <der>   an X25519, X448 or ML-KEM key, PKCS #8 in DER
 *            --kek <file> [--kek-id <name>]   a shared key-encryption key
 *            --password <file>     a password, the file's octets
 *   envelope encrypt <content> <out> <cipher> <recipient>...
 *       where <cipher> is chacha20-poly1305, or aes128, aes192 or aes256,
 *       each with -cbc, -gcm or -ccm,
 *       and <recipient> is one of
 *            [--v15] [--key-id] [--weak-rsa] --to <certificate.der>
 *            --kek <file> <name>
 *            --password <file> <iterations>   0 for the default count
 *
 * decrypt exits 0 with the content written, and 1 with a result name and
 * nothing written. **Over unauthenticated content, do not tell whoever sent
 * the message which it was**: see envelope.h.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/envelope.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_MAX (8u * 1024u * 1024u)
#define RECIPIENTS_MAX 8u

/* Whether a command-line word is this one. */
static int word(const char * a, const char * b) {
  /* check-secret: allow strcmp -- command-line word, never secret */
  return strcmp(a, b) == 0;
}

/* The whole of a file, in memory the caller frees; NULL when it cannot be
 * read or is larger than FILE_MAX. */
static unsigned char * slurp(const char * path, size_t * n) {
  unsigned char * bytes = (unsigned char *)malloc(FILE_MAX);
  FILE * in = bytes != NULL ? fopen(path, "rb") : NULL;

  *n = 0;
  if (in == NULL) {
    free(bytes);
    return NULL;
  }
  *n = fread(bytes, 1, FILE_MAX, in);
  if (ferror(in) || !feof(in)) {
    free(bytes);
    bytes = NULL;
  }
  (void)fclose(in);
  return bytes;
}

static void drop(unsigned char * bytes) {
  if (bytes != NULL) {
    (void)gsec_wipe(bytes, FILE_MAX);
    free(bytes);
  }
}

static int write_file(const char * path, const unsigned char * p, size_t n) {
  FILE * file = fopen(path, "wb");
  int ok;

  if (file == NULL) {
    return 0;
  }
  /* check-secret: allow write -- the file the user asked the content to be in */
  ok = n == 0 || fwrite(p, 1, n, file) == n;
  return fclose(file) == 0 && ok;
}

static void hex(const char * name, const unsigned char * p, size_t n) {
  size_t i;

  /* check-secret: allow printf -- parts of a public message */
  printf(" %s ", name);
  for (i = 0; i < n; i++) {
    /* check-secret: allow printf -- parts of a public message */
    printf("%02x", p[i]);
  }
}

static int show(const GCERT_CmsEnvelopedData * data) {
  size_t i;

  /* check-secret: allow printf -- parts of a public message */
  printf("authenticated %d version %u weaknesses %x\ncontent",
      data->authenticated, (unsigned)data->version, data->weaknesses);
  hex("type", data->content_type, data->content_type_len);
  hex("cipher", data->content_algorithm.oid, data->content_algorithm.oid_len);
  /* check-secret: allow printf -- parts of a public message */
  printf(" length %zu\n", data->encrypted_content_len);
  for (i = 0; i < data->recipient_count; i++) {
    const GCERT_CmsRecipient * r = &data->recipients[i];
    /* check-secret: allow printf -- parts of a public message */
    printf("recipient %zu kind %d weaknesses %x", i, (int)r->kind,
        r->weaknesses);
    if (r->algorithm.oid != NULL) {
      hex("algorithm", r->algorithm.oid, r->algorithm.oid_len);
    }
    if (r->wrap.oid != NULL) {
      hex("wrap", r->wrap.oid, r->wrap.oid_len);
    }
    /* check-secret: allow printf -- parts of a public message */
    printf("\n");
  }
  return 0;
}

static int fail(GCERT_Result result) {
  /* check-secret: allow printf -- a result name */
  fprintf(stderr, "envelope: %s\n", gcert_result_string(result));
  return 1;
}

static int decrypt(int argc, char ** argv) {
  GCERT_CmsDecryptInput input;
  GCERT_Limits limits;
  GCERT_CmsEnvelope * envelope = NULL;
  GCERT_Key * key = NULL;
  unsigned char * message;
  unsigned char * key_bytes = NULL;
  unsigned char * certificate = NULL;
  unsigned char * content = NULL;
  unsigned char * out = NULL;
  size_t message_len = 0;
  size_t key_len = 0;
  size_t out_len = 0;
  GCERT_Result result;
  int status = 2;
  int i;

  memset(&input, 0, sizeof input);
  gcert_limits_default(&limits);
  message = slurp(argv[0], &message_len);
  for (i = 2; i < argc; i++) {
    if (word(argv[i], "--authenticated-only")) {
      input.flags = GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY;
      continue;
    }
    if (i + 1 >= argc) {
      goto done;
    }
    if (word(argv[i], "--key")) {
      key_bytes = slurp(argv[++i], &key_len);
      if (key_bytes == NULL || gcert_key_from_pem(NULL, key_bytes, key_len,
                                   NULL, 0, NULL, &key) != GCERT_OK) {
        goto done;
      }
      input.key = key;
    } else if (word(argv[i], "--private-key")) {
      key_bytes = slurp(argv[++i], &input.private_key_len);
      input.private_key = key_bytes;
    } else if (word(argv[i], "--kek")) {
      key_bytes = slurp(argv[++i], &input.kek_len);
      input.kek = key_bytes;
    } else if (word(argv[i], "--password")) {
      key_bytes = slurp(argv[++i], &input.password_len);
      input.password = key_bytes;
    } else if (word(argv[i], "--min-tag")) {
      limits.min_cms_tag_len = (uint32_t)strtoul(argv[++i], NULL, 10);
    } else if (word(argv[i], "--kek-id")) {
      input.kek_id = argv[++i];
      input.kek_id_len = strlen(argv[i]);
    } else if (word(argv[i], "--certificate")) {
      certificate = slurp(argv[++i], &input.certificate_len);
      input.certificate = certificate;
    } else if (word(argv[i], "--content")) {
      content = slurp(argv[++i], &input.content_len);
      input.content = content;
    } else {
      goto done;
    }
  }
  if (message == NULL) {
    goto done;
  }
  result = gcert_cms_envelope_parse(NULL, message, message_len,
      GCERT_CMS_ZERO_PADDED, &limits, &envelope);
  if (result == GCERT_OK) {
    result = gcert_cms_decrypt(NULL, envelope, GCERT_CMS_ANY_RECIPIENT, &input,
        &out, &out_len);
  }
  if (result != GCERT_OK) {
    status = fail(result);
  } else {
    status = write_file(argv[1], out, out_len) ? 0 : 2;
  }
done:
  gcert_cms_encoding_free(NULL, out);
  gcert_cms_envelope_free(envelope);
  gcert_key_free(key);
  drop(key_bytes);
  free(certificate);
  free(content);
  free(message);
  return status;
}

static int encrypt(int argc, char ** argv) {
  static const char * const CIPHERS[] = {"aes128-cbc", "aes192-cbc",
      "aes256-cbc", "aes128-gcm", "aes192-gcm", "aes256-gcm",
      "chacha20-poly1305", "aes128-ccm", "aes192-ccm", "aes256-ccm"};
  GCERT_CmsNewRecipient recipients[RECIPIENTS_MAX];
  unsigned char * held[RECIPIENTS_MAX];
  GCERT_CmsNewEnvelope envelope;
  unsigned char * content;
  unsigned char * out = NULL;
  size_t out_len = 0;
  size_t count = 0;
  size_t n;
  unsigned flags = 0;
  int status = 2;
  int i;

  memset(&envelope, 0, sizeof envelope);
  memset(recipients, 0, sizeof recipients);
  content = slurp(argv[0], &envelope.content_len);
  envelope.content = content;
  for (n = 0; n < sizeof CIPHERS / sizeof CIPHERS[0]; n++) {
    if (word(argv[2], CIPHERS[n])) {
      envelope.cipher = (GCERT_CmsCipher)(GCERT_CMS_AES_128_CBC + n);
    }
  }
  for (i = 3; i < argc; i++) {
    if (word(argv[i], "--v15")) {
      flags |= GCERT_CMS_ENCRYPT_PKCS1_V15;
    } else if (word(argv[i], "--key-id")) {
      flags |= GCERT_CMS_ENCRYPT_BY_KEY_ID;
    } else if (word(argv[i], "--weak-rsa")) {
      flags |= GCERT_CMS_ENCRYPT_WEAK_RSA;
    } else if (word(argv[i], "--to") && i + 1 < argc &&
        count < RECIPIENTS_MAX) {
      held[count] = slurp(argv[++i], &recipients[count].certificate_len);
      recipients[count].certificate = held[count];
      recipients[count].flags = flags;
      flags = 0;
      count++;
    } else if (word(argv[i], "--kek") && i + 2 < argc &&
        count < RECIPIENTS_MAX) {
      held[count] = slurp(argv[++i], &recipients[count].kek_len);
      recipients[count].kek = held[count];
      recipients[count].kek_id = argv[++i];
      recipients[count].kek_id_len = strlen(argv[i]);
      count++;
    } else if (word(argv[i], "--password") && i + 2 < argc &&
        count < RECIPIENTS_MAX) {
      held[count] = slurp(argv[++i], &recipients[count].password_len);
      recipients[count].password = held[count];
      recipients[count].iterations =
          (uint32_t)strtoul(argv[++i], NULL, 10);
      count++;
    } else {
      goto done;
    }
  }
  envelope.recipients = recipients;
  envelope.recipient_count = count;
  if (content != NULL) {
    GCERT_Result result = gcert_cms_encrypt(NULL, &envelope, &out, &out_len);
    if (result != GCERT_OK) {
      status = fail(result);
    } else {
      status = write_file(argv[1], out, out_len) ? 0 : 2;
    }
  }
done:
  gcert_cms_encoding_free(NULL, out);
  while (count > 0) {
    drop(held[--count]);
  }
  drop(content);
  return status;
}

int main(int argc, char ** argv) {
  if (argc == 3 && word(argv[1], "show")) {
    size_t n = 0;
    unsigned char * message = slurp(argv[2], &n);
    GCERT_CmsEnvelope * envelope = NULL;
    GCERT_Result result = message != NULL
        ? gcert_cms_envelope_parse(NULL, message, n, GCERT_CMS_ZERO_PADDED,
              NULL, &envelope)
        : GCERT_ERR_IO;
    int status = result == GCERT_OK
        ? show(gcert_cms_enveloped_data(envelope)) : fail(result);
    gcert_cms_envelope_free(envelope);
    free(message);
    return status;
  }
  if (argc >= 6 && word(argv[1], "decrypt")) {
    return decrypt(argc - 2, argv + 2);
  }
  if (argc >= 7 && word(argv[1], "encrypt")) {
    return encrypt(argc - 2, argv + 2);
  }
  /* check-secret: allow printf -- a usage line */
  fprintf(stderr, "usage: envelope show|decrypt|encrypt ...\n");
  return 2;
}
