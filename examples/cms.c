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
 * List what a CMS SignedData message holds, and take parts of it out.
 *
 *   cms show <file>          print the message's parts
 *   cms extract <file> <dir> also write them as files in the directory:
 *                            content, certN, crlN, and for signer N:
 *                            signerN.signature, signerN.input (the DER SET OF
 *                            encoding of the signed attributes),
 *                            signerN.received (them as they arrived) and
 *                            signerN.digest (the message-digest attribute)
 *
 * The file is BER or DER, and may be followed by zero padding, as the value of
 * a signature in a PDF file is. Nothing is verified.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/cms.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_MAX (8u * 1024u * 1024u)

static void hex(const char * name, const unsigned char * p, size_t n) {
  size_t i;

  /* check-secret: allow printf -- parts of a public message, never a private key */
  printf("%s ", name);
  for (i = 0; i < n; i++) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("%02x", p[i]);
  }
  /* check-secret: allow printf -- parts of a public message, never a private key */
  printf("\n");
}

static int write_part(const char * dir, const char * name, size_t index,
    const char * suffix, const unsigned char * p, size_t n) {
  char path[4096];
  FILE * out;
  int length;

  if (dir == NULL || p == NULL) {
    return 1;
  }
  length = index == SIZE_MAX
      /* check-secret: allow printf -- parts of a public message, never a private key */
      ? snprintf(path, sizeof path, "%s/%s%s", dir, name, suffix)
      /* check-secret: allow printf -- parts of a public message, never a private key */
      : snprintf(path, sizeof path, "%s/%s%zu%s", dir, name, index, suffix);
  if (length < 0 || (size_t)length >= sizeof path) {
    return 0;
  }
  out = fopen(path, "wb");
  if (out == NULL) {
    return 0;
  }
  /* check-secret: allow write -- parts of a public message, never a private key */
  if (n != 0 && fwrite(p, 1, n, out) != n) {
    (void)fclose(out);
    return 0;
  }
  return fclose(out) == 0;
}

static int report(const GCERT_CmsSignedData * data, const char * dir) {
  size_t i;
  int ok = 1;

  /* check-secret: allow printf -- parts of a public message, never a private key */
  printf("version %u expected %u\n", (unsigned)data->version,
      (unsigned)data->version_expected);
  /* check-secret: allow printf -- parts of a public message, never a private key */
  printf("encoded %zu\n", data->encoded_len);
  hex("content-type", data->content_type, data->content_type_len);
  if (data->detached) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("content detached\n");
  } else {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("content %zu%s\n", data->content_len,
        data->content_not_octets ? " not-octets" : "");
    ok &= write_part(dir, "content", SIZE_MAX, "", data->content,
        data->content_len);
  }
  for (i = 0; i < data->digest_algorithm_count; i++) {
    hex("digest-algorithm", data->digest_algorithms[i].oid,
        data->digest_algorithms[i].oid_len);
  }
  for (i = 0; i < data->certificate_count; i++) {
    const GCERT_CmsCertificate * c = &data->certificates[i];
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("certificate %zu kind %d length %zu\n", i, (int)c->kind,
        c->encoding_len);
    ok &= write_part(dir, "cert", i, "", c->encoding, c->encoding_len);
  }
  for (i = 0; i < data->revocation_count; i++) {
    const GCERT_CmsRevocation * r = &data->revocations[i];
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("revocation %zu kind %d length %zu\n", i, (int)r->kind,
        r->value_len);
    ok &= write_part(dir, "crl", i, "", r->value, r->value_len);
  }
  /* check-secret: allow printf -- parts of a public message, never a private key */
  printf("signers %zu not-understood %zu\n", data->signer_count,
      data->signers_not_understood);
  for (i = 0; i < data->signer_count; i++) {
    const GCERT_CmsSigner * s = &data->signers[i];
    size_t k;
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("signer %zu version %u understood %d\n", i, (unsigned)s->version,
        s->understood);
    if (!s->understood) {
      continue;
    }
    if (s->id_kind == GCERT_CMS_SIGNER_ISSUER_AND_SERIAL) {
      hex("serial", s->serial, s->serial_len);
      ok &= write_part(dir, "signer", i, ".issuer", s->issuer, s->issuer_len);
    } else {
      hex("key-id", s->key_id, s->key_id_len);
    }
    hex("digest", s->digest_algorithm.oid, s->digest_algorithm.oid_len);
    hex("signature-algorithm", s->signature_algorithm.oid,
        s->signature_algorithm.oid_len);
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("signed-attributes %zu der %d faults %u\n",
        s->signed_attribute_count, s->signed_attributes_der, s->faults);
    for (k = 0; k < s->signed_attribute_count; k++) {
      hex("signed", s->signed_attributes[k].type,
          s->signed_attributes[k].type_len);
    }
    if (s->has_signing_time) {
      /* check-secret: allow printf -- parts of a public message, never a private key */
      printf("signing-time %lld\n", (long long)s->signing_time);
    }
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("unsigned-attributes %zu\n", s->unsigned_attribute_count);
    ok &= write_part(dir, "signer", i, ".signature", s->signature,
        s->signature_len);
    ok &= write_part(dir, "signer", i, ".input", s->signed_input,
        s->signed_input_len);
    ok &= write_part(dir, "signer", i, ".received", s->signed_received,
        s->signed_received_len);
    ok &= write_part(dir, "signer", i, ".digest", s->message_digest,
        s->message_digest_len);
  }
  return ok;
}

int main(int argc, char ** argv) {
  static unsigned char file[FILE_MAX];
  GCERT_Cms * cms = NULL;
  const char * dir = NULL;
  GCERT_Result result;
  size_t n;
  FILE * in;
  int status;

  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc == 4 && strcmp(argv[1], "extract") == 0) {
    dir = argv[3];
  /* check-secret: allow strcmp -- command-line word, never secret */
  } else if (argc != 3 || strcmp(argv[1], "show") != 0) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    fprintf(stderr, "usage: cms show <file> | cms extract <file> <dir>\n");
    return 2;
  }
  in = fopen(argv[2], "rb");
  if (in == NULL) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    fprintf(stderr, "cms: cannot open %s\n", argv[2]);
    return 1;
  }
  n = fread(file, 1, sizeof file, in);
  (void)fclose(in);
  result = gcert_cms_parse(NULL, file, n, GCERT_CMS_ZERO_PADDED, NULL, &cms);
  if (result != GCERT_OK) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    fprintf(stderr, "cms: %s\n", gcert_result_string(result));
    return 1;
  }
  status = report(gcert_cms_signed_data(cms), dir) ? 0 : 1;
  gcert_cms_free(cms);
  return status;
}
