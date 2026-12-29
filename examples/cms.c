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
 * List what a CMS SignedData message holds, take parts of it out, verify its
 * signers and make one.
 *
 *   cms show <file>          print the message's parts
 *   cms extract <file> <dir> also write them as files in the directory:
 *                            content, certN, crlN, and for signer N:
 *                            signerN.signature, signerN.input (the DER SET OF
 *                            encoding of the signed attributes),
 *                            signerN.received (them as they arrived) and
 *                            signerN.digest (the message-digest attribute)
 *   cms verify <file> [--content <file>] [--anchors <pem>]
 *                            the three answers for every signer: whether the
 *                            content is what was signed, whether the signature
 *                            verifies, and, with anchors, whether the signer's
 *                            certificate has a path to one of them now. The
 *                            exit status is 0 when every signer's content is
 *                            intact and signature verifies with no weakness
 *                            (MD5, SHA-1, a short RSA key and the like), and,
 *                            with anchors, every certificate has a path.
 *                            Without anchors nothing is said about who the
 *                            signer is
 *   cms sign <certificate.der> <key.pem> <content> <out> [option...]
 *                            sign as CAdES-B-B asks: a signing time and a
 *                            signing certificate attribute. The options are
 *                            detached, pss, key-id, no-attributes and a digest: sha224,
 *                            sha256, sha384, sha512, sha3-224, sha3-256,
 *                            sha3-384, sha3-512, shake128 or shake256. Without
 *                            one, the key's usual digest
 *   cms attach <file> <signer> <token> <out>
 *                            add a time-stamp token, made elsewhere, to a
 *                            signer as its signature-time-stamp attribute
 *
 * The file is BER or DER, and may be followed by zero padding, as the value of
 * a signature in a PDF file is. show and extract verify nothing. Revocation
 * is not looked at here; see gcert_revocation_check_path.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/chain.h>
#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FILE_MAX (8u * 1024u * 1024u)
#define POOL_MAX 32u

/* The GSEC_RSA_* id of a digest's name, or 0. */
static uint32_t digest_named(const char * name) {
  static const struct {
    const char * name;
    uint32_t hash;
  } DIGESTS[] = {{"sha224", GSEC_RSA_SHA224}, {"sha256", GSEC_RSA_SHA256},
      {"sha384", GSEC_RSA_SHA384}, {"sha512", GSEC_RSA_SHA512},
      {"sha3-224", GSEC_RSA_SHA3_224}, {"sha3-256", GSEC_RSA_SHA3_256},
      {"sha3-384", GSEC_RSA_SHA3_384}, {"sha3-512", GSEC_RSA_SHA3_512},
      {"shake128", GSEC_RSA_SHAKE128}, {"shake256", GSEC_RSA_SHAKE256}};
  size_t i;

  for (i = 0; i < sizeof DIGESTS / sizeof DIGESTS[0]; i++) {
    /* check-secret: allow strcmp -- command-line word, never secret */
    if (strcmp(name, DIGESTS[i].name) == 0) {
      return DIGESTS[i].hash;
    }
  }
  return 0;
}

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

static const char * integrity_name(GCERT_CmsIntegrity i) {
  return i == GCERT_CMS_INTEGRITY_INTACT ? "intact"
      : i == GCERT_CMS_INTEGRITY_ALTERED ? "altered" : "not-checkable";
}

static const char * signature_name(GCERT_CmsSignature s) {
  return s == GCERT_CMS_SIGNATURE_VERIFIES ? "verifies"
      : s == GCERT_CMS_SIGNATURE_FAILS ? "fails"
      : s == GCERT_CMS_SIGNATURE_UNSUPPORTED ? "unsupported" : "not-checked";
}

/* The third answer: a path from the signer's certificate to an anchor, through
 * the certificates the message carries. */
static int trusted(const GCERT_TrustStore * store,
    const GCERT_CmsSignedData * data, const GCERT_CmsSignerReport * found) {
  const void * pool[POOL_MAX];
  size_t lens[POOL_MAX];
  size_t count = 0;
  size_t i;
  GCERT_Chain chain;

  if (found->certificate == NULL) {
    return 0;
  }
  for (i = 0; i < data->certificate_count && count < POOL_MAX; i++) {
    if (data->certificates[i].kind == GCERT_CMS_CERTIFICATE) {
      pool[count] = data->certificates[i].encoding;
      lens[count] = data->certificates[i].encoding_len;
      count++;
    }
  }
  return gcert_chain_build(store, found->certificate, found->certificate_len,
      pool, lens, count, (int64_t)time(NULL), 0, NULL, &chain) == GCERT_OK;
}

static int verify(const GCERT_Cms * cms, const char * content_path,
    const char * anchors) {
  const GCERT_CmsSignedData * data = gcert_cms_signed_data(cms);
  GCERT_CmsVerifyInput input;
  GCERT_TrustStore * store = NULL;
  unsigned char * content = NULL;
  size_t i;
  int status = 0;

  memset(&input, 0, sizeof input);
  if (content_path != NULL) {
    content = slurp(content_path, &input.content_len);
    if (content == NULL) {
      /* check-secret: allow printf -- parts of a public message, never a private key */
      fprintf(stderr, "cms: cannot read %s\n", content_path);
      return 2;
    }
    input.content = content;
  }
  if (anchors != NULL &&
      (gcert_trust_new(NULL, NULL, &store) != GCERT_OK ||
          gcert_trust_add_file(store, anchors, NULL, NULL) != GCERT_OK)) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    fprintf(stderr, "cms: no trust anchors in %s\n", anchors);
    gcert_trust_free(store);
    free(content);
    return 2;
  }
  /* A message with no signer verifies nothing, and says so. */
  if (data->signer_count == 0) {
    /* check-secret: allow printf -- parts of a public message, never a private key */
    printf("no signers\n");
    status = 1;
  }
  for (i = 0; i < data->signer_count; i++) {
    GCERT_CmsSignerReport found;
    size_t cursor = 0;
    size_t stamps = 0;
    const GCERT_CmsAttribute * stamp = NULL;

    if (gcert_cms_verify_signer(cms, i, &input, &found) != GCERT_OK) {
      status = 2;
      break;
    }
    while (gcert_cms_signature_timestamp_next(&data->signers[i], &cursor,
               &stamp) == GCERT_OK) {
      stamps++;
    }
    /* check-secret: allow printf -- a verdict on a public message */
    printf("signer %zu integrity %s signature %s problems %x weaknesses %x "
        "notes %x time-stamps %zu\n", i, integrity_name(found.integrity),
        signature_name(found.signature), found.problems, found.weaknesses,
        found.notes, stamps);
    if (found.integrity != GCERT_CMS_INTEGRITY_INTACT ||
        found.signature != GCERT_CMS_SIGNATURE_VERIFIES ||
        found.weaknesses != 0) {
      status = 1;
    }
    if (found.weaknesses != 0) {
      /* check-secret: allow printf -- a verdict on a public message */
      printf("signer %zu weak: the signature does not count as proof\n", i);
    }
    if (store != NULL) {
      int ok = trusted(store, data, &found);
      /* check-secret: allow printf -- a verdict on a public message */
      printf("signer %zu trust %s\n", i, ok ? "path-found" : "no-path");
      status |= !ok;
    } else {
      /* check-secret: allow printf -- a verdict on a public message */
      printf("signer %zu trust not-checked\n", i);
    }
  }
  gcert_trust_free(store);
  free(content);
  return status;
}

static int write_file(const char * path, const unsigned char * p, size_t n) {
  FILE * file = fopen(path, "wb");
  int ok;

  if (file == NULL) {
    return 0;
  }
  /* check-secret: allow write -- a signed message, which is public */
  ok = fwrite(p, 1, n, file) == n;
  return fclose(file) == 0 && ok;
}

/* id-aa-signatureTimeStampToken, 1.2.840.113549.1.9.16.2.14. */
static const unsigned char kTimeStamp[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e};

static int attach(char ** argv) {
  GCERT_CmsNewAttribute attribute;
  unsigned char * message;
  unsigned char * token;
  unsigned char * out = NULL;
  size_t message_len = 0;
  size_t out_len = 0;
  GCERT_Result result = GCERT_ERR_IO;

  memset(&attribute, 0, sizeof attribute);
  message = slurp(argv[0], &message_len);
  token = slurp(argv[2], &attribute.value_len);
  if (message != NULL && token != NULL) {
    attribute.type = kTimeStamp;
    attribute.type_len = sizeof kTimeStamp;
    attribute.value = token;
    result = gcert_cms_add_unsigned_attribute(NULL, message, message_len,
        (size_t)strtoul(argv[1], NULL, 10), &attribute, NULL, &out, &out_len);
  }
  if (result == GCERT_OK && !write_file(argv[3], out, out_len)) {
    result = GCERT_ERR_IO;
  }
  if (result != GCERT_OK) {
    /* check-secret: allow printf -- a result name */
    fprintf(stderr, "cms: %s\n", gcert_result_string(result));
  }
  gcert_cms_encoding_free(NULL, out);
  free(message);
  free(token);
  return result == GCERT_OK ? 0 : 1;
}

static int sign(char ** argv, int detached, unsigned flags, uint32_t hash) {
  GCERT_CmsNewSigner signer;
  GCERT_CmsNewMessage message;
  GCERT_Key * key = NULL;
  unsigned char * certificate;
  unsigned char * pem;
  unsigned char * content;
  unsigned char * out = NULL;
  size_t pem_len = 0;
  size_t out_len = 0;
  GCERT_Result result = GCERT_ERR_IO;

  memset(&signer, 0, sizeof signer);
  memset(&message, 0, sizeof message);
  certificate = slurp(argv[0], &signer.certificate_len);
  pem = slurp(argv[1], &pem_len);
  content = slurp(argv[2], &message.content.data_len);
  if (certificate != NULL && pem != NULL && content != NULL) {
    result = gcert_key_from_pem(NULL, pem, pem_len, NULL, 0, NULL, &key);
  }
  if (result == GCERT_OK) {
    signer.certificate = certificate;
    signer.key = key;
    signer.flags = flags;
    signer.hash = hash;
    /* The signing time is a signed attribute, so it goes when they do. */
    signer.has_signing_time = (flags & GCERT_CMS_SIGN_NO_ATTRIBUTES) == 0;
    signer.signing_time = (int64_t)time(NULL);
    message.content.data = content;
    message.content.detached = detached;
    message.signers = &signer;
    message.signer_count = 1;
    result = gcert_cms_sign(NULL, &message, &out, &out_len);
  }
  if (result == GCERT_OK && !write_file(argv[3], out, out_len)) {
    result = GCERT_ERR_IO;
  }
  if (result != GCERT_OK) {
    /* check-secret: allow printf -- a result name */
    fprintf(stderr, "cms: %s\n", gcert_result_string(result));
  }
  if (pem != NULL) {
    gsec_wipe(pem, FILE_MAX);
  }
  gcert_cms_encoding_free(NULL, out);
  gcert_key_free(key);
  free(pem);
  free(certificate);
  free(content);
  return result == GCERT_OK ? 0 : 1;
}

int main(int argc, char ** argv) {
  static unsigned char file[FILE_MAX];
  GCERT_Cms * cms = NULL;
  const char * dir = NULL;
  const char * content_path = NULL;
  const char * anchors = NULL;
  int checking = 0;
  GCERT_Result result;
  size_t n;
  FILE * in;
  int status;

  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc >= 6 && strcmp(argv[1], "sign") == 0) {
    int detached = 0;
    unsigned flags = 0;
    uint32_t hash = 0;
    int i;
    for (i = 6; i < argc; i++) {
      /* check-secret: allow strcmp -- command-line word, never secret */
      if (strcmp(argv[i], "detached") == 0) {
        detached = 1;
        /* check-secret: allow strcmp -- command-line word, never secret */
      } else if (strcmp(argv[i], "pss") == 0) {
        flags |= GCERT_CMS_SIGN_PSS;
        /* check-secret: allow strcmp -- command-line word, never secret */
      } else if (strcmp(argv[i], "key-id") == 0) {
        flags |= GCERT_CMS_SIGN_BY_KEY_ID;
        /* check-secret: allow strcmp -- command-line word, never secret */
      } else if (strcmp(argv[i], "no-attributes") == 0) {
        flags |= GCERT_CMS_SIGN_NO_ATTRIBUTES;
      } else if (digest_named(argv[i]) != 0) {
        hash = digest_named(argv[i]);
      } else {
        break;
      }
    }
    if (i == argc) {
      return sign(argv + 2, detached, flags, hash);
    }
  }
  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc == 6 && strcmp(argv[1], "attach") == 0) {
    return attach(argv + 2);
  }
  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc >= 3 && strcmp(argv[1], "verify") == 0) {
    int i;
    for (i = 3; i + 1 < argc; i += 2) {
      /* check-secret: allow strcmp -- command-line word, never secret */
      if (strcmp(argv[i], "--content") == 0) {
        content_path = argv[i + 1];
        /* check-secret: allow strcmp -- command-line word, never secret */
      } else if (strcmp(argv[i], "--anchors") == 0) {
        anchors = argv[i + 1];
      } else {
        break;
      }
    }
    checking = i == argc;
  }
  /* check-secret: allow strcmp -- command-line word, never secret */
  if (argc == 4 && strcmp(argv[1], "extract") == 0) {
    dir = argv[3];
  /* check-secret: allow strcmp -- command-line word, never secret */
  } else if (!checking && (argc != 3 || strcmp(argv[1], "show") != 0)) {
    /* check-secret: allow printf -- the usage line */
    fprintf(stderr, "usage: cms show <file> | cms extract <file> <dir>\n"
        "       cms verify <file> [--content <file>] [--anchors <pem>]\n"
        "       cms sign <certificate.der> <key.pem> <content> <out> [option...]\n"
        "       cms attach <file> <signer> <token> <out>\n");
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
  status = checking ? verify(cms, content_path, anchors)
      : report(gcert_cms_signed_data(cms), dir) ? 0 : 1;
  gcert_cms_free(cms);
  return status;
}
