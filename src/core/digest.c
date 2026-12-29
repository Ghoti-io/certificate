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

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/md5.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha224.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/shake.h>

#include "digest_int.h"
#include "sec_result.h"

static const unsigned char kMd5[] = {
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05};
static const unsigned char kSha1[] = {0x2b, 0x0e, 0x03, 0x02, 0x1a};
static const unsigned char kSha256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
static const unsigned char kSha384[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02};
static const unsigned char kSha512[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
static const unsigned char kSha224[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04};
static const unsigned char kSha3_224[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07};
static const unsigned char kSha3_256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08};
static const unsigned char kSha3_384[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09};
static const unsigned char kSha3_512[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a};
static const unsigned char kShake128[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b};
static const unsigned char kShake256[] = {
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c};

/* The SHA-3 and SHAKE identifiers are written with no parameters, not with
 * NULL (RFC 9688 2, RFC 8702 2); the older ones are read either way. */
typedef struct {
  uint32_t id;
  const unsigned char * oid;
  size_t oid_len;
  int may_be_null;
} Hash;

static const Hash HASHES[] = {
  {GSEC_RSA_MD5, kMd5, sizeof kMd5, 1},
  {GSEC_RSA_SHA1, kSha1, sizeof kSha1, 1},
  {GSEC_RSA_SHA224, kSha224, sizeof kSha224, 1},
  {GSEC_RSA_SHA256, kSha256, sizeof kSha256, 1},
  {GSEC_RSA_SHA384, kSha384, sizeof kSha384, 1},
  {GSEC_RSA_SHA512, kSha512, sizeof kSha512, 1},
  {GSEC_RSA_SHA3_224, kSha3_224, sizeof kSha3_224, 0},
  {GSEC_RSA_SHA3_256, kSha3_256, sizeof kSha3_256, 0},
  {GSEC_RSA_SHA3_384, kSha3_384, sizeof kSha3_384, 0},
  {GSEC_RSA_SHA3_512, kSha3_512, sizeof kSha3_512, 0},
  {GSEC_RSA_SHAKE128, kShake128, sizeof kShake128, 0},
  {GSEC_RSA_SHAKE256, kShake256, sizeof kShake256, 0},
};

#define HASH_COUNT (sizeof HASHES / sizeof HASHES[0])

static const Hash * hash_by_id(uint32_t id) {
  size_t i;

  for (i = 0; i < HASH_COUNT; i++) {
    if (HASHES[i].id == id) {
      return &HASHES[i];
    }
  }
  return NULL;
}

int gcert_digest_oid(uint32_t hash, const unsigned char ** oid, size_t * len) {
  const Hash * h = hash_by_id(hash);

  if (h == NULL) {
    return 0;
  }
  *oid = h->oid;
  *len = h->oid_len;
  return 1;
}

uint32_t gcert_digest_of_algorithm(const unsigned char * oid, size_t oid_len,
    const unsigned char * parameters, size_t parameters_len) {
  int null = parameters_len == 2 && parameters[0] == 0x05 && parameters[1] == 0;
  size_t i;
  size_t j;

  for (i = 0; i < HASH_COUNT; i++) {
    if (oid == NULL || oid_len != HASHES[i].oid_len) {
      continue;
    }
    for (j = 0; j < oid_len && oid[j] == HASHES[i].oid[j]; j++) {
    }
    if (j == oid_len) {
      return parameters_len == 0 || (HASHES[i].may_be_null && null)
          ? HASHES[i].id : 0u;
    }
  }
  return 0;
}

size_t gcert_digest_len(uint32_t hash) {
  switch (hash) {
    case GSEC_RSA_MD5:
      return 16;
    case GSEC_RSA_SHA1:
      return 20;
    case GSEC_RSA_SHA224:
    case GSEC_RSA_SHA3_224:
      return 28;
    case GSEC_RSA_SHA256:
    case GSEC_RSA_SHA3_256:
    case GSEC_RSA_SHAKE128:
      return 32;
    case GSEC_RSA_SHA384:
    case GSEC_RSA_SHA3_384:
      return 48;
    case GSEC_RSA_SHA512:
    case GSEC_RSA_SHA3_512:
    case GSEC_RSA_SHAKE256:
      return 64;
    default:
      return 0;
  }
}

GCERT_Result gcert_digest(uint32_t hash, const void * data, size_t len,
    unsigned char out[GCERT_DIGEST_MAX]) {
  GSEC_Result made;

  switch (hash) {
    case GSEC_RSA_MD5:
      made = gsec_md5(data, len, out);
      break;
    case GSEC_RSA_SHA1:
      made = gsec_sha1(data, len, out);
      break;
    case GSEC_RSA_SHA224:
      made = gsec_sha224(data, len, out);
      break;
    case GSEC_RSA_SHA256:
      made = gsec_sha256(data, len, out);
      break;
    case GSEC_RSA_SHA384:
      made = gsec_sha384(data, len, out);
      break;
    case GSEC_RSA_SHA512:
      made = gsec_sha512(data, len, out);
      break;
    case GSEC_RSA_SHA3_224:
      made = gsec_sha3_224(data, len, out);
      break;
    case GSEC_RSA_SHA3_256:
      made = gsec_sha3_256(data, len, out);
      break;
    case GSEC_RSA_SHA3_384:
      made = gsec_sha3_384(data, len, out);
      break;
    case GSEC_RSA_SHA3_512:
      made = gsec_sha3_512(data, len, out);
      break;
    case GSEC_RSA_SHAKE128:
      made = gsec_shake128(data, len, out, 32);
      break;
    case GSEC_RSA_SHAKE256:
      made = gsec_shake256(data, len, out, 64);
      break;
    default:
      return GCERT_ERR_UNSUPPORTED;
  }
  return gcert_from_gsec(made);
}

int gcert_digest_is_shake(uint32_t hash) {
  return hash == GSEC_RSA_SHAKE128 || hash == GSEC_RSA_SHAKE256;
}

uint32_t gcert_digest_nonce_hmac(uint32_t hash) {
  switch (hash) {
    case GSEC_RSA_SHA224:
      return GSEC_HMAC_SHA224;
    case GSEC_RSA_SHA256:
    case GSEC_RSA_SHAKE128:
      return GSEC_HMAC_SHA256;
    case GSEC_RSA_SHA384:
      return GSEC_HMAC_SHA384;
    case GSEC_RSA_SHA512:
    case GSEC_RSA_SHAKE256:
      return GSEC_HMAC_SHA512;
    case GSEC_RSA_SHA3_224:
      return GSEC_HMAC_SHA3_224;
    case GSEC_RSA_SHA3_256:
      return GSEC_HMAC_SHA3_256;
    case GSEC_RSA_SHA3_384:
      return GSEC_HMAC_SHA3_384;
    case GSEC_RSA_SHA3_512:
      return GSEC_HMAC_SHA3_512;
    default:
      return 0;
  }
}
