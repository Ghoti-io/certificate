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
