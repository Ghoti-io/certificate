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

/**
 * @file
 *
 * libFuzzer harness for CMS SignedData and the BER reader under it.
 *
 * Beyond running them, it traps when what was accepted does not stay
 * accepted: the message read again from the bytes it was measured to take,
 * and the DER written of a BER value, which must be its own DER form. Every
 * signer is verified, where a signature that is said to verify must have no
 * problem against it, and an unsigned attribute is added, after which as many
 * signatures must verify as did before.
 */

/**
 * @file
 *
 * libFuzzer harness for RFC 3161: the input is read as a request, as a
 * response and as a token.
 *
 * Beyond running them, it traps when a request that is read and can be built
 * again does not read back as it was, when a granted response's token is not
 * within the input, and when a token verifies with nothing to compare its
 * imprint against.
 */

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <ghoti.io/certificate/tsp.h>

#define REQUIRE(x) \
  do { \
    if (!(x)) { \
      __builtin_trap(); \
    } \
  } while (0)

static volatile unsigned sink;

static void touch(const unsigned char * p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    sink = sink + p[i];
  }
}

static void request(const uint8_t * data, size_t size) {
  GCERT_TspRequest r;
  if (gcert_tsp_request_parse(data, size, &r) != GCERT_OK) {
    return;
  }
  touch(r.hash_oid, r.hash_oid_len);
  touch(r.digest, r.digest_len);
  touch(r.policy, r.policy_len);
  touch(r.nonce, r.nonce_len);
  GCERT_TspNewRequest in = {};
  in.hash = r.hash;
  in.digest = r.digest;
  in.digest_len = r.digest_len;
  in.policy = r.policy;
  in.policy_len = r.policy_len;
  in.nonce = r.nonce;
  in.nonce_len = r.nonce_len;
  in.cert_req = r.cert_req;
  unsigned char out[GCERT_TSP_REQUEST_MAX];
  size_t len = 0;
  if (gcert_tsp_request_build(&in, out, sizeof out, &len) != GCERT_OK) {
    return;
  }
  GCERT_TspRequest again;
  REQUIRE(gcert_tsp_request_parse(out, len, &again) == GCERT_OK);
  REQUIRE(again.hash == r.hash && again.cert_req == r.cert_req);
  REQUIRE(again.digest_len == r.digest_len &&
      std::memcmp(again.digest, r.digest, r.digest_len) == 0);
  REQUIRE(again.nonce_len == r.nonce_len &&
      (r.nonce_len == 0 || std::memcmp(again.nonce, r.nonce, r.nonce_len) == 0));
  REQUIRE(again.policy_len == r.policy_len &&
      (r.policy_len == 0 ||
          std::memcmp(again.policy, r.policy, r.policy_len) == 0));
}

static void token(const uint8_t * data, size_t size, unsigned flags) {
  GCERT_TspToken * t = nullptr;
  if (gcert_tsp_token_parse(nullptr, data, size, flags, nullptr, &t) !=
      GCERT_OK) {
    REQUIRE(t == nullptr);
    return;
  }
  const GCERT_TspInfo * info = gcert_tsp_token_info(t);
  touch(info->policy, info->policy_len);
  touch(info->hash_oid, info->hash_oid_len);
  touch(info->imprint, info->imprint_len);
  touch(info->serial, info->serial_len);
  touch(info->nonce, info->nonce_len);
  touch(info->tsa, info->tsa_len);
  touch(info->extensions, info->extensions_len);
  GCERT_TspReport report;
  if (gcert_tsp_token_verify(t, nullptr, &report) == GCERT_OK) {
    REQUIRE((report.problems & GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED) != 0);
    touch(report.signer.certificate, report.signer.certificate_len);
  }
  GCERT_TspVerifyInput in = {};
  in.data = data;
  in.data_len = size < 64 ? size : 64;
  (void)gcert_tsp_token_verify(t, &in, &report);
  gcert_tsp_token_free(t);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  request(data, size);
  GCERT_TspResponse r;
  if (gcert_tsp_response_parse(data, size, &r) == GCERT_OK) {
    touch(r.status_text, r.status_text_len);
    if (r.token != nullptr) {
      REQUIRE(r.token >= data && r.token + r.token_len <= data + size);
      token(r.token, r.token_len, 0);
    }
  }
  token(data, size, 0);
  token(data, size, GCERT_CMS_ZERO_PADDED);
  return 0;
}
