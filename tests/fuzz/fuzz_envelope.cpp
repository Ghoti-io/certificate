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
 * libFuzzer harness for CMS EnvelopedData and AuthEnvelopedData: parse, then
 * decrypt as each kind of recipient, with the keys of tests/data/envelope, so
 * that it is run from the repository's root.
 *
 * It traps when an accepted message is not accepted again from the octets it
 * was measured to take, when a failed decryption gives anything, or when the
 * same decryption twice does not answer the same way.
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include <ghoti.io/certificate/envelope.h>

#define REQUIRE(x) \
  do { \
    if (!(x)) { \
      __builtin_trap(); \
    } \
  } while (0)

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const char * name) {
  std::ifstream in(std::string("tests/data/envelope/") + name,
      std::ios::binary);
  Bytes b;
  char c;
  while (in.get(c)) {
    b.push_back(static_cast<unsigned char>(c));
  }
  REQUIRE(!b.empty());
  return b;
}

struct Keys {
  Bytes kek = load("kek");
  Bytes x25519 = load("x25519.pk8");
  Bytes mlkem = load("mlkem512.pk8");
  GCERT_Key * rsa = read("rsa.key.pem");
  GCERT_Key * ec = read("p256.key.pem");

  static GCERT_Key * read(const char * name) {
    const Bytes pem = load(name);
    GCERT_Key * key = nullptr;
    REQUIRE(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0,
        nullptr, &key) == GCERT_OK);
    return key;
  }
};

void attempt(const GCERT_CmsEnvelope * e, size_t i,
    const GCERT_CmsDecryptInput & in) {
  unsigned char * first = nullptr;
  unsigned char * again = nullptr;
  size_t first_len = 0;
  size_t again_len = 0;
  const GCERT_Result result =
      gcert_cms_decrypt(nullptr, e, i, &in, &first, &first_len);
  REQUIRE(result == GCERT_OK || (first == nullptr && first_len == 0));
  REQUIRE(gcert_cms_decrypt(nullptr, e, i, &in, &again, &again_len) ==
      result);
  REQUIRE(first_len == again_len);
  REQUIRE(first_len == 0 || std::memcmp(first, again, first_len) == 0);
  gcert_cms_encoding_free(nullptr, first);
  gcert_cms_encoding_free(nullptr, again);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  static const Keys keys;
  GCERT_CmsEnvelope * e = nullptr;

  /* A low ceiling: a count the input chooses is otherwise seconds a run. */
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_pbe_iterations = 4096;
  limits.min_cms_tag_len = 4; /* every length the parameters can name */
  if (gcert_cms_envelope_parse(nullptr, data, size, GCERT_CMS_ZERO_PADDED,
          &limits, &e) != GCERT_OK) {
    REQUIRE(e == nullptr);
    return 0;
  }
  const GCERT_CmsEnvelopedData * d = gcert_cms_enveloped_data(e);
  REQUIRE(d->encoded_len <= size);
  GCERT_CmsEnvelope * again = nullptr;
  REQUIRE(gcert_cms_envelope_parse(nullptr, data, d->encoded_len, 0, nullptr,
      &again) == GCERT_OK);
  REQUIRE(gcert_cms_enveloped_data(again)->recipient_count ==
      d->recipient_count);
  gcert_cms_envelope_free(again);
  for (size_t i = 0; i < d->recipient_count && i < 8; i++) {
    GCERT_CmsDecryptInput in;
    std::memset(&in, 0, sizeof in);
    switch (d->recipients[i].kind) {
      case GCERT_CMS_RECIPIENT_KEY_TRANSPORT:
        in.key = keys.rsa;
        attempt(e, i, in);
        break;
      case GCERT_CMS_RECIPIENT_KEY_AGREEMENT:
        in.key = keys.ec;
        attempt(e, i, in);
        in.key = nullptr;
        in.private_key = keys.x25519.data();
        in.private_key_len = keys.x25519.size();
        attempt(e, i, in);
        break;
      case GCERT_CMS_RECIPIENT_KEM:
        in.private_key = keys.mlkem.data();
        in.private_key_len = keys.mlkem.size();
        attempt(e, i, in);
        break;
      case GCERT_CMS_RECIPIENT_PASSWORD:
        in.password = "a test password";
        in.password_len = 15;
        attempt(e, i, in);
        break;
      default:
        in.kek = keys.kek.data();
        in.kek_len = keys.kek.size();
        attempt(e, i, in);
        break;
    }
  }
  gcert_cms_envelope_free(e);
  return 0;
}
