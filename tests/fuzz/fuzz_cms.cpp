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

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/certificate/cms.h>

#include "../../src/ber/ber_int.h"

extern "C" {
#include "../../src/core/allocator_int.h"
}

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

static void touch_attributes(const GCERT_CmsAttribute * a, size_t n) {
  for (size_t i = 0; i < n; i++) {
    touch(a[i].type, a[i].type_len);
    for (size_t k = 0; k < a[i].value_count; k++) {
      touch(a[i].values[k].encoding, a[i].values[k].encoding_len);
    }
  }
}

static void touch_message(const GCERT_CmsSignedData * d) {
  size_t unread = 0;
  for (size_t i = 0; i < d->signer_count; i++) {
    unread += !d->signers[i].understood;
  }
  REQUIRE(unread == d->signers_not_understood);
  touch(d->content_type, d->content_type_len);
  touch(d->content, d->content_len);
  for (size_t i = 0; i < d->digest_algorithm_count; i++) {
    touch(d->digest_algorithms[i].oid, d->digest_algorithms[i].oid_len);
    touch(d->digest_algorithms[i].parameters,
        d->digest_algorithms[i].parameters_len);
  }
  for (size_t i = 0; i < d->certificate_count; i++) {
    touch(d->certificates[i].encoding, d->certificates[i].encoding_len);
  }
  for (size_t i = 0; i < d->revocation_count; i++) {
    touch(d->revocations[i].value, d->revocations[i].value_len);
    touch(d->revocations[i].format, d->revocations[i].format_len);
  }
  for (size_t i = 0; i < d->signer_count; i++) {
    const GCERT_CmsSigner * s = &d->signers[i];
    touch(s->encoding, s->encoding_len);
    touch(s->issuer, s->issuer_len);
    touch(s->serial, s->serial_len);
    touch(s->key_id, s->key_id_len);
    touch(s->digest_algorithm.oid, s->digest_algorithm.oid_len);
    touch(s->signature_algorithm.oid, s->signature_algorithm.oid_len);
    touch(s->signature_algorithm.parameters,
        s->signature_algorithm.parameters_len);
    touch(s->signature, s->signature_len);
    touch(s->signed_input, s->signed_input_len);
    touch(s->signed_received, s->signed_received_len);
    touch(s->content_type, s->content_type_len);
    touch(s->message_digest, s->message_digest_len);
    touch_attributes(s->signed_attributes, s->signed_attribute_count);
    touch_attributes(s->unsigned_attributes, s->unsigned_attribute_count);
  }
}

static void rewrite(const uint8_t * data, size_t size) {
  GCERT_BerContext ctx = {1u << 16, 32};
  GCERT_Ber value;
  unsigned char * der = nullptr;
  size_t n = 0;

  if (gcert_ber_read(&ctx, data, size, 1, &value) != GCERT_OK ||
      gcert_ber_to_der(&ctx, gcert_allocator_default(), &value, 0, &der, &n) !=
          GCERT_OK) {
    return;
  }
  ctx.elements = 1u << 16;
  GCERT_Ber again;
  unsigned char * twice = nullptr;
  size_t m = 0;
  REQUIRE(gcert_ber_read(&ctx, der, n, 1, &again) == GCERT_OK);
  REQUIRE(again.total_len == n && !again.indefinite);
  REQUIRE(gcert_ber_to_der(&ctx, gcert_allocator_default(), &again, 0, &twice,
      &m) == GCERT_OK);
  REQUIRE(m == n && std::memcmp(der, twice, n) == 0);
  gcert_wiped_free(gcert_allocator_default(), twice);
  gcert_wiped_free(gcert_allocator_default(), der);
}

/* Verify the first few signers, with and without content, and walk what is
 * carried for later. Returns how many signatures verify. */
static size_t verify_all(const GCERT_Cms * cms) {
  const GCERT_CmsSignedData * d = gcert_cms_signed_data(cms);
  GCERT_CmsVerifyInput input;
  size_t good = 0;

  std::memset(&input, 0, sizeof input);
  if (d->detached) {
    input.content = "content";
    input.content_len = 7;
  }
  for (size_t i = 0; i < d->signer_count && i < 4; i++) {
    GCERT_CmsSignerReport r;
    REQUIRE(gcert_cms_verify_signer(cms, i, &input, &r) == GCERT_OK);
    touch(r.certificate, r.certificate_len);
    if (r.signature == GCERT_CMS_SIGNATURE_VERIFIES) {
      REQUIRE(r.problems == 0 ||
          r.problems == GCERT_CMS_PROBLEM_CONTENT_MISSING);
      REQUIRE(r.certificate != nullptr && d->signers[i].faults == 0);
      good++;
    }
    if (r.integrity == GCERT_CMS_INTEGRITY_INTACT) {
      REQUIRE(d->signers[i].signed_attribute_count != 0 ||
          r.signature == GCERT_CMS_SIGNATURE_VERIFIES);
    }
    size_t cursor = 0;
    const GCERT_CmsAttribute * stamp = nullptr;
    while (gcert_cms_signature_timestamp_next(&d->signers[i], &cursor,
               &stamp) == GCERT_OK) {
      touch(stamp->type, stamp->type_len);
    }
    cursor = 0;
    GCERT_CmsRevocation revocation;
    while (gcert_cms_archived_revocation_next(&d->signers[i], &cursor,
               &revocation) == GCERT_OK) {
      touch(revocation.value, revocation.value_len);
      touch(revocation.format, revocation.format_len);
    }
  }
  return good;
}

static void add_attribute(const uint8_t * data, size_t size,
    const GCERT_Cms * cms, size_t good, const GCERT_Limits * limits) {
  static const unsigned char type[] = {0x2a, 0x03};
  static const unsigned char value[] = {0x02, 0x01, 0x07};
  const GCERT_CmsSignedData * d = gcert_cms_signed_data(cms);
  GCERT_CmsNewAttribute attribute = {type, sizeof type, value, sizeof value};
  unsigned char * out = nullptr;
  size_t n = 0;
  GCERT_Cms * after = nullptr;

  if (d->signer_count == 0 || d->signer_count > 4) {
    return;
  }
  GCERT_Result result = gcert_cms_add_unsigned_attribute(nullptr, data, size,
      0, &attribute, limits, &out, &n);
  if (result != GCERT_OK) {
    REQUIRE(result == GCERT_ERR_UNSUPPORTED || result == GCERT_ERR_LIMIT ||
        result == GCERT_ERR_CORRUPT);
    return;
  }
  GCERT_Limits wider = *limits;
  wider.max_cms_elements = limits->max_cms_elements * 2u;
  wider.max_cms_entries = limits->max_cms_entries * 2u;
  REQUIRE(gcert_cms_parse(nullptr, out, n, 0, &wider, &after) == GCERT_OK);
  REQUIRE(gcert_cms_signed_data(after)->signer_count == d->signer_count);
  REQUIRE(verify_all(after) == good);
  gcert_cms_free(after);
  gcert_cms_encoding_free(nullptr, out);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  GCERT_Limits limits;
  GCERT_Cms * cms = nullptr;
  GCERT_Result result;

  gcert_limits_default(&limits);
  /* Enough for any seed, and small enough that no input is slow. */
  limits.max_cms_elements = 1u << 16;
  limits.max_cms_entries = 512;

  rewrite(data, size);
  result = gcert_cms_parse(nullptr, data, size, GCERT_CMS_ZERO_PADDED, &limits,
      &cms);
  if (result != GCERT_OK) {
    REQUIRE(cms == nullptr);
    REQUIRE(result == GCERT_ERR_CORRUPT || result == GCERT_ERR_FORMAT ||
        result == GCERT_ERR_UNSUPPORTED || result == GCERT_ERR_LIMIT);
    return 0;
  }
  const GCERT_CmsSignedData * d = gcert_cms_signed_data(cms);
  touch_message(d);

  /* Exactly the message, in a buffer of its own, parses strictly. */
  REQUIRE(d->encoded_len <= size);
  std::vector<uint8_t> whole(data, data + d->encoded_len);
  GCERT_Cms * again = nullptr;
  REQUIRE(gcert_cms_parse(nullptr, whole.data(), whole.size(), 0, &limits,
      &again) == GCERT_OK);
  const GCERT_CmsSignedData * e = gcert_cms_signed_data(again);
  REQUIRE(e->signer_count == d->signer_count);
  REQUIRE(e->certificate_count == d->certificate_count);
  REQUIRE(e->revocation_count == d->revocation_count);
  REQUIRE(e->content_len == d->content_len);
  gcert_cms_free(again);
  add_attribute(data, size, cms, verify_all(cms), &limits);
  gcert_cms_free(cms);
  return 0;
}
