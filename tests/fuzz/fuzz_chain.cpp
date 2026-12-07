/**
 * @file
 *
 * libFuzzer harness for path building.
 *
 * The input is a list of certificates, each preceded by a two-byte length. The
 * first is the trust anchor, the second the leaf, and the rest the pool. The
 * limits are small so that the budget is reached.
 *
 * What is checked is the property the design rests on, not only that nothing
 * crashes: whenever gcert_chain_build says a path was found, handing that
 * exact path to gcert_x509_path accepts it. The builder chooses what to ask;
 * it must never be able to accept what the verdict would not. A refusal says
 * why, and the reason has to be one of the defined ones.
 *
 * Certificate policies are fuzzed through the same input: the last byte
 * chooses RFC 5280's three initial flags and a user-initial-policy-set drawn
 * from the policies the certificates assert (so it can match), plus one
 * that none does. The build runs gcert_chain_build_policy with a small
 * tree bound, and an accepted path must be accepted by
 * gcert_x509_path_policy with the same inputs, with the same policy set and
 * explicit-policy indicator.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/certificate/chain.h>
#include <ghoti.io/certificate/der.h>

namespace {

/* Every policy OID @p der (a certificatePolicies value) names, appended to
 * @p out up to @p cap. A malformed value adds what it reached. */
void policies_in(const unsigned char * der, size_t len,
    std::vector<std::pair<const unsigned char *, size_t>> & out, size_t cap) {
  GCERT_Der seq;
  if (der == nullptr || gcert_der_tlv(der, len, &seq) != GCERT_OK) {
    return;
  }
  size_t at = 0;
  while (at < seq.value_len && out.size() < cap) {
    GCERT_Der info;
    GCERT_Der oid;
    if (gcert_der_tlv(seq.value + at, seq.value_len - at, &info) != GCERT_OK ||
        gcert_der_tlv(info.value, info.value_len, &oid) != GCERT_OK) {
      return;
    }
    out.push_back({oid.value, oid.value_len});
    at += info.total_len;
  }
}

bool same_set(const GCERT_PolicySet & a, const GCERT_PolicySet & b) {
  if (a.any_policy != b.any_policy || a.explicit_policy != b.explicit_policy ||
      a.count != b.count) {
    return false;
  }
  for (size_t i = 0; i < a.count; i++) {
    size_t j = 0;
    while (j < b.count && (a.oid_len[i] != b.oid_len[j] ||
        std::memcmp(a.oid[i], b.oid[j], a.oid_len[i]) != 0)) {
      j++;
    }
    if (j == b.count) {
      return false;
    }
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  std::vector<std::pair<const uint8_t *, size_t>> certs;
  size_t pos = 0;
  while (pos + 2 <= size && certs.size() < 12) {
    size_t n = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
    pos += 2;
    if (n > size - pos) {
      n = size - pos;
    }
    certs.push_back({data + pos, n});
    pos += n;
  }
  if (certs.size() < 2) {
    return 0;
  }
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_chain_pool = 8;
  limits.max_chain_attempts = 64;
  limits.max_policy_nodes = 64;
  GCERT_TrustStore * s = nullptr;
  if (gcert_trust_new(nullptr, &limits, &s) != GCERT_OK) {
    return 0;
  }
  (void)gcert_trust_add_der(s, certs[0].first, certs[0].second);
  const void * pool[10];
  size_t lens[10];
  size_t pool_count = 0;
  for (size_t i = 2; i < certs.size() && pool_count < 10; i++) {
    pool[pool_count] = certs[i].first;
    lens[pool_count] = certs[i].second;
    pool_count++;
  }
  /* A time inside the window of the leaf when it parses, so the search is
   * reached rather than refused on dates every time. */
  int64_t t = 1700000000;
  GCERT_X509 leaf;
  if (certs[1].second != 0 && gcert_x509_parse(certs[1].first, certs[1].second, &leaf) == GCERT_OK) {
    t = leaf.not_before + (leaf.not_after - leaf.not_before) / 2;
  }
  /* The policy inputs, from the last byte. */
  const unsigned char control = size > 0 ? data[size - 1] : 0;
  std::vector<std::pair<const unsigned char *, size_t>> named;
  for (size_t i = 1; i < certs.size() && named.size() < 8; i++) {
    GCERT_X509 x;
    if (certs[i].second != 0 && gcert_x509_parse(certs[i].first, certs[i].second, &x) == GCERT_OK) {
      policies_in(x.policies, x.policies_len, named, 8);
    }
  }
  static const unsigned char kForeign[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x7f};
  const unsigned char * initial[9];
  size_t initial_lens[9];
  size_t initial_count = 0;
  for (size_t i = 0; i < named.size(); i++) {
    if ((control >> 4) & (1u << (i % 3))) {
      initial[initial_count] = named[i].first;
      initial_lens[initial_count] = named[i].second;
      initial_count++;
    }
  }
  if (control & 0x80) {
    initial[initial_count] = kForeign;
    initial_lens[initial_count] = sizeof kForeign;
    initial_count++;
  }
  GCERT_PolicyInputs in{};
  in.initial_policies = initial;
  in.initial_policy_lens = initial_lens;
  in.initial_policy_count = initial_count;
  in.initial_explicit_policy = control & 1;
  in.initial_policy_mapping_inhibit = (control >> 1) & 1;
  in.initial_any_policy_inhibit = (control >> 2) & 1;
  const bool want_set = (control & 8) != 0;
  GCERT_PolicySet set;
  GCERT_Chain c;
  GCERT_Result r = gcert_chain_build_policy(s, certs[1].first, certs[1].second, pool, lens,
      pool_count, t, 0, &in, &limits, &c, want_set ? &set : nullptr);
  if (r != GCERT_OK && r != GCERT_ERR_MISMATCH && r != GCERT_ERR_LIMIT &&
      r != GCERT_ERR_CORRUPT && r != GCERT_ERR_UNSUPPORTED && r != GCERT_ERR_INVALID) {
    __builtin_trap();
  }
  if (c.failure > GCERT_CHAIN_REJECTED) {
    __builtin_trap();
  }
  if (r == GCERT_OK) {
    const void * mids[GCERT_X509_CHAIN_MAX];
    size_t mlens[GCERT_X509_CHAIN_MAX];
    if (c.failure != GCERT_CHAIN_NONE || c.mid_count > GCERT_X509_CHAIN_MAX ||
        c.anchor >= gcert_trust_count(s)) {
      __builtin_trap();
    }
    for (size_t i = 0; i < c.mid_count; i++) {
      if (c.mid[i] >= pool_count) {
        __builtin_trap();
      }
      mids[i] = pool[c.mid[i]];
      mlens[i] = lens[c.mid[i]];
    }
    const unsigned char * a;
    size_t an;
    GCERT_PolicySet again;
    if (gcert_trust_get(s, c.anchor, &a, &an) != GCERT_OK ||
        gcert_x509_path_policy(certs[1].first, certs[1].second, mids, mlens, c.mid_count, a,
            an, t, 0, &in, &limits, nullptr, want_set ? &again : nullptr) != GCERT_OK) {
      __builtin_trap();
    }
    if (want_set && !same_set(set, again)) {
      __builtin_trap();
    }
    if (want_set && set.explicit_policy && !set.any_policy && set.count == 0) {
      __builtin_trap();  /* accepted under an explicit policy for no policy */
    }
  } else if (c.failure == GCERT_CHAIN_NONE && r == GCERT_ERR_MISMATCH) {
    __builtin_trap();  /* a refusal with no reason */
  }
  gcert_trust_free(s);
  return 0;
}
