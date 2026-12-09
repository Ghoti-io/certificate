/**
 * @file
 *
 * The evidence store (revocation.h, GCERT_RevocationStore): what it keeps
 * and what it refuses, superseding by cRLNumber, expiry, the bounds and the
 * eviction of fetched entries, the memory of signature verifications, and a
 * reference that outlives an eviction.
 *
 * The lookups are internal (src/revocation/store_int.h); the tests link the
 * static archive, so they call them directly.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"

#include "../../src/revocation/store_int.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace {

using pki::Bytes;
using pki::kDay;
using pki::kNow;

const int64_t kSkew = GCERT_REVOCATION_SKEW_DEFAULT;
const pki::Key kCaKey = pki::key(0x31);
const pki::Key kLeafKey = pki::key(0x32);

crlb::Crl ca_list(uint64_t number = 0) {
  crlb::Crl c;
  c.issuer = pki::name("ca");
  c.signer = kCaKey;
  if (number != 0) {
    c.extensions = {crlb::number_ext(number)};
  }
  return c;
}

struct Store {
  GCERT_RevocationStore * s = nullptr;
  explicit Store(const GCERT_Limits * lim = nullptr, const GCERT_Allocator * a = nullptr) {
    EXPECT_EQ(gcert_revstore_new(lim, a, &s), GCERT_OK);
  }
  ~Store() { gcert_revstore_free(s); }
  GCERT_Result add_crl(const Bytes & der, unsigned origin, int * stored, int64_t now = kNow) {
    return gcert_revstore_add_crl(s, der.data(), der.size(), origin, now, stored);
  }
  GCERT_Result add_ocsp(const Bytes & der, unsigned origin, int * stored, int64_t now = kNow) {
    return gcert_revstore_add_ocsp(s, der.data(), der.size(), origin, now, stored);
  }
  GCERT_RevocationStoreStats stats() {
    GCERT_RevocationStoreStats st;
    EXPECT_EQ(gcert_revstore_stats(s, &st), GCERT_OK);
    return st;
  }
  /* The bytes of every CRL found for issuer @p cn at @p now. */
  std::vector<Bytes> crls(const std::string & cn, int64_t now = kNow) {
    Bytes name = pki::name(cn);
    const unsigned char * names[1] = {name.data()};
    size_t lens[1] = {name.size()};
    GCERT_RevEntry ** e = nullptr;
    size_t n = 0;
    EXPECT_EQ(gcert_revstore_find_crls(s, names, lens, 1, now, &e, &n), GCERT_OK);
    std::vector<Bytes> out;
    for (size_t i = 0; i < n; i++) {
      size_t len = 0;
      const unsigned char * d = gcert_reventry_der(e[i], &len);
      out.push_back(Bytes(d, d + len));
    }
    gcert_revstore_release(s, e, n);
    return out;
  }
};

}  // namespace

TEST(RevStore, Arguments) {
  GCERT_RevocationStore * s = reinterpret_cast<GCERT_RevocationStore *>(1);
  EXPECT_EQ(gcert_revstore_new(nullptr, nullptr, nullptr), GCERT_ERR_INVALID);
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
  ASSERT_NE(s, nullptr);
  Bytes der = crlb::build(ca_list());
  int stored = 7;
  EXPECT_EQ(gcert_revstore_add_crl(nullptr, der.data(), der.size(), GCERT_STORE_LOADED, kNow,
      &stored), GCERT_ERR_INVALID);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(gcert_revstore_add_crl(s, nullptr, 0, GCERT_STORE_LOADED, kNow, &stored),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revstore_add_crl(s, der.data(), der.size(), 0, kNow, &stored),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revstore_add_crl(s, der.data(), der.size(), 3, kNow, &stored),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revstore_stats(s, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revstore_stats(nullptr, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revstore_expire(nullptr, kNow), 0u);
  /* stored may be NULL. */
  EXPECT_EQ(gcert_revstore_add_crl(s, der.data(), der.size(), GCERT_STORE_LOADED, kNow,
      nullptr), GCERT_OK);
  gcert_revstore_free(s);
  gcert_revstore_free(nullptr);
}

TEST(RevStore, InsertDedupeAndRefusal) {
  Store st;
  int stored = -1;
  Bytes a = crlb::build(ca_list());
  ASSERT_EQ(st.add_crl(a, GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_EQ(st.stats().entries, 1u);
  EXPECT_EQ(st.stats().loaded, 0u);
  EXPECT_GE(st.stats().bytes, a.size());
  /* The same bytes: one entry; loaded once loaded is asked for. */
  ASSERT_EQ(st.add_crl(a, GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  ASSERT_EQ(st.add_crl(a, GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(st.stats().entries, 1u);
  EXPECT_EQ(st.stats().loaded, 1u);
  /* The store holds a copy. */
  Bytes copy = a;
  a.assign(a.size(), 0);
  std::vector<Bytes> found = st.crls("ca");
  ASSERT_EQ(found.size(), 1u);
  EXPECT_EQ(found[0], copy);
  /* Corrupt and over-limit input stores nothing. */
  Bytes bad = copy;
  bad[1] ^= 0x01;
  stored = -1;
  EXPECT_NE(st.add_crl(bad, GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  Bytes junk{0x30, 0x03, 0x02, 0x01, 0x00};
  EXPECT_EQ(st.add_crl(junk, GCERT_STORE_LOADED, &stored), GCERT_ERR_CORRUPT);
  EXPECT_EQ(st.add_ocsp(junk, GCERT_STORE_LOADED, &stored), GCERT_ERR_CORRUPT);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_crl_bytes = 64;
  Store small(&lim);
  EXPECT_EQ(small.add_crl(copy, GCERT_STORE_LOADED, &stored), GCERT_ERR_LIMIT);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(small.stats().entries, 0u);
  EXPECT_EQ(st.stats().entries, 1u);
  /* Already expired: not stored, and not an error. */
  crlb::Crl old = ca_list();
  old.this_update = kNow - 3 * kDay;
  old.next_update = kNow - kSkew - 1;
  ASSERT_EQ(st.add_crl(crlb::build(old), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  /* One second fresher and it is kept. */
  old.next_update = kNow - kSkew;
  ASSERT_EQ(st.add_crl(crlb::build(old), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  /* No nextUpdate: thisUpdate plus the default age. */
  crlb::Crl ageless = ca_list();
  ageless.next_update = 0;
  ageless.this_update = kNow - GCERT_REVOCATION_MAX_AGE_DEFAULT - 1;
  ASSERT_EQ(st.add_crl(crlb::build(ageless), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
}

TEST(RevStore, Supersede) {
  Store st;
  int stored = -1;
  Bytes n2 = crlb::build(ca_list(2));
  ASSERT_EQ(st.add_crl(n2, GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  /* Older and equal numbers are not stored. */
  ASSERT_EQ(st.add_crl(crlb::build(ca_list(1)), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  crlb::Crl same = ca_list(2);
  same.entries = {crlb::entry(9)};
  ASSERT_EQ(st.add_crl(crlb::build(same), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{n2});
  /* A newer one replaces it. */
  Bytes n3 = crlb::build(ca_list(3));
  ASSERT_EQ(st.add_crl(n3, GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{n3});
  EXPECT_EQ(st.stats().entries, 1u);
  /* Replacing a loaded list keeps it loaded, even from a fetch. */
  Store ld;
  ASSERT_EQ(ld.add_crl(n2, GCERT_STORE_LOADED, &stored), GCERT_OK);
  ASSERT_EQ(ld.add_crl(n3, GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_EQ(ld.stats().loaded, 1u);
  /* Another scope is another list: another IDP, a delta, a delta on another
   * base, another issuer. */
  crlb::Crl scoped = ca_list(1);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ca.example/part1")});
  scoped.extensions.push_back(crlb::idp_ext(idp));
  ASSERT_EQ(st.add_crl(crlb::build(scoped), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  crlb::Crl delta = ca_list(4);
  delta.extensions.push_back(crlb::delta_ext(3));
  ASSERT_EQ(st.add_crl(crlb::build(delta), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  crlb::Crl delta2 = ca_list(5);
  delta2.extensions.push_back(crlb::delta_ext(2));
  ASSERT_EQ(st.add_crl(crlb::build(delta2), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  crlb::Crl delta3 = ca_list(6);
  delta3.extensions.push_back(crlb::delta_ext(3));
  ASSERT_EQ(st.add_crl(crlb::build(delta3), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  crlb::Crl other = ca_list(1);
  other.issuer = pki::name("other");
  ASSERT_EQ(st.add_crl(crlb::build(other), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  /* n3, scoped, delta2, delta3 (replacing delta), other. */
  EXPECT_EQ(st.stats().entries, 5u);
  EXPECT_EQ(st.crls("ca").size(), 4u);
  EXPECT_EQ(st.crls("other").size(), 1u);
  /* Lists without a cRLNumber neither supersede nor are superseded. */
  Store plain;
  crlb::Crl p1 = ca_list();
  crlb::Crl p2 = ca_list();
  p2.entries = {crlb::entry(4)};
  ASSERT_EQ(plain.add_crl(crlb::build(p1), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(plain.add_crl(crlb::build(p2), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(plain.add_crl(crlb::build(ca_list(1)), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(plain.stats().entries, 3u);
}

TEST(RevStore, ExpiryIsNeverServed) {
  Store st;
  int stored = -1;
  crlb::Crl c = ca_list();
  c.next_update = kNow + 3600;
  ASSERT_EQ(st.add_crl(crlb::build(c), GCERT_STORE_LOADED, &stored), GCERT_OK);
  int64_t edge = kNow + 3600 + kSkew;
  EXPECT_EQ(st.crls("ca", edge).size(), 1u);
  /* Past its expiry, before anything drops it: never returned. */
  EXPECT_EQ(st.crls("ca", edge + 1).size(), 0u);
  EXPECT_EQ(st.stats().entries, 1u);
  EXPECT_EQ(gcert_revstore_expire(st.s, edge), 0u);
  EXPECT_EQ(gcert_revstore_expire(st.s, edge + 1), 1u);
  EXPECT_EQ(st.stats().entries, 0u);
  EXPECT_EQ(st.stats().loaded, 0u);
  EXPECT_EQ(st.stats().bytes, 0u);
}

namespace {

struct Ocsp {
  ocspb::Cert ca{pki::root("ca", kCaKey)};
  ocspb::Cert leaf{pki::signed_by("leaf", kLeafKey, "ca", kCaKey, false)};
  ocspb::Cert leaf2{pki::raw_cert(pki::name("leaf2"), pki::name("ca"), kLeafKey, kCaKey, {}, 9)};

  ocspb::Response about(const GCERT_X509 & cert, uint32_t hash = GSEC_HMAC_SHA1) const {
    ocspb::Response r;
    r.responder_id = ocspb::by_subject(ca.x);
    r.signer = kCaKey;
    r.singles.push_back(ocspb::single_for(ca.x, cert, hash));
    return r;
  }

  size_t find(GCERT_RevocationStore * s, const GCERT_X509 & cert, int64_t now = kNow) const {
    GCERT_RevCertId id;
    EXPECT_EQ(gcert_revstore_cert_id(&cert, &ca.x, &id), 1);
    GCERT_RevEntry ** e = nullptr;
    size_t n = 0;
    EXPECT_EQ(gcert_revstore_find_ocsp(s, &id, now, &e, &n), GCERT_OK);
    gcert_revstore_release(s, e, n);
    return n;
  }
};

}  // namespace

TEST(RevStore, OcspKeys) {
  Ocsp w;
  Store st;
  int stored = -1;
  ASSERT_EQ(st.add_ocsp(ocspb::build(w.about(w.leaf.x)), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_EQ(w.find(st.s, w.leaf.x), 1u);
  EXPECT_EQ(w.find(st.s, w.leaf2.x), 0u);
  /* Under every CertID hash. */
  for (uint32_t h : {GSEC_HMAC_SHA256, GSEC_HMAC_SHA384, GSEC_HMAC_SHA512}) {
    ASSERT_EQ(st.add_ocsp(ocspb::build(w.about(w.leaf2.x, h)), GCERT_STORE_FETCHED, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, 1);
  }
  EXPECT_EQ(w.find(st.s, w.leaf2.x), 3u);
  /* Two answers in one response: both keys find it. */
  ocspb::Response both = w.about(w.leaf.x);
  both.singles.push_back(ocspb::single_for(w.ca.x, w.leaf2.x));
  ASSERT_EQ(st.add_ocsp(ocspb::build(both), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(w.find(st.s, w.leaf.x), 2u);
  EXPECT_EQ(w.find(st.s, w.leaf2.x), 4u);
  /* A key expires on its own SingleResponse's time. */
  Store ex;
  ocspb::Response mixed = w.about(w.leaf.x);
  mixed.singles[0].next_update = kNow + 600;
  mixed.singles.push_back(ocspb::single_for(w.ca.x, w.leaf2.x));
  ASSERT_EQ(ex.add_ocsp(ocspb::build(mixed), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(w.find(ex.s, w.leaf.x, kNow + 600 + kSkew + 1), 0u);
  EXPECT_EQ(w.find(ex.s, w.leaf2.x, kNow + 600 + kSkew + 1), 1u);
  /* Every answer already expired: not stored. */
  ocspb::Response stale = w.about(w.leaf.x);
  stale.singles[0].this_update = kNow - 2 * kDay;
  stale.singles[0].next_update = kNow - kSkew - 1;
  ASSERT_EQ(ex.add_ocsp(ocspb::build(stale), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  /* Past the singles limit: refused. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_ocsp_singles = 1;
  Store few(&lim);
  EXPECT_EQ(few.add_ocsp(ocspb::build(both), GCERT_STORE_LOADED, &stored), GCERT_ERR_LIMIT);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(few.stats().entries, 0u);
}

TEST(RevStore, BoundsAndEviction) {
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 3;
  Store st(&lim);
  int stored = -1;
  std::vector<Bytes> lists;
  for (int i = 0; i < 6; i++) {
    crlb::Crl c = ca_list();
    c.issuer = pki::name("ca" + std::to_string(i));
    lists.push_back(crlb::build(c));
  }
  ASSERT_EQ(st.add_crl(lists[0], GCERT_STORE_LOADED, &stored), GCERT_OK);
  ASSERT_EQ(st.add_crl(lists[1], GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(st.add_crl(lists[2], GCERT_STORE_FETCHED, &stored), GCERT_OK);
  /* Use 1, so 2 is the least recently used. */
  EXPECT_EQ(st.crls("ca1").size(), 1u);
  ASSERT_EQ(st.add_crl(lists[3], GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_EQ(st.stats().entries, 3u);
  EXPECT_EQ(st.stats().evicted, 1u);
  EXPECT_EQ(st.crls("ca2").size(), 0u);
  EXPECT_EQ(st.crls("ca1").size(), 1u);
  /* A loaded entry takes the place of fetched ones, never of a loaded one. */
  ASSERT_EQ(st.add_crl(lists[4], GCERT_STORE_LOADED, &stored), GCERT_OK);
  ASSERT_EQ(st.add_crl(lists[5], GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(st.stats().loaded, 3u);
  EXPECT_EQ(st.crls("ca0").size(), 1u);
  EXPECT_EQ(st.crls("ca4").size(), 1u);
  EXPECT_EQ(st.crls("ca5").size(), 1u);
  /* Full of loaded entries: adding is a limit, loaded or fetched, and nothing
   * is evicted. */
  Bytes extra = crlb::build(ca_list(7));
  stored = -1;
  EXPECT_EQ(st.add_crl(extra, GCERT_STORE_LOADED, &stored), GCERT_ERR_LIMIT);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(st.add_crl(extra, GCERT_STORE_FETCHED, &stored), GCERT_ERR_LIMIT);
  EXPECT_EQ(st.stats().entries, 3u);
  EXPECT_EQ(st.stats().loaded, 3u);
  /* The byte bound the same way. */
  GCERT_Limits bl;
  gcert_limits_default(&bl);
  bl.max_store_bytes = static_cast<uint32_t>(lists[0].size() + 64);
  Store bytes(&bl);
  EXPECT_EQ(bytes.add_crl(lists[0], GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(bytes.add_crl(lists[1], GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(bytes.stats().entries, 1u);
  EXPECT_EQ(bytes.crls("ca1").size(), 1u);
  EXPECT_EQ(bytes.add_crl(lists[2], GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(bytes.add_crl(lists[3], GCERT_STORE_LOADED, &stored), GCERT_ERR_LIMIT);
  EXPECT_EQ(bytes.crls("ca2").size(), 1u);
  /* One entry bigger than the whole bound. */
  bl.max_store_bytes = 16;
  Store tiny(&bl);
  EXPECT_EQ(tiny.add_crl(lists[0], GCERT_STORE_FETCHED, &stored), GCERT_ERR_LIMIT);
  /* The defaults. */
  GCERT_Limits d;
  gcert_limits_default(&d);
  EXPECT_EQ(d.max_store_bytes, 256u * 1024u * 1024u);
  EXPECT_EQ(d.max_store_entries, 65536u);
}

TEST(RevStore, SignatureMemo) {
  Store st;
  int stored = -1;
  Bytes der = crlb::build(ca_list());
  GCERT_RevEntry * e = nullptr;
  ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, der.data(), der.size(),
      GCERT_STORE_LOADED, kNow, &stored, &e), GCERT_OK);
  ASSERT_NE(e, nullptr);
  unsigned char k1[32], k2[32];
  std::memset(k1, 1, sizeof k1);
  std::memset(k2, 2, sizeof k2);
  int ok = -1;
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k1, &ok), 0);
  gcert_revstore_memo_put(st.s, e, k1, 1);
  gcert_revstore_memo_put(st.s, e, k2, 0);
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k1, &ok), 1);
  EXPECT_EQ(ok, 1);
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k2, &ok), 1);
  EXPECT_EQ(ok, 0);
  /* More keys than slots: the oldest is forgotten, never a wrong answer. */
  for (unsigned char i = 3; i < 20; i++) {
    unsigned char k[32];
    std::memset(k, i, sizeof k);
    gcert_revstore_memo_put(st.s, e, k, 0);
  }
  if (gcert_revstore_memo_get(st.s, e, k1, &ok)) {
    EXPECT_EQ(ok, 1);
  }
  /* The same bytes added again hand back the same entry. */
  GCERT_RevEntry * again = nullptr;
  ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, der.data(), der.size(),
      GCERT_STORE_FETCHED, kNow, &stored, &again), GCERT_OK);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(again, e);
  GCERT_RevEntry * refs[2] = {e, again};
  gcert_revstore_unref(st.s, refs, 2);
}

namespace {

/* An allocator that knows which blocks are live. */
struct Live {
  std::set<void *> blocks;
  size_t calls = 0;
  size_t fail_at = 0;
};

GCERT_Allocator live_alloc(Live * l) {
  auto m = [](void * ctx, size_t n) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::malloc(n == 0 ? 1 : n);
    if (p) c->blocks.insert(p);
    return p;
  };
  auto ca = [](void * ctx, size_t a, size_t b) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::calloc(a == 0 ? 1 : a, b == 0 ? 1 : b);
    if (p) c->blocks.insert(p);
    return p;
  };
  auto r = [](void * ctx, void * old, size_t n) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::realloc(old, n == 0 ? 1 : n);
    if (p) {
      c->blocks.erase(old);
      c->blocks.insert(p);
    }
    return p;
  };
  auto fr = [](void * ctx, void * p) {
    auto * c = static_cast<Live *>(ctx);
    if (p) {
      EXPECT_EQ(c->blocks.erase(p), 1u) << "a block freed twice, or never allocated";
    }
    std::free(p);
  };
  GCERT_Allocator a = {l, m, ca, r, fr};
  return a;
}

}  // namespace

TEST(RevStore, AReferenceOutlivesEviction) {
  Live live;
  GCERT_Allocator a = live_alloc(&live);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 1;
  {
    Store st(&lim, &a);
    int stored = -1;
    Bytes first = crlb::build(ca_list());
    ASSERT_EQ(st.add_crl(first, GCERT_STORE_FETCHED, &stored), GCERT_OK);
    Bytes name = pki::name("ca");
    const unsigned char * names[1] = {name.data()};
    size_t lens[1] = {name.size()};
    GCERT_RevEntry ** held = nullptr;
    size_t n = 0;
    ASSERT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &held, &n), GCERT_OK);
    ASSERT_EQ(n, 1u);
    size_t len = 0;
    const unsigned char * der = gcert_reventry_der(held[0], &len);
    /* Evicted by the next fetch, and replaced in the same issuer and scope
     * by a newer list: both remove it from the store. */
    crlb::Crl other = ca_list();
    other.issuer = pki::name("other");
    ASSERT_EQ(st.add_crl(crlb::build(other), GCERT_STORE_FETCHED, &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
    EXPECT_EQ(st.stats().evicted, 1u);
    EXPECT_EQ(st.crls("ca").size(), 0u);
    /* Still readable: the block is live and the bytes are the list's. */
    EXPECT_EQ(live.blocks.count(const_cast<unsigned char *>(der)), 1u);
    EXPECT_EQ(Bytes(der, der + len), first);
    EXPECT_EQ(gcert_reventry_crl(held[0])->issuer_len, name.size());
    gcert_revstore_release(st.s, held, n);
    /* Freed with its last reference. */
    EXPECT_EQ(live.blocks.count(const_cast<unsigned char *>(der)), 0u);
    /* An entry expired while held, the same. */
    ASSERT_EQ(gcert_revstore_find_crls(st.s, nullptr, nullptr, 0, kNow, &held, &n), GCERT_OK);
    EXPECT_EQ(n, 0u);
    Bytes oname = pki::name("other");
    names[0] = oname.data();
    lens[0] = oname.size();
    ASSERT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &held, &n), GCERT_OK);
    ASSERT_EQ(n, 1u);
    der = gcert_reventry_der(held[0], &len);
    EXPECT_EQ(gcert_revstore_expire(st.s, kNow + 2 * kDay), 1u);
    EXPECT_EQ(live.blocks.count(const_cast<unsigned char *>(der)), 1u);
    gcert_revstore_release(st.s, held, n);
    EXPECT_EQ(live.blocks.count(const_cast<unsigned char *>(der)), 0u);
  }
  EXPECT_TRUE(live.blocks.empty());
}

TEST(RevStore, EveryAllocationMayFail) {
  Ocsp w;
  Bytes crl = crlb::build(ca_list(2));
  Bytes newer = crlb::build(ca_list(3));
  Bytes ocsp = ocspb::build(w.about(w.leaf.x));
  for (size_t at = 1; at < 64; at++) {
    Live live;
    GCERT_Allocator a = live_alloc(&live);
    live.fail_at = at;
    GCERT_RevocationStore * s = nullptr;
    GCERT_Result r = gcert_revstore_new(nullptr, &a, &s);
    if (r != GCERT_OK) {
      EXPECT_EQ(r, GCERT_ERR_OOM);
      EXPECT_EQ(s, nullptr);
      EXPECT_TRUE(live.blocks.empty()) << at;
      continue;
    }
    int stored = -1;
    for (const Bytes * b : {&crl, &newer}) {
      r = gcert_revstore_add_crl(s, b->data(), b->size(), GCERT_STORE_FETCHED, kNow, &stored);
      EXPECT_TRUE(r == GCERT_OK || r == GCERT_ERR_OOM) << at;
      if (r != GCERT_OK) {
        EXPECT_EQ(stored, 0);
      }
    }
    r = gcert_revstore_add_ocsp(s, ocsp.data(), ocsp.size(), GCERT_STORE_FETCHED, kNow, &stored);
    EXPECT_TRUE(r == GCERT_OK || r == GCERT_ERR_OOM) << at;
    GCERT_RevCertId id;
    ASSERT_EQ(gcert_revstore_cert_id(&w.leaf.x, &w.ca.x, &id), 1);
    GCERT_RevEntry ** e = nullptr;
    size_t n = 0;
    r = gcert_revstore_find_ocsp(s, &id, kNow, &e, &n);
    EXPECT_TRUE(r == GCERT_OK || r == GCERT_ERR_OOM) << at;
    gcert_revstore_release(s, e, n);
    gcert_revstore_free(s);
    EXPECT_TRUE(live.blocks.empty()) << at;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
