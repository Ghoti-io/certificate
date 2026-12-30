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
#include "work_ratio.h"

#include "../../src/revocation/store_int.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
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
  /* Serves the default policy, so that what has expired by it goes. */
  explicit Store(const GCERT_Limits * lim = nullptr, const GCERT_Allocator * a = nullptr) {
    EXPECT_EQ(gcert_revstore_new(lim, a, &s), GCERT_OK);
    EXPECT_EQ(gcert_revstore_serve(s, nullptr), GCERT_OK);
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
  EXPECT_EQ(gcert_revstore_serve(nullptr, nullptr), GCERT_ERR_INVALID);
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

namespace {

/* Add @p der and hold a reference to the entry, so that a test can tell the
 * store what a verification found. */
GCERT_RevEntry * add_held(GCERT_RevocationStore * s, const Bytes & der, unsigned origin,
    std::vector<GCERT_RevEntry *> & held) {
  GCERT_RevEntry * e = nullptr;
  int stored = -1;
  EXPECT_EQ(gcert_revstore_add(s, GCERT_EVIDENCE_CRL, der.data(), der.size(), origin, kNow,
      &stored, nullptr, 0, &e), GCERT_OK);
  EXPECT_EQ(stored, 1);
  EXPECT_NE(e, nullptr);
  held.push_back(e);
  return e;
}

}  // namespace

TEST(RevStore, Supersede) {
  unsigned char k[32], k2[32];
  std::memset(k, 1, sizeof k);
  std::memset(k2, 2, sizeof k2);
  std::vector<GCERT_RevEntry *> held;
  Store st;
  /* Insertion authenticates nothing, so it supersedes nothing: older, equal
   * and newer numbers are all kept. */
  Bytes n2 = crlb::build(ca_list(2));
  crlb::Crl same = ca_list(2);
  same.entries = {crlb::entry(9)};
  Bytes n2b = crlb::build(same);
  Bytes n1 = crlb::build(ca_list(1));
  Bytes n3 = crlb::build(ca_list(3));
  GCERT_RevEntry * e2 = add_held(st.s, n2, GCERT_STORE_FETCHED, held);
  GCERT_RevEntry * e1 = add_held(st.s, n1, GCERT_STORE_FETCHED, held);
  GCERT_RevEntry * e2b = add_held(st.s, n2b, GCERT_STORE_FETCHED, held);
  GCERT_RevEntry * e3 = add_held(st.s, n3, GCERT_STORE_FETCHED, held);
  EXPECT_EQ(st.stats().entries, 4u);
  /* Verified by one key, a list supersedes nothing until another of its
   * scope has verified by the same key. */
  gcert_revstore_memo_put(st.s, e2, k, 1, kNow);
  EXPECT_EQ(st.stats().entries, 4u);
  gcert_revstore_memo_put(st.s, e3, k2, 1, kNow);
  EXPECT_EQ(st.stats().entries, 4u);
  gcert_revstore_memo_put(st.s, e1, k, 0, kNow);
  EXPECT_EQ(st.stats().entries, 4u);
  /* An equal number supersedes neither. */
  gcert_revstore_memo_put(st.s, e2b, k, 1, kNow);
  EXPECT_EQ(st.stats().entries, 4u);
  /* Then the lesser number leaves, whichever verified first. */
  gcert_revstore_memo_put(st.s, e3, k, 1, kNow);
  EXPECT_EQ(st.stats().entries, 2u);
  gcert_revstore_memo_put(st.s, e1, k, 1, kNow);
  EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{n3});
  /* A fetched list never displaces a loaded one, and the loaded one's origin
   * is never handed on; a loaded list displaces a fetched one. */
  Store ld;
  GCERT_RevEntry * l2 = add_held(ld.s, n2, GCERT_STORE_LOADED, held);
  GCERT_RevEntry * f3 = add_held(ld.s, n3, GCERT_STORE_FETCHED, held);
  gcert_revstore_memo_put(ld.s, l2, k, 1, kNow);
  gcert_revstore_memo_put(ld.s, f3, k, 1, kNow);
  EXPECT_EQ(ld.stats().entries, 2u);
  EXPECT_EQ(ld.stats().loaded, 1u);
  Store lf;
  GCERT_RevEntry * f2 = add_held(lf.s, n2, GCERT_STORE_FETCHED, held);
  GCERT_RevEntry * l3 = add_held(lf.s, n3, GCERT_STORE_LOADED, held);
  gcert_revstore_memo_put(lf.s, f2, k, 1, kNow);
  gcert_revstore_memo_put(lf.s, l3, k, 1, kNow);
  EXPECT_EQ(lf.crls("ca"), std::vector<Bytes>{n3});
  EXPECT_EQ(lf.stats().loaded, 1u);
  /* Another scope is another list: another IDP, a delta, a delta on another
   * base, another issuer. */
  crlb::Crl scoped = ca_list(1);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ca.example/part1")});
  scoped.extensions.push_back(crlb::idp_ext(idp));
  crlb::Crl delta = ca_list(4);
  delta.extensions.push_back(crlb::delta_ext(3));
  crlb::Crl delta2 = ca_list(5);
  delta2.extensions.push_back(crlb::delta_ext(2));
  crlb::Crl delta3 = ca_list(6);
  delta3.extensions.push_back(crlb::delta_ext(3));
  crlb::Crl other = ca_list(1);
  other.issuer = pki::name("other");
  for (const crlb::Crl * c : {&scoped, &delta, &delta2, &delta3, &other}) {
    gcert_revstore_memo_put(st.s, add_held(st.s, crlb::build(*c), GCERT_STORE_FETCHED, held), k,
        1, kNow);
  }
  /* n3, scoped, delta2, delta3 (superseding delta), other. */
  EXPECT_EQ(st.stats().entries, 5u);
  EXPECT_EQ(st.crls("ca").size(), 4u);
  EXPECT_EQ(st.crls("other").size(), 1u);
  /* Two lists without a cRLNumber issued at one time, and one with a number:
   * nothing orders them. */
  Store plain;
  crlb::Crl p1 = ca_list();
  crlb::Crl p2 = ca_list();
  p2.entries = {crlb::entry(4)};
  for (const Bytes & b : {crlb::build(p1), crlb::build(p2), crlb::build(ca_list(1))}) {
    gcert_revstore_memo_put(plain.s, add_held(plain.s, b, GCERT_STORE_FETCHED, held), k, 1, kNow);
  }
  EXPECT_EQ(plain.stats().entries, 3u);
  /* Each store hands its references back before it is freed. */
  size_t at = 0;
  auto drop = [&](GCERT_RevocationStore * s, size_t n) {
    gcert_revstore_unref(s, held.data() + at, n);
    at += n;
  };
  drop(st.s, 4);
  drop(ld.s, 2);
  drop(lf.s, 2);
  drop(st.s, 5);
  drop(plain.s, 3);
  EXPECT_EQ(at, held.size());
}

TEST(RevStore, CrlsAreFoundByIssuerName) {
  Store st;
  int stored = -1;
  /* Many issuers: a lookup finds exactly its own. */
  for (int i = 0; i < 40; i++) {
    crlb::Crl c = ca_list();
    c.issuer = pki::name("ca" + std::to_string(i));
    ASSERT_EQ(st.add_crl(crlb::build(c), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  }
  for (int i = 0; i < 40; i += 7) {
    EXPECT_EQ(st.crls("ca" + std::to_string(i)).size(), 1u) << i;
  }
  EXPECT_EQ(st.crls("nobody").size(), 0u);
  /* One name, two encodings (UTF8String and PrintableString): one issuer,
   * found under either. */
  Bytes utf8 = pki::name("Same CA");
  Bytes printable = utf8;
  for (size_t i = 0; i + 1 < printable.size(); i++) {
    if (printable[i] == 0x0c && printable[i + 1] == 7) {
      printable[i] = 0x13;
    }
  }
  ASSERT_NE(printable, utf8);
  crlb::Crl a = ca_list();
  a.issuer = utf8;
  crlb::Crl b = ca_list();
  b.issuer = printable;
  ASSERT_EQ(st.add_crl(crlb::build(a), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(st.add_crl(crlb::build(b), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  auto find = [&](const Bytes & name) {
    const unsigned char * names[1] = {name.data()};
    size_t lens[1] = {name.size()};
    GCERT_RevEntry ** e = nullptr;
    size_t n = 0;
    EXPECT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &e, &n), GCERT_OK);
    gcert_revstore_release(st.s, e, n);
    return n;
  };
  EXPECT_EQ(find(utf8), 2u);
  EXPECT_EQ(find(printable), 2u);
  /* A third encoding no list carries is found by comparison: case folded. */
  Bytes upper = pki::name("SAME CA");
  EXPECT_EQ(find(upper), 2u);
  /* Asked under two names of one issuer, each list once. */
  const unsigned char * names[2] = {utf8.data(), printable.data()};
  size_t lens[2] = {utf8.size(), printable.size()};
  GCERT_RevEntry ** e = nullptr;
  size_t n = 0;
  ASSERT_EQ(gcert_revstore_find_crls(st.s, names, lens, 2, kNow, &e, &n), GCERT_OK);
  EXPECT_EQ(n, 2u);
  gcert_revstore_release(st.s, e, n);
  /* The issuer goes with its last list, and comes back with the next. */
  EXPECT_EQ(gcert_revstore_expire(st.s, kNow + 30 * kDay), 42u);
  EXPECT_EQ(find(utf8), 0u);
  ASSERT_EQ(st.add_crl(crlb::build(b), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  EXPECT_EQ(find(utf8), 1u);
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
  bl.max_store_bytes = static_cast<uint32_t>(lists[0].size() + 96);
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

namespace {

/* @p cn's list number @p number with @p entries, whose last day was @p days
 * days ago (0: in force). */
Bytes list_no(const std::string & cn, uint64_t number, std::vector<crlb::Entry> entries,
    int days, uint64_t delta_base = 0) {
  crlb::Crl c = ca_list(number);
  c.issuer = pki::name(cn);
  c.entries = entries;
  if (delta_base != 0) {
    c.extensions.push_back(crlb::delta_ext(delta_base));
  }
  if (days != 0) {
    c.this_update = kNow - (days + 1) * kDay;
    c.next_update = kNow - days * kDay;
  }
  return crlb::build(c);
}

}  // namespace

TEST(RevStore, AStaleListIsKeptForItsPermanentRevocations) {
  int stored = -1;
  struct Case {
    std::vector<crlb::Entry> entries;
    int kept;
  };
  /* Added past its expiry, and expiring in the store: the same answer. */
  for (const Case & c : {Case{{}, 0}, Case{{crlb::entry(5, 6)}, 0}, Case{{crlb::entry(5, 8)}, 0},
           Case{{crlb::entry(5)}, 1}, Case{{crlb::entry(5, 1)}, 1},
           Case{{crlb::entry(4, 6), crlb::entry(5, 4)}, 1}}) {
    SCOPED_TRACE(::testing::Message() << c.entries.size() << " kept " << c.kept);
    Store late;
    ASSERT_EQ(late.add_crl(list_no("ca", 1, c.entries, 2), GCERT_STORE_LOADED, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, c.kept);
    EXPECT_EQ(late.crls("ca").size(), static_cast<size_t>(c.kept));
    Store aged;
    ASSERT_EQ(aged.add_crl(list_no("ca", 1, c.entries, 0), GCERT_STORE_LOADED, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, 1);
    const int64_t then = kNow + 30 * kDay;
    EXPECT_EQ(aged.crls("ca", then).size(), static_cast<size_t>(c.kept));
    EXPECT_EQ(gcert_revstore_expire(aged.s, then), static_cast<size_t>(1 - c.kept));
    EXPECT_EQ(aged.stats().entries, static_cast<size_t>(c.kept));
  }
  /* A critical extension not understood: the list can never decide. */
  crlb::Crl odd = ca_list(1);
  odd.entries = {crlb::entry(5, 1)};
  odd.this_update = kNow - 3 * kDay;
  odd.next_update = kNow - 2 * kDay;
  odd.extensions.push_back(crlb::unknown_ext(true));
  Store o;
  ASSERT_EQ(o.add_crl(crlb::build(odd), GCERT_STORE_LOADED, &stored), GCERT_OK);
  EXPECT_EQ(stored, 0);
  /* Nor one that cannot be read whole: an entry with such an extension, and a
   * certificateIssuer on a list that is not an indirect one. */
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  crlb::Entry foreign = crlb::entry(9);
  foreign.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
  for (const crlb::Entry & e : {strange, foreign}) {
    ASSERT_EQ(o.add_crl(list_no("ca", 1, {crlb::entry(5, 1), e}, 2), GCERT_STORE_LOADED, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, 0);
  }
}

/* A delta states a permanent revocation by itself, so it is kept for that by
 * itself, and an expired complete list that revokes nothing is not kept for
 * it, whichever is added first. */
TEST(RevStore, AStaleDeltaIsKeptWithoutItsCompleteList) {
  for (int flip = 0; flip < 2; flip++) {
    Store st;
    int stored = -1;
    Bytes base = list_no("ca", 1, {}, 2);
    Bytes delta = list_no("ca", 2, {crlb::entry(5, 1)}, 2, 1);
    ASSERT_EQ(st.add_crl(flip ? delta : base, GCERT_STORE_LOADED, &stored), GCERT_OK);
    EXPECT_EQ(stored, flip);
    ASSERT_EQ(st.add_crl(flip ? base : delta, GCERT_STORE_LOADED, &stored), GCERT_OK);
    EXPECT_EQ(stored, 1 - flip);
    EXPECT_EQ(gcert_revstore_expire(st.s, kNow), 0u);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{delta});
  }
  Store h;
  int stored = -1;
  ASSERT_EQ(h.add_crl(list_no("ca", 2, {crlb::entry(5, 6)}, 2, 1), GCERT_STORE_LOADED, &stored),
      GCERT_OK);
  EXPECT_EQ(stored, 0) << "a hold";
}

TEST(RevStore, AStaleAnswerIsKeptForAStatedPermanentReason) {
  Ocsp w;
  int stored = -1;
  for (int code : {-1, 0, 1, 5, 6, 8}) {
    SCOPED_TRACE(code);
    const int kept = code == 1 || code == 5;
    ocspb::Response r = w.about(w.leaf.x);
    r.singles[0].status = GCERT_OCSP_REVOKED;
    r.singles[0].reason = code;
    r.singles.push_back(ocspb::single_for(w.ca.x, w.leaf2.x));
    Store aged;
    ASSERT_EQ(aged.add_ocsp(ocspb::build(r), GCERT_STORE_FETCHED, &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
    const int64_t then = kNow + 30 * kDay;
    EXPECT_EQ(w.find(aged.s, w.leaf.x, then), static_cast<size_t>(kept));
    EXPECT_EQ(w.find(aged.s, w.leaf2.x, then), 0u) << "its good answer beside it expires";
    EXPECT_EQ(gcert_revstore_expire(aged.s, then), static_cast<size_t>(1 - kept));
    for (ocspb::Single & s : r.singles) {
      s.this_update = kNow - 3 * kDay;
      s.next_update = kNow - 2 * kDay;
    }
    Store late;
    ASSERT_EQ(late.add_ocsp(ocspb::build(r), GCERT_STORE_LOADED, &stored), GCERT_OK);
    EXPECT_EQ(stored, kept);
    EXPECT_EQ(w.find(late.s, w.leaf.x), static_cast<size_t>(kept));
  }
}

/* Who makes room for whom: every kind of entry there is, and every kind of
 * newcomer that needs one entry's room. */
TEST(RevStore, TheOrderInWhichEntriesMakeRoom) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  const std::vector<crlb::Entry> five = {crlb::entry(5, 1)};
  struct Kind {
    const char * name;
    bool permanent;
    int days;       /* 0: in force; else it expired so many days ago */
    unsigned origin;
    bool verified;
  };
  const unsigned L = GCERT_STORE_LOADED;
  const unsigned F = GCERT_STORE_FETCHED;
  /* The first five in the order they go, then those that never do. */
  const Kind kinds[] = {
      {"useless", false, 2, L, true},
      {"old-fetched", true, 2, F, false},
      {"new-fetched", true, 0, F, false},
      {"old-loaded", true, 2, L, false},
      {"new-verified", false, 0, F, true},
      {"old-verified", true, 2, F, true},
      {"permanent-verified", true, 0, F, true},
      {"new-loaded", false, 0, L, false},
  };
  const size_t n = sizeof kinds / sizeof kinds[0];
  auto add = [&](GCERT_RevocationStore * s, const Kind & kind, const std::string & cn) {
    const Bytes der = list_no(cn, 1, kind.permanent ? five : std::vector<crlb::Entry>{},
        kind.days);
    GCERT_RevEntry * e = nullptr;
    int stored = 0;
    GCERT_Result r = gcert_revstore_add(s, GCERT_EVIDENCE_CRL, der.data(), der.size(),
        kind.origin, kNow, &stored, nullptr, 0, kind.verified ? &e : nullptr);
    if (e != nullptr) {
      gcert_revstore_memo_put(s, e, k, 1, kNow);
      gcert_revstore_unref(s, &e, 1);
    }
    return r;
  };
  struct New {
    Kind kind;
    size_t takes;   /* how many of the first five it may push out */
    size_t lost;    /* and what the refusal after them counts */
  };
  const New news[] = {
      {{"loaded, in force", false, 0, L, false}, 4, 1},
      {{"loaded, permanent, in force", true, 0, L, false}, 4, 1},
      {{"loaded, expired", true, 2, L, false}, 3, 1},
      {{"fetched, in force", true, 0, F, false}, 3, 0},
      {{"fetched, expired", true, 2, F, false}, 2, 0},
      {{"verified, in force", false, 0, F, true}, 5, 1},
      {{"verified, permanent, in force", true, 0, F, true}, 5, 1},
      {{"verified, expired", true, 2, F, true}, 4, 1},
  };
  for (const New & in : news) {
    /* One of each kind, and each one left out in turn: what is next in the
     * order makes room, until nothing may. */
    for (size_t gone = 0; gone <= in.takes; gone++) {
      SCOPED_TRACE(::testing::Message() << in.kind.name << " " << gone);
      GCERT_Limits lim;
      gcert_limits_default(&lim);
      lim.max_store_entries = static_cast<uint32_t>(n - gone);
      /* Told of the policy last, so that the useless one is held. */
      GCERT_RevocationStore * s = nullptr;
      ASSERT_EQ(gcert_revstore_new(&lim, nullptr, &s), GCERT_OK);
      /* What is loaded and has expired passes over the third, which is in
       * force, and may take the fourth. */
      std::vector<const Kind *> order;
      for (const Kind & kind : kinds) {
        order.push_back(&kind);
      }
      if (in.kind.origin == L && in.kind.days != 0) {
        std::swap(order[2], order[3]);
      }
      const size_t may = in.takes;
      for (size_t i = gone; i < n; i++) {
        EXPECT_EQ(add(s, *order[i], order[i]->name), GCERT_OK);
      }
      EXPECT_EQ(gcert_revstore_serve(s, nullptr), GCERT_OK);
      const GCERT_Result r = add(s, in.kind, "newcomer");
      GCERT_RevocationStoreStats st;
      EXPECT_EQ(gcert_revstore_stats(s, &st), GCERT_OK);
      EXPECT_EQ(r, gone < may ? GCERT_OK : GCERT_ERR_LIMIT);
      EXPECT_EQ(st.entries, n - gone);
      EXPECT_EQ(st.evicted, gone < may ? 1u : 0u);
      const bool old_loaded = gone < may && std::string(order[gone]->name) == "old-loaded";
      EXPECT_EQ(st.lost, gone < may ? (old_loaded ? 1u : 0u) : in.lost);
      for (size_t i = gone; i < n; i++) {
        Bytes name = pki::name(order[i]->name);
        const unsigned char * names[1] = {name.data()};
        size_t lens[1] = {name.size()};
        GCERT_RevEntry ** e = nullptr;
        size_t found = 0;
        EXPECT_EQ(gcert_revstore_find_crls(s, names, lens, 1, kNow, &e, &found), GCERT_OK);
        gcert_revstore_release(s, e, found);
        const bool useless = std::string(order[i]->name) == "useless";
        EXPECT_EQ(found, useless || (gone < may && i == gone) ? 0u : 1u) << order[i]->name;
      }
      gcert_revstore_free(s);
    }
  }
}

/* A verified permanent revocation is not lost to the store's size: not a large
 * list beside a small one, whichever was used last, nor either of them to what
 * comes later. What does not fit is refused, and counted. */
TEST(RevStore, AVerifiedPermanentRevocationIsNeverEvicted) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  std::vector<crlb::Entry> many;
  for (int i = 0; i < 500; i++) {
    many.push_back(crlb::entry(100 + i, 1));
  }
  const Bytes big = list_no("big", 1, many, 2);
  const Bytes small = list_no("small", 1, {crlb::entry(5, 1)}, 2);
  int stored = -1;
  Store probe;
  ASSERT_EQ(probe.add_crl(big, GCERT_STORE_LOADED, &stored), GCERT_OK);
  ASSERT_EQ(probe.add_crl(small, GCERT_STORE_LOADED, &stored), GCERT_OK);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_bytes = static_cast<uint32_t>(probe.stats().bytes + 300);
  for (int order = 0; order < 2; order++) {
    for (int verified = 0; verified < 2; verified++) {
      SCOPED_TRACE(::testing::Message() << order << verified);
      Store st(&lim);
      std::vector<GCERT_RevEntry *> held;
      for (int i = 0; i < 2; i++) {
        GCERT_RevEntry * e = add_held(st.s, (i ^ order) ? small : big, GCERT_STORE_LOADED, held);
        if (verified) {
          gcert_revstore_memo_put(st.s, e, k, 1, kNow);
        }
      }
      EXPECT_EQ(gcert_revstore_expire(st.s, kNow), 0u);
      EXPECT_EQ(st.crls(order ? "small" : "big").size(), 1u);
      EXPECT_EQ(st.crls(order ? "big" : "small").size(), 1u);
      /* Then others, loaded and in force: nothing that verified gives way. */
      for (int i = 0; i < 20; i++) {
        (void)st.add_crl(list_no("now" + std::to_string(i), 1, {}, 0), GCERT_STORE_LOADED,
            &stored);
      }
      const size_t kept = st.crls("big").size() + st.crls("small").size();
      const size_t refused = 20 - (st.stats().entries - kept);
      if (verified) {
        EXPECT_EQ(st.crls("big").size(), 1u);
        EXPECT_EQ(st.crls("small").size(), 1u);
        EXPECT_GE(refused, 1u);
        EXPECT_EQ(st.stats().lost, refused) << "those say nothing permanent, and count too";
        EXPECT_EQ(st.stats().permanent, 2u);
        /* One more that states a revocation has no room, and that is seen. */
        EXPECT_EQ(st.add_crl(list_no("more", 1, many, 2), GCERT_STORE_LOADED, &stored),
            GCERT_ERR_LIMIT);
        EXPECT_EQ(stored, 0);
        EXPECT_EQ(st.stats().lost, refused + 1);
        /* A forged one is refused without a count: it is nobody's. */
        EXPECT_EQ(st.add_crl(list_no("forged", 1, many, 2), GCERT_STORE_FETCHED, &stored),
            GCERT_ERR_LIMIT);
        EXPECT_EQ(st.stats().lost, refused + 1);
      } else {
        /* Loaded and never verified, they gave way, and that is seen too. */
        EXPECT_EQ(st.stats().lost, 2 - kept + refused);
        EXPECT_LT(kept, 2u);
      }
      gcert_revstore_unref(st.s, held.data(), held.size());
    }
  }
}

/* A full store first drops what a later list repeats. */
TEST(RevStore, ARepeatedListMakesRoomForAnother) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 2;
  Store st(&lim);
  std::vector<GCERT_RevEntry *> held;
  for (int i = 0; i < 2; i++) {
    GCERT_RevEntry * e = add_held(st.s, list_no("ca", 1 + i, {crlb::entry(5, 1)}, 4 - i),
        GCERT_STORE_FETCHED, held);
    ASSERT_NE(e, nullptr);
    gcert_revstore_memo_put(st.s, e, k, 1, kNow);
  }
  EXPECT_EQ(st.stats().entries, 2u);
  GCERT_RevEntry * other = add_held(st.s, list_no("cb", 1, {crlb::entry(5, 1)}, 2),
      GCERT_STORE_FETCHED, held);
  ASSERT_NE(other, nullptr);
  gcert_revstore_memo_put(st.s, other, k, 1, kNow);
  EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{list_no("ca", 2, {crlb::entry(5, 1)}, 3)});
  EXPECT_EQ(st.crls("cb").size(), 1u);
  EXPECT_EQ(st.stats().lost, 0u);
  gcert_revstore_unref(st.s, held.data(), held.size());
}

/* The same for responses, as soon as the later one verifies. */
TEST(RevStore, ALaterAnswerReplacesAnExpiredOneThatSaysTheSame) {
  Ocsp w;
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  auto answer = [&](int reason, int days, bool two) {
    ocspb::Response r = w.about(w.leaf.x);
    r.singles[0].status = GCERT_OCSP_REVOKED;
    r.singles[0].reason = reason;
    r.singles[0].this_update = kNow - (days + 1) * kDay;
    r.singles[0].next_update = kNow - days * kDay;
    if (two) {
      ocspb::Single other = r.singles[0];
      other.serial = ocspb::single_for(w.ca.x, w.leaf2.x).serial;
      r.singles.push_back(other);
    }
    return ocspb::build(r);
  };
  struct Case {
    const char * what;
    Bytes first;
    Bytes then;
    int ok;
    size_t left;
  };
  const Case cases[] = {
      {"the same", answer(1, 9, false), answer(4, 2, false), 1, 1},
      {"in force", answer(1, 9, false), answer(1, -1, false), 1, 1},
      {"the first in force", answer(1, -1, false), answer(1, -2, false), 1, 2},
      {"the first ends later", answer(1, 2, false), answer(1, 9, false), 1, 2},
      {"about two certificates", answer(1, 9, true), answer(1, 2, false), 1, 2},
      {"not verified", answer(1, 9, false), answer(1, 2, false), 0, 2},
      {"then a hold", answer(1, 9, false), answer(6, -1, false), 1, 2},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.what);
    Store st;
    GCERT_RevEntry * e[2] = {nullptr, nullptr};
    for (int i = 0; i < 2; i++) {
      const Bytes & der = i ? c.then : c.first;
      ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_OCSP, der.data(), der.size(),
          GCERT_STORE_FETCHED, kNow, nullptr, nullptr, 0, &e[i]), GCERT_OK);
      ASSERT_NE(e[i], nullptr);
      gcert_revstore_memo_put(st.s, e[i], k, i ? c.ok : 1, kNow);
    }
    EXPECT_EQ(st.stats().entries, c.left);
    gcert_revstore_unref(st.s, e, 2);
  }
}

/* An entry that comes with the key that verified it: what it takes the place of
 * is room, and what the store does without is remembered on what stays. */
TEST(RevStore, AVerifiedNewcomerInAStoreWithRoomForOne) {
  unsigned char k[32], k2[32];
  std::memset(k, 1, sizeof k);
  std::memset(k2, 2, sizeof k2);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 1;
  auto list = [](uint64_t number, uint64_t base) {
    crlb::Crl c = ca_list(number);
    c.entries = {crlb::entry(99, 1)};
    if (base != 0) {
      c.extensions.push_back(crlb::delta_ext(base));
    }
    return crlb::build(c);
  };
  struct Case {
    const char * what;
    Bytes first;
    const unsigned char * first_key;   /* NULL: nothing verified it */
    unsigned first_origin;
    Bytes then;
    const unsigned char * key;         /* NULL: the caller does not have it */
    GCERT_Result result;
    int stored;
    size_t lost;
    int outdated;
  };
  const Case cases[] = {
      {"the next list", list(7, 0), k, GCERT_STORE_FETCHED, list(8, 0), k, GCERT_OK, 1, 0, 0},
      {"the one before", list(8, 0), k, GCERT_STORE_FETCHED, list(7, 0), k, GCERT_OK, 0, 0, 0},
      {"another key's", list(7, 0), k2, GCERT_STORE_FETCHED, list(8, 0), k, GCERT_ERR_LIMIT, 0, 1, 0},
      {"the next, the first loaded", list(7, 0), k, GCERT_STORE_LOADED, list(8, 0), k,
          GCERT_ERR_LIMIT, 0, 1, 1},
      {"the next, the first unverified", list(7, 0), nullptr, GCERT_STORE_LOADED, list(8, 0), k,
          GCERT_ERR_LIMIT, 0, 1, 0},
      {"the next, neither key known", list(7, 0), nullptr, GCERT_STORE_LOADED, list(8, 0), nullptr,
          GCERT_ERR_LIMIT, 0, 1, 1},
      {"the one before a loaded one", list(8, 0), nullptr, GCERT_STORE_LOADED, list(7, 0), k,
          GCERT_ERR_LIMIT, 0, 1, 0},
      {"a delta", list(7, 0), k, GCERT_STORE_FETCHED, list(8, 7), k, GCERT_ERR_LIMIT, 0, 1, 1},
      {"without the key", list(7, 0), k, GCERT_STORE_FETCHED, list(8, 0), nullptr,
          GCERT_ERR_LIMIT, 0, 1, 0},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.what);
    Store st(&lim);
    std::vector<GCERT_RevEntry *> held;
    GCERT_RevEntry * one = add_held(st.s, c.first, c.first_origin, held);
    ASSERT_NE(one, nullptr);
    if (c.first_key != nullptr) {
      gcert_revstore_memo_put(st.s, one, c.first_key, 1, kNow);
    }
    GCERT_RevEntry * two = nullptr;
    int stored = 9;
    EXPECT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, c.then.data(), c.then.size(),
        GCERT_STORE_FETCHED, kNow, &stored, c.key, 0, &two), c.result);
    EXPECT_EQ(stored, c.stored);
    EXPECT_EQ(two != nullptr, c.stored == 1);
    EXPECT_EQ(st.stats().entries, 1u);
    EXPECT_EQ(st.stats().lost, c.lost);
    EXPECT_EQ(st.stats().evicted, 0u);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{c.stored ? c.then : c.first});
    EXPECT_EQ(gcert_revstore_outdated(st.s, one), c.outdated);
    if (c.first_key == nullptr && c.key != nullptr) {
      /* Decided once a key has verified it: by the newcomer's, or not. */
      gcert_revstore_memo_put(st.s, one, c.key, 0, kNow);
      EXPECT_EQ(gcert_revstore_outdated(st.s, one), 0);
      gcert_revstore_memo_put(st.s, one, k, 1, kNow);
      EXPECT_EQ(gcert_revstore_outdated(st.s, one), std::string(c.what) == "the next, the first unverified");
    }
    if (two != nullptr) {
      int ok = 0;
      EXPECT_EQ(gcert_revstore_memo_get(st.s, two, k, kNow, &ok), 1);
      EXPECT_EQ(ok, 1);
      held.push_back(two);
    }
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
}

/* Nothing has verified the older list. The keys of later ones are remembered
 * until something does; with more of them than are kept, it is old at once. */
TEST(RevStore, WhoseLaterListCountsIsDecidedWhenTheOlderOneVerifies) {
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 1;
  const Bytes older = crlb::build(ca_list(7));
  const Bytes later = crlb::build(ca_list(8));
  auto key = [](int n) { return std::vector<unsigned char>(32, static_cast<unsigned char>(n)); };
  for (int keys = 1; keys < 7; keys++) {
    for (int by = 1; by <= keys + 1; by++) {
      SCOPED_TRACE(::testing::Message() << keys << " keys, verified by " << by);
      Store st(&lim);
      std::vector<GCERT_RevEntry *> held;
      GCERT_RevEntry * one = add_held(st.s, older, GCERT_STORE_LOADED, held);
      ASSERT_NE(one, nullptr);
      for (int round = 0; round < 2; round++) {   /* a key takes one place */
        for (int n = 1; n <= keys; n++) {
          GCERT_RevEntry * two = nullptr;
          EXPECT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, later.data(), later.size(),
              GCERT_STORE_FETCHED, kNow, nullptr, key(n).data(), 0, &two), GCERT_ERR_LIMIT);
        }
      }
      EXPECT_EQ(gcert_revstore_outdated(st.s, one), keys > 4);
      gcert_revstore_memo_put(st.s, one, key(by).data(), 1, kNow);
      EXPECT_EQ(gcert_revstore_outdated(st.s, one), keys > 4 || by <= keys);
      gcert_revstore_unref(st.s, held.data(), held.size());
    }
  }
}

/* What the store drops for its age goes by the longest times of the policies it
 * has been told of, and by none before the first. */
TEST(RevStore, ExpiryGoesByTheLongestPolicyServed) {
  int stored = -1;
  GCERT_RevocationStore * s = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
  const Bytes dated = list_no("dated", 1, {}, 1);
  crlb::Crl a = ca_list();
  a.next_update = 0;
  a.this_update = kNow - 20 * kDay;
  const Bytes ageless = crlb::build(a);
  for (const Bytes & l : {dated, ageless}) {
    ASSERT_EQ(gcert_revstore_add_crl(s, l.data(), l.size(), GCERT_STORE_LOADED, kNow, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, 1);
  }
  EXPECT_EQ(gcert_revstore_expire(s, kNow + 9999 * kDay), 0u) << "no policy known";
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.clock_skew = 2 * kDay;
  p.max_age = 30 * kDay;
  EXPECT_EQ(gcert_revstore_serve(s, &p), GCERT_OK);
  EXPECT_EQ(gcert_revstore_serve(s, nullptr), GCERT_OK) << "a shorter one changes nothing";
  EXPECT_EQ(gcert_revstore_expire(s, kNow + kDay), 0u);
  EXPECT_EQ(gcert_revstore_expire(s, kNow + kDay + 1), 1u) << "the one with a nextUpdate";
  EXPECT_EQ(gcert_revstore_expire(s, kNow + 10 * kDay), 0u);
  EXPECT_EQ(gcert_revstore_expire(s, kNow + 10 * kDay + 1), 1u) << "the other";
  gcert_revstore_free(s);
}

/* An expired list whose permanent revocations are all on a later one of its
 * scope and key can never matter again. */
TEST(RevStore, ExpireDropsWhatALaterListRepeats) {
  unsigned char k[32];
  unsigned char other[32];
  std::memset(k, 0x40, sizeof k);
  const crlb::Entry five = crlb::entry(5, 1);
  struct Case {
    const char * what;
    std::vector<Bytes> lists;
    size_t dropped;
  };
  const Case cases[] = {
      {"the same list again", {list_no("ca", 1, {five}, 4), list_no("ca", 2, {five}, 2)}, 1},
      {"thirty of them", [&] {
         std::vector<Bytes> v;
         for (int i = 0; i < 30; i++) {
           v.push_back(list_no("ca", 1 + i, {five, crlb::entry(100 + i, 6)}, 40 - i));
         }
         return v;
       }(), 29},
      {"one more revocation", {list_no("ca", 1, {five}, 4),
          list_no("ca", 2, {five, crlb::entry(9)}, 2)}, 1},
      {"one fewer", {list_no("ca", 1, {five, crlb::entry(9)}, 4), list_no("ca", 2, {five}, 2)}, 0},
      {"a hold in its place", {list_no("ca", 1, {five, crlb::entry(9)}, 4),
          list_no("ca", 2, {five, crlb::entry(9, 6)}, 2)}, 0},
      {"another issuer", {list_no("ca", 1, {five}, 4), list_no("cb", 2, {five}, 2)}, 0},
      {"a delta", {list_no("ca", 1, {five}, 4), list_no("ca", 2, {five}, 2, 1)}, 0},
      {"deltas of one base", {list_no("ca", 2, {five}, 4, 1), list_no("ca", 3, {five}, 2, 1)}, 1},
      {"deltas of two bases", {list_no("ca", 2, {five}, 4, 1), list_no("ca", 3, {five}, 2, 2)}, 0},
      {"equal numbers", {list_no("ca", 2, {five}, 4), list_no("ca", 2, {five}, 2)}, 0},
  };
  for (const Case & c : cases) {
    for (int keys = 0; keys < 4; keys++) {
      SCOPED_TRACE(::testing::Message() << c.what << " " << keys);
      Store st;
      std::vector<GCERT_RevEntry *> held;
      for (size_t i = 0; i < c.lists.size(); i++) {
        GCERT_RevEntry * e = add_held(st.s, c.lists[i], GCERT_STORE_LOADED, held);
        /* All by one key; the first unverified; the first by another, whose
         * bytes are the greater or the lesser. */
        if (keys == 0 || i != 0) {
          gcert_revstore_memo_put(st.s, e, k, 1, kNow);
        } else if (keys >= 2) {
          std::memset(other, keys == 2 ? 0x41 : 0x3f, sizeof other);
          gcert_revstore_memo_put(st.s, e, other, 1, kNow);
        }
      }
      ASSERT_EQ(st.stats().entries, c.lists.size());
      size_t want = c.dropped - (keys != 0 && c.dropped != 0 ? 1 : 0);
      EXPECT_EQ(gcert_revstore_expire(st.s, kNow), want);
      EXPECT_EQ(st.stats().entries, c.lists.size() - want);
      EXPECT_EQ(st.stats().permanent, c.lists.size() - want);
      EXPECT_EQ(gcert_revstore_expire(st.s, kNow), 0u) << "nothing more";
      gcert_revstore_unref(st.s, held.data(), held.size());
    }
  }
}

/* A lookup, and asking what is remembered of each entry it returned, costs in
 * proportion to the entries, also when each is a partition of its own that has
 * expired. */
TEST(RevStore, ALookupIsLinearInTheListsItReturns) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  const size_t n = 400;
  std::map<size_t, Store> stores;
  for (size_t size : {n, 8 * n}) {
    Store & st = stores[size];
    for (size_t i = 0; i < size; i++) {
      crlb::Crl c = ca_list(1);
      crlb::Idp idp;
      idp.name = crlb::full({pki::gn_uri("http://ca.example/" + std::to_string(i))});
      c.extensions.push_back(crlb::idp_ext(idp));
      c.entries = {crlb::entry(5, 1)};
      c.this_update = kNow - 3 * kDay;
      c.next_update = kNow - 2 * kDay;
      std::vector<GCERT_RevEntry *> held;
      gcert_revstore_memo_put(st.s, add_held(st.s, crlb::build(c), GCERT_STORE_LOADED, held), k,
          1, kNow);
      gcert_revstore_unref(st.s, held.data(), held.size());
    }
    ASSERT_EQ(st.stats().entries, size);
  }
  Bytes name = pki::name("ca");
  const unsigned char * names[2] = {name.data(), name.data()};
  size_t lens[2] = {name.size(), name.size()};
  EXPECT_LT(work_ratio([&](size_t size) {
    GCERT_RevocationStore * s = stores[size].s;
    GCERT_RevEntry ** e = nullptr;
    size_t got = 0;
    int ok = 0;
    ASSERT_EQ(gcert_revstore_find_crls(s, names, lens, 2, kNow, &e, &got), GCERT_OK);
    ASSERT_EQ(got, size) << "each once, though its issuer is asked for twice";
    for (size_t i = 0; i < got; i++) {
      ASSERT_EQ(gcert_revstore_memo_get(s, e[i], k, kNow, &ok), 1);
    }
    gcert_revstore_release(s, e, got);
  }, n), kLinearRatio);
}

namespace {

/* ca's list without a cRLNumber, issued @p from days and an hour ago, in
 * force for @p span days. */
Bytes undated(std::vector<crlb::Entry> entries, int from, int span = 1) {
  crlb::Crl c = ca_list();
  c.entries = entries;
  c.this_update = kNow - from * kDay - 3600;
  c.next_update = c.this_update + span * kDay;
  return crlb::build(c);
}

}  // namespace

TEST(RevStore, OnlyAListInForceSupersedes) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  const std::vector<crlb::Entry> named{crlb::entry(5, 1)};
  /* The older list, the newer, their origins, and whether the older stays. */
  crlb::Crl early = ca_list(2);
  early.this_update = kNow + 2 * kDay;
  early.next_update = kNow + 3 * kDay;
  crlb::Crl odd = ca_list(2);
  odd.extensions.push_back(crlb::unknown_ext(true));
  crlb::Crl odd_entry = ca_list(2);
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  odd_entry.entries = {strange};
  crlb::Entry foreign = crlb::entry(9);
  foreign.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
  crlb::Crl skewed = ca_list(2);
  skewed.this_update = kNow + 1;
  crlb::Crl just_past = ca_list(2);
  just_past.next_update = kNow - 1;
  crlb::Crl open_ended = ca_list(2);
  open_ended.next_update = 0;
  auto scoped = [](Bytes extension, uint64_t number, bool stale_delta) {
    crlb::Crl c = ca_list(number);
    c.extensions.push_back(extension);
    if (stale_delta) {
      c.extensions.push_back(crlb::delta_ext(1));
      c.entries = {crlb::entry(5, 1)};
      c.this_update = kNow - 3 * kDay;
      c.next_update = kNow - 2 * kDay;
    }
    return crlb::build(c);
  };
  crlb::Idp ca_only;
  ca_only.only_ca = true;
  const Bytes idp = crlb::idp_ext(ca_only);
  const Bytes key_id = crlb::aki_ext(Bytes(20, 7));
  /* An indirect list, number 2 over number 1, that enters serial 9 under the
   * issuer "other" and again under @p second. */
  auto indirect = [&](uint64_t number, const Bytes & second) {
    crlb::Crl c = ca_list(number);
    crlb::Idp i;
    i.indirect = true;
    c.extensions.push_back(crlb::idp_ext(i));
    c.entries = named;
    if (number == 2) {
      crlb::Entry one = crlb::entry(9);
      one.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
      crlb::Entry two = crlb::entry(9);
      two.cert_issuer = second;
      c.entries = {one, two};
    }
    return crlb::build(c);
  };
  struct Case {
    const char * what;
    Bytes older;
    Bytes newer;
    unsigned older_origin;
    unsigned newer_origin;
    size_t left;
  };
  const unsigned L = GCERT_STORE_LOADED;
  const unsigned F = GCERT_STORE_FETCHED;
  const Case cases[] = {
      {"in force", list_no("ca", 1, named, 0), list_no("ca", 2, {}, 0), F, F, 1},
      {"both stale", list_no("ca", 1, named, 4), list_no("ca", 2, named, 2), F, F, 2},
      {"stale over fresh", list_no("ca", 1, named, 0), list_no("ca", 2, named, 2), F, F, 2},
      {"not yet valid", list_no("ca", 1, named, 0), crlb::build(early), F, F, 2},
      {"critical extension", list_no("ca", 1, named, 0), crlb::build(odd), F, F, 2},
      {"critical entry extension", list_no("ca", 1, named, 0), crlb::build(odd_entry), F, F, 2},
      {"certificateIssuer, not indirect", list_no("ca", 1, named, 0),
          list_no("ca", 2, {foreign}, 0), F, F, 2},
      {"a certificate twice", list_no("ca", 1, named, 0),
          list_no("ca", 2, {crlb::entry(9), crlb::entry(9)}, 0), F, F, 2},
      {"one serial of two issuers", indirect(1, {}),
          indirect(2, crlb::names({pki::gn_dir(pki::name("third"))})), F, F, 1},
      {"a certificate twice, its issuer written two ways", indirect(1, {}),
          indirect(2, crlb::names({pki::gn_uri("http://ca.example/"),
              pki::gn_dir(pki::name("other"))})), F, F, 2},
      {"in force by a skew only", list_no("ca", 1, named, 0), crlb::build(skewed), F, F, 2},
      {"still in force by a skew only", list_no("ca", 1, named, 0), crlb::build(just_past), F, F,
          2},
      {"in force by an age limit only", list_no("ca", 1, named, 0), crlb::build(open_ended), F, F,
          2},
      {"a stale delta, a complete list of another scope", scoped(idp, 2, true),
          list_no("ca", 3, {}, 0), F, F, 2},
      {"... of its scope", scoped(idp, 2, true), scoped(idp, 3, false), F, F, 1},
      {"a stale delta, a complete list of another key identifier", scoped(key_id, 2, true),
          list_no("ca", 3, {}, 0), F, F, 2},
      {"... of its key identifier", scoped(key_id, 2, true), scoped(key_id, 3, false), F, F, 1},
      {"fetched over loaded", list_no("ca", 1, named, 0), list_no("ca", 2, {}, 0), L, F, 2},
      {"fetched over a stale loaded", list_no("ca", 1, named, 2), list_no("ca", 2, {}, 0), L, F,
          1},
      {"a complete list over a stale delta", list_no("ca", 2, named, 2, 1),
          list_no("ca", 2, {}, 0), F, F, 1},
      {"an older complete list", list_no("ca", 3, named, 2, 1), list_no("ca", 2, {}, 0), F, F, 2},
      {"no numbers", undated(named, 3), undated({}, 0), F, F, 1},
      {"no numbers, one issued later expired", undated({}, 5, 9), undated(named, 3), F, F, 2},
      {"no numbers, issued together", undated(named, 0), undated({}, 0), F, F, 2},
      {"a number on one", list_no("ca", 1, named, 2), undated({}, 0), F, F, 2},
      {"a number on the other", undated(named, 3), list_no("ca", 1, {}, 0), F, F, 2},
      {"a delta over one of its base that revokes", list_no("ca", 2, named, 0, 1),
          list_no("ca", 3, {}, 0, 1), F, F, 2},
      {"... and repeats it", list_no("ca", 2, named, 0, 1), list_no("ca", 3, named, 0, 1), F, F, 1},
      {"... and one that revokes nothing", list_no("ca", 2, {}, 0, 1), list_no("ca", 3, {}, 0, 1),
          F, F, 1},
      {"one with a hold", list_no("ca", 2, named, 0, 1),
          list_no("ca", 3, {crlb::entry(5, 6)}, 0, 1), F, F, 2},
      {"a hold over a hold", list_no("ca", 2, {crlb::entry(5, 6)}, 0, 1),
          list_no("ca", 3, {crlb::entry(5, 6)}, 0, 1), F, F, 1},
      {"over a delta in force", list_no("ca", 2, named, 0, 1), list_no("ca", 2, {}, 0), F, F, 2},
  };
  for (const Case & c : cases) {
    for (int flip = 0; flip < 2; flip++) {
      SCOPED_TRACE(::testing::Message() << c.what << " " << flip);
      Store st;
      std::vector<GCERT_RevEntry *> held;
      GCERT_RevEntry * a = add_held(st.s, c.older, c.older_origin, held);
      GCERT_RevEntry * b = add_held(st.s, c.newer, c.newer_origin, held);
      gcert_revstore_memo_put(st.s, flip ? b : a, k, 1, kNow);
      gcert_revstore_memo_put(st.s, flip ? a : b, k, 1, kNow);
      EXPECT_EQ(st.stats().entries, c.left);
      if (c.left == 1) {
        EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{c.newer});
      }
      gcert_revstore_unref(st.s, held.data(), held.size());
    }
  }
  /* A list that was not yet valid supersedes once it is, when its signature
   * is next asked about. */
  Store st;
  std::vector<GCERT_RevEntry *> held;
  GCERT_RevEntry * a = add_held(st.s, list_no("ca", 1, named, 0), F, held);
  GCERT_RevEntry * b = add_held(st.s, crlb::build(early), F, held);
  gcert_revstore_memo_put(st.s, a, k, 1, kNow);
  gcert_revstore_memo_put(st.s, b, k, 1, kNow);
  int ok = 0;
  EXPECT_EQ(gcert_revstore_memo_get(st.s, b, k, kNow, &ok), 1);
  EXPECT_EQ(st.stats().entries, 2u);
  EXPECT_EQ(gcert_revstore_memo_get(st.s, b, k, early.this_update, &ok), 1);
  EXPECT_EQ(ok, 1);
  EXPECT_EQ(st.stats().entries, 1u);
  gcert_revstore_unref(st.s, held.data(), held.size());
}

TEST(RevStore, SignatureMemo) {
  Store st;
  int stored = -1;
  Bytes der = crlb::build(ca_list());
  GCERT_RevEntry * e = nullptr;
  ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, der.data(), der.size(),
      GCERT_STORE_LOADED, kNow, &stored, nullptr, 0, &e), GCERT_OK);
  ASSERT_NE(e, nullptr);
  unsigned char k1[32], k2[32];
  std::memset(k1, 1, sizeof k1);
  std::memset(k2, 2, sizeof k2);
  int ok = -1;
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k1, kNow, &ok), 0);
  gcert_revstore_memo_put(st.s, e, k1, 1, kNow);
  gcert_revstore_memo_put(st.s, e, k2, 0, kNow);
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k1, kNow, &ok), 1);
  EXPECT_EQ(ok, 1);
  EXPECT_EQ(gcert_revstore_memo_get(st.s, e, k2, kNow, &ok), 1);
  EXPECT_EQ(ok, 0);
  /* More keys than slots: the oldest is forgotten, never a wrong answer. */
  for (unsigned char i = 3; i < 20; i++) {
    unsigned char k[32];
    std::memset(k, i, sizeof k);
    gcert_revstore_memo_put(st.s, e, k, 0, kNow);
  }
  if (gcert_revstore_memo_get(st.s, e, k1, kNow, &ok)) {
    EXPECT_EQ(ok, 1);
  }
  /* The same bytes added again hand back the same entry. */
  GCERT_RevEntry * again = nullptr;
  ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, der.data(), der.size(),
      GCERT_STORE_FETCHED, kNow, &stored, nullptr, 0, &again), GCERT_OK);
  EXPECT_EQ(stored, 0);
  EXPECT_EQ(again, e);
  GCERT_RevEntry * refs[2] = {e, again};
  gcert_revstore_unref(st.s, refs, 2);
}

namespace {

/* An allocator that knows which blocks are live. */
struct Live {
  std::map<const void *, size_t> blocks;  /* each live block and its size */
  size_t calls = 0;
  size_t fail_at = 0;
  /* How many live blocks hold @p p (the library may hand out a pointer
   * inside a block it allocated). */
  size_t holds(const void * p) const {
    auto it = blocks.upper_bound(p);
    if (it == blocks.begin()) return 0;
    --it;
    const unsigned char * b = static_cast<const unsigned char *>(it->first);
    return static_cast<const unsigned char *>(p) < b + it->second ? 1 : 0;
  }
};

GCERT_Allocator live_alloc(Live * l) {
  auto m = [](void * ctx, size_t n) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::malloc(n == 0 ? 1 : n);
    if (p) c->blocks[p] = n == 0 ? 1 : n;
    return p;
  };
  auto ca = [](void * ctx, size_t a, size_t b) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::calloc(a == 0 ? 1 : a, b == 0 ? 1 : b);
    if (p) c->blocks[p] = (a == 0 ? 1 : a) * (b == 0 ? 1 : b);
    return p;
  };
  auto r = [](void * ctx, void * old, size_t n) -> void * {
    auto * c = static_cast<Live *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::realloc(old, n == 0 ? 1 : n);
    if (p) {
      c->blocks.erase(old);
      c->blocks[p] = n == 0 ? 1 : n;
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
    EXPECT_EQ(live.holds(der), 1u);
    EXPECT_EQ(Bytes(der, der + len), first);
    EXPECT_EQ(gcert_reventry_crl(held[0])->issuer_len, name.size());
    gcert_revstore_release(st.s, held, n);
    /* Freed with its last reference. */
    EXPECT_EQ(live.holds(der), 0u);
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
    EXPECT_EQ(live.holds(der), 1u);
    gcert_revstore_release(st.s, held, n);
    EXPECT_EQ(live.holds(der), 0u);
  }
  EXPECT_TRUE(live.blocks.empty());
}

TEST(RevStore, TheTablesGrowAndEveryEntryIsStillFound) {
  /* Each of the store's three hash tables starts at 64 buckets and doubles
   * when its count reaches the size: the entries by digest, the CRL issuers
   * by name, and the OCSP SingleResponses by serial. 133 lists from as many
   * issuers grow the first two twice, and two responses with 200
   * SingleResponses each grow the third twice; every entry is then found by each
   * index, so a rehash that loses or misfiles one fails here. An issuer's
   * name is also found by comparing it with each group's (RFC 5280 7.1),
   * so a misfiled name still finds its lists but gains a second alias with
   * each list added under it: a second list for each issuer must add the
   * same number of blocks for every issuer. */
  Ocsp w;
  Live live;
  GCERT_Allocator alloc = live_alloc(&live);
  Store st(nullptr, &alloc);
  int stored = -1;
  const int lists = 2 * 64 + 5;
  std::vector<Bytes> ders;
  for (int i = 0; i < lists; i++) {
    crlb::Crl c = ca_list(1);
    c.issuer = pki::name("ca" + std::to_string(i));
    ders.push_back(crlb::build(c));
    ASSERT_EQ(st.add_crl(ders.back(), GCERT_STORE_FETCHED, &stored), GCERT_OK) << i;
    EXPECT_EQ(stored, 1) << i;
  }
  for (int i = 0; i < lists; i++) {
    std::vector<Bytes> found = st.crls("ca" + std::to_string(i));
    ASSERT_EQ(found.size(), 1u) << i;
    EXPECT_EQ(found[0], ders[i]) << i;
    /* The digest index finds each again: the same bytes store nothing. */
    ASSERT_EQ(st.add_crl(ders[i], GCERT_STORE_FETCHED, &stored), GCERT_OK) << i;
    EXPECT_EQ(stored, 0) << i;
  }
  EXPECT_EQ(st.crls("ca" + std::to_string(lists)).size(), 0u);
  long first_delta = 0;
  for (int i = 0; i < lists; i++) {
    crlb::Crl c = ca_list(2);
    c.issuer = pki::name("ca" + std::to_string(i));
    const Bytes newer = crlb::build(c);
    const long before = static_cast<long>(live.blocks.size());
    ASSERT_EQ(st.add_crl(newer, GCERT_STORE_FETCHED, &stored), GCERT_OK) << i;
    EXPECT_EQ(stored, 1) << i;
    const long delta = static_cast<long>(live.blocks.size()) - before;
    if (i == 0) {
      first_delta = delta;
    }
    EXPECT_EQ(delta, first_delta) << "issuer " << i << " gained a block the first did not";
    /* Both lists are kept (insertion supersedes nothing). */
    std::vector<Bytes> found = st.crls("ca" + std::to_string(i));
    ASSERT_EQ(found.size(), 2u) << i;
    EXPECT_TRUE(found[0] == newer || found[1] == newer) << i;
  }
  /* Two responses of 200 SingleResponses each (the default cap is 256):
   * serials 0x10nn and 0x20nn. */
  const size_t serials = 200;
  ocspb::Response r = w.about(w.leaf.x);
  const ocspb::Single model = r.singles[0];
  for (unsigned high : {0x10u, 0x20u}) {
    r.singles.clear();
    for (size_t i = 1; i <= serials; i++) {
      ocspb::Single one = model;
      one.serial = Bytes{static_cast<unsigned char>(high), static_cast<unsigned char>(i)};
      r.singles.push_back(one);
    }
    ASSERT_EQ(st.add_ocsp(ocspb::build(r), GCERT_STORE_FETCHED, &stored), GCERT_OK) << high;
    EXPECT_EQ(stored, 1) << high;
  }
  GCERT_RevCertId id;
  ASSERT_EQ(gcert_revstore_cert_id(&w.leaf.x, &w.ca.x, &id), 1);
  for (unsigned high : {0x10u, 0x20u, 0x30u}) {
    for (size_t i = 0; i <= serials + 1; i++) {
      unsigned char serial[2] = {static_cast<unsigned char>(high), static_cast<unsigned char>(i)};
      id.serial = serial;
      id.serial_len = sizeof serial;
      GCERT_RevEntry ** e = nullptr;
      size_t n = 0;
      ASSERT_EQ(gcert_revstore_find_ocsp(st.s, &id, kNow, &e, &n), GCERT_OK) << i;
      EXPECT_EQ(n, (high == 0x30u || i == 0 || i > serials) ? 0u : 1u) << high << " " << i;
      gcert_revstore_release(st.s, e, n);
    }
  }
  EXPECT_EQ(st.stats().entries, 2 * static_cast<size_t>(lists) + 2);
}

namespace {

/* Leaves 0xa5 in the stack below the caller, where the next call's frame
 * will be, so that a local the library copies without setting shows. */
__attribute__((noinline)) void dirty_the_stack() {
  volatile unsigned char junk[8192];
  for (size_t i = 0; i < sizeof junk; i++) {
    junk[i] = 0xa5;
  }
}

}  // namespace

TEST(RevStore, AWipedBlockHeaderHoldsNothingButItsSize) {
  /* A block the store wipes when it frees it carries a header with its size,
   * the first size_t of a header as wide as max_align_t. The rest of the
   * header is the zeroes calloc gave, not bytes of the stack: those could be
   * anything a caller left there, a key among them. */
  Live live;
  GCERT_Allocator a = live_alloc(&live);
  GCERT_RevocationStore * s = nullptr;
  dirty_the_stack();
  ASSERT_EQ(gcert_revstore_new(nullptr, &a, &s), GCERT_OK);
  const unsigned char * body = reinterpret_cast<const unsigned char *>(s);
  auto it = live.blocks.upper_bound(body);
  ASSERT_NE(it, live.blocks.begin());
  --it;
  const unsigned char * base = static_cast<const unsigned char *>(it->first);
  size_t head = static_cast<size_t>(body - base);
  ASSERT_GT(head, sizeof(size_t));
  ASSERT_LT(head, it->second);
  for (size_t i = sizeof(size_t); i < head; i++) {
    EXPECT_EQ(base[i], 0) << "header byte " << i;
  }
  gcert_revstore_free(s);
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

TEST(RevStore, AFailedGrowthKeepsTheSmallerTable) {
  /* A table's growth is the one allocation an add survives: the doubled
   * table is not made, the smaller one is kept with every entry in it, and
   * only lookups get longer. Each allocation of the add that grows the
   * tables fails in turn: the 65th list from the 65th issuer grows the name
   * and digest tables, and one response with 65 SingleResponses the serial
   * table. Either the add fails whole with GCERT_ERR_OOM, or it succeeds,
   * and everything added is found. */
  Ocsp w;
  const int lists = 65;
  std::vector<Bytes> ders;
  for (int i = 0; i < lists + 1; i++) {
    crlb::Crl c = ca_list(1);
    c.issuer = pki::name("ca" + std::to_string(i));
    ders.push_back(crlb::build(c));
  }
  size_t survived = 0;
  bool done = false;
  for (size_t at = 1; !done; at++) {
    Live live;
    GCERT_Allocator a = live_alloc(&live);
    do {
      Store st(nullptr, &a);
      int stored = -1;
      for (int i = 0; i + 1 < lists; i++) {
        ASSERT_EQ(st.add_crl(ders[i], GCERT_STORE_FETCHED, &stored), GCERT_OK) << i;
      }
      live.fail_at = live.calls + at;
      GCERT_Result r = st.add_crl(ders[lists - 1], GCERT_STORE_FETCHED, &stored);
      const bool failed = live.calls >= live.fail_at;
      live.fail_at = 0;
      if (r == GCERT_ERR_OOM) {
        EXPECT_EQ(stored, 0) << at;
        EXPECT_EQ(st.stats().entries, static_cast<size_t>(lists - 1)) << at;
        continue;
      }
      ASSERT_EQ(r, GCERT_OK) << at;
      EXPECT_EQ(stored, 1) << at;
      if (failed) {
        survived++;
      }
      /* The 66th list grows what failed to grow; then each is found. */
      ASSERT_EQ(st.add_crl(ders[lists], GCERT_STORE_FETCHED, &stored), GCERT_OK) << at;
      for (int i = 0; i <= lists; i++) {
        std::vector<Bytes> found = st.crls("ca" + std::to_string(i));
        ASSERT_EQ(found.size(), 1u) << at << " " << i;
        EXPECT_EQ(found[0], ders[i]) << at << " " << i;
        ASSERT_EQ(st.add_crl(ders[i], GCERT_STORE_FETCHED, &stored), GCERT_OK) << at;
        EXPECT_EQ(stored, 0) << at << " " << i;
      }
      EXPECT_EQ(st.stats().entries, static_cast<size_t>(lists + 1)) << at;
      done = !failed;  /* every allocation of the add has been failed once */
    } while (false);
    EXPECT_TRUE(live.blocks.empty()) << at;
  }
  EXPECT_EQ(survived, 3u) << "the name table's growth, the digest table's and the scope table's";

  /* The serial table: 65 SingleResponses in one response. */
  ocspb::Response resp = w.about(w.leaf.x);
  const ocspb::Single model = resp.singles[0];
  resp.singles.clear();
  for (unsigned i = 1; i <= 65; i++) {
    ocspb::Single one = model;
    one.serial = Bytes{0x10, static_cast<unsigned char>(i)};
    resp.singles.push_back(one);
  }
  const Bytes many = ocspb::build(resp);
  GCERT_RevCertId id;
  ASSERT_EQ(gcert_revstore_cert_id(&w.leaf.x, &w.ca.x, &id), 1);
  survived = 0;
  done = false;
  for (size_t at = 1; !done; at++) {
    Live live;
    GCERT_Allocator a = live_alloc(&live);
    do {
      Store st(nullptr, &a);
      int stored = -1;
      live.fail_at = live.calls + at;
      GCERT_Result r = st.add_ocsp(many, GCERT_STORE_FETCHED, &stored);
      const bool failed = live.calls >= live.fail_at;
      live.fail_at = 0;
      if (r == GCERT_ERR_OOM) {
        EXPECT_EQ(stored, 0) << at;
        EXPECT_EQ(st.stats().entries, 0u) << at;
        continue;
      }
      ASSERT_EQ(r, GCERT_OK) << at;
      EXPECT_EQ(stored, 1) << at;
      if (failed) {
        survived++;
      }
      for (unsigned i = 0; i <= 66; i++) {
        unsigned char serial[2] = {0x10, static_cast<unsigned char>(i)};
        id.serial = serial;
        id.serial_len = sizeof serial;
        GCERT_RevEntry ** e = nullptr;
        size_t n = 0;
        ASSERT_EQ(gcert_revstore_find_ocsp(st.s, &id, kNow, &e, &n), GCERT_OK) << at;
        EXPECT_EQ(n, (i == 0 || i > 65) ? 0u : 1u) << at << " " << i;
        gcert_revstore_release(st.s, e, n);
      }
      done = !failed;
    } while (false);
    EXPECT_TRUE(live.blocks.empty()) << at;
  }
  EXPECT_EQ(survived, 1u) << "the serial table's growth";
}

TEST(RevStore, ListsOfOneIdpOrOneKeySupersede) {
  /* Two lists of one issuer supersede by cRLNumber only within one scope:
   * the same issuingDistributionPoint and the same authorityKeyIdentifier,
   * compared by their bytes. Equal, the lesser number leaves; different,
   * both stay. */
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  crlb::Idp part1;
  part1.name = crlb::full({pki::gn_uri("http://ca.example/part1")});
  crlb::Idp part2;
  part2.name = crlb::full({pki::gn_uri("http://ca.example/part2")});
  const Bytes key_a(4, 0xaa);
  const Bytes key_b(4, 0xbb);
  struct Case {
    Bytes ext1, ext2;
    size_t left;
    const char * what;
  } cases[] = {
    {crlb::idp_ext(part1), crlb::idp_ext(part1), 1, "one IDP"},
    {crlb::idp_ext(part1), crlb::idp_ext(part2), 2, "two IDPs"},
    {crlb::aki_ext(key_a), crlb::aki_ext(key_a), 1, "one AKI"},
    {crlb::aki_ext(key_a), crlb::aki_ext(key_b), 2, "two AKIs"},
  };
  for (const Case & c : cases) {
    Store st;
    std::vector<GCERT_RevEntry *> held;
    crlb::Crl one = ca_list(1);
    one.extensions.push_back(c.ext1);
    crlb::Crl two = ca_list(2);
    two.extensions.push_back(c.ext2);
    const Bytes n2 = crlb::build(two);
    GCERT_RevEntry * e1 = add_held(st.s, crlb::build(one), GCERT_STORE_FETCHED, held);
    GCERT_RevEntry * e2 = add_held(st.s, n2, GCERT_STORE_FETCHED, held);
    gcert_revstore_memo_put(st.s, e1, k, 1, kNow);
    gcert_revstore_memo_put(st.s, e2, k, 1, kNow);
    EXPECT_EQ(st.stats().entries, c.left) << c.what;
    std::vector<Bytes> found = st.crls("ca");
    EXPECT_EQ(found.size(), c.left) << c.what;
    if (c.left == 1) {
      EXPECT_EQ(found, std::vector<Bytes>{n2}) << c.what;
    }
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
}

TEST(RevStore, AMalformedSingleResponseIsRefused) {
  /* gcert_ocsp_parse reads the responses SEQUENCE without walking it; the
   * store reads each SingleResponse (RFC 6960 4.2.1) to index it, and one
   * that is not well formed refuses the whole response, with nothing kept
   * and nothing left allocated. */
  Ocsp w;
  Live live;
  GCERT_Allocator a = live_alloc(&live);
  {
    Store st(nullptr, &a);
    const size_t base = live.blocks.size();
    int stored = -1;
    /* nextUpdate before thisUpdate. */
    ocspb::Response backwards = w.about(w.leaf.x);
    backwards.singles[0].this_update = kNow;
    backwards.singles[0].next_update = kNow - 3600;
    /* An INTEGER where the second SingleResponse should be: the same bytes
     * under another tag. */
    ocspb::Response two = w.about(w.leaf.x);
    two.singles.push_back(ocspb::single_for(w.ca.x, w.leaf2.x));
    Bytes integer = ocspb::build(two);
    const Bytes second = ocspb::single(two.singles[1]);
    auto at = std::search(integer.begin(), integer.end(), second.begin(), second.end());
    ASSERT_NE(at, integer.end());
    *at = 0x02;
    for (const Bytes & der : {ocspb::build(backwards), integer}) {
      GCERT_Ocsp parsed;
      ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &parsed), GCERT_OK);
      stored = -1;
      EXPECT_EQ(st.add_ocsp(der, GCERT_STORE_FETCHED, &stored), GCERT_ERR_CORRUPT);
      EXPECT_EQ(stored, 0);
      EXPECT_EQ(st.stats().entries, 0u);
      EXPECT_EQ(live.blocks.size(), base);
    }
    /* The control: both answers well formed. */
    ASSERT_EQ(st.add_ocsp(ocspb::build(two), GCERT_STORE_FETCHED, &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
    EXPECT_EQ(w.find(st.s, w.leaf2.x), 1u);
  }
  EXPECT_TRUE(live.blocks.empty());
}

TEST(RevStore, NineAnswersForOneCertificate) {
  /* A lookup's result starts with room for eight and grows: nine unexpired
   * lists of one issuer, and nine responses about one certificate, are each
   * returned once. When the result's allocation fails, first or on growth,
   * the lookup is GCERT_ERR_OOM with nothing returned and every reference it
   * took handed back, so that an expired entry is still freed. */
  Ocsp w;
  Live live;
  GCERT_Allocator a = live_alloc(&live);
  {
    Store st(nullptr, &a);
    int stored = -1;
    std::vector<Bytes> lists;
    std::vector<Bytes> answers;
    for (uint64_t i = 1; i <= 9; i++) {
      lists.push_back(crlb::build(ca_list(i)));
      ASSERT_EQ(st.add_crl(lists.back(), GCERT_STORE_FETCHED, &stored), GCERT_OK);
      ASSERT_EQ(stored, 1);
      ocspb::Response r = w.about(w.leaf.x);
      r.produced_at = kNow - 60 - static_cast<int64_t>(i);
      answers.push_back(ocspb::build(r));
      ASSERT_EQ(st.add_ocsp(answers.back(), GCERT_STORE_FETCHED, &stored), GCERT_OK);
      ASSERT_EQ(stored, 1);
    }
    std::vector<Bytes> found = st.crls("ca");
    ASSERT_EQ(found.size(), 9u);
    for (const Bytes & l : lists) {
      EXPECT_EQ(std::count(found.begin(), found.end(), l), 1);
    }
    GCERT_RevCertId id;
    ASSERT_EQ(gcert_revstore_cert_id(&w.leaf.x, &w.ca.x, &id), 1);
    GCERT_RevEntry ** e = nullptr;
    size_t n = 0;
    ASSERT_EQ(gcert_revstore_find_ocsp(st.s, &id, kNow, &e, &n), GCERT_OK);
    ASSERT_EQ(n, 9u);
    std::vector<const unsigned char *> blocks;
    for (size_t i = 0; i < n; i++) {
      size_t len = 0;
      const unsigned char * d = gcert_reventry_der(e[i], &len);
      EXPECT_EQ(std::count(answers.begin(), answers.end(), Bytes(d, d + len)), 1);
      blocks.push_back(d);
    }
    gcert_revstore_release(st.s, e, n);
    Bytes name = pki::name("ca");
    const unsigned char * names[1] = {name.data()};
    size_t lens[1] = {name.size()};
    ASSERT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &e, &n), GCERT_OK);
    for (size_t i = 0; i < n; i++) {
      size_t len = 0;
      blocks.push_back(gcert_reventry_der(e[i], &len));
    }
    gcert_revstore_release(st.s, e, n);
    /* The first allocation, then the growth. */
    for (size_t at = 1; at <= 2; at++) {
      live.fail_at = live.calls + at;
      e = reinterpret_cast<GCERT_RevEntry **>(1);
      n = 7;
      EXPECT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &e, &n), GCERT_ERR_OOM)
          << at;
      EXPECT_EQ(e, nullptr);
      EXPECT_EQ(n, 0u);
      live.fail_at = live.calls + at;
      e = reinterpret_cast<GCERT_RevEntry **>(1);
      n = 7;
      EXPECT_EQ(gcert_revstore_find_ocsp(st.s, &id, kNow, &e, &n), GCERT_ERR_OOM) << at;
      EXPECT_EQ(e, nullptr);
      EXPECT_EQ(n, 0u);
      live.fail_at = 0;
    }
    /* Nothing is still referenced: expired, every entry is freed at once. */
    EXPECT_EQ(gcert_revstore_expire(st.s, kNow + 30 * kDay), 18u);
    EXPECT_EQ(st.stats().entries, 0u);
    for (const unsigned char * d : blocks) {
      EXPECT_EQ(live.holds(d), 0u);
    }
  }
  EXPECT_TRUE(live.blocks.empty());
}

TEST(RevStore, AnAnswerAboutAnotherIssuerIsNotFound) {
  /* An OCSP CertID names the certificate by its issuer's key and name
   * hashes as well as its serial (RFC 6960 4.1.1): an answer for the same
   * serial under another key, or another name, is not about it. */
  Ocsp w;
  Store st;
  int stored = -1;
  const pki::Key other_key = pki::key(0x33);
  ocspb::Cert other{pki::root("other", other_key)};
  ocspb::Response wrong_key = w.about(w.leaf.x);
  wrong_key.singles[0].key_hash =
      ocspb::digest(GSEC_HMAC_SHA1, other.x.key_bits, other.x.key_bits_len);
  ocspb::Response wrong_name = w.about(w.leaf.x);
  wrong_name.singles[0].name_hash =
      ocspb::digest(GSEC_HMAC_SHA1, other.x.subject, other.x.subject_len);
  ASSERT_EQ(st.add_ocsp(ocspb::build(wrong_key), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(stored, 1);
  EXPECT_EQ(w.find(st.s, w.leaf.x), 0u) << "another key";
  ASSERT_EQ(st.add_ocsp(ocspb::build(wrong_name), GCERT_STORE_FETCHED, &stored), GCERT_OK);
  ASSERT_EQ(stored, 1);
  EXPECT_EQ(w.find(st.s, w.leaf.x), 0u) << "another name";
  /* The control. */
  ASSERT_EQ(st.add_ocsp(ocspb::build(w.about(w.leaf.x)), GCERT_STORE_FETCHED, &stored),
      GCERT_OK);
  EXPECT_EQ(w.find(st.s, w.leaf.x), 1u);
}

/* Refused by the bound on one list, or for want of memory at any
 * allocation, a verified newcomer leaves the older evidence marked; the bytes
 * already held are not made old by themselves, and nothing unverified marks. */
TEST(RevStore, ARefusedNewcomerMarksWhateverTheStoreRanOutOf) {
  Ocsp w;
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  auto say = [&](int64_t at, bool revoked) {
    ocspb::Response r = w.about(w.leaf.x);
    r.singles.push_back(ocspb::single_for(w.ca.x, w.leaf2.x));
    for (auto & one : r.singles) {
      one.this_update = at;
    }
    if (revoked) {
      r.singles[0].status = GCERT_OCSP_REVOKED;
      r.singles[0].reason = 1;
    }
    return ocspb::build(r);
  };
  crlb::Crl longer = ca_list(8);
  for (int i = 0; i < 40; i++) {
    longer.entries.push_back(crlb::entry(1000 + i, 6));
  }
  const Bytes first[] = {crlb::build(ca_list(7)), say(kNow - 3600, false)};
  const Bytes then[] = {crlb::build(longer), say(kNow - 60, true)};
  const unsigned kinds[] = {GCERT_EVIDENCE_CRL, GCERT_EVIDENCE_OCSP};
  for (int kind = 0; kind < 2; kind++) {
    for (int verified = 0; verified < 2; verified++) {
      for (int again = 0; again < 2; again++) {   /* the bytes held already */
        size_t failed = 0;
        bool done = false;
        for (size_t at = 0; at < 64 && !done; at++) {   /* 0: the bound, and memory enough */
          SCOPED_TRACE(::testing::Message() << kind << verified << again << " " << at);
          GCERT_Limits lim;
          gcert_limits_default(&lim);
          if (at == 0 && !again) {
            lim.max_crl_bytes = static_cast<uint32_t>(first[0].size());
          }
          Live live;
          GCERT_Allocator a = live_alloc(&live);
          Store st(&lim, &a);
          const Bytes & old = again ? then[kind] : first[kind];
          GCERT_RevEntry * one = nullptr;
          GCERT_Result r = gcert_revstore_add(st.s, kinds[kind], old.data(), old.size(),
              GCERT_STORE_FETCHED, kNow, nullptr, verified ? k : nullptr, 0, &one);
          ASSERT_EQ(r, GCERT_OK);
          if (at != 0) {
            live.fail_at = live.calls + at;
          }
          GCERT_RevEntry * two = nullptr;
          r = gcert_revstore_add(st.s, kinds[kind], then[kind].data(), then[kind].size(),
              GCERT_STORE_FETCHED, kNow, nullptr, verified ? k : nullptr, 0, verified ? &two : nullptr);
          live.fail_at = 0;
          if (r != GCERT_OK) {
            EXPECT_EQ(r, at == 0 ? GCERT_ERR_LIMIT : GCERT_ERR_OOM);
            EXPECT_EQ(two, nullptr);
            EXPECT_EQ(gcert_revstore_outdated(st.s, one), verified && !again);
            failed += at != 0;
          } else if (at != 0) {
            done = true;
            EXPECT_EQ(gcert_revstore_outdated(st.s, one), 0);
          } else {
            EXPECT_TRUE(again || kind == 1) << "the bound refuses the longer list";
          }
          gcert_revstore_unref(st.s, &one, 1);
          if (two != nullptr) {
            gcert_revstore_unref(st.s, &two, 1);
          }
        }
        EXPECT_TRUE(done);
        EXPECT_GE(failed, 3u);
      }
    }
  }
}

TEST(RevStore, ASupersededListNoOneHoldsIsFreedAtOnce) {
  /* #2 verified and was handed back; then #3 of the same scope verifies by
   * the same key. #2 leaves the store and, held by no one, is freed then,
   * not at the next expiry or eviction. */
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  Live live;
  GCERT_Allocator a = live_alloc(&live);
  {
    Store st(nullptr, &a);
    std::vector<GCERT_RevEntry *> held;
    const Bytes n3 = crlb::build(ca_list(3));
    GCERT_RevEntry * e2 = add_held(st.s, crlb::build(ca_list(2)), GCERT_STORE_FETCHED, held);
    size_t len = 0;
    const unsigned char * der2 = gcert_reventry_der(e2, &len);
    gcert_revstore_memo_put(st.s, e2, k, 1, kNow);
    gcert_revstore_unref(st.s, held.data(), 1);
    EXPECT_EQ(live.holds(der2), 1u) << "still in the store";
    GCERT_RevEntry * e3 = add_held(st.s, n3, GCERT_STORE_FETCHED, held);
    gcert_revstore_memo_put(st.s, e3, k, 1, kNow);
    EXPECT_EQ(live.holds(der2), 0u);
    EXPECT_EQ(st.stats().entries, 1u);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{n3});
    gcert_revstore_unref(st.s, held.data() + 1, 1);
  }
  EXPECT_TRUE(live.blocks.empty());
}

/* A key that verified a list says nothing of its signer, which may be revoked.
 * Until a check accepts it, it replaces, repeats and outdates nothing. */
TEST(RevStore, WhatNoCheckAcceptedTakesNoPlace) {
  unsigned char k[32];
  std::memset(k, 1, sizeof k);
  const std::vector<crlb::Entry> named = {crlb::entry(5, 1)};
  const Bytes older = list_no("ca", 3, named, 0);
  const Bytes later = list_no("ca", 9, {}, 0);
  /* Added without a check, and then verified by @p k. */
  auto raw = [&](Store & st, const std::string & cn, const Bytes & der) {
    EXPECT_EQ(st.add_crl(der, GCERT_STORE_FETCHED, nullptr), GCERT_OK);
    const Bytes name = pki::name(cn);
    const unsigned char * names[1] = {name.data()};
    const size_t lens[1] = {name.size()};
    GCERT_RevEntry ** found = nullptr;
    size_t n = 0;
    EXPECT_EQ(gcert_revstore_find_crls(st.s, names, lens, 1, kNow, &found, &n), GCERT_OK);
    GCERT_RevEntry * e = nullptr;
    for (size_t i = 0; i < n; i++) {
      size_t len = 0;
      const unsigned char * d = gcert_reventry_der(found[i], &len);
      if (Bytes(d, d + len) == der) {
        std::swap(e, found[i]);
      }
    }
    gcert_revstore_release(st.s, found, n);
    EXPECT_NE(e, nullptr);
    gcert_revstore_memo_put(st.s, e, k, 1, kNow);
    return e;
  };
  {
    SCOPED_TRACE("replaces");
    Store st;
    std::vector<GCERT_RevEntry *> held;
    gcert_revstore_memo_put(st.s, add_held(st.s, older, GCERT_STORE_FETCHED, held), k, 1, kNow);
    held.push_back(raw(st, "ca", later));
    int ok = 0;
    EXPECT_EQ(gcert_revstore_memo_get(st.s, held[1], k, kNow, &ok), 1);
    EXPECT_EQ(st.stats().entries, 2u);
    /* Nor is what comes in with its key refused for it. */
    GCERT_RevEntry * between = nullptr;
    const Bytes next = list_no("ca", 4, named, 0);
    EXPECT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, next.data(), next.size(),
        GCERT_STORE_FETCHED, kNow, nullptr, k, 0, &between), GCERT_OK);
    EXPECT_NE(between, nullptr);
    if (between != nullptr) {
      held.push_back(between);
    }
    EXPECT_EQ(st.stats().entries, 2u) << "that one was accepted, and replaces the first";
    gcert_revstore_accept(st.s, held[1], kNow);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{later});
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
  {
    SCOPED_TRACE("held already when a check brings it");
    Store st;
    std::vector<GCERT_RevEntry *> held;
    gcert_revstore_memo_put(st.s, add_held(st.s, older, GCERT_STORE_FETCHED, held), k, 1, kNow);
    held.push_back(raw(st, "ca", later));
    EXPECT_EQ(st.stats().entries, 2u);
    GCERT_RevEntry * again = nullptr;
    ASSERT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_CRL, later.data(), later.size(),
        GCERT_STORE_FETCHED, kNow, nullptr, k, 0, &again), GCERT_OK);
    EXPECT_EQ(again, held[1]);
    held.push_back(again);
    gcert_revstore_memo_put(st.s, again, k, 1, kNow);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{later});
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
  {
    SCOPED_TRACE("repeats a list");
    Store st;
    std::vector<GCERT_RevEntry *> held;
    gcert_revstore_memo_put(st.s, add_held(st.s, list_no("ca", 1, named, 6), GCERT_STORE_FETCHED,
        held), k, 1, kNow);
    held.push_back(raw(st, "ca", list_no("ca", 2, named, 4)));
    EXPECT_EQ(gcert_revstore_expire(st.s, kNow), 0u);
    /* A later accepted one repeats both. */
    gcert_revstore_memo_put(st.s, add_held(st.s, list_no("ca", 3, named, 2), GCERT_STORE_FETCHED,
        held), k, 1, kNow);
    EXPECT_EQ(gcert_revstore_expire(st.s, kNow), 2u);
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
  {
    SCOPED_TRACE("repeats an answer");
    Ocsp w;
    auto answer = [&](int days) {
      ocspb::Response r = w.about(w.leaf.x);
      r.singles[0].status = GCERT_OCSP_REVOKED;
      r.singles[0].reason = 1;
      r.singles[0].this_update = kNow - (days + 1) * kDay;
      r.singles[0].next_update = kNow - days * kDay;
      return ocspb::build(r);
    };
    const Bytes first = answer(9);
    const Bytes then = answer(2);
    Store st;
    GCERT_RevEntry * one = nullptr;
    EXPECT_EQ(gcert_revstore_add(st.s, GCERT_EVIDENCE_OCSP, first.data(), first.size(),
        GCERT_STORE_FETCHED, kNow, nullptr, k, 0, &one), GCERT_OK);
    EXPECT_EQ(st.add_ocsp(then, GCERT_STORE_FETCHED, nullptr), GCERT_OK);
    GCERT_RevCertId id;
    ASSERT_EQ(gcert_revstore_cert_id(&w.leaf.x, &w.ca.x, &id), 1);
    GCERT_RevEntry ** found = nullptr;
    size_t n = 0;
    ASSERT_EQ(gcert_revstore_find_ocsp(st.s, &id, kNow, &found, &n), GCERT_OK);
    ASSERT_EQ(n, 2u);
    GCERT_RevEntry * two = found[found[0] == one];
    gcert_revstore_memo_put(st.s, two, k, 1, kNow);
    EXPECT_EQ(st.stats().entries, 2u);
    gcert_revstore_accept(st.s, two, kNow);
    EXPECT_EQ(st.stats().entries, 1u);
    gcert_revstore_release(st.s, found, n);
    gcert_revstore_unref(st.s, &one, 1);
  }
  /* A full store: evicted, it marks the older only when accepted. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 2;
  for (int accepted = 0; accepted < 2; accepted++) {
    SCOPED_TRACE(::testing::Message() << "outdates " << accepted);
    Store st(&lim);
    std::vector<GCERT_RevEntry *> held;
    GCERT_RevEntry * one = add_held(st.s, older, GCERT_STORE_LOADED, held);
    gcert_revstore_memo_put(st.s, one, k, 1, kNow);
    held.push_back(raw(st, "ca", later));
    if (accepted) {
      gcert_revstore_accept(st.s, held[1], kNow);
    }
    EXPECT_EQ(st.stats().entries, 2u);
    add_held(st.s, list_no("cb", 1, named, 0), GCERT_STORE_FETCHED, held);
    EXPECT_EQ(st.crls("ca"), std::vector<Bytes>{older});
    EXPECT_EQ(gcert_revstore_outdated(st.s, one), accepted);
    gcert_revstore_unref(st.s, held.data(), held.size());
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
