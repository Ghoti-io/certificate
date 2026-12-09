/**
 * @file
 *
 * The evidence store under several threads at once, for `make test-tsan`:
 * threads adding loaded and fetched CRLs and OCSP responses, threads
 * expiring, threads checking paths against the store (which reads entries,
 * remembers signatures and adds fetched answers), and a bound small enough
 * that adding evicts all the time, so that an entry a check holds is evicted
 * and replaced under it. ThreadSanitizer reports any unsynchronized access;
 * the assertions report a wrong answer under contention.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

using pki::Bytes;
using pki::kDay;
using pki::kNow;

const pki::Key kRootKey = pki::key(0x61);
const pki::Key kCaKey = pki::key(0x62);
const pki::Key kLeafKey = pki::key(0x63);

struct World {
  Bytes root = pki::raw_cert(pki::name("root"), pki::name("root"), kRootKey, kRootKey,
      {pki::ca_extension()}, 1);
  Bytes ca = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension()}, 2);
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey, {}, 5);
};

GCERT_X509 x509(const Bytes & der) {
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  return x;
}

Bytes list(const std::string & cn, const pki::Key & key, uint64_t number,
    std::vector<crlb::Entry> entries = {}, int64_t next = kNow + kDay) {
  crlb::Crl c;
  c.issuer = pki::name(cn);
  c.signer = key;
  c.next_update = next;
  c.entries = entries;
  c.extensions = {crlb::number_ext(number)};
  return crlb::build(c);
}

}  // namespace

TEST(RevStoreThreads, AddExpireEvictAndCheck) {
  World w;
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 6;
  GCERT_RevocationStore * store = nullptr;
  ASSERT_EQ(gcert_revstore_new(&lim, nullptr, &store), GCERT_OK);

  /* The root's list, loaded once: never evicted, so every check of ca
   * finds it whatever the other threads do. */
  int stored = 0;
  Bytes root_list = list("root", kRootKey, 1);
  ASSERT_EQ(gcert_revstore_add_crl(store, root_list.data(), root_list.size(), GCERT_STORE_LOADED,
      kNow, &stored), GCERT_OK);

  /* ca's lists, numbered, for the adders and the checks to fight over; and
   * filler lists from other issuers to keep the store evicting. */
  std::vector<Bytes> ca_lists;
  for (uint64_t n = 1; n <= 40; n++) {
    ca_lists.push_back(list("ca", kCaKey, n));
  }
  std::vector<Bytes> filler;
  for (int i = 0; i < 24; i++) {
    filler.push_back(list("filler" + std::to_string(i), kCaKey, 1, {},
        kNow + (i % 3 == 0 ? 60 : kDay)));
  }
  GCERT_X509 leafx = x509(w.leaf);
  GCERT_X509 cax = x509(w.ca);
  std::vector<Bytes> responses;
  for (int i = 0; i < 8; i++) {
    ocspb::Response r;
    r.responder_id = ocspb::by_subject(cax);
    r.signer = kCaKey;
    r.singles.push_back(ocspb::single_for(cax, leafx));
    r.singles[0].this_update = kNow - 3600 - i;
    responses.push_back(ocspb::build(r));
  }

  std::atomic<bool> stop{false};
  std::atomic<int> failures{0};
  std::vector<std::thread> threads;

  /* Adders. */
  for (int t = 0; t < 2; t++) {
    threads.emplace_back([&, t]() {
      for (int round = 0; round < 200 && !stop.load(); round++) {
        int s = 0;
        const Bytes & c = ca_lists[(round * 7 + t) % ca_lists.size()];
        GCERT_Result r = gcert_revstore_add_crl(store, c.data(), c.size(), GCERT_STORE_FETCHED,
            kNow, &s);
        if (r != GCERT_OK && r != GCERT_ERR_LIMIT) {
          failures++;
        }
        const Bytes & f = filler[(round + t * 5) % filler.size()];
        r = gcert_revstore_add_crl(store, f.data(), f.size(), GCERT_STORE_FETCHED, kNow, &s);
        if (r != GCERT_OK && r != GCERT_ERR_LIMIT) {
          failures++;
        }
        const Bytes & o = responses[round % responses.size()];
        r = gcert_revstore_add_ocsp(store, o.data(), o.size(), GCERT_STORE_FETCHED, kNow, &s);
        if (r != GCERT_OK && r != GCERT_ERR_LIMIT) {
          failures++;
        }
      }
    });
  }
  /* An expirer, at a time that drops the short filler lists. */
  threads.emplace_back([&]() {
    for (int round = 0; round < 200 && !stop.load(); round++) {
      (void)gcert_revstore_expire(store, kNow + 600);
      GCERT_RevocationStoreStats st;
      if (gcert_revstore_stats(store, &st) != GCERT_OK || st.entries > 6 || st.loaded != 1) {
        failures++;
      }
    }
  });
  /* Checkers: the leaf and ca against whatever the store holds, with a
   * fetched answer each time, so checks add to the store too. */
  for (int t = 0; t < 3; t++) {
    threads.emplace_back([&, t]() {
      std::vector<GCERT_X509> path = {x509(w.leaf), x509(w.ca), x509(w.root)};
      for (int round = 0; round < 80 && !stop.load(); round++) {
        const Bytes & fetched_list = ca_lists[(round * 3 + t) % ca_lists.size()];
        GCERT_RevocationAnswer fe;
        std::memset(&fe, 0, sizeof fe);
        fe.position = 0;
        fe.kind = GCERT_EVIDENCE_CRL;
        fe.der = fetched_list.data();
        fe.len = fetched_list.size();
        GCERT_RevocationCheck in;
        std::memset(&in, 0, sizeof in);
        in.path = path.data();
        in.path_len = path.size();
        in.store = store;
        in.fetched = &fe;
        in.fetched_count = 1;
        GCERT_RevocationResult * out = nullptr;
        GCERT_Result r = gcert_revocation_check_path(&in, kNow, &out);
        if (r != GCERT_OK || out == nullptr) {
          failures++;
          continue;
        }
        /* Every answer anywhere says good; ca's is the loaded root list. */
        if (out->verdict != GCERT_PATH_CHECKED || out->outcomes[0].status != GCERT_OUTCOME_GOOD ||
            out->outcomes[1].status != GCERT_OUTCOME_GOOD) {
          failures++;
        }
        gcert_revocation_result_free(out);
      }
    });
  }
  /* An asker without the issuer: nothing anywhere revokes either. */
  threads.emplace_back([&]() {
    GCERT_X509 rootx = x509(w.root);
    GCERT_RevocationId leaf_id;
    GCERT_RevocationId ca_id;
    if (gcert_revocation_id(&leafx, &cax, &leaf_id) != GCERT_OK ||
        gcert_revocation_id(&cax, &rootx, &ca_id) != GCERT_OK) {
      failures++;
      return;
    }
    for (int round = 0; round < 400 && !stop.load(); round++) {
      int hit = -1;
      const GCERT_RevocationId & id = round % 2 == 0 ? leaf_id : ca_id;
      if (gcert_revstore_may_be_revoked(store, &id, kNow, &hit) != GCERT_OK || hit != 0) {
        failures++;
      }
    }
  });
  for (std::thread & th : threads) {
    th.join();
  }
  EXPECT_EQ(failures.load(), 0);
  GCERT_RevocationStoreStats st;
  ASSERT_EQ(gcert_revstore_stats(store, &st), GCERT_OK);
  EXPECT_LE(st.entries, 6u);
  EXPECT_EQ(st.loaded, 1u);
  EXPECT_GT(st.evicted, 0u);
  gcert_revstore_free(store);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
