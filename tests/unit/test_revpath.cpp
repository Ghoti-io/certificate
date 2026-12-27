/**
 * @file
 *
 * gcert_revocation_check_path: every row of its matrix over a path built
 * here (root -> ca -> leaf), with staples, a store, fetched answers and
 * local responders; the verdict's precedence, the fetch targets and their
 * order, the depth-1 targets for a delegated responder and an indirect CRL
 * issuer, the signature budget, and independence from the order of the
 * evidence.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"
#ifdef REVPATH_P256_SWEEP
#include "p256_compare.h"
#endif

#if !defined(_WIN32)
#include <dlfcn.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {

using pki::Bytes;
using pki::kDay;
using pki::kNow;

const int64_t kSkew = GCERT_REVOCATION_SKEW_DEFAULT;

pki::Key kRootKey = pki::key(0x41);
pki::Key kCaKey = pki::key(0x42);
const pki::Key kLeafKey = pki::key(0x43);
pki::Key kResponderKey = pki::key(0x44);
pki::Key kIcaKey = pki::key(0x45);
const pki::Key kLocalKey = pki::key(0x46);
const pki::Key kStrangerKey = pki::key(0x47);

/* authorityInfoAccess with one id-ad-ocsp URI. */
Bytes aia_ocsp(const std::string & uri) {
  Bytes ad = pki::tlv(0x30, pki::cat({pki::tlv(0x06,
      Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01}), pki::gn_uri(uri)}));
  return pki::extension(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01}, false,
      pki::tlv(0x30, ad));
}

Bytes cdp(const std::vector<std::string> & uris) {
  std::vector<Bytes> gns;
  for (const std::string & u : uris) {
    gns.push_back(pki::gn_uri(u));
  }
  crlb::Dp dp;
  dp.name = crlb::full(gns);
  return crlb::cdp_extension({dp});
}

Bytes freshest(const std::string & uri) {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri(uri)});
  return crlb::freshest_ext({dp});
}

/* root -> ca -> leaf. Beside them: a delegated OCSP responder ca issued, an
 * indirect CRL issuer root issued, and a local responder. Serials: root 1,
 * ca 2, ica 3, responder 4, leaf 5. */
struct World {
  Bytes root = pki::raw_cert(pki::name("root"), pki::name("root"), kRootKey, kRootKey,
      {pki::ca_extension()}, 1);
  Bytes ca = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension()}, 2);
  Bytes ica = pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://root.example/ica.crl"})}, 3);
  Bytes responder = pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey, kCaKey,
      {ocspb::eku_extension({ocspb::kOidOcspSigning}), cdp({"http://ca.example/resp.crl"}),
       aia_ocsp("http://never.example/")}, 4);
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {aia_ocsp("http://ocsp.example/"),
       cdp({"http://ca.example/ca.crl", "ldap://ldap.example/cn=ca"}),
       freshest("HTTP://ca.example/delta.crl")}, 5);
  Bytes indirect_leaf;
  Bytes local = pki::raw_cert(pki::name("local"), pki::name("local"), kLocalKey, kLocalKey, {}, 6);

  World() {
    crlb::Dp dp;
    dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
    dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
    indirect_leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
        {crlb::cdp_extension({dp})}, 5);
  }
};

GCERT_X509 x509(const Bytes & der) {
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  return x;
}

/* An OCSP response about @p cert (issued by @p issuer), signed by @p issuer. */
ocspb::Response by_issuer(const Bytes & issuer, const pki::Key & key, const Bytes & cert) {
  GCERT_X509 i = x509(issuer);
  GCERT_X509 c = x509(cert);
  ocspb::Response r;
  r.responder_id = ocspb::by_subject(i);
  r.signer = key;
  r.singles.push_back(ocspb::single_for(i, c));
  return r;
}

/* An OCSP response about the leaf from ca's delegated responder, which it
 * carries. */
ocspb::Response delegated(const World & w) {
  ocspb::Response d = by_issuer(w.ca, kCaKey, w.leaf);
  d.responder_id = ocspb::by_subject(x509(w.responder));
  d.signer = kResponderKey;
  d.certs = {w.responder};
  return d;
}

Bytes good_staple(const World & w) {
  return ocspb::build(by_issuer(w.ca, kCaKey, w.leaf));
}

crlb::Crl list_of(const std::string & cn, const pki::Key & key) {
  crlb::Crl c;
  c.issuer = pki::name(cn);
  c.signer = key;
  return c;
}

Bytes root_list(std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = list_of("root", kRootKey);
  c.entries = entries;
  return crlb::build(c);
}

Bytes ca_list(std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = list_of("ca", kCaKey);
  c.entries = entries;
  return crlb::build(c);
}

/* ca's list for the responder's distribution point only: it says nothing
 * about the leaf, whose point is another. */
Bytes responder_list(std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = list_of("ca", kCaKey);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ca.example/resp.crl")});
  c.extensions = {crlb::idp_ext(idp)};
  c.entries = entries;
  return crlb::build(c);
}

struct Answer {
  size_t position;
  unsigned kind;
  Bytes der;
  Bytes nonce;
};

/* One call of gcert_revocation_check_path. */
#ifdef REVPATH_P256_SWEEP
size_t p256_compared = 0;
size_t p256_downgraded = 0;
#endif

struct PathRun {
  std::vector<Bytes> path;
  std::vector<Answer> staples;
  std::vector<Answer> fetched;
  GCERT_RevocationStore * store = nullptr;
  const GCERT_Limits * store_limits = nullptr;
  std::vector<Bytes> locals;          /* local responders, for every CA */
  void (*edit_local)(GCERT_X509 *) = nullptr;  /* applied to each parsed local responder */
  const GCERT_Limits * limits = nullptr;     /* the check's own */
  std::vector<Bytes> pool;
  GCERT_RevocationPolicy policy;
  GCERT_RevocationScope scope = GCERT_SCOPE_PATH;
  uint32_t max_checks = 0;
  int nonce = 0;
  GCERT_Result result = GCERT_OK;
  GCERT_RevocationResult * out = nullptr;

#ifdef REVPATH_P256_SWEEP
  /* A second store, given what store is given, for the checks that refuse. */
  GCERT_RevocationStore * shadow = nullptr;
  GCERT_RevocationStore * shadow_s() {
    if (shadow == nullptr) {
      EXPECT_EQ(gcert_revstore_new(store_limits, nullptr, &shadow), GCERT_OK);
    }
    return shadow;
  }
#endif
  PathRun() { gcert_revocation_policy_default(&policy); }
  ~PathRun() {
#ifdef REVPATH_P256_SWEEP
    gcert_revstore_free(shadow);
#endif
    gcert_revocation_result_free(out);
    gcert_revstore_free(store);
  }
  PathRun(const PathRun &) = delete;
  PathRun & operator=(const PathRun &) = delete;

  GCERT_RevocationStore * s() {
    if (store == nullptr) {
      EXPECT_EQ(gcert_revstore_new(store_limits, nullptr, &store), GCERT_OK);
    }
    return store;
  }
  void load_crl(const Bytes & der) {
    int stored = 0;
    EXPECT_EQ(gcert_revstore_add_crl(s(), der.data(), der.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
#ifdef REVPATH_P256_SWEEP
    EXPECT_EQ(gcert_revstore_add_crl(shadow_s(), der.data(), der.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
#endif
  }
  /* The store forgotten, and the one compared with it. */
  void drop_store() {
    gcert_revstore_free(store);
    store = nullptr;
#ifdef REVPATH_P256_SWEEP
    gcert_revstore_free(shadow);
    shadow = nullptr;
#endif
  }
  size_t entries() {
    GCERT_RevocationStoreStats st;
    EXPECT_EQ(gcert_revstore_stats(s(), &st), GCERT_OK);
    return st.entries;
  }
  void load_ocsp(const Bytes & der) {
    int stored = 0;
    EXPECT_EQ(gcert_revstore_add_ocsp(s(), der.data(), der.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
    EXPECT_EQ(stored, 1);
#ifdef REVPATH_P256_SWEEP
    EXPECT_EQ(gcert_revstore_add_ocsp(shadow_s(), der.data(), der.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
#endif
  }

  const GCERT_RevocationResult & go(int64_t now = kNow) {
    gcert_revocation_result_free(out);
    out = nullptr;
    std::vector<GCERT_X509> xs;
    for (const Bytes & b : path) {
      xs.push_back(x509(b));
    }
    auto answers = [](const std::vector<Answer> & v) {
      std::vector<GCERT_RevocationAnswer> a;
      for (const Answer & s : v) {
        GCERT_RevocationAnswer one;
        std::memset(&one, 0, sizeof one);
        one.position = s.position;
        one.kind = s.kind;
        one.der = s.der.empty() ? nullptr : s.der.data();
        one.len = s.der.size();
        one.nonce = s.nonce.empty() ? nullptr : s.nonce.data();
        one.nonce_len = s.nonce.size();
        a.push_back(one);
      }
      return a;
    };
    std::vector<GCERT_RevocationAnswer> st = answers(staples);
    std::vector<GCERT_RevocationAnswer> fe = answers(fetched);
    std::vector<GCERT_X509> lx;
    for (const Bytes & b : locals) {
      lx.push_back(x509(b));
      if (edit_local != nullptr) {
        edit_local(&lx.back());
      }
    }
    std::vector<GCERT_OcspLocalResponder> lr;
    for (const GCERT_X509 & x : lx) {
      GCERT_OcspLocalResponder one = {&x, nullptr};
      lr.push_back(one);
    }
    std::vector<const void *> pp;
    std::vector<size_t> pl;
    for (const Bytes & b : pool) {
      pp.push_back(b.data());
      pl.push_back(b.size());
    }
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = xs.data();
    in.path_len = xs.size();
    in.staples = st.empty() ? nullptr : st.data();
    in.staple_count = st.size();
    in.fetched = fe.empty() ? nullptr : fe.data();
    in.fetched_count = fe.size();
    in.store = store;
    in.local_responders = lr.empty() ? nullptr : lr.data();
    in.local_count = lr.size();
    in.policy = &policy;
    in.scope = scope;
    in.max_revocation_checks = max_checks;
    in.nonce = nonce;
    in.limits = limits;
    in.pool = pp.empty() ? nullptr : pp.data();
    in.pool_lens = pl.empty() ? nullptr : pl.data();
    in.pool_count = pp.size();
#ifdef REVPATH_P256_SWEEP
    /* Only while the two stores have been given the same: a test that fills
     * one behind this object's back is not compared. */
    if (store != nullptr) {
      shadow_s();
    }
    const bool twins = p256cmp::same_stores(store, shadow);
#endif
    result = gcert_revocation_check_path(&in, now, &out);
#ifdef REVPATH_P256_SWEEP
    if (twins && result == GCERT_OK) {
      GCERT_RevocationPolicy refusing = policy;
      refusing.refuse_p256_ca_keys = 1;
      GCERT_RevocationCheck other = in;
      other.policy = &refusing;
      other.store = store != nullptr ? shadow : nullptr;
      GCERT_RevocationResult * on = nullptr;
      EXPECT_EQ(gcert_revocation_check_path(&other, now, &on), GCERT_OK);
      if (on != nullptr) {
        p256cmp::outcomes(*out, *on);
        EXPECT_TRUE(p256cmp::same_stores(store, shadow));
        p256_compared++;
        for (size_t i = 0; i < on->outcome_count; i++) {
          p256_downgraded += out->outcomes[i].status == GCERT_OUTCOME_GOOD &&
              on->outcomes[i].status != GCERT_OUTCOME_GOOD;
        }
        gcert_revocation_result_free(on);
      }
    }
#endif
    static GCERT_RevocationResult empty;
    std::memset(&empty, 0, sizeof empty);
    EXPECT_EQ(result, GCERT_OK);
    return out != nullptr ? *out : empty;
  }
  const GCERT_RevocationOutcome & at(size_t i) const { return out->outcomes[i]; }
};

Answer staple(size_t pos, const Bytes & der) {
  return Answer{pos, GCERT_EVIDENCE_OCSP, der, {}};
}

Answer fetched_ocsp(size_t pos, const Bytes & der, const Bytes & nonce = {}) {
  return Answer{pos, GCERT_EVIDENCE_OCSP, der, nonce};
}

Answer fetched_crl(size_t pos, const Bytes & der) {
  return Answer{pos, GCERT_EVIDENCE_CRL, der, {}};
}

std::string url(const GCERT_RevocationUrl & u) {
  return std::string(u.url, u.url + u.len);
}

}  // namespace

/* --- The matrix ----------------------------------------------------------- */

TEST(RevPath, GoodStapleAndAStoredCrlForTheIntermediate) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, good_staple(w))};
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  ASSERT_EQ(res.outcome_count, 3u);
  EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.at(0).bad_staple, 0);
  EXPECT_EQ(r.at(0).expires, kNow + kDay + kSkew);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(1).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.at(2).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(res.target_count, 0u);
  EXPECT_EQ(res.targets, nullptr);
  EXPECT_EQ(res.checks, 2u);
}

TEST(RevPath, ARevocationInTheStoreBeatsAGoodStaple) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, good_staple(w))};
  crlb::Entry e = crlb::entry(5, 1);
  e.invalidity = kNow - 2 * kDay;
  r.load_crl(ca_list({e}));
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.at(0).reason_code, 1);
  EXPECT_EQ(r.at(0).revoked_at, kNow - kDay);
  EXPECT_EQ(r.at(0).invalidity_date, kNow - 2 * kDay);
  EXPECT_EQ(r.at(0).bad_staple, 0);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  /* The same from a revoked staple and a good store. */
  PathRun s;
  s.path = {w.leaf, w.ca, w.root};
  ocspb::Response rev = by_issuer(w.ca, kCaKey, w.leaf);
  rev.singles[0].status = GCERT_OCSP_REVOKED;
  rev.singles[0].reason = 4;
  s.staples = {staple(0, ocspb::build(rev))};
  s.load_crl(ca_list());
  s.load_crl(root_list());
  EXPECT_EQ(s.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(s.at(0).source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(s.at(0).reason_code, 4);
  /* Revoked on a fetched CRL, good from the store's OCSP and the staple. */
  PathRun f;
  f.path = {w.leaf, w.ca, w.root};
  f.staples = {staple(0, good_staple(w))};
  f.load_ocsp(good_staple(w));
  f.load_crl(root_list());
  f.fetched = {fetched_crl(0, ca_list({crlb::entry(5, 3)}))};
  EXPECT_EQ(f.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(f.at(0).source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(f.at(0).reason_code, 3);
}

TEST(RevPath, AStaleStapleIsReportedBesideAGoodAnswer) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  ocspb::Response stale = by_issuer(w.ca, kCaKey, w.leaf);
  stale.singles[0].this_update = kNow - 2 * kDay;
  stale.singles[0].next_update = kNow - kSkew - 1;
  r.staples = {staple(0, ocspb::build(stale))};
  r.load_crl(ca_list());
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.at(0).bad_staple, 1);
  EXPECT_EQ(r.at(0).staple_reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(res.verdict, GCERT_PATH_BAD_STAPLE);
  /* Alone, the staple is the certificate's status, and soft fail refuses it
   * as hard fail does. */
  PathRun alone;
  alone.path = {w.leaf, w.ca, w.root};
  alone.staples = {staple(0, ocspb::build(stale))};
  alone.load_crl(root_list());
  alone.policy.soft_fail = 1;
  EXPECT_EQ(alone.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(alone.at(0).status, GCERT_OUTCOME_BAD_STAPLE);
  EXPECT_EQ(alone.at(0).reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(alone.at(0).source, GCERT_SOURCE_STAPLE);
  /* A bad staple is a fetch target. */
  ASSERT_EQ(alone.out->target_count, 1u);
  EXPECT_EQ(alone.out->targets[0].position, 0u);
  /* Unparseable, signed by a stranger, about another certificate: each bad. */
  for (int k = 0; k < 3; k++) {
    PathRun b;
    b.path = {w.leaf, w.ca, w.root};
    Bytes der;
    GCERT_RevocationReason want;
    if (k == 0) {
      der = Bytes{0x30, 0x03, 0x0a, 0x01, 0x00};
      want = GCERT_REVOCATION_MALFORMED;
    } else if (k == 1) {
      ocspb::Response forged = by_issuer(w.ca, kCaKey, w.leaf);
      forged.signer = kStrangerKey;
      der = ocspb::build(forged);
      want = GCERT_REVOCATION_BAD_SIGNATURE;
    } else {
      der = ocspb::build(by_issuer(w.ca, kCaKey, w.responder));
      want = GCERT_REVOCATION_UNKNOWN_CERT;
    }
    b.staples = {staple(0, der)};
    b.load_crl(root_list());
    EXPECT_EQ(b.go().verdict, GCERT_PATH_BAD_STAPLE) << k;
    EXPECT_EQ(b.at(0).status, GCERT_OUTCOME_BAD_STAPLE) << k;
    EXPECT_EQ(b.at(0).bad_staple, 1) << k;
    EXPECT_EQ(b.at(0).staple_reason, want) << k;
  }
  /* Revoked elsewhere still wins the verdict over a bad staple. */
  PathRun rv;
  rv.path = {w.leaf, w.ca, w.root};
  rv.staples = {staple(0, ocspb::build(stale))};
  rv.load_crl(ca_list({crlb::entry(5)}));
  rv.load_crl(root_list());
  EXPECT_EQ(rv.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(rv.at(0).bad_staple, 1);
}

TEST(RevPath, NoEvidenceSoftAndHardAndTheTargets) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_NONE);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_NONE);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_UNCHECKED);
  ASSERT_EQ(res.target_count, 2u);
  const GCERT_RevocationTarget & t = res.targets[0];
  EXPECT_EQ(t.position, 0u);
  EXPECT_EQ(t.depth, 0);
  EXPECT_EQ(Bytes(t.cert, t.cert + t.cert_len), w.leaf);
  EXPECT_EQ(Bytes(t.issuer, t.issuer + t.issuer_len), w.ca);
  ASSERT_NE(t.request, nullptr);
  EXPECT_EQ(t.nonce, nullptr);
  EXPECT_EQ(t.nonce_len, 0u);
  /* The request is the one gcert_ocsp_request_build makes, SHA-1, no nonce. */
  {
    GCERT_X509 leaf = x509(w.leaf);
    GCERT_X509 ca = x509(w.ca);
    unsigned char req[GCERT_OCSP_REQUEST_MAX];
    size_t n = 0;
    ASSERT_EQ(gcert_ocsp_request_build(&leaf, &ca, 0, nullptr, 0, req, sizeof req, &n), GCERT_OK);
    EXPECT_EQ(Bytes(t.request, t.request + t.request_len), Bytes(req, req + n));
  }
  /* AIA OCSP, then CDP, then freshestCRL; the scheme compared without case,
   * and anything not http reported but not fetchable. */
  ASSERT_EQ(t.url_count, 4u);
  EXPECT_EQ(t.urls[0].kind, GCERT_URL_OCSP);
  EXPECT_EQ(url(t.urls[0]), "http://ocsp.example/");
  EXPECT_EQ(t.urls[0].fetchable, 1);
  EXPECT_EQ(t.urls[1].kind, GCERT_URL_CRL);
  EXPECT_EQ(url(t.urls[1]), "http://ca.example/ca.crl");
  EXPECT_EQ(t.urls[1].fetchable, 1);
  EXPECT_EQ(t.urls[2].kind, GCERT_URL_CRL);
  EXPECT_EQ(url(t.urls[2]), "ldap://ldap.example/cn=ca");
  EXPECT_EQ(t.urls[2].fetchable, 0);
  EXPECT_EQ(t.urls[3].kind, GCERT_URL_DELTA_CRL);
  EXPECT_EQ(url(t.urls[3]), "HTTP://ca.example/delta.crl");
  EXPECT_EQ(t.urls[3].fetchable, 1);
  /* The intermediate names no URL, but still has its request. */
  EXPECT_EQ(res.targets[1].position, 1u);
  EXPECT_NE(res.targets[1].request, nullptr);
  EXPECT_EQ(res.targets[1].url_count, 0u);
  EXPECT_EQ(res.targets[1].urls, nullptr);
  /* Soft. */
  PathRun soft;
  soft.path = {w.leaf, w.ca, w.root};
  soft.policy.soft_fail = 1;
  EXPECT_EQ(soft.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
  EXPECT_EQ(soft.out->target_count, 2u);
  /* A zeroed policy is hard fail, as is no policy at all. */
  GCERT_RevocationPolicy zero;
  std::memset(&zero, 0, sizeof zero);
  PathRun z;
  z.path = {w.leaf, w.ca, w.root};
  z.policy = zero;
  EXPECT_EQ(z.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  /* An ldap-only URL list: reported, not fetchable. */
  Bytes ldap_leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {cdp({"ldap://ldap.example/x"})}, 5);
  PathRun l;
  l.path = {ldap_leaf, w.ca, w.root};
  l.go();
  ASSERT_GE(l.out->target_count, 1u);
  ASSERT_EQ(l.out->targets[0].url_count, 1u);
  EXPECT_EQ(l.out->targets[0].urls[0].fetchable, 0);
}

TEST(RevPath, TheNonceOnlyWhenAsked) {
  World w;
  for (int mode = 0; mode < 4; mode++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    if (mode == 1) {
      r.nonce = 1;
    } else if (mode == 2) {
      r.policy.require_nonce = 1;
    } else if (mode == 3) {
      r.locals = {w.local};
    }
    r.go();
    ASSERT_EQ(r.out->target_count, 2u);
    for (size_t i = 0; i < 2; i++) {
      const GCERT_RevocationTarget & t = r.out->targets[i];
      if (mode == 0) {
        EXPECT_EQ(t.nonce, nullptr) << i;
        EXPECT_EQ(t.nonce_len, 0u) << i;
      } else {
        ASSERT_NE(t.nonce, nullptr) << mode << " " << i;
        EXPECT_EQ(t.nonce_len, GCERT_OCSP_NONCE_LEN);
        /* The request carries it. */
        GCERT_X509 cert = x509(r.path[i]);
        GCERT_X509 issuer = x509(r.path[i + 1]);
        unsigned char req[GCERT_OCSP_REQUEST_MAX];
        size_t n = 0;
        ASSERT_EQ(gcert_ocsp_request_build(&cert, &issuer, 0, t.nonce, t.nonce_len, req,
            sizeof req, &n), GCERT_OK);
        EXPECT_EQ(Bytes(t.request, t.request + t.request_len), Bytes(req, req + n));
      }
    }
    if (mode != 0) {
      EXPECT_NE(Bytes(r.out->targets[0].nonce, r.out->targets[0].nonce + 32),
          Bytes(r.out->targets[1].nonce, r.out->targets[1].nonce + 32));
    }
  }
  /* A local responder for one CA only: a nonce only in the requests that
   * CA's responder may answer. */
  PathRun one;
  one.path = {w.leaf, w.ca, w.root};
  GCERT_X509 local = x509(w.local);
  GCERT_X509 ca = x509(w.ca);
  (void)local;
  (void)ca;
  /* (The Run helper gives every local responder for_ca NULL; this is the
   * same check with for_ca set, done by hand.) */
  std::vector<GCERT_X509> xs = {x509(w.leaf), x509(w.ca), x509(w.root)};
  GCERT_OcspLocalResponder lr = {&local, &ca};
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = xs.data();
  in.path_len = 3;
  in.local_responders = &lr;
  in.local_count = 1;
  GCERT_RevocationResult * out = nullptr;
  ASSERT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_OK);
  ASSERT_EQ(out->target_count, 2u);
  EXPECT_NE(out->targets[0].nonce, nullptr);
  EXPECT_EQ(out->targets[1].nonce, nullptr);
  gcert_revocation_result_free(out);
}

TEST(RevPath, LeafScope) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.scope = GCERT_SCOPE_LEAF;
  r.staples = {staple(0, good_staple(w))};
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(r.at(2).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(res.target_count, 0u);
  /* Path scope, the same evidence: the intermediate is unchecked. */
  PathRun p;
  p.path = {w.leaf, w.ca, w.root};
  p.staples = {staple(0, good_staple(w))};
  EXPECT_EQ(p.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(p.at(1).status, GCERT_OUTCOME_UNCHECKED);
}

TEST(RevPath, TheAnchorIsNeverChecked) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, good_staple(w))};
  /* root's own list revokes root (serial 1) and is good for ca. */
  r.load_crl(root_list({crlb::entry(1, 2)}));
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(2).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(r.at(2).source, GCERT_SOURCE_NONE);
  /* A one-certificate path is the anchor alone. */
  PathRun a;
  a.path = {w.root};
  a.load_crl(root_list({crlb::entry(1, 2)}));
  EXPECT_EQ(a.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(a.at(0).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(a.out->target_count, 0u);
}

TEST(RevPath, AFetchedAnswerIsUsedAndStored) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.s();
  r.fetched = {fetched_ocsp(0, good_staple(w)), fetched_crl(1, root_list())};
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(r.at(1).source, GCERT_SOURCE_FETCHED);
  GCERT_RevocationStoreStats st;
  ASSERT_EQ(gcert_revstore_stats(r.store, &st), GCERT_OK);
  EXPECT_EQ(st.entries, 2u);
  EXPECT_EQ(st.loaded, 0u);
  /* The next check finds them in the store, with their signatures
   * remembered. */
  r.fetched.clear();
  const GCERT_RevocationResult & again = r.go();
  EXPECT_EQ(again.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(r.at(1).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(again.checks, 0u);
  /* A forged answer is not stored. */
  PathRun f;
  f.path = {w.leaf, w.ca, w.root};
  f.s();
  ocspb::Response forged = by_issuer(w.ca, kCaKey, w.leaf);
  forged.signer = kStrangerKey;
  crlb::Crl forged_list = list_of("root", kStrangerKey);
  forged_list.extensions = {crlb::number_ext(99)};
  f.fetched = {fetched_ocsp(0, ocspb::build(forged)), fetched_crl(1, crlb::build(forged_list))};
  EXPECT_EQ(f.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(f.at(0).reason, GCERT_REVOCATION_BAD_SIGNATURE);
  ASSERT_EQ(gcert_revstore_stats(f.store, &st), GCERT_OK);
  EXPECT_EQ(st.entries, 0u);
  /* A fetched answer for another position is not this certificate's. */
  PathRun o;
  o.path = {w.leaf, w.ca, w.root};
  o.fetched = {fetched_ocsp(1, good_staple(w))};
  o.go();
  EXPECT_EQ(o.at(0).status, GCERT_OUTCOME_UNCHECKED);
  /* A fetched answer must echo its request's nonce. */
  Bytes nonce(GCERT_OCSP_NONCE_LEN, 0x5a);
  ocspb::Response echoed = by_issuer(w.ca, kCaKey, w.leaf);
  echoed.extensions = {ocspb::nonce_extension(nonce)};
  PathRun n;
  n.path = {w.leaf, w.ca, w.root};
  n.load_crl(root_list());
  n.fetched = {fetched_ocsp(0, ocspb::build(echoed), nonce)};
  EXPECT_EQ(n.go().verdict, GCERT_PATH_CHECKED);
  /* Authenticated, it went into the store, and a later check reads it from
   * there by time, as any stored answer. */
  n.fetched.clear();
  EXPECT_EQ(n.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(n.at(0).source, GCERT_SOURCE_STORE);
  /* Answering another request's nonce, it is not used. */
  Bytes other(GCERT_OCSP_NONCE_LEN, 0x5b);
  PathRun m;
  m.path = {w.leaf, w.ca, w.root};
  m.s();
  m.fetched = {fetched_ocsp(0, ocspb::build(echoed), other)};
  m.go();
  EXPECT_EQ(m.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(m.at(0).reason, GCERT_REVOCATION_NONCE);
  /* Nor stored, so a replay is not accepted from the store on the next
   * call, where no nonce is compared. */
  EXPECT_EQ(m.entries(), 0u);
  m.fetched.clear();
  m.go();
  EXPECT_EQ(m.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_NE(m.at(0).source, GCERT_SOURCE_STORE);
  /* A list whose signature verifies against a pool certificate with no path
   * to the anchor is not used, and not stored. */
  crlb::Crl il = list_of("ica", kIcaKey);
  crlb::Idp iidp;
  iidp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  iidp.indirect = true;
  il.extensions = {crlb::idp_ext(iidp)};
  Bytes lone_ica = pki::raw_cert(pki::name("ica"), pki::name("ica"), kIcaKey, kIcaKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 8);
  PathRun np;
  np.path = {w.indirect_leaf, w.ca, w.root};
  np.pool = {lone_ica};
  np.s();
  np.fetched = {fetched_crl(0, crlb::build(il))};
  np.go();
  EXPECT_EQ(np.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(np.at(0).reason, GCERT_REVOCATION_SIGNER);
  EXPECT_EQ(np.entries(), 0u);
  /* An unparseable fetched answer is unusable and reported, never bad. */
  PathRun u;
  u.path = {w.leaf, w.ca, w.root};
  u.fetched = {fetched_crl(0, Bytes{0x30, 0x00})};
  u.go();
  EXPECT_EQ(u.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(u.at(0).reason, GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(u.at(0).source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(u.at(0).bad_staple, 0);
}

TEST(RevPath, ALocalResponder) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.locals = {w.local};
  ocspb::Response lr = by_issuer(w.ca, kCaKey, w.leaf);
  lr.responder_id = ocspb::by_subject(x509(w.local));
  lr.signer = kLocalKey;
  r.staples = {staple(0, ocspb::build(lr))};
  r.load_crl(root_list());
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_LOCAL_RESPONDER);
}

TEST(RevPath, ADelegatedResponderUnchecked) {
  World w;
  ocspb::Response d = by_issuer(w.ca, kCaKey, w.leaf);
  d.responder_id = ocspb::by_subject(x509(w.responder));
  d.signer = kResponderKey;
  d.certs = {w.responder};
  Bytes der = ocspb::build(d);
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.load_ocsp(der);
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE);
  ASSERT_NE(r.at(0).responder, nullptr);
  EXPECT_EQ(Bytes(r.at(0).responder, r.at(0).responder + r.at(0).responder_len), w.responder);
  /* Targets: the leaf's own, then the responder's CDP, and nothing else: no
   * request about it, not its AIA OCSP URL. */
  ASSERT_EQ(res.target_count, 2u);
  EXPECT_EQ(res.targets[0].depth, 0);
  const GCERT_RevocationTarget & t = res.targets[1];
  EXPECT_EQ(t.position, 0u);
  EXPECT_EQ(t.depth, 1);
  EXPECT_EQ(Bytes(t.cert, t.cert + t.cert_len), w.responder);
  EXPECT_EQ(Bytes(t.issuer, t.issuer + t.issuer_len), w.ca);
  EXPECT_EQ(t.request, nullptr);
  EXPECT_EQ(t.nonce, nullptr);
  ASSERT_EQ(t.url_count, 1u);
  EXPECT_EQ(t.urls[0].kind, GCERT_URL_CRL);
  EXPECT_EQ(url(t.urls[0]), "http://ca.example/resp.crl");
  /* The same as a staple: not unsatisfactory, a fetch away from usable. */
  PathRun s;
  s.path = {w.leaf, w.ca, w.root};
  s.staples = {staple(0, der)};
  s.load_crl(root_list());
  EXPECT_EQ(s.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(s.at(0).bad_staple, 0);
  EXPECT_EQ(s.at(0).reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  /* Its CA's list, fetched, says which: good when not listed... */
  s.fetched = {fetched_crl(0, responder_list())};
  EXPECT_EQ(s.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(s.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(s.at(0).source, GCERT_SOURCE_STAPLE);
  /* ...and never accepted when it is (A3). */
  s.fetched = {fetched_crl(0, responder_list({crlb::entry(4, 1)}))};
  EXPECT_EQ(s.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(s.at(0).status, GCERT_OUTCOME_BAD_STAPLE);
  EXPECT_EQ(s.at(0).staple_reason, GCERT_REVOCATION_RESPONDER);
  /* ca's full list covers the leaf as well: good from it, the staple still
   * reported. */
  s.fetched = {fetched_crl(0, ca_list({crlb::entry(4, 1)}))};
  EXPECT_EQ(s.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(s.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(s.at(0).source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(s.at(0).bad_staple, 1);
  /* The staple, the responder's certificate, and the list once across its
   * two uses (the responder's status and the leaf's); root's list is
   * remembered in the store from the earlier calls. */
  EXPECT_EQ(s.out->checks, 3u);
  PathRun st;
  st.path = {w.leaf, w.ca, w.root};
  st.load_ocsp(der);
  st.load_crl(responder_list({crlb::entry(4, 1)}));
  st.load_crl(root_list());
  EXPECT_EQ(st.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(st.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(st.at(0).reason, GCERT_REVOCATION_RESPONDER);
}

TEST(RevPath, AnIndirectCrlIssuerUnchecked) {
  World w;
  crlb::Crl c = list_of("ica", kIcaKey);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  Bytes clean = crlb::build(c);
  crlb::Entry e = crlb::entry(5, 1);
  e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
  c.entries = {e};
  Bytes revoking = crlb::build(c);

  PathRun r;
  r.path = {w.indirect_leaf, w.ca, w.root};
  r.pool = {w.ica};
  r.load_crl(clean);
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_SIGNER_UNCHECKED);
  ASSERT_NE(r.at(0).responder, nullptr);
  EXPECT_EQ(Bytes(r.at(0).responder, r.at(0).responder + r.at(0).responder_len), w.ica);
  ASSERT_GE(res.target_count, 2u);
  const GCERT_RevocationTarget & t = res.targets[1];
  EXPECT_EQ(t.position, 0u);
  EXPECT_EQ(t.depth, 1);
  EXPECT_EQ(Bytes(t.cert, t.cert + t.cert_len), w.ica);
  EXPECT_EQ(Bytes(t.issuer, t.issuer + t.issuer_len), w.root);
  EXPECT_EQ(t.request, nullptr);
  ASSERT_EQ(t.url_count, 1u);
  EXPECT_EQ(url(t.urls[0]), "http://root.example/ica.crl");
  /* root's list, good for ica: the indirect list decides. */
  r.load_crl(root_list());
  r.go();
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  /* ica revoked on root's list: its list is not used, its revocation of
   * the leaf included (A4). */
  PathRun v;
  v.path = {w.indirect_leaf, w.ca, w.root};
  v.pool = {w.ica};
  v.load_crl(revoking);
  v.load_crl(root_list({crlb::entry(3, 1)}));
  v.go();
  EXPECT_EQ(v.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(v.at(0).reason, GCERT_REVOCATION_SIGNER);
  /* The same with ica good: the revocation stands. */
  PathRun g;
  g.path = {w.indirect_leaf, w.ca, w.root};
  g.pool = {w.ica};
  g.load_crl(revoking);
  g.load_crl(root_list());
  EXPECT_EQ(g.go().verdict, GCERT_PATH_REVOKED);
  /* The CRL issuer's path is built within the budget: a pool of decoys for
   * its issuer costs verifications, and they are counted. */
  const pki::Key kMidKey = pki::key(0x60);
  Bytes ica_under_mid = pki::raw_cert(pki::name("ica"), pki::name("mid"), kIcaKey, kMidKey,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://root.example/ica.crl"})}, 3);
  PathRun h;
  h.path = {w.indirect_leaf, w.ca, w.root};
  h.pool = {ica_under_mid};
  for (int i = 0; i < 10; i++) {
    h.pool.push_back(pki::raw_cert(pki::name("mid"), pki::name("root"),
        pki::key(static_cast<uint8_t>(0x70 + i)), kRootKey, {pki::ca_extension()},
        static_cast<uint64_t>(20 + i)));
  }
  h.load_crl(clean);
  h.max_checks = 4;
  h.go();
  EXPECT_EQ(h.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(h.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(h.out->checks, 4u);
}

TEST(RevPath, TheSignatureBudget) {
  World w;
  /* 1: the leaf is checked by its staple, the intermediate is left. */
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, good_staple(w))};
  r.load_crl(root_list());
  r.max_checks = 1;
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.at(1).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(res.checks, 1u);
  EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
  /* A four-certificate path: everything after the limit is LIMIT, and
   * never read as checked. */
  const pki::Key kMid = pki::key(0x48);
  Bytes mid = pki::raw_cert(pki::name("mid"), pki::name("root"), kMid, kRootKey,
      {pki::ca_extension()}, 7);
  Bytes ca2 = pki::raw_cert(pki::name("ca"), pki::name("mid"), kCaKey, kMid,
      {pki::ca_extension()}, 2);
  crlb::Crl ml = list_of("mid", kMid);
  PathRun four;
  four.path = {w.leaf, ca2, mid, w.root};
  four.staples = {staple(0, good_staple(w))};
  four.load_crl(crlb::build(ml));
  four.load_crl(root_list());
  four.max_checks = 1;
  EXPECT_EQ(four.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(four.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(four.at(1).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(four.at(2).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(four.at(3).status, GCERT_OUTCOME_NOT_CHECKED);
  four.max_checks = 3;
  EXPECT_EQ(four.go().verdict, GCERT_PATH_CHECKED);
  /* A revocation found within the budget stands even when the rest of that
   * certificate's evidence could not be read. */
  PathRun rv;
  rv.path = {w.leaf, w.ca, w.root};
  ocspb::Response rev = by_issuer(w.ca, kCaKey, w.leaf);
  rev.singles[0].status = GCERT_OCSP_REVOKED;
  rv.staples = {staple(0, ocspb::build(rev))};
  rv.load_crl(ca_list());
  rv.max_checks = 1;
  EXPECT_EQ(rv.go().verdict, GCERT_PATH_REVOKED);
  /* A good one stands beside a list that does not name the leaf, which was
   * left unread, and says that it was. One that names it is what it is not
   * enough against. */
  PathRun gd;
  gd.path = {w.leaf, w.ca, w.root};
  gd.staples = {staple(0, good_staple(w))};
  gd.load_crl(ca_list());
  gd.max_checks = 1;
  gd.go();
  EXPECT_EQ(gd.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(gd.at(0).unread, GCERT_UNREAD_OTHER);
  EXPECT_EQ(gd.at(0).bad_staple, 0);
  crlb::Crl names = list_of("ca", kCaKey);
  names.entries = {crlb::entry(5, 1)};
  gd.load_crl(crlb::build(names));
  gd.policy.soft_fail = 1;
  EXPECT_EQ(gd.go().verdict, GCERT_PATH_UNREAD_REVOCATION);
  EXPECT_EQ(gd.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(gd.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(gd.at(0).unread, GCERT_UNREAD_REVOCATION);
  EXPECT_EQ(gd.at(0).staple_status, GCERT_STAPLE_USABLE);
  /* A delegated responder's staple the budget cut short is not
   * unsatisfactory: it is unchecked for the limit, soft under soft fail. */
  PathRun ds;
  ds.path = {w.leaf, w.ca, w.root};
  ds.staples = {staple(0, ocspb::build(delegated(w)))};
  ds.load_crl(responder_list());
  ds.policy.soft_fail = 1;
  ds.max_checks = 1;
  EXPECT_EQ(ds.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
  EXPECT_EQ(ds.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(ds.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(ds.at(0).bad_staple, 0);
  /* Its revocation stands when the budget cuts only the responder's own
   * status: believing it can only refuse. */
  ocspb::Response dr = delegated(w);
  dr.singles[0].status = GCERT_OCSP_REVOKED;
  dr.singles[0].reason = 1;
  PathRun rs;
  rs.path = {w.leaf, w.ca, w.root};
  rs.load_ocsp(ocspb::build(dr));
  rs.load_crl(responder_list());
  rs.max_checks = 2;
  EXPECT_EQ(rs.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(rs.at(0).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(rs.out->checks, 2u);
  /* As a staple it has one check of the two, which is not enough to believe
   * it: it is a revocation left unread, and refuses for that. */
  PathRun st;
  st.path = {w.leaf, w.ca, w.root};
  st.staples = {staple(0, ocspb::build(dr))};
  st.policy.soft_fail = 1;
  st.max_checks = 2;
  EXPECT_EQ(st.go().verdict, GCERT_PATH_UNREAD_REVOCATION);
  EXPECT_EQ(st.at(0).unread, GCERT_UNREAD_REVOCATION);
  /* 0 is the default of 64. */
  PathRun d;
  d.path = {w.leaf, w.ca, w.root};
  d.staples = {staple(0, good_staple(w))};
  d.load_crl(root_list());
  EXPECT_EQ(d.go().verdict, GCERT_PATH_CHECKED);
}

TEST(RevPath, TheStapleStatusSaysWhatTheStapleSaysAlone) {
  World w;
  Bytes ca_staple = ocspb::build(by_issuer(w.root, kRootKey, w.ca));
  /* None offered. */
  PathRun n;
  n.path = {w.leaf, w.ca, w.root};
  n.load_crl(ca_list());
  n.load_crl(root_list());
  EXPECT_EQ(n.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(n.at(0).staple_status, GCERT_STAPLE_NONE);
  EXPECT_EQ(n.at(1).staple_status, GCERT_STAPLE_NONE);
  /* A delegated responder's staple whose responder's status comes from the
   * store's list, while the store also decides the leaf: its answer expires
   * after the staple's, so it is the one reported. */
  ocspb::Response later = by_issuer(w.ca, kCaKey, w.leaf);
  later.singles[0].next_update = kNow + 3 * pki::kDay;
  PathRun u;
  u.path = {w.leaf, w.ca, w.root};
  u.staples = {staple(0, ocspb::build(delegated(w))), staple(1, ca_staple)};
  u.load_crl(ca_list());
  u.load_crl(root_list());
  u.load_ocsp(ocspb::build(later));
  EXPECT_EQ(u.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(u.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(u.at(0).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(u.at(0).staple_status, GCERT_STAPLE_USABLE);
  EXPECT_EQ(u.at(1).staple_status, GCERT_STAPLE_USABLE);
  EXPECT_EQ(u.at(0).bad_staple, 0);
  EXPECT_EQ(u.at(0).staple_reason, GCERT_REVOCATION_NONE);
  /* Waiting on its responder's status, while a stored answer decides. */
  PathRun pd;
  pd.path = {w.leaf, w.ca, w.root};
  pd.staples = {staple(0, ocspb::build(delegated(w)))};
  pd.load_ocsp(good_staple(w));
  pd.load_crl(root_list());
  EXPECT_EQ(pd.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(pd.at(0).source, GCERT_SOURCE_STORE);
  EXPECT_EQ(pd.at(0).staple_status, GCERT_STAPLE_PENDING);
  EXPECT_EQ(pd.at(0).staple_reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  EXPECT_EQ(pd.at(0).bad_staple, 0);
  /* The store decided the leaf, yet the staple's responder is named for a
   * fetch: one depth-1 target, its distribution point. */
  ASSERT_EQ(pd.out->target_count, 1u);
  EXPECT_EQ(pd.out->targets[0].position, 0u);
  EXPECT_EQ(pd.out->targets[0].depth, 1);
  EXPECT_EQ(Bytes(pd.out->targets[0].cert, pd.out->targets[0].cert + pd.out->targets[0].cert_len),
      w.responder);
  ASSERT_EQ(pd.out->targets[0].url_count, 1u);
  EXPECT_EQ(url(pd.out->targets[0].urls[0]), "http://ca.example/resp.crl");
  /* With the staple the only answer, its responder is the reported one too:
   * one depth-1 target, not two. */
  PathRun alone;
  alone.path = {w.leaf, w.ca, w.root};
  alone.staples = {staple(0, ocspb::build(delegated(w)))};
  alone.load_crl(root_list());
  alone.go();
  EXPECT_EQ(alone.at(0).reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  ASSERT_EQ(alone.out->target_count, 2u);
  EXPECT_EQ(alone.out->targets[0].depth, 0);
  EXPECT_EQ(alone.out->targets[1].depth, 1);
  /* Fetched, the answer makes the staple usable, or bad when it lists the
   * responder. */
  pd.fetched = {fetched_crl(0, responder_list())};
  pd.go();
  EXPECT_EQ(pd.at(0).staple_status, GCERT_STAPLE_USABLE);
  EXPECT_EQ(pd.out->target_count, 0u);
  pd.fetched = {fetched_crl(0, responder_list({crlb::entry(4, 1)}))};
  EXPECT_EQ(pd.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(pd.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(pd.at(0).staple_status, GCERT_STAPLE_BAD);
  EXPECT_EQ(pd.at(0).staple_reason, GCERT_REVOCATION_RESPONDER);
  /* Unsatisfactory, while a stored answer decides. */
  PathRun b;
  b.path = {w.leaf, w.ca, w.root};
  b.staples = {staple(0, Bytes{0x30, 0x00})};
  b.load_ocsp(good_staple(w));
  b.load_crl(root_list());
  EXPECT_EQ(b.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(b.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(b.at(0).staple_status, GCERT_STAPLE_BAD);
  EXPECT_EQ(b.at(0).bad_staple, 1);
  /* Cut short by the budget, and the next certificate's never reached. */
  PathRun c;
  c.path = {w.leaf, w.ca, w.root};
  c.staples = {staple(0, ocspb::build(delegated(w))), staple(1, ca_staple)};
  c.load_crl(ca_list());
  c.max_checks = 1;
  c.go();
  EXPECT_EQ(c.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(c.at(0).staple_status, GCERT_STAPLE_UNJUDGED);
  EXPECT_EQ(c.at(1).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(c.at(1).staple_status, GCERT_STAPLE_UNJUDGED);
  EXPECT_EQ(c.at(0).bad_staple, 0);
  /* Outside the check. */
  PathRun l;
  l.path = {w.leaf, w.ca, w.root};
  l.scope = GCERT_SCOPE_LEAF;
  l.staples = {staple(0, good_staple(w)), staple(1, ca_staple)};
  EXPECT_EQ(l.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(l.at(0).staple_status, GCERT_STAPLE_USABLE);
  EXPECT_EQ(l.at(1).status, GCERT_OUTCOME_NOT_CHECKED);
  EXPECT_EQ(l.at(1).staple_status, GCERT_STAPLE_UNJUDGED);
}

TEST(RevPath, AHoldTheBudgetCutShortIsNotARevocation) {
  World w;
  /* ca's list holds the leaf; its delta, which the leaf points at, lifts the
   * hold. */
  crlb::Crl full = list_of("ca", kCaKey);
  full.extensions = {crlb::number_ext(1)};
  full.entries = {crlb::entry(5, 6)};
  crlb::Crl delta = list_of("ca", kCaKey);
  delta.extensions = {crlb::number_ext(2), crlb::delta_ext(1)};
  delta.entries = {crlb::entry(5, 8)};
  PathRun h;
  h.path = {w.leaf, w.ca, w.root};
  h.load_crl(crlb::build(full));
  h.load_crl(crlb::build(delta));
  h.load_crl(root_list());
  h.go();
  EXPECT_EQ(h.at(0).status, GCERT_OUTCOME_GOOD);
  /* With the budget spent on the complete list, the delta is never read:
   * the hold is not reported revoked, and not passed over either: a hold that
   * nothing read lifts refuses in soft mode too. */
  PathRun c;
  c.path = {w.leaf, w.ca, w.root};
  c.load_crl(crlb::build(full));
  c.load_crl(crlb::build(delta));
  c.max_checks = 1;
  EXPECT_EQ(c.go().verdict, GCERT_PATH_UNREAD_REVOCATION);
  EXPECT_EQ(c.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(c.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(c.at(0).unread, GCERT_UNREAD_REVOCATION);
  /* Any other reason stands, cut short or not: nothing lifts it. */
  full.entries = {crlb::entry(5, 1)};
  delta.entries = {};
  PathRun k;
  k.path = {w.leaf, w.ca, w.root};
  k.load_crl(crlb::build(full));
  k.load_crl(crlb::build(delta));
  k.max_checks = 1;
  EXPECT_EQ(k.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(k.at(0).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(k.at(0).reason_code, 1);
}

TEST(RevPath, AForgedNewerListDoesNotDisplaceTheGenuine) {
  World w;
  crlb::Crl genuine = list_of("ca", kCaKey);
  genuine.extensions = {crlb::number_ext(5)};
  genuine.entries = {crlb::entry(5, 1)};
  crlb::Crl forged = list_of("ca", kStrangerKey);
  forged.extensions = {crlb::number_ext(9)};
  Bytes fd = crlb::build(forged);
  for (unsigned origin : {GCERT_STORE_LOADED, GCERT_STORE_FETCHED}) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.load_crl(crlb::build(genuine));
    r.load_crl(root_list());
    int stored = 0;
    ASSERT_EQ(gcert_revstore_add_crl(r.s(), fd.data(), fd.size(), origin, kNow, &stored),
        GCERT_OK);
    EXPECT_EQ(stored, 1);
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << origin;
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED) << origin;
    EXPECT_EQ(r.entries(), 3u) << origin;
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << origin;
  }
  /* A genuine newer list supersedes the older once both have verified by
   * one key; a fetched one never displaces a loaded one. */
  crlb::Crl newer = list_of("ca", kCaKey);
  newer.extensions = {crlb::number_ext(6)};
  PathRun n;
  n.path = {w.leaf, w.ca, w.root};
  n.load_crl(crlb::build(genuine));
  n.load_crl(root_list());
  EXPECT_EQ(n.go().verdict, GCERT_PATH_REVOKED);
  n.load_crl(crlb::build(newer));
  n.go();
  EXPECT_EQ(n.entries(), 2u);
  EXPECT_EQ(n.go().verdict, GCERT_PATH_CHECKED);
  PathRun f;
  f.path = {w.leaf, w.ca, w.root};
  f.load_crl(crlb::build(genuine));
  f.load_crl(root_list());
  f.fetched = {fetched_crl(0, crlb::build(newer))};
  f.go();
  EXPECT_EQ(f.entries(), 3u);
}

TEST(RevPath, OnlyTheCurrentListCounts) {
  World w;
  /* ca's list 1 holds the leaf; list 2, same scope and key, lifts it. */
  crlb::Crl older = list_of("ca", kCaKey);
  older.extensions = {crlb::number_ext(1)};
  older.entries = {crlb::entry(5, 6)};
  crlb::Crl newer = list_of("ca", kCaKey);
  newer.extensions = {crlb::number_ext(2)};
  newer.this_update = kNow - 600;
  Bytes od = crlb::build(older);
  Bytes nd = crlb::build(newer);
  for (int flip = 0; flip < 2; flip++) {
    /* Through the store, in the check where the newer list first arrives. */
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.load_crl(flip ? nd : od);
    r.load_crl(flip ? od : nd);
    r.load_crl(root_list());
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED) << flip;
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD) << flip;
    /* Fetched, with no store. */
    PathRun f;
    f.path = {w.leaf, w.ca, w.root};
    f.fetched = flip ? std::vector<Answer>{fetched_crl(0, nd), fetched_crl(0, od)}
                     : std::vector<Answer>{fetched_crl(0, od), fetched_crl(0, nd)};
    f.fetched.push_back(fetched_crl(1, root_list()));
    EXPECT_EQ(f.go().verdict, GCERT_PATH_CHECKED) << flip;
    EXPECT_EQ(f.at(0).status, GCERT_OUTCOME_GOOD) << flip;
  }
  /* A newer list signed by another of ca's keys displaces nothing: both
   * count, and the hold stands. */
  const pki::Key kOtherKey = pki::key(0x49);
  Bytes other_ca = pki::raw_cert(pki::name("ca"), pki::name("root"), kOtherKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 9);
  crlb::Crl by_other = list_of("ca", kOtherKey);
  by_other.extensions = {crlb::number_ext(9)};
  PathRun k;
  k.path = {w.leaf, w.ca, w.root};
  k.pool = {other_ca};
  k.load_crl(od);
  k.load_crl(crlb::build(by_other));
  k.load_crl(root_list());
  EXPECT_EQ(k.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(k.at(0).reason_code, 6);
  /* A newer list of the same key that could not decide itself, stale or
   * carrying a critical extension not understood, displaces nothing: the
   * older list's hold stands, in either order. */
  crlb::Crl stale = newer;
  stale.this_update = kNow - 3 * pki::kDay;
  stale.next_update = kNow - pki::kDay;
  crlb::Crl odd = newer;
  odd.extensions.push_back(
      pki::extension(Bytes{0x2a, 0x03, 0x04, 0x05}, true, pki::tlv(0x05, Bytes{})));
  for (const crlb::Crl * bad : {&stale, &odd}) {
    Bytes bd = crlb::build(*bad);
    for (int flip = 0; flip < 2; flip++) {
      PathRun u;
      u.path = {w.leaf, w.ca, w.root};
      u.fetched = flip ? std::vector<Answer>{fetched_crl(0, bd), fetched_crl(0, od)}
                       : std::vector<Answer>{fetched_crl(0, od), fetched_crl(0, bd)};
      u.fetched.push_back(fetched_crl(1, root_list()));
      EXPECT_EQ(u.go().verdict, GCERT_PATH_REVOKED) << (bad == &stale) << flip;
      EXPECT_EQ(u.at(0).reason_code, 6) << (bad == &stale) << flip;
    }
  }
}

namespace {

/* ca's list number @p number with @p entries, expired two days ago when
 * @p stale. */
Bytes numbered(uint64_t number, std::vector<crlb::Entry> entries, bool stale) {
  crlb::Crl c = list_of("ca", kCaKey);
  c.extensions = {crlb::number_ext(number)};
  c.entries = entries;
  if (stale) {
    c.this_update = kNow - 3 * kDay;
    c.next_update = kNow - 2 * kDay;
  }
  return crlb::build(c);
}

/* A response that says the leaf is revoked for @p reason, expired two days
 * ago when @p stale. */
Bytes revoked_ocsp(const World & w, int reason, bool stale) {
  ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].reason = reason;
  if (stale) {
    r.singles[0].this_update = kNow - 3 * kDay;
    r.singles[0].next_update = kNow - 2 * kDay;
  }
  return ocspb::build(r);
}

}  // namespace

TEST(RevPath, AStaleListThatRevokesRefusesInBothModes) {
  World w;
  for (int soft = 0; soft < 2; soft++) {
    for (int reason : {-1, 1, 6}) {
      /* Fetched with no store, fetched into a store, and loaded. */
      for (int how = 0; how < 3; how++) {
        SCOPED_TRACE(::testing::Message() << "soft " << soft << " reason " << reason << " how "
                                          << how);
        Bytes old = numbered(1, {crlb::entry(5, reason), crlb::entry(9, 1)}, true);
        PathRun r;
        r.path = {w.leaf, w.ca, w.root};
        r.policy.soft_fail = soft;
        if (how == 2) {
          r.load_crl(old);
          r.load_crl(root_list());
        } else {
          if (how == 1) {
            r.s();
          }
          r.fetched = {fetched_crl(0, old), fetched_crl(1, root_list())};
        }
        for (int again = 0; again < 2; again++) {
          r.go();
          if (reason == 6) {
            EXPECT_EQ(r.out->verdict, soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
            EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
            EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_STALE);
            EXPECT_EQ(r.at(0).stale, 0);
          } else {
            EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
            EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED);
            EXPECT_EQ(r.at(0).stale, 1);
            EXPECT_EQ(r.at(0).reason_code, reason);
            EXPECT_EQ(r.at(0).expires, kNow - 2 * kDay + kSkew);
          }
          EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
          EXPECT_EQ(r.at(1).stale, 0);
          if (how == 1 && reason != 6) {
            /* What the path check used it stored: the list alone decides the
             * next time. */
            EXPECT_EQ(r.entries(), 2u);
            r.fetched.clear();
          }
        }
      }
    }
  }
}

TEST(RevPath, AStaleListBesideFreshEvidence) {
  World w;
  Bytes old = numbered(1, {crlb::entry(5, 1)}, true);
  /* A good staple and a good answer from the store do not take back what the
   * list says, issued after it, with it or before. */
  for (int64_t days : {0, 3, 4}) {
    ocspb::Response good = by_issuer(w.ca, kCaKey, w.leaf);
    good.singles[0].this_update = kNow - days * kDay;
    good.produced_at = good.singles[0].this_update;
    PathRun e;
    e.path = {w.leaf, w.ca, w.root};
    e.policy.soft_fail = 1;
    e.staples = {staple(0, ocspb::build(good))};
    e.load_ocsp(ocspb::build(good));
    e.load_crl(old);
    e.load_crl(root_list());
    EXPECT_EQ(e.go().verdict, GCERT_PATH_REVOKED) << days;
    EXPECT_EQ(e.at(0).stale, 1) << days;
    EXPECT_EQ(e.at(0).source, GCERT_SOURCE_STORE) << days;
    EXPECT_EQ(e.at(0).staple_status, GCERT_STAPLE_USABLE) << days;
    EXPECT_EQ(e.at(0).bad_staple, 0) << days;
  }
  /* A hold on the stale list beside the good staple is nothing. */
  PathRun h;
  h.path = {w.leaf, w.ca, w.root};
  h.staples = {staple(0, good_staple(w))};
  h.load_crl(numbered(1, {crlb::entry(5, 6), crlb::entry(9, 1)}, true));
  h.load_crl(root_list());
  EXPECT_EQ(h.go().verdict, GCERT_PATH_CHECKED);
  /* The current list of the same scope is what counts, whether it was loaded
   * or is fetched beside the stored one, and the old list leaves the store. */
  for (bool fetch : {false, true}) {
    PathRun n;
    n.path = {w.leaf, w.ca, w.root};
    n.load_crl(old);
    n.load_crl(root_list());
    EXPECT_EQ(n.go().verdict, GCERT_PATH_REVOKED) << fetch;
    Bytes newer = numbered(2, {}, false);
    if (fetch) {
      n.fetched = {fetched_crl(0, newer)};
    } else {
      n.load_crl(newer);
    }
    EXPECT_EQ(n.go().verdict, GCERT_PATH_CHECKED) << fetch;
    EXPECT_EQ(n.at(0).status, GCERT_OUTCOME_GOOD) << fetch;
    EXPECT_EQ(n.at(0).stale, 0) << fetch;
    EXPECT_EQ(n.entries(), 2u) << fetch;
  }
  /* Revoked on both: the fresh one is reported. */
  PathRun b;
  b.path = {w.leaf, w.ca, w.root};
  b.load_crl(old);
  b.load_crl(root_list());
  b.fetched = {fetched_ocsp(0, revoked_ocsp(w, 4, false))};
  EXPECT_EQ(b.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(b.at(0).stale, 0);
  EXPECT_EQ(b.at(0).reason_code, 4);
  EXPECT_EQ(b.at(0).source, GCERT_SOURCE_FETCHED);
}

namespace {

/* ca's delta number @p number on @p base, with @p entries. */
Bytes delta_no(uint64_t number, uint64_t base, std::vector<crlb::Entry> entries, bool stale) {
  crlb::Crl d = list_of("ca", kCaKey);
  d.extensions = {crlb::number_ext(number), crlb::delta_ext(base)};
  d.entries = entries;
  if (stale) {
    d.this_update = kNow - 3 * kDay;
    d.next_update = kNow - 2 * kDay;
  }
  return crlb::build(d);
}

}  // namespace

TEST(RevPath, ADeltaAloneThatRevokesRefusesInBothModes) {
  World w;
  for (int soft = 0; soft < 2; soft++) {
    for (int stale = 0; stale < 2; stale++) {
      for (int reason : {-1, 1, 6, 8}) {
        for (int how = 0; how < 3; how++) {
          SCOPED_TRACE(::testing::Message() << "soft " << soft << " stale " << stale << " reason "
                                            << reason << " how " << how);
          const int permanent = reason < 6;
          Bytes d = delta_no(7, 6, {crlb::entry(5, reason), crlb::entry(9, 1)}, stale);
          PathRun r;
          r.path = {w.leaf, w.ca, w.root};
          r.policy.soft_fail = soft;
          if (how == 2) {
            r.load_crl(d);
            r.load_crl(root_list());
          } else {
            if (how == 1) {
              r.s();
            }
            r.fetched = {fetched_crl(0, d), fetched_crl(1, root_list())};
          }
          for (int again = 0; again < 2; again++) {
            r.go();
            if (permanent) {
              EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
              EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED);
              EXPECT_EQ(r.at(0).reason_code, reason);
            } else {
              EXPECT_EQ(r.out->verdict,
                  soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
              EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
              EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_SCOPE);
            }
            EXPECT_EQ(r.at(0).delta_only, permanent);
            EXPECT_EQ(r.at(0).stale, permanent && stale);
            EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
            EXPECT_EQ(r.at(1).delta_only, 0);
            if (how == 1 && permanent) {
              EXPECT_EQ(r.entries(), 2u) << "stored by the check that used it";
              r.fetched.clear();
            }
          }
        }
      }
    }
  }
}

TEST(RevPath, ADeltaAloneBesideOtherEvidence) {
  World w;
  const Bytes d = delta_no(7, 6, {crlb::entry(5, 1)}, false);
  /* A fresh good staple does not outweigh it. */
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.policy.soft_fail = 1;
  r.staples = {staple(0, good_staple(w))};
  r.load_crl(d);
  r.load_crl(root_list());
  EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(r.at(0).delta_only, 1);
  EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_USABLE);
  /* A complete list at least as new does, fetched or loaded; an older one
   * does not. */
  for (uint64_t number : {5u, 7u}) {
    for (bool fetch : {false, true}) {
      SCOPED_TRACE(::testing::Message() << number << (fetch ? " fetched" : " loaded"));
      PathRun n;
      n.path = {w.leaf, w.ca, w.root};
      n.load_crl(d);
      n.load_crl(root_list());
      Bytes list = numbered(number, {}, false);
      if (fetch) {
        n.fetched = {fetched_crl(0, list)};
      } else {
        n.load_crl(list);
      }
      EXPECT_EQ(n.go().verdict, number == 5 ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED);
      EXPECT_EQ(n.at(0).delta_only, number == 5);
    }
  }
  /* Revoked by a response too: that one is reported. */
  PathRun b;
  b.path = {w.leaf, w.ca, w.root};
  b.load_crl(d);
  b.load_crl(root_list());
  b.fetched = {fetched_ocsp(0, revoked_ocsp(w, 4, false))};
  EXPECT_EQ(b.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(b.at(0).delta_only, 0);
  EXPECT_EQ(b.at(0).reason_code, 4);
}

/* Without cRLNumbers the later thisUpdate is the current list, in the check
 * and in the store, which drops the other. */
TEST(RevPath, WithoutNumbersTheLaterListDecides) {
  World w;
  auto list = [](std::vector<crlb::Entry> entries, int from, int to) {
    crlb::Crl c = list_of("ca", kCaKey);
    c.extensions.clear();
    c.entries = entries;
    c.this_update = kNow + from * kDay;
    c.next_update = kNow + to * kDay;
    return crlb::build(c);
  };
  for (bool fetch : {false, true}) {
    for (bool gone : {true, false}) {
      SCOPED_TRACE(::testing::Message() << (fetch ? "fetched" : "loaded") << (gone ? " gone" : ""));
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.policy.soft_fail = 1;
      r.load_crl(list({crlb::entry(5, 1)}, -3, -2));
      r.load_crl(root_list());
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      Bytes clean = list({}, gone ? -1 : -5, 1);
      if (fetch) {
        r.fetched = {fetched_crl(0, clean)};
      } else {
        r.load_crl(clean);
      }
      for (int again = 0; again < 2; again++) {
        EXPECT_EQ(r.go().verdict, gone ? GCERT_PATH_CHECKED : GCERT_PATH_REVOKED);
        EXPECT_EQ(r.at(0).stale, gone ? 0 : 1);
        EXPECT_EQ(r.entries(), gone ? 2u : 3u);
        r.fetched.clear();
      }
    }
  }
}

TEST(RevPath, AFetchedStaleDeltaIsStoredForWhatItRevokes) {
  World w;
  /* Fetched with its stale complete list, which revokes nothing and is not
   * kept, in either order: the store then says the same alone. */
  const Bytes delta = delta_no(2, 1, {crlb::entry(5, 1)}, true);
  const Bytes base = numbered(1, {}, true);
  for (int flip = 0; flip < 2; flip++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.policy.soft_fail = 1;
    r.load_crl(root_list());
    r.fetched = {fetched_crl(0, flip ? delta : base), fetched_crl(0, flip ? base : delta)};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << flip;
    EXPECT_EQ(r.at(0).stale, 1) << flip;
    EXPECT_EQ(r.at(0).delta_only, 1) << flip << ": no complete list in force";
    EXPECT_EQ(r.entries(), 2u) << flip;
    r.fetched.clear();
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << flip;
    EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE) << flip;
    EXPECT_EQ(r.at(0).stale, 1) << flip;
    EXPECT_EQ(r.at(0).delta_only, 1) << flip;
  }
}

TEST(RevPath, AStaleOcspAnswerThatRevokes) {
  World w;
  for (int reason : {-1, 1, 6}) {
    SCOPED_TRACE(reason);
    /* From the store. */
    int stored = -1;
    Bytes der = revoked_ocsp(w, reason, true);
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.policy.soft_fail = 1;
    r.load_crl(root_list());
    ASSERT_EQ(gcert_revstore_serve(r.s(), nullptr), GCERT_OK);
    ASSERT_EQ(gcert_revstore_add_ocsp(r.s(), der.data(), der.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
    EXPECT_EQ(stored, reason == 1);
    EXPECT_EQ(r.go().verdict, reason == 1 ? GCERT_PATH_REVOKED : GCERT_PATH_UNCHECKED_SOFT);
    EXPECT_EQ(r.at(0).stale, reason == 1);
    /* Fetched. */
    PathRun f;
    f.path = {w.leaf, w.ca, w.root};
    f.policy.soft_fail = 1;
    f.load_crl(root_list());
    f.fetched = {fetched_ocsp(0, der)};
    EXPECT_EQ(f.go().verdict, reason == 1 ? GCERT_PATH_REVOKED : GCERT_PATH_UNCHECKED_SOFT);
    EXPECT_EQ(f.entries(), reason == 1 ? 2u : 1u);
    /* Stapled: a stale staple is a bad one whatever it says, and what it
     * states for good counts beside that. */
    PathRun s;
    s.path = {w.leaf, w.ca, w.root};
    s.policy.soft_fail = 1;
    s.load_crl(root_list());
    s.staples = {staple(0, der)};
    EXPECT_EQ(s.go().verdict, reason == 1 ? GCERT_PATH_REVOKED : GCERT_PATH_BAD_STAPLE);
    EXPECT_EQ(s.at(0).staple_status, GCERT_STAPLE_BAD);
    EXPECT_EQ(s.at(0).bad_staple, 1);
    EXPECT_EQ(s.at(0).staple_reason, GCERT_REVOCATION_STALE);
    EXPECT_EQ(s.at(0).stale, reason == 1);
  }
}

TEST(RevPath, ABudgetNeverHidesAPermanentRevocationBehindAHold) {
  World w;
  /* The store holds a list with the leaf on hold and a stale answer that
   * revokes it for good. The hold is in force and is what is reported,
   * whatever is left for the other. */
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.policy.soft_fail = 1;
  r.load_ocsp(revoked_ocsp(w, 1, true));
  r.load_crl(ca_list({crlb::entry(5, 6)}));
  for (uint32_t checks : {0u, 2u, 1u}) {
    r.max_checks = checks;
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << checks;
    EXPECT_EQ(r.at(0).reason_code, 6) << checks;
    EXPECT_EQ(r.at(0).stale, 0) << checks;
  }
  /* A delta that might lift the hold is left unread, so the hold does not
   * count; the stale answer, verified by a check before, does. */
  PathRun c;
  c.path = {w.leaf, w.ca, w.root};
  c.policy.soft_fail = 1;
  c.load_ocsp(revoked_ocsp(w, 1, true));
  EXPECT_EQ(c.go().verdict, GCERT_PATH_REVOKED);
  c.load_crl(numbered(1, {crlb::entry(5, 6)}, false));
  c.load_crl(delta_no(2, 1, {crlb::entry(9, 1)}, false));
  c.max_checks = 1;
  EXPECT_EQ(c.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(c.at(0).reason_code, 1);
  EXPECT_EQ(c.at(0).stale, 1);
  EXPECT_EQ(c.at(0).unread, GCERT_UNREAD_REVOCATION);
}

TEST(RevPath, WhatIsStoredDoesNotDependOnTheOrderOfTheAnswers) {
  World w;
  crlb::Crl a = list_of("root", kRootKey);
  a.extensions = {crlb::number_ext(3)};
  a.entries = {crlb::entry(77)};
  crlb::Crl b = a;
  b.entries = {crlb::entry(78)};
  Bytes ad = crlb::build(a);
  Bytes bd = crlb::build(b);
  GCERT_Limits one;
  gcert_limits_default(&one);
  one.max_store_entries = 1;
  std::vector<int> held_a;
  for (int flip = 0; flip < 2; flip++) {
    PathRun r;
    r.store_limits = &one;
    r.path = {w.ca, w.root};
    r.s();
    r.fetched = flip ? std::vector<Answer>{fetched_crl(0, bd), fetched_crl(0, ad)}
                     : std::vector<Answer>{fetched_crl(0, ad), fetched_crl(0, bd)};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    EXPECT_EQ(r.entries(), 1u);
    /* Which one is held: adding it again stores nothing. */
    int stored = -1;
    ASSERT_EQ(gcert_revstore_add_crl(r.store, ad.data(), ad.size(), GCERT_STORE_FETCHED, kNow,
        &stored), GCERT_OK);
    held_a.push_back(stored == 0);
  }
  EXPECT_EQ(held_a[0], held_a[1]);
}

TEST(RevPath, OneVerificationPerListAndKey) {
  World w;
  PathRun r;
  r.path = {w.ca, w.root};
  r.load_crl(root_list());
  EXPECT_EQ(r.go().checks, 1u);
  EXPECT_EQ(r.go().checks, 0u);
  EXPECT_EQ(r.out->verdict, GCERT_PATH_CHECKED);
  /* A list that failed is remembered as failing. */
  PathRun f;
  f.path = {w.ca, w.root};
  f.load_crl(crlb::build(list_of("root", kStrangerKey)));
  EXPECT_EQ(f.go().checks, 1u);
  EXPECT_EQ(f.at(0).reason, GCERT_REVOCATION_BAD_SIGNATURE);
  EXPECT_EQ(f.go().checks, 0u);
  EXPECT_EQ(f.at(0).reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* One delegated responder signing two answers: its certificate is
   * verified once in the check. */
  ocspb::Response one = delegated(w);
  ocspb::Response two = delegated(w);
  two.singles[0].this_update = kNow - 7200;
  PathRun d;
  d.path = {w.leaf, w.ca, w.root};
  d.load_ocsp(ocspb::build(one));
  d.load_ocsp(ocspb::build(two));
  d.load_crl(responder_list());
  d.load_crl(root_list());
  EXPECT_EQ(d.go().verdict, GCERT_PATH_CHECKED);
  /* Two responses, one responder certificate, its CA's list once, root's
   * list. */
  EXPECT_EQ(d.out->checks, 5u);
}

namespace {

bool same_outcome(const GCERT_RevocationOutcome & a, const GCERT_RevocationOutcome & b) {
  if (a.status != b.status || a.reason != b.reason || a.source != b.source ||
      a.revoked_at != b.revoked_at || a.reason_code != b.reason_code ||
      a.invalidity_date != b.invalidity_date || a.expires != b.expires ||
      a.bad_staple != b.bad_staple || a.staple_reason != b.staple_reason ||
      a.responder_len != b.responder_len) {
    return false;
  }
  return a.responder_len == 0 ||
      std::memcmp(a.responder, b.responder, a.responder_len) == 0;
}

}  // namespace

TEST(RevPath, TheOrderOfTheEvidenceDoesNotMatter) {
  World w;
  ocspb::Response rev = by_issuer(w.ca, kCaKey, w.leaf);
  rev.singles[0].status = GCERT_OCSP_REVOKED;
  rev.singles[0].reason = 1;
  rev.singles[0].revoked_at = kNow - 5 * kDay;
  ocspb::Response later = rev;
  later.singles[0].reason = 0;
  later.singles[0].revoked_at = kNow - 3 * kDay;
  ocspb::Response longer = by_issuer(w.ca, kCaKey, w.leaf);
  longer.singles[0].next_update = kNow + 3 * kDay;
  std::vector<Answer> pool = {
    fetched_ocsp(0, good_staple(w)),
    fetched_ocsp(0, ocspb::build(longer)),
    fetched_crl(0, ca_list()),
    fetched_crl(1, root_list()),
    fetched_crl(0, Bytes{0x30, 0x00}),
    fetched_ocsp(1, good_staple(w)),
  };
  std::vector<std::vector<Answer>> sets = {pool, pool};
  sets[1].push_back(fetched_ocsp(0, ocspb::build(rev)));
  sets[1].push_back(fetched_ocsp(0, ocspb::build(later)));
  sets[1].push_back(fetched_crl(0, ca_list({crlb::entry(5, 2)})));
  for (const std::vector<Answer> & set : sets) {
    std::vector<size_t> order(set.size());
    for (size_t i = 0; i < order.size(); i++) {
      order[i] = i;
    }
    std::vector<GCERT_RevocationOutcome> first;
    GCERT_PathVerdict verdict = GCERT_PATH_CHECKED;
    std::vector<Bytes> keep;
    PathRun base;
    for (int perm = 0; perm < 40; perm++) {
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.staples = {staple(0, good_staple(w))};
      for (size_t i : order) {
        r.fetched.push_back(set[i]);
      }
      const GCERT_RevocationResult & res = r.go();
      if (perm == 0) {
        verdict = res.verdict;
        for (size_t i = 0; i < res.outcome_count; i++) {
          first.push_back(res.outcomes[i]);
          if (res.outcomes[i].responder != nullptr) {
            keep.push_back(Bytes(res.outcomes[i].responder,
                res.outcomes[i].responder + res.outcomes[i].responder_len));
            first.back().responder = keep.back().data();
          }
        }
      } else {
        EXPECT_EQ(res.verdict, verdict) << perm;
        for (size_t i = 0; i < res.outcome_count; i++) {
          EXPECT_TRUE(same_outcome(res.outcomes[i], first[i])) << perm << " " << i;
        }
      }
      std::next_permutation(order.begin(), order.end());
      if (perm % 7 == 6) {
        std::reverse(order.begin(), order.end());
      }
    }
    if (set.size() > pool.size()) {
      EXPECT_EQ(verdict, GCERT_PATH_REVOKED);
      /* The earliest revocation is reported. */
      EXPECT_EQ(first[0].revoked_at, kNow - 5 * kDay);
      EXPECT_EQ(first[0].reason_code, 1);
    } else {
      EXPECT_EQ(verdict, GCERT_PATH_CHECKED);
      /* The answer that expires last is reported. */
      EXPECT_EQ(first[0].expires, kNow + 3 * kDay + kSkew);
    }
  }
}

TEST(RevPath, Arguments) {
  World w;
  std::vector<GCERT_X509> xs = {x509(w.leaf), x509(w.ca), x509(w.root)};
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = xs.data();
  in.path_len = 3;
  GCERT_RevocationResult * out = reinterpret_cast<GCERT_RevocationResult *>(1);
  EXPECT_EQ(gcert_revocation_check_path(nullptr, kNow, &out), GCERT_ERR_INVALID);
  EXPECT_EQ(out, nullptr);
  EXPECT_EQ(gcert_revocation_check_path(&in, kNow, nullptr), GCERT_ERR_INVALID);
  auto expect = [&](GCERT_Result want, const char * what) {
    GCERT_RevocationResult * o = reinterpret_cast<GCERT_RevocationResult *>(1);
    EXPECT_EQ(gcert_revocation_check_path(&in, kNow, &o), want) << what;
    if (want != GCERT_OK) {
      EXPECT_EQ(o, nullptr) << what;
    }
    gcert_revocation_result_free(want == GCERT_OK ? o : nullptr);
  };
  expect(GCERT_OK, "valid");
  in.path_len = 0;
  expect(GCERT_ERR_INVALID, "an empty path");
  in.path_len = 3;
  in.staple_count = 1;
  expect(GCERT_ERR_INVALID, "a count without its array");
  Bytes sd = good_staple(w);
  GCERT_RevocationAnswer two[2];
  std::memset(two, 0, sizeof two);
  two[0].kind = GCERT_EVIDENCE_OCSP;
  two[0].der = sd.data();
  two[0].len = sd.size();
  two[1] = two[0];
  in.staples = two;
  in.staple_count = 2;
  expect(GCERT_ERR_INVALID, "two staples for one position");
  in.staple_count = 1;
  two[0].kind = GCERT_EVIDENCE_CRL;
  expect(GCERT_ERR_INVALID, "a staple that is not OCSP");
  two[0].kind = GCERT_EVIDENCE_OCSP;
  two[0].position = 3;
  expect(GCERT_ERR_INVALID, "a position past the path");
  two[0].position = 0;
  expect(GCERT_OK, "one staple");
  in.staples = nullptr;
  in.staple_count = 0;
  GCERT_RevocationAnswer f;
  std::memset(&f, 0, sizeof f);
  f.kind = 9;
  f.der = sd.data();
  f.len = sd.size();
  in.fetched = &f;
  in.fetched_count = 1;
  expect(GCERT_ERR_INVALID, "an unknown kind");
  f.kind = GCERT_EVIDENCE_OCSP;
  unsigned char big[GCERT_OCSP_NONCE_MAX + 1] = {0};
  f.nonce = big;
  f.nonce_len = sizeof big;
  expect(GCERT_ERR_INVALID, "a nonce too long");
  f.nonce_len = 0;
  expect(GCERT_ERR_INVALID, "a nonce without its length");
  f.nonce = nullptr;
  expect(GCERT_OK, "one fetched");
  in.fetched = nullptr;
  in.fetched_count = 0;
  in.scope = static_cast<GCERT_RevocationScope>(7);
  expect(GCERT_ERR_INVALID, "an unknown scope");
  in.scope = GCERT_SCOPE_PATH;
  GCERT_X509 blank;
  std::memset(&blank, 0, sizeof blank);
  std::vector<GCERT_X509> bad = {blank, xs[1], xs[2]};
  in.path = bad.data();
  expect(GCERT_ERR_INVALID, "a certificate without its DER");
  in.path = xs.data();
  /* A local responder entry without its certificate. */
  GCERT_OcspLocalResponder no_responder = {nullptr, nullptr};
  in.local_responders = &no_responder;
  in.local_count = 1;
  expect(GCERT_ERR_INVALID, "a local responder without its certificate");
  in.local_responders = nullptr;
  in.local_count = 0;
  /* A pool entry without its bytes. */
  const void * null_pool[1] = {nullptr};
  size_t null_pool_len[1] = {0};
  in.pool = null_pool;
  in.pool_lens = null_pool_len;
  in.pool_count = 1;
  expect(GCERT_ERR_INVALID, "a NULL pool entry");
  in.pool = nullptr;
  in.pool_lens = nullptr;
  in.pool_count = 0;
  /* Past the bounds. */
  std::vector<GCERT_X509> longp(GCERT_X509_CHAIN_MAX + 3, xs[0]);
  in.path = longp.data();
  in.path_len = longp.size();
  expect(GCERT_ERR_LIMIT, "a path too long");
  in.path = xs.data();
  in.path_len = 3;
  std::vector<GCERT_RevocationAnswer> many(GCERT_REVOCATION_ANSWERS_MAX + 1, two[0]);
  in.fetched = many.data();
  in.fetched_count = many.size();
  expect(GCERT_ERR_LIMIT, "too many fetched answers");
  in.fetched = nullptr;
  in.fetched_count = 0;
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_chain_pool = 2;
  in.limits = &lim;
  const void * pp[1] = {w.ica.data()};
  size_t pl[1] = {w.ica.size()};
  in.pool = pp;
  in.pool_lens = pl;
  in.pool_count = 1;
  expect(GCERT_ERR_LIMIT, "a pool past max_chain_pool");
  lim.max_chain_pool = 3;
  expect(GCERT_OK, "a pool within it");
  /* Counts no array could hold are refused before an element is read, and
   * the pool and the path are summed without wrapping. */
  lim.max_chain_pool = UINT32_MAX;
  in.pool_count = SIZE_MAX;
  expect(GCERT_ERR_LIMIT, "a pool count that would wrap");
  in.pool_count = static_cast<size_t>(UINT32_MAX) - 1;
  expect(GCERT_ERR_LIMIT, "a pool that fills the bound beside the path");
  in.pool_count = 1;
  in.limits = nullptr;
  in.pool = nullptr;
  in.pool_lens = nullptr;
  in.pool_count = 0;
  {
    /* A count past the bound is refused before any element is read. Every
     * element is malformed (a position past the path, kind 0, a NULL
     * pointer with a length), so a check that looked at even the first
     * before the bound answers GCERT_ERR_INVALID, not GCERT_ERR_LIMIT; with
     * SIZE_MAX it would otherwise go on to run off the array. */
    std::vector<GCERT_RevocationAnswer> arr(GCERT_REVOCATION_ANSWERS_MAX + 2);
    std::memset(arr.data(), 0, arr.size() * sizeof arr[0]);
    for (size_t i = 0; i < arr.size(); i++) {
      arr[i].position = 99;
      arr[i].len = 1;
    }
    in.staples = arr.data();
    in.staple_count = arr.size();
    expect(GCERT_ERR_LIMIT, "too many staples, the extra ones malformed");
    in.staple_count = SIZE_MAX;
    expect(GCERT_ERR_LIMIT, "a huge staple count");
    in.staples = nullptr;
    in.staple_count = 0;
    in.fetched = arr.data();
    in.fetched_count = arr.size();
    expect(GCERT_ERR_LIMIT, "too many fetched answers, the extra ones malformed");
    in.fetched_count = SIZE_MAX;
    expect(GCERT_ERR_LIMIT, "a huge fetched count");
    in.fetched = nullptr;
    in.fetched_count = 0;
  }
  gcert_revocation_result_free(nullptr);
}

namespace {

struct Counter {
  size_t calls = 0, fail_at = 0, live = 0;
};

GCERT_Allocator counting(Counter * f) {
  auto m = [](void * ctx, size_t n) -> void * {
    auto * c = static_cast<Counter *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::malloc(n == 0 ? 1 : n);
    if (p) c->live++;
    return p;
  };
  auto ca = [](void * ctx, size_t a, size_t b) -> void * {
    auto * c = static_cast<Counter *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::calloc(a == 0 ? 1 : a, b == 0 ? 1 : b);
    if (p) c->live++;
    return p;
  };
  auto r = [](void * ctx, void * old, size_t n) -> void * {
    auto * c = static_cast<Counter *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * p = std::realloc(old, n == 0 ? 1 : n);
    if (p && !old) c->live++;
    return p;
  };
  auto fr = [](void * ctx, void * p) {
    auto * c = static_cast<Counter *>(ctx);
    if (p) c->live--;
    std::free(p);
  };
  GCERT_Allocator a = {f, m, ca, r, fr};
  return a;
}

}  // namespace

TEST(RevPath, EveryAllocationMayFail) {
  World w;
  std::vector<GCERT_X509> xs = {x509(w.indirect_leaf), x509(w.ca), x509(w.root)};
  Bytes sd = good_staple(w);
  Bytes rl = root_list();
  GCERT_RevocationAnswer st;
  std::memset(&st, 0, sizeof st);
  st.kind = GCERT_EVIDENCE_OCSP;
  st.der = sd.data();
  st.len = sd.size();
  GCERT_RevocationAnswer fe;
  std::memset(&fe, 0, sizeof fe);
  fe.position = 1;
  fe.kind = GCERT_EVIDENCE_CRL;
  fe.der = rl.data();
  fe.len = rl.size();
  const void * pp[1] = {w.ica.data()};
  size_t pl[1] = {w.ica.size()};
  bool finished = false;
  for (size_t at = 1; at < 2000 && !finished; at++) {
    GCERT_RevocationStore * store = nullptr;
    ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
    int stored = 0;
    ASSERT_EQ(gcert_revstore_add_crl(store, rl.data(), rl.size(), GCERT_STORE_LOADED, kNow,
        &stored), GCERT_OK);
    Counter c;
    c.fail_at = at;
    GCERT_Allocator a = counting(&c);
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = xs.data();
    in.path_len = 3;
    in.staples = &st;
    in.staple_count = 1;
    in.fetched = &fe;
    in.fetched_count = 1;
    in.store = store;
    in.pool = pp;
    in.pool_lens = pl;
    in.pool_count = 1;
    in.alloc = &a;
    GCERT_RevocationResult * out = nullptr;
    GCERT_Result r = gcert_revocation_check_path(&in, kNow, &out);
    if (r == GCERT_OK) {
      ASSERT_NE(out, nullptr);
      EXPECT_EQ(out->outcomes[1].status, GCERT_OUTCOME_GOOD) << at;
      gcert_revocation_result_free(out);
      finished = c.calls < at;
    } else {
      EXPECT_EQ(r, GCERT_ERR_OOM) << at;
      EXPECT_EQ(out, nullptr) << at;
    }
    EXPECT_EQ(c.live, 0u) << at;
    gcert_revstore_free(store);
  }
  EXPECT_TRUE(finished);
}

namespace {

/* An allocator that, once armed, checks every block it frees is all zero. */
struct WipeCheck {
  std::map<void *, size_t> sizes;
  bool armed = false;
  size_t frees = 0, dirty = 0, largest = 0;
};

GCERT_Allocator wipe_checking(WipeCheck * w) {
  auto m = [](void * ctx, size_t n) -> void * {
    void * p = std::malloc(n == 0 ? 1 : n);
    if (p) static_cast<WipeCheck *>(ctx)->sizes[p] = n == 0 ? 1 : n;
    return p;
  };
  auto ca = [](void * ctx, size_t a, size_t b) -> void * {
    void * p = std::calloc(a == 0 ? 1 : a, b == 0 ? 1 : b);
    if (p) static_cast<WipeCheck *>(ctx)->sizes[p] = (a == 0 ? 1 : a) * (b == 0 ? 1 : b);
    return p;
  };
  auto r = [](void * ctx, void * old, size_t n) -> void * {
    auto * w = static_cast<WipeCheck *>(ctx);
    void * p = std::realloc(old, n == 0 ? 1 : n);
    if (p) {
      w->sizes.erase(old);
      w->sizes[p] = n == 0 ? 1 : n;
    }
    return p;
  };
  auto fr = [](void * ctx, void * p) {
    auto * w = static_cast<WipeCheck *>(ctx);
    if (p == nullptr) return;
    size_t n = w->sizes[p];
    w->sizes.erase(p);
    if (w->armed) {
      const unsigned char * b = static_cast<const unsigned char *>(p);
      w->frees++;
      w->largest = std::max(w->largest, n);
      for (size_t i = 0; i < n; i++) {
        if (b[i] != 0) {
          w->dirty++;
          break;
        }
      }
    }
    std::free(p);
  };
  GCERT_Allocator a = {w, m, ca, r, fr};
  return a;
}

}  // namespace

TEST(RevPath, FreedResultsAndStoresAreWiped) {
  /* The result holds copies of certificates and the store copies of
   * evidence; every block either frees is zero by then. */
  World w;
  std::vector<GCERT_X509> xs = {x509(w.leaf), x509(w.ca), x509(w.root)};
  Bytes sd = good_staple(w);
  GCERT_RevocationAnswer fe;
  std::memset(&fe, 0, sizeof fe);
  fe.position = 0;
  fe.kind = GCERT_EVIDENCE_OCSP;
  fe.der = sd.data();
  fe.len = sd.size();
  WipeCheck sw;
  sw.armed = true;
  GCERT_Allocator sa = wipe_checking(&sw);
  GCERT_RevocationStore * store = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, &sa, &store), GCERT_OK);
  WipeCheck rw;
  GCERT_Allocator ra = wipe_checking(&rw);
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = xs.data();
  in.path_len = 3;
  in.fetched = &fe;
  in.fetched_count = 1;
  in.store = store;
  in.alloc = &ra;
  GCERT_RevocationResult * out = nullptr;
  ASSERT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_OK);
  ASSERT_NE(out, nullptr);
  EXPECT_EQ(out->outcomes[0].status, GCERT_OUTCOME_GOOD);
  /* ca's status is unknown, so a target carries a copy of its certificate. */
  ASSERT_GT(out->target_count, 0u);
  ASSERT_NE(out->targets[0].cert, nullptr);
  GCERT_RevocationStoreStats st;
  ASSERT_EQ(gcert_revstore_stats(store, &st), GCERT_OK);
  EXPECT_EQ(st.entries, 1u);  /* the fetched answer, copied in */
  rw.armed = true;  /* the check's working memory is gone; the result is left */
  gcert_revocation_result_free(out);
  EXPECT_GT(rw.frees, 0u);
  EXPECT_GE(rw.largest, w.ca.size());
  EXPECT_EQ(rw.dirty, 0u);
  EXPECT_TRUE(rw.sizes.empty());
  gcert_revstore_free(store);
  EXPECT_GT(sw.frees, 0u);
  EXPECT_GE(sw.largest, sd.size());
  EXPECT_EQ(sw.dirty, 0u);
  EXPECT_TRUE(sw.sizes.empty());
}

/* --- Growth past a first allocation, ties, and rarer inputs ---------------- */

namespace {

/* A path of @p n certificates, the leaf first. Certificate k has subject
 * "p<k>", key pki::key(0x80 + k) and serial k + 1, and is issued by
 * certificate k + 1; the last is a self-issued root. Every certificate but
 * the leaf is a CA; the leaf carries @p leaf_ext. */
std::vector<Bytes> chain_of(size_t n, const std::vector<Bytes> & leaf_ext = {}) {
  std::vector<Bytes> p(n);
  for (size_t k = 0; k < n; k++) {
    size_t up = k + 1 < n ? k + 1 : k;
    p[k] = pki::raw_cert(pki::name("p" + std::to_string(k)), pki::name("p" + std::to_string(up)),
        pki::key(static_cast<unsigned char>(0x80 + k)),
        pki::key(static_cast<unsigned char>(0x80 + up)),
        k == 0 ? leaf_ext : std::vector<Bytes>{pki::ca_extension()},
        static_cast<unsigned>(k + 1));
  }
  return p;
}

/* A delegated responder named @p cn that ca certified, with
 * id-pkix-ocsp-nocheck, so that its own status is never asked (RFC 6960
 * 4.2.2.2.1). */
Bytes nocheck_responder(const std::string & cn, const pki::Key & key, unsigned serial) {
  return pki::raw_cert(pki::name(cn), pki::name("ca"), key, kCaKey,
      {ocspb::eku_extension({ocspb::kOidOcspSigning}), ocspb::nocheck_extension()}, serial);
}

/* A response about @p cert, which ca issued, from @p responder (key @p key),
 * which it carries. */
ocspb::Response from_responder(const World & w, const Bytes & cert, const Bytes & responder,
    const pki::Key & key) {
  ocspb::Response r = by_issuer(w.ca, key, cert);
  r.responder_id = ocspb::by_subject(x509(responder));
  r.certs = {responder};
  return r;
}

/* The OCSP request gcert_ocsp_request_build makes for @p cert, without a
 * nonce. */
Bytes request_for(const Bytes & cert, const Bytes & issuer) {
  GCERT_X509 c = x509(cert);
  GCERT_X509 i = x509(issuer);
  unsigned char req[GCERT_OCSP_REQUEST_MAX];
  size_t n = 0;
  EXPECT_EQ(gcert_ocsp_request_build(&c, &i, 0, nullptr, 0, req, sizeof req, &n), GCERT_OK);
  return Bytes(req, req + n);
}

/* The leaf's response from ca, past its nextUpdate: thisUpdate @p this_days
 * and nextUpdate @p next_days days before kNow. */
Bytes stale_ocsp(const World & w, const Bytes & cert, int this_days, int next_days) {
  ocspb::Response r = by_issuer(w.ca, kCaKey, cert);
  r.singles[0].this_update = kNow - this_days * kDay;
  r.singles[0].next_update = kNow - next_days * kDay;
  return ocspb::build(r);
}

}  // namespace

TEST(RevPath, TheResultKeepsEveryCopyPastItsFirstSixteenBlocks) {
  /* Nine undecided certificates, each with a target that holds a copy of the
   * certificate and an OCSP request: eighteen blocks, so the table of what
   * the result owns grows past its first sixteen. Every copy made before it
   * grew is still the result's, byte for byte. */
  std::vector<Bytes> p = chain_of(10, {cdp({"http://p1.example/p0.crl"})});
  PathRun r;
  r.path = p;
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
  ASSERT_EQ(res.target_count, 9u);
  for (size_t i = 0; i < 9; i++) {
    const GCERT_RevocationTarget & t = res.targets[i];
    EXPECT_EQ(r.at(i).status, GCERT_OUTCOME_UNCHECKED) << i;
    EXPECT_EQ(t.position, i);
    EXPECT_EQ(t.depth, 0) << i;
    EXPECT_EQ(Bytes(t.cert, t.cert + t.cert_len), p[i]) << i;
    ASSERT_NE(t.request, nullptr) << i;
    EXPECT_EQ(Bytes(t.request, t.request + t.request_len), request_for(p[i], p[i + 1])) << i;
    EXPECT_EQ(t.url_count, i == 0 ? 1u : 0u) << i;
  }
  ASSERT_EQ(res.targets[0].url_count, 1u);
  EXPECT_EQ(url(res.targets[0].urls[0]), "http://p1.example/p0.crl");
  EXPECT_EQ(r.at(9).status, GCERT_OUTCOME_NOT_CHECKED);
}

TEST(RevPath, TheCertificateSignatureMemoKeepsItsEntriesPastEight) {
  /* Nine delegated responders of ca's, each answering for the leaf: nine
   * (certificate, key) pairs to remember, past the memo's first eight. The
   * staple is read first, then the store's responses, then the fetched; so
   * the fetched answer from the staple's responder is read after the memo
   * grew, and finds that responder's certificate remembered. */
  World w;
  std::vector<Bytes> rs;
  std::vector<pki::Key> ks;
  for (unsigned k = 0; k < 9; k++) {
    ks.push_back(pki::key(static_cast<unsigned char>(0xa0 + k)));
    rs.push_back(nocheck_responder("r" + std::to_string(k), ks.back(), 40 + k));
  }
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, ocspb::build(from_responder(w, w.leaf, rs[0], ks[0])))};
  for (unsigned k = 1; k < 9; k++) {
    r.load_ocsp(ocspb::build(from_responder(w, w.leaf, rs[k], ks[k])));
  }
  ocspb::Response again = from_responder(w, w.leaf, rs[0], ks[0]);
  again.singles[0].this_update = kNow - 7200;
  r.fetched = {fetched_ocsp(0, ocspb::build(again))};
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  /* Ten responses, nine responder certificates, and root's list for ca. */
  EXPECT_EQ(res.checks, 20u);
}

TEST(RevPath, TheStoresEntriesPastSixteenAreAllRead) {
  /* Seventeen lists from ca in the store, each for its own distribution
   * point, so that none supersedes another, and root's list: eighteen store
   * entries taken in one check. Only the list whose issuingDistributionPoint
   * names the leaf's point is in scope (RFC 5280 6.3.3 (b)(2)); the others
   * revoke the leaf, and must not count. */
  World w;
  for (int revoked = 0; revoked < 2; revoked++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    for (int k = 0; k < 16; k++) {
      crlb::Crl c = list_of("ca", kCaKey);
      crlb::Idp idp;
      idp.name = crlb::full({pki::gn_uri("http://ca.example/shard" + std::to_string(k) + ".crl")});
      c.extensions = {crlb::idp_ext(idp)};
      c.entries = {crlb::entry(5, 1)};
      r.load_crl(crlb::build(c));
    }
    crlb::Crl in_scope = list_of("ca", kCaKey);
    crlb::Idp idp;
    idp.name = crlb::full({pki::gn_uri("http://ca.example/ca.crl")});
    in_scope.extensions = {crlb::idp_ext(idp)};
    if (revoked) {
      in_scope.entries = {crlb::entry(5, 3)};
    }
    r.load_crl(crlb::build(in_scope));
    r.load_crl(root_list());
    EXPECT_EQ(r.entries(), 18u);
    const GCERT_RevocationResult & res = r.go();
    EXPECT_EQ(res.verdict, revoked ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED) << revoked;
    EXPECT_EQ(r.at(0).status, revoked ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_GOOD) << revoked;
    EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE) << revoked;
    EXPECT_EQ(r.at(0).reason_code, revoked ? 3 : GCERT_REVOCATION_NO_REASON) << revoked;
    EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD) << revoked;
  }
}

TEST(RevPath, TwoEquallyRankedFailuresAreOrderedByTheirExpiry) {
  /* Two stale responses from the issuer: the same reason, the same channel,
   * no responder to compare; the one that expired first is reported, in
   * either order, though the other is first in the canonical order (its
   * thisUpdate is the earlier). */
  World w;
  Bytes a = stale_ocsp(w, w.leaf, 3, 2);
  Bytes b = stale_ocsp(w, w.leaf, 4, 1);
  for (int flip = 0; flip < 2; flip++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = flip ? std::vector<Answer>{fetched_ocsp(0, b), fetched_ocsp(0, a)}
                     : std::vector<Answer>{fetched_ocsp(0, a), fetched_ocsp(0, b)};
    r.load_crl(root_list());
    EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD) << flip;
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED) << flip;
    EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_STALE) << flip;
    EXPECT_EQ(r.at(0).source, GCERT_SOURCE_FETCHED) << flip;
    EXPECT_EQ(r.at(0).responder, nullptr) << flip;
    EXPECT_EQ(r.at(0).expires, kNow - 2 * kDay + kSkew) << flip;
  }
}

TEST(RevPath, TwoRevocationsAtOneTimeAreOrderedByTheirExpiry) {
  /* Two responses from the issuer revoking the leaf at the same time for
   * the same reason, from the same channel: the one that expires first is
   * reported, in either order. Its thisUpdate is the later, so that it is
   * not also the first in the canonical order of the answers. */
  World w;
  ocspb::Response a = by_issuer(w.ca, kCaKey, w.leaf);
  a.singles[0].status = GCERT_OCSP_REVOKED;
  a.singles[0].reason = 1;
  ocspb::Response b = a;
  b.singles[0].this_update = kNow - 7200;
  a.singles[0].next_update = kNow + kDay;
  b.singles[0].next_update = kNow + 2 * kDay;
  Bytes ad = ocspb::build(a);
  Bytes bd = ocspb::build(b);
  for (int flip = 0; flip < 2; flip++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = flip ? std::vector<Answer>{fetched_ocsp(0, bd), fetched_ocsp(0, ad)}
                     : std::vector<Answer>{fetched_ocsp(0, ad), fetched_ocsp(0, bd)};
    r.load_crl(root_list());
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << flip;
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED) << flip;
    EXPECT_EQ(r.at(0).source, GCERT_SOURCE_FETCHED) << flip;
    EXPECT_EQ(r.at(0).revoked_at, kNow - kDay) << flip;
    EXPECT_EQ(r.at(0).reason_code, 1) << flip;
    EXPECT_EQ(r.at(0).invalidity_date, 0) << flip;
    EXPECT_EQ(r.at(0).expires, kNow + kDay + kSkew) << flip;
  }
}

TEST(RevPath, NineAnswersForOneCertificateAreAllWeighed) {
  /* A good staple, read first, and eight stale fetched responses for the
   * leaf: nine pieces of evidence, past the list's first eight. The staple's
   * answer, held from before the list grew, still decides. */
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, good_staple(w))};
  for (int k = 0; k < 8; k++) {
    r.fetched.push_back(fetched_ocsp(0, stale_ocsp(w, w.leaf, 3 + k, 2)));
  }
  r.load_crl(root_list());
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_USABLE);
  EXPECT_EQ(r.at(0).expires, kNow + kDay + kSkew);
}

TEST(RevPath, TheReasonReportedIsTheOneAFetchRepairsFirst) {
  /* Each case gives the leaf two unusable answers whose reasons differ, and
   * the higher-ranked reason is reported. Each case's lower reason is the
   * higher one of a later case, and the last case's lower reason is shown
   * alone, so every answer is seen to fail for the reason named. */
  World w;
  Bytes stale = stale_ocsp(w, w.leaf, 3, 2);
  auto check = [](PathRun & r, GCERT_RevocationReason want, const char * what) {
    r.go();
    EXPECT_EQ(r.result, GCERT_OK) << what;
    ASSERT_NE(r.out, nullptr) << what;
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED) << what;
    EXPECT_EQ(r.at(0).reason, want) << what;
  };
  {
    /* A delegated responder whose status is unknown, over a stale answer. */
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.staples = {staple(0, ocspb::build(delegated(w)))};
    r.fetched = {fetched_ocsp(0, stale)};
    r.load_crl(root_list());
    check(r, GCERT_REVOCATION_RESPONDER_UNCHECKED, "responder unchecked over stale");
    EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_PENDING);
  }
  crlb::Crl il = list_of("ica", kIcaKey);
  crlb::Idp iidp;
  iidp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  iidp.indirect = true;
  il.extensions = {crlb::idp_ext(iidp)};
  Bytes indirect_list = crlb::build(il);
  Bytes indirect_stale = stale_ocsp(w, w.indirect_leaf, 3, 2);
  {
    /* An indirect CRL issuer whose own status is unknown, over a stale
     * answer. */
    PathRun r;
    r.path = {w.indirect_leaf, w.ca, w.root};
    r.pool = {w.ica};
    r.load_crl(indirect_list);
    r.fetched = {fetched_ocsp(0, indirect_stale)};
    check(r, GCERT_REVOCATION_SIGNER_UNCHECKED, "signer unchecked over stale");
  }
  {
    /* An indirect CRL issuer that is revoked, over a stale answer. */
    PathRun r;
    r.path = {w.indirect_leaf, w.ca, w.root};
    r.pool = {w.ica};
    r.load_crl(indirect_list);
    r.load_crl(root_list({crlb::entry(3, 1)}));
    r.fetched = {fetched_ocsp(0, indirect_stale)};
    check(r, GCERT_REVOCATION_SIGNER, "signer over stale");
  }
  {
    /* Two entries for the leaf that disagree, over a stale answer. */
    ocspb::Response c = by_issuer(w.ca, kCaKey, w.leaf);
    c.singles.push_back(c.singles[0]);
    c.singles[1].status = GCERT_OCSP_REVOKED;
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_ocsp(0, ocspb::build(c)), fetched_ocsp(0, stale)};
    check(r, GCERT_REVOCATION_CONFLICT, "conflict over stale");
  }
  {
    /* Another request's nonce, over a stale answer. */
    ocspb::Response n = by_issuer(w.ca, kCaKey, w.leaf);
    n.extensions = {ocspb::nonce_extension(Bytes(GCERT_OCSP_NONCE_LEN, 0x5a))};
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_ocsp(0, ocspb::build(n), Bytes(GCERT_OCSP_NONCE_LEN, 0x5b)),
                 fetched_ocsp(0, stale)};
    check(r, GCERT_REVOCATION_NONCE, "nonce over stale");
  }
  {
    /* A list from an issuer whose keyUsage leaves out cRLSign (RFC 5280
     * 6.3.3 (f)), over a stale answer the same issuer signed. */
    Bytes ca_ku = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
        {pki::ca_extension(),
         crlb::ku_extension(crlb::kKuKeyCertSign | crlb::kKuDigitalSignature)}, 2);
    PathRun r;
    r.path = {w.leaf, ca_ku, w.root};
    r.fetched = {fetched_crl(0, ca_list()), fetched_ocsp(0, stale)};
    check(r, GCERT_REVOCATION_CANNOT_SIGN, "cannot sign over stale");
  }
  ocspb::Response early = by_issuer(w.ca, kCaKey, w.leaf);
  early.singles[0].this_update = kNow + kSkew + 3600;
  early.singles[0].next_update = kNow + 2 * kDay;
  Bytes not_yet = ocspb::build(early);
  Bytes other_cert = ocspb::build(by_issuer(w.ca, kCaKey, w.responder));
  crlb::Crl rl = list_of("ca", kCaKey);
  crlb::Idp ridp;
  ridp.some_reasons_set = true;
  ridp.some_reasons = crlb::kKeyCompromise;
  rl.extensions = {crlb::idp_ext(ridp)};
  Bytes some_reasons = crlb::build(rl);
  Bytes junk{0x30, 0x00};
  {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_ocsp(0, stale), fetched_ocsp(0, not_yet)};
    check(r, GCERT_REVOCATION_STALE, "stale over not yet valid");
  }
  {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_ocsp(0, not_yet), fetched_ocsp(0, other_cert)};
    check(r, GCERT_REVOCATION_NOT_YET_VALID, "not yet valid over unknown cert");
  }
  {
    /* A list for some reasons only (RFC 5280 6.3.3 (d)). */
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_ocsp(0, other_cert), fetched_crl(0, some_reasons)};
    check(r, GCERT_REVOCATION_UNKNOWN_CERT, "unknown cert over reasons");
  }
  {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_crl(0, some_reasons), fetched_crl(0, junk)};
    check(r, GCERT_REVOCATION_REASONS, "reasons over malformed");
  }
  {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_crl(0, junk), fetched_crl(0, responder_list())};
    check(r, GCERT_REVOCATION_MALFORMED, "malformed over scope");
  }
  {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.fetched = {fetched_crl(0, responder_list())};
    check(r, GCERT_REVOCATION_SCOPE, "scope alone");
  }
}

TEST(RevPath, EveryDirectoryNameOfACrlIssuerIsLookedUpInTheStore) {
  /* The store is asked for the lists of every directoryName in a
   * distribution point's cRLIssuer (RFC 5280 4.2.1.13), however many: here
   * the CRL issuer is the ninth name, after the certificate's issuer and
   * seven others. A name that is not a directoryName is not a name a list
   * can be issued under, and is passed over. Either way the indirect list
   * from ica is found and decides, good or revoked. */
  World w;
  crlb::Crl c = list_of("ica", kIcaKey);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  Bytes clean = crlb::build(c);
  crlb::Entry e = crlb::entry(5, 1);
  e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
  c.entries = {e};
  Bytes revoking = crlb::build(c);
  std::vector<Bytes> ninth;
  for (int k = 1; k <= 7; k++) {
    ninth.push_back(pki::gn_dir(pki::name("n" + std::to_string(k))));
  }
  ninth.push_back(pki::gn_dir(pki::name("ica")));
  std::vector<Bytes> uri_first = {pki::gn_uri("http://ica.example/"),
      pki::gn_dir(pki::name("ica"))};
  for (const std::vector<Bytes> * issuers : {&ninth, &uri_first}) {
    crlb::Dp dp;
    dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
    dp.crl_issuer = crlb::names(*issuers);
    Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
        {crlb::cdp_extension({dp})}, 5);
    for (int revoked = 0; revoked < 2; revoked++) {
      PathRun r;
      r.path = {leaf, w.ca, w.root};
      r.pool = {w.ica};
      r.load_crl(revoked ? revoking : clean);
      r.load_crl(root_list());
      const GCERT_RevocationResult & res = r.go();
      const char * what = issuers == &ninth ? "ninth" : "uri first";
      EXPECT_EQ(res.verdict, revoked ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED) << what;
      EXPECT_EQ(r.at(0).status, revoked ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_GOOD) << what;
      EXPECT_EQ(r.at(0).source, GCERT_SOURCE_STORE) << what;
    }
  }
}

TEST(RevPath, AStapleCarryingTooManyCertificatesIsMalformed) {
  /* A ResponderID that names neither the issuer nor a local responder sends
   * the check to the response's certs, which are bounded before any is
   * read (GCERT_Limits::max_ocsp_certs, 4 by default): five are too many, and
   * the staple is unsatisfactory as malformed. */
  World w;
  ocspb::Response s = by_issuer(w.ca, kCaKey, w.leaf);
  s.responder_id = ocspb::by_name(pki::name("nobody"));
  s.signer = kStrangerKey;
  s.certs = {w.responder, w.responder, w.responder, w.responder, w.responder};
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.staples = {staple(0, ocspb::build(s))};
  r.load_crl(root_list());
  EXPECT_EQ(r.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_BAD_STAPLE);
  EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_BAD);
  EXPECT_EQ(r.at(0).staple_reason, GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(r.at(0).bad_staple, 1);
  EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  /* At the bound they are read, and none is the responder named. */
  s.certs.pop_back();
  r.staples = {staple(0, ocspb::build(s))};
  EXPECT_EQ(r.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(r.at(0).staple_reason, GCERT_REVOCATION_RESPONDER);
  /* The check's own limits set the bound. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_ocsp_certs = 1;
  s.certs = {w.responder, w.responder};
  r.staples = {staple(0, ocspb::build(s))};
  r.limits = &lim;
  EXPECT_EQ(r.go().verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(r.at(0).staple_reason, GCERT_REVOCATION_MALFORMED);
}

TEST(RevPath, TheTargetsUrlsPastEightAShortOneAndARelativePoint) {
  /* A distribution point named relative to the CRL issuer has no URI and
   * gives none; the other's nine URIs are all copied, in order, past the
   * list's first eight; and "a:b", too short to hold "http:", is reported
   * but not fetchable. */
  World w;
  std::vector<std::string> uris;
  for (int k = 0; k < 9; k++) {
    uris.push_back(k == 4 ? "a:b" : "http://ca.example/" + std::to_string(k) + ".crl");
  }
  std::vector<Bytes> gns;
  for (const std::string & u : uris) {
    gns.push_back(pki::gn_uri(u));
  }
  crlb::Dp rel;
  rel.name = crlb::relative_cn("shard");
  crlb::Dp full;
  full.name = crlb::full(gns);
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({rel, full})}, 5);
  PathRun r;
  r.path = {leaf, w.ca, w.root};
  r.load_crl(root_list());
  const GCERT_RevocationResult & res = r.go();
  EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
  ASSERT_EQ(res.target_count, 1u);
  const GCERT_RevocationTarget & t = res.targets[0];
  EXPECT_EQ(t.position, 0u);
  ASSERT_EQ(t.url_count, 9u);
  for (size_t k = 0; k < 9; k++) {
    EXPECT_EQ(t.urls[k].kind, GCERT_URL_CRL) << k;
    EXPECT_EQ(url(t.urls[k]), uris[k]) << k;
    EXPECT_EQ(t.urls[k].fetchable, k == 4 ? 0 : 1) << k;
  }
  EXPECT_EQ(t.urls[4].len, 3u);
}

TEST(RevPath, ALocalResponderWithoutItsKeyInfoIsVerifiedEveryTime) {
  /* A signature is remembered under a digest of the signer's
   * SubjectPublicKeyInfo. A caller-built local responder without one is
   * still a responder (a subject and a key are all it is asked for), and its
   * answer is accepted, but never remembered: the store's response is
   * verified again on the next check, where with the field it is not. */
  World w;
  ocspb::Response lr = by_issuer(w.ca, kCaKey, w.leaf);
  lr.responder_id = ocspb::by_subject(x509(w.local));
  lr.signer = kLocalKey;
  for (int strip = 0; strip < 2; strip++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.locals = {w.local};
    if (strip) {
      r.edit_local = [](GCERT_X509 * x) {
        x->spki = nullptr;
        x->spki_len = 0;
      };
    }
    r.load_ocsp(ocspb::build(lr));
    r.load_crl(root_list());
    for (int call = 0; call < 2; call++) {
      const GCERT_RevocationResult & res = r.go();
      EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED) << strip << call;
      EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD) << strip << call;
      EXPECT_EQ(r.at(0).source, GCERT_SOURCE_LOCAL_RESPONDER) << strip << call;
      /* The response and root's list; then only what was not remembered. */
      EXPECT_EQ(res.checks, call == 0 ? 2u : strip ? 1u : 0u) << strip << call;
    }
  }
}

TEST(RevPath, AFetchedListTheStoreRefusesIsStillUsed) {
  /* The store is made with a bound on a list's size that root's list is
   * past, while the check reads it under the default bound: the list
   * decides, and the store, refusing it, is left as it was. */
  World w;
  Bytes rl = root_list();
  GCERT_Limits small;
  gcert_limits_default(&small);
  small.max_crl_bytes = static_cast<uint32_t>(rl.size() - 1);
  PathRun r;
  r.store_limits = &small;
  r.path = {w.ca, w.root};
  r.s();
  r.fetched = {fetched_crl(0, rl)};
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(r.entries(), 0u);
  /* Not kept, so the next check without it has nothing. */
  r.fetched.clear();
  EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_NONE);
}

namespace {

/* What a result says, as text, so two results can be compared whole. */
std::string describe(const GCERT_RevocationResult & res) {
  std::string s = "verdict " + std::to_string(res.verdict) + "\n";
  for (size_t i = 0; i < res.outcome_count; i++) {
    const GCERT_RevocationOutcome & o = res.outcomes[i];
    s += "outcome " + std::to_string(o.status) + " " + std::to_string(o.reason) + " " +
        std::to_string(o.source) + " " + std::to_string(o.expires) + " " +
        std::to_string(o.staple_status) + " " + std::to_string(o.staple_reason) + " " +
        std::to_string(o.bad_staple) + " " +
        std::string(o.responder, o.responder + o.responder_len) + "\n";
  }
  for (size_t i = 0; i < res.target_count; i++) {
    const GCERT_RevocationTarget & t = res.targets[i];
    s += "target " + std::to_string(t.position) + " " + std::to_string(t.depth) + " " +
        std::string(t.cert, t.cert + t.cert_len) + " " + std::to_string(t.request_len) + " " +
        std::to_string(t.nonce_len) + "\n";
    for (size_t k = 0; k < t.url_count; k++) {
      s += "url " + std::to_string(t.urls[k].kind) + " " + std::to_string(t.urls[k].fetchable) +
          " " + url(t.urls[k]) + "\n";
    }
  }
  return s;
}

}  // namespace

TEST(RevPath, EveryAllocationMayFailWhileTargetsAreBuilt) {
  /* RevPath.EveryAllocationMayFail decides every certificate from a direct
   * signer, with only a CRL in its store, so its failing allocator never
   * meets a target, a responder's copy, a long list of names, or a stored
   * or fetched OCSP response. This input has all of them, and its store
   * takes the same failing allocator, so that the store's own lookups fail
   * too. The leaf has a delegated responder's staple waiting on that
   * responder's status, forged responses and a forged list from ca in the
   * store, an AIA OCSP URL, ten CRL URLs and a delta URL, and a cRLIssuer
   * of fourteen names, two of them the subjects of pool certificates, so
   * that the list of names to look up grows once at a directoryName and
   * once at a pool certificate's issuer. ca has no evidence, and a nonce is
   * asked for. The leaf's answers are read in a fixed order (the staple, the
   * store's responses, the fetched responses, then fetched lists that do
   * not parse), and the list of them grows at the ninth; the three variants
   * put the ninth in each of the last three channels: eight stored
   * responses, then seven with a stale fetched one, then seven with only an
   * unparseable fetched list. Every failure is GCERT_ERR_OOM with nothing
   * left allocated; every success is the answer given with no failure. */
  World w;
  Bytes px = pki::raw_cert(pki::name("px"), pki::name("root"), pki::key(0x90), kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 30);
  Bytes py = pki::raw_cert(pki::name("py"), pki::name("root"), pki::key(0x91), kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 31);
  std::vector<Bytes> issuers;
  for (int k = 1; k <= 13; k++) {
    issuers.push_back(pki::gn_dir(pki::name("d" + std::to_string(k))));
  }
  issuers[7] = pki::gn_dir(pki::name("px"));  /* the ninth name */
  issuers.push_back(pki::gn_dir(pki::name("py")));  /* the sixteenth, its issuer the 17th */
  std::vector<Bytes> gns;
  for (int k = 0; k < 9; k++) {
    gns.push_back(pki::gn_uri("http://ca.example/" + std::to_string(k) + ".crl"));
  }
  crlb::Dp nine;
  nine.name = crlb::full(gns);
  crlb::Dp indirect;
  indirect.name = crlb::full({pki::gn_uri("http://px.example/crl")});
  indirect.crl_issuer = crlb::names(issuers);
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {aia_ocsp("http://ocsp.example/"), crlb::cdp_extension({nine, indirect}),
       freshest("http://ca.example/delta.crl")}, 5);
  ocspb::Response d = by_issuer(w.ca, kCaKey, leaf);
  d.responder_id = ocspb::by_subject(x509(w.responder));
  d.signer = kResponderKey;
  d.certs = {w.responder};
  Bytes sd = ocspb::build(d);
  std::vector<Bytes> stored;
  for (int k = 0; k < 8; k++) {
    ocspb::Response forged = by_issuer(w.ca, kStrangerKey, leaf);
    forged.singles[0].this_update = kNow - 3600 - k;
    stored.push_back(ocspb::build(forged));
  }
  Bytes forged_list = crlb::build(list_of("ca", kStrangerKey));
  Bytes fd = stale_ocsp(w, leaf, 4, 2);
  Bytes junk{0x30, 0x00};

  std::vector<GCERT_X509> xs = {x509(leaf), x509(w.ca), x509(w.root)};
  GCERT_RevocationAnswer st;
  std::memset(&st, 0, sizeof st);
  st.kind = GCERT_EVIDENCE_OCSP;
  st.der = sd.data();
  st.len = sd.size();
  GCERT_RevocationAnswer fe[2];
  std::memset(fe, 0, sizeof fe);
  fe[0].kind = GCERT_EVIDENCE_OCSP;
  fe[0].der = fd.data();
  fe[0].len = fd.size();
  fe[1].kind = GCERT_EVIDENCE_CRL;
  fe[1].der = junk.data();
  fe[1].len = junk.size();
  const void * pp[2] = {px.data(), py.data()};
  size_t pl[2] = {px.size(), py.size()};

  for (int variant = 0; variant < 3; variant++) {
    const size_t nstored = variant == 0 ? 8 : 7;
    GCERT_RevocationAnswer * fetched = variant == 2 ? &fe[1] : fe;
    const size_t nfetched = variant == 2 ? 1 : 2;
    std::string want;
    bool finished = false;
    /* at 0 fails nothing: the answer every success must give. */
    for (size_t at = 0; at < 4000 && !finished; at++) {
      Counter c;
      GCERT_Allocator a = counting(&c);
      GCERT_RevocationStore * store = nullptr;
      ASSERT_EQ(gcert_revstore_new(nullptr, &a, &store), GCERT_OK);
      int added = 0;
      for (size_t k = 0; k < nstored; k++) {
        ASSERT_EQ(gcert_revstore_add_ocsp(store, stored[k].data(), stored[k].size(),
            GCERT_STORE_LOADED, kNow, &added), GCERT_OK);
        ASSERT_EQ(added, 1);
      }
      ASSERT_EQ(gcert_revstore_add_crl(store, forged_list.data(), forged_list.size(),
          GCERT_STORE_LOADED, kNow, &added), GCERT_OK);
      ASSERT_EQ(added, 1);
      c.fail_at = at == 0 ? 0 : c.calls + at;
      GCERT_RevocationCheck in;
      std::memset(&in, 0, sizeof in);
      in.path = xs.data();
      in.path_len = 3;
      in.staples = &st;
      in.staple_count = 1;
      in.fetched = fetched;
      in.fetched_count = nfetched;
      in.store = store;
      in.pool = pp;
      in.pool_lens = pl;
      in.pool_count = 2;
      in.nonce = 1;
      in.alloc = &a;
      GCERT_RevocationResult * out = nullptr;
      GCERT_Result r = gcert_revocation_check_path(&in, kNow, &out);
      if (r == GCERT_OK) {
        ASSERT_NE(out, nullptr);
        if (at == 0) {
          want = describe(*out);
          /* The leaf waits on its responder; it and ca are targets, and so is
           * the responder, at depth 1. */
          EXPECT_EQ(out->outcomes[0].status, GCERT_OUTCOME_UNCHECKED);
          EXPECT_EQ(out->outcomes[0].reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
          EXPECT_EQ(out->outcomes[0].staple_status, GCERT_STAPLE_PENDING);
          ASSERT_EQ(out->target_count, 3u);
          EXPECT_EQ(out->targets[0].url_count, 12u);
          EXPECT_EQ(out->targets[0].nonce_len, static_cast<size_t>(GCERT_OCSP_NONCE_LEN));
          EXPECT_EQ(out->targets[1].depth, 1);
          EXPECT_EQ(out->targets[2].position, 1u);
        } else {
          EXPECT_EQ(describe(*out), want) << variant << " " << at;
          finished = c.calls < c.fail_at;
        }
        gcert_revocation_result_free(out);
      } else {
        EXPECT_EQ(r, GCERT_ERR_OOM) << variant << " " << at;
        EXPECT_EQ(out, nullptr) << variant << " " << at;
      }
      gcert_revstore_free(store);
      EXPECT_EQ(c.live, 0u) << variant << " " << at;
    }
    EXPECT_TRUE(finished) << variant;
  }
}

/* --- Asking without the issuer ------------------------------------------- */

namespace {

const Bytes kOidCn{0x55, 0x04, 0x03};
const Bytes kOidO{0x55, 0x04, 0x0a};

Bytes atv(const Bytes & oid, unsigned char tag, const Bytes & v) {
  return pki::tlv(0x30, pki::cat({pki::tlv(0x06, oid), pki::tlv(tag, v)}));
}

Bytes str(const std::string & s) {
  return Bytes(s.begin(), s.end());
}

Bytes rdn(std::initializer_list<Bytes> atvs) {
  Bytes b;
  for (const Bytes & a : atvs) {
    b.insert(b.end(), a.begin(), a.end());
  }
  return pki::tlv(0x31, b);
}

Bytes dn(std::initializer_list<Bytes> rdns) {
  Bytes b;
  for (const Bytes & r : rdns) {
    b.insert(b.end(), r.begin(), r.end());
  }
  return pki::tlv(0x30, b);
}

/* The leaf's id, with its issuer name replaced by @p issuer_name when given. */
GCERT_RevocationId id_of(const World & w, const Bytes & issuer_name = {}) {
  GCERT_X509 c = x509(w.leaf);
  GCERT_X509 i = x509(w.ca);
  if (!issuer_name.empty()) {
    c.issuer = issuer_name.data();
    c.issuer_len = issuer_name.size();
  }
  GCERT_RevocationId id;
  EXPECT_EQ(gcert_revocation_id(&c, &i, &id), GCERT_OK);
  return id;
}

/* A store to ask. Everything goes in loaded and unverified. */
struct Probe {
  GCERT_RevocationStore * s = nullptr;
  Probe() {
    EXPECT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
    EXPECT_EQ(gcert_revstore_serve(s, nullptr), GCERT_OK);
  }
  ~Probe() { gcert_revstore_free(s); }
  Probe(const Probe &) = delete;
  Probe & operator=(const Probe &) = delete;
  void crl(const Bytes & d) {
    int st = 0;
    EXPECT_EQ(gcert_revstore_add_crl(s, d.data(), d.size(), GCERT_STORE_LOADED, kNow, &st),
        GCERT_OK);
    EXPECT_EQ(st, 1);
  }
  void ocsp(const Bytes & d) {
    int st = 0;
    EXPECT_EQ(gcert_revstore_add_ocsp(s, d.data(), d.size(), GCERT_STORE_LOADED, kNow, &st),
        GCERT_OK);
    EXPECT_EQ(st, 1);
  }
  int hit(const GCERT_RevocationId & id, int64_t now = kNow) {
    int h = -1;
    EXPECT_EQ(gcert_revstore_may_be_revoked(s, &id, now, &h), GCERT_OK);
    return h;
  }
};

}  // namespace

TEST(RevId, TheIdIsTheIssuersNameDigestKeyHashesAndSerial) {
  static_assert(sizeof(GCERT_RevocationId) == 105, "no padding, a fixed size");
  World w;
  GCERT_RevocationId id = id_of(w);
  GCERT_X509 ca = x509(w.ca);
  unsigned char k256[32];
  unsigned char k1[20];
  ASSERT_EQ(gsec_sha256(ca.key_bits, ca.key_bits_len, k256), GSEC_OK);
  ASSERT_EQ(gsec_sha1(ca.key_bits, ca.key_bits_len, k1), GSEC_OK);
  EXPECT_EQ(Bytes(id.key_sha256, id.key_sha256 + 32), Bytes(k256, k256 + 32));
  EXPECT_EQ(Bytes(id.key_sha1, id.key_sha1 + 20), Bytes(k1, k1 + 20));
  ASSERT_EQ(id.serial_len, 1u);
  EXPECT_EQ(id.serial[0], 5u);
  /* A leading zero octet is not part of the magnitude. */
  GCERT_X509 c = x509(w.leaf);
  unsigned char padded[2] = {0x00, 0x05};
  c.serial = padded;
  c.serial_len = 2;
  GCERT_RevocationId p;
  ASSERT_EQ(gcert_revocation_id(&c, &ca, &p), GCERT_OK);
  EXPECT_EQ(Bytes(p.serial, p.serial + p.serial_len), Bytes{0x05});
  /* Twenty octets fit; twenty-one cannot be kept, and nothing is left. */
  unsigned char long_serial[21];
  std::memset(long_serial, 0x7f, sizeof long_serial);
  c.serial = long_serial;
  c.serial_len = 20;
  ASSERT_EQ(gcert_revocation_id(&c, &ca, &p), GCERT_OK);
  EXPECT_EQ(p.serial_len, 20u);
  c.serial_len = 21;
  EXPECT_EQ(gcert_revocation_id(&c, &ca, &p), GCERT_ERR_LIMIT);
  EXPECT_EQ(p.serial_len, 0u);
  EXPECT_EQ(gcert_revocation_id(nullptr, &ca, &p), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revocation_id(&c, nullptr, &p), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_revocation_id(&c, &ca, nullptr), GCERT_ERR_INVALID);
  /* A name that is not a Name. */
  c = x509(w.leaf);
  Bytes junk{0x30, 0x03, 0x02, 0x01, 0x00};
  c.issuer = junk.data();
  c.issuer_len = junk.size();
  EXPECT_EQ(gcert_revocation_id(&c, &ca, &p), GCERT_ERR_CORRUPT);
}

TEST(RevId, NamesRfc5280CallsEqualShareTheDigest) {
  World w;
  std::string longer(300, 'a');
  std::string longer_up(300, 'A');
  std::vector<Bytes> names = {
      dn({rdn({atv(kOidCn, 0x0c, str("ca"))})}),
      dn({rdn({atv(kOidCn, 0x13, str("CA"))})}),                   /* PrintableString, case */
      dn({rdn({atv(kOidCn, 0x0c, str("  Ca  "))})}),               /* insignificant spaces */
      dn({rdn({atv(kOidCn, 0x1e, Bytes{0x00, 'c', 0x00, 'A'})})}),  /* BMPString */
      dn({rdn({atv(kOidCn, 0x0c, str("c a"))})}),
      dn({rdn({atv(kOidCn, 0x0c, str("c  A"))})}),                 /* an inner run is one */
      dn({rdn({atv(kOidCn, 0x0c, Bytes{0xc3, 0xa9})})}),            /* e acute */
      dn({rdn({atv(kOidCn, 0x0c, Bytes{0xc3, 0x89})})}),            /* E acute */
      dn({rdn({atv(kOidCn, 0x0c, Bytes{'e', 0xcc, 0x81})})}),       /* e, combining acute */
      dn({rdn({atv(kOidCn, 0x0c, str(longer))})}),                 /* past the prepared cap */
      dn({rdn({atv(kOidCn, 0x13, str(longer_up))})}),
      /* One multi-valued RDN listed in two orders, each in DER's (the
       * trailing spaces lengthen one encoding past the other). */
      dn({rdn({atv(kOidO, 0x0c, str("x")), atv(kOidCn, 0x0c, str("cc"))})}),
      dn({rdn({atv(kOidCn, 0x0c, str("cc")), atv(kOidO, 0x0c, str("x  "))})}),
      dn({rdn({atv(kOidO, 0x0c, str("x"))}), rdn({atv(kOidCn, 0x0c, str("ca"))})}),
      dn({rdn({atv(kOidCn, 0x0c, str("ca"))}), rdn({atv(kOidO, 0x0c, str("x"))})}),
      dn({rdn({atv(kOidCn, 0x04, str("ca"))})}),                   /* OCTET STRING: bytes only */
      dn({rdn({atv(kOidCn, 0x04, str("CA"))})}),
      dn({rdn({atv(kOidO, 0x0c, str("ca"))})}),                    /* another type */
  };
  std::vector<GCERT_RevocationId> ids;
  for (const Bytes & n : names) {
    ids.push_back(id_of(w, n));
  }
  size_t equal_pairs = 0;
  for (size_t i = 0; i < names.size(); i++) {
    for (size_t j = 0; j < names.size(); j++) {
      bool same = Bytes(ids[i].name_hash, ids[i].name_hash + 32) ==
          Bytes(ids[j].name_hash, ids[j].name_hash + 32);
      bool equal = gcert_x509_name_equal(names[i].data(), names[i].size(), names[j].data(),
          names[j].size()) == GCERT_OK;
      /* Equal names always share it; in this set nothing else does. */
      EXPECT_EQ(same, equal) << i << " " << j;
      equal_pairs += (equal && i != j) ? 1 : 0;
    }
  }
  /* ca/CA/Ca/BMP; c a and c  A; the three e acutes; the long pair; the
   * reordered RDN: 12 + 2 + 6 + 2 + 2 ordered pairs. */
  EXPECT_EQ(equal_pairs, 24u);
}

TEST(RevId, AnyStoredListNamingTheSerialIsAHit) {
  World w;
  GCERT_RevocationId id = id_of(w);
  {
    /* Signed by no key of ca's, never verified: still a hit. */
    Probe p;
    crlb::Crl l = list_of("ca", kStrangerKey);
    l.entries = {crlb::entry(5)};
    p.crl(crlb::build(l));
    EXPECT_EQ(p.hit(id), 1);
  }
  {
    /* On hold. */
    Probe p;
    p.crl(ca_list({crlb::entry(5, 6)}));
    EXPECT_EQ(p.hit(id), 1);
  }
  {
    /* Another serial, or the serial on another issuer's list: no hit. */
    Probe p;
    p.crl(ca_list({crlb::entry(6)}));
    p.crl(root_list({crlb::entry(5)}));
    EXPECT_EQ(p.hit(id), 0);
  }
  {
    /* The issuer's name encoded otherwise, as 7.1 compares it. */
    Probe p;
    crlb::Crl l = list_of("ca", kCaKey);
    l.issuer = dn({rdn({atv(kOidCn, 0x13, str("CA"))})});
    l.entries = {crlb::entry(5)};
    p.crl(crlb::build(l));
    EXPECT_EQ(p.hit(id), 1);
  }
  /* Expired by the time it is asked: what is left is a permanent
   * revocation. */
  for (int reason : {-1, 0, 1, 6, 8}) {
    Probe p;
    p.crl(ca_list({crlb::entry(5, reason), crlb::entry(6, 1)}));
    EXPECT_EQ(p.hit(id), reason != 8) << reason;
    EXPECT_EQ(p.hit(id, kNow + 10 * pki::kDay), reason != 6 && reason != 8) << reason;
  }
}

TEST(RevId, TheSearchFindsEverySerialOfAGroup) {
  /* The store answers by a binary search over each certificateIssuer group
   * of a list, sorted by serial. With three entries in one group the search
   * steps left, steps right, and on a match checks both neighbors for a
   * second entry of the same serial; each serial is still found, and one
   * between or past them is not. */
  World w;
  Probe p;
  p.crl(ca_list({crlb::entry(3), crlb::entry(1), crlb::entry(2), crlb::entry(9, 8)}));
  GCERT_RevocationId id = id_of(w);
  for (unsigned char serial : {1, 2, 3}) {
    id.serial[0] = serial;
    EXPECT_EQ(p.hit(id), 1) << int(serial);
  }
  for (unsigned char serial : {4, 0x7f}) {
    id.serial[0] = serial;
    EXPECT_EQ(p.hit(id), 0) << int(serial);
  }
  /* removeFromCRL, reached by a step right: its neighbor, another serial,
   * does not make it a hit. */
  id.serial[0] = 9;
  EXPECT_EQ(p.hit(id), 0);
}

TEST(RevId, RemoveFromCrlIsNeitherAHitNorALift) {
  World w;
  GCERT_RevocationId id = id_of(w);
  crlb::Crl full = list_of("ca", kCaKey);
  full.extensions = {crlb::number_ext(1)};
  full.entries = {crlb::entry(5, 6)};
  crlb::Crl delta = list_of("ca", kCaKey);
  delta.extensions = {crlb::number_ext(2), crlb::delta_ext(1)};
  delta.entries = {crlb::entry(5, 8)};
  Probe d;
  d.crl(crlb::build(delta));
  EXPECT_EQ(d.hit(id), 0);
  Probe both;
  both.crl(crlb::build(delta));
  both.crl(crlb::build(full));
  EXPECT_EQ(both.hit(id), 1);
}

TEST(RevId, AnIndirectListsEntriesAreAHitWhateverTheirIssuer) {
  World w;
  GCERT_RevocationId id = id_of(w);
  crlb::Crl l = list_of("root", kRootKey);
  crlb::Idp idp;
  idp.indirect = true;
  l.extensions = {crlb::idp_ext(idp)};
  crlb::Entry e = crlb::entry(5);
  e.cert_issuer = pki::gn_dir(pki::name("ca"));
  l.entries = {e};
  Probe p;
  p.crl(crlb::build(l));
  EXPECT_EQ(p.hit(id), 1);
}

TEST(RevId, ARevokedOcspAnswerIsAHit) {
  World w;
  GCERT_RevocationId id = id_of(w);
  GCERT_X509 ca = x509(w.ca);
  GCERT_X509 root = x509(w.root);
  GCERT_X509 leaf = x509(w.leaf);
  auto revoked = [&](const GCERT_X509 & issuer, uint32_t hash) {
    ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
    r.singles[0] = ocspb::single_for(issuer, leaf, hash);
    r.singles[0].status = GCERT_OCSP_REVOKED;
    r.singles[0].reason = 6;
    return ocspb::build(r);
  };
  {
    Probe p;  /* SHA-1 CertID, unverified, on hold */
    p.ocsp(revoked(ca, GSEC_HMAC_SHA1));
    EXPECT_EQ(p.hit(id), 1);
    EXPECT_EQ(p.hit(id, kNow + 10 * pki::kDay), 0);  /* expired */
  }
  {
    Probe p;
    p.ocsp(revoked(ca, GSEC_HMAC_SHA256));
    EXPECT_EQ(p.hit(id), 1);
  }
  {
    Probe p;  /* good */
    p.ocsp(good_staple(w));
    EXPECT_EQ(p.hit(id), 0);
  }
  {
    Probe p;  /* another issuer's key, under a hash the id carries */
    p.ocsp(revoked(root, GSEC_HMAC_SHA1));
    p.ocsp(revoked(root, GSEC_HMAC_SHA256));
    EXPECT_EQ(p.hit(id), 0);
  }
  {
    Probe p;  /* a hash the id cannot compare: the serial decides */
    p.ocsp(revoked(root, GSEC_HMAC_SHA384));
    EXPECT_EQ(p.hit(id), 1);
  }
}

TEST(RevId, Arguments) {
  World w;
  GCERT_RevocationId id = id_of(w);
  Probe p;
  int hit = 0;
  EXPECT_EQ(gcert_revstore_may_be_revoked(nullptr, &id, kNow, &hit), GCERT_ERR_INVALID);
  EXPECT_EQ(hit, 1);
  hit = 0;
  EXPECT_EQ(gcert_revstore_may_be_revoked(p.s, nullptr, kNow, &hit), GCERT_ERR_INVALID);
  EXPECT_EQ(hit, 1);
  EXPECT_EQ(gcert_revstore_may_be_revoked(p.s, &id, kNow, nullptr), GCERT_ERR_INVALID);
  GCERT_RevocationId bad = id;
  bad.serial_len = 0;
  EXPECT_EQ(gcert_revstore_may_be_revoked(p.s, &bad, kNow, &hit), GCERT_ERR_INVALID);
  bad.serial_len = GCERT_REVOCATION_ID_SERIAL_MAX + 1;
  EXPECT_EQ(gcert_revstore_may_be_revoked(p.s, &bad, kNow, &hit), GCERT_ERR_INVALID);
  EXPECT_EQ(p.hit(id), 0);
}

#ifndef REVPATH_P256_SWEEP
int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
#endif

/* --- What is read first, and what a spent budget may say ------------------- */

namespace {

/* ca's list number @p number, long expired: issued @p days ago. */
Bytes expired_list(uint64_t number, std::vector<crlb::Entry> entries, int days,
    const pki::Key & key = kCaKey) {
  crlb::Crl c = list_of("ca", key);
  c.extensions = {crlb::number_ext(number)};
  c.entries = entries;
  c.this_update = kNow - days * kDay;
  c.next_update = kNow - (days - 1) * kDay;
  return crlb::build(c);
}

/* A response about the leaf that expired @p days - 1 days ago. */
Bytes expired_ocsp(const World & w, int reason, int days, const pki::Key & key = kCaKey) {
  ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
  r.signer = key;
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].reason = reason;
  r.singles[0].this_update = kNow - days * kDay;
  r.singles[0].next_update = kNow - (days - 1) * kDay;
  return ocspb::build(r);
}

}  // namespace

/* An archive of expired lists, none of them verified yet, each of which would
 * cost a signature: what is in force is read whatever their number. */
TEST(RevPath, ExpiredListsNeverSpendWhatTheListsInForceNeed) {
  World w;
  for (int many : {70, 200}) {
    for (int names_leaf = 0; names_leaf < 2; names_leaf++) {
      SCOPED_TRACE(::testing::Message() << many << (names_leaf ? " naming the leaf" : ""));
      auto archive = [&](PathRun & r) {
        r.path = {w.leaf, w.ca, w.root};
        for (int k = 0; k < many; k++) {
          std::vector<crlb::Entry> e = {crlb::entry(200 + k, 1)};
          if (names_leaf) {
            e.push_back(crlb::entry(5, 1));
          }
          r.load_crl(expired_list(1 + k, e, 2 + many - k));
        }
        r.load_crl(root_list());
      };
      /* Soft, and the leaf revoked by a fetched list in force. */
      PathRun rv;
      archive(rv);
      rv.policy.soft_fail = 1;
      rv.fetched = {fetched_crl(0, numbered(1000, {crlb::entry(5, 1)}, false))};
      EXPECT_EQ(rv.go().verdict, GCERT_PATH_REVOKED);
      EXPECT_EQ(rv.at(0).stale, 0);
      EXPECT_EQ(rv.at(1).status, GCERT_OUTCOME_GOOD) << "the CA's status is read too";
      EXPECT_LE(rv.out->checks, 2u);
      EXPECT_EQ(rv.at(0).unread, GCERT_UNREAD_NONE);
      /* Hard, and the leaf good by the current list in the store. */
      PathRun gd;
      archive(gd);
      gd.load_crl(numbered(1000, {}, false));
      EXPECT_EQ(gd.go().verdict, GCERT_PATH_CHECKED);
      EXPECT_EQ(gd.at(0).status, GCERT_OUTCOME_GOOD);
      EXPECT_LE(gd.out->checks, 2u);
      /* Hard, and good by a staple: what the archive says of the leaf stands,
       * at the cost of one more check. */
      PathRun st;
      archive(st);
      st.staples = {staple(0, good_staple(w))};
      EXPECT_EQ(st.go().verdict, names_leaf ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED);
      EXPECT_LE(st.out->checks, 3u);
      /* Nothing in force: the newest expired list that names the leaf is
       * enough, and costs one check. */
      PathRun al;
      archive(al);
      al.policy.soft_fail = 1;
      EXPECT_EQ(al.go().verdict, names_leaf ? GCERT_PATH_REVOKED : GCERT_PATH_UNCHECKED_SOFT);
      EXPECT_LE(al.out->checks, 2u);
      EXPECT_EQ(al.at(0).unread, GCERT_UNREAD_NONE);
    }
  }
}

/* Older lists that are still in force, more than the budget has checks: the
 * current one replaces each before a signature is spent on it, and the holds
 * they have on the leaf are lifted. */
TEST(RevPath, AReplacedListCostsNoCheck) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.load_crl(root_list());
  for (int k = 0; k < 70; k++) {
    r.load_crl(numbered(1 + k, {crlb::entry(5, 6)}, false));
  }
  r.load_crl(numbered(1000, {}, false));
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(r.at(0).unread, GCERT_UNREAD_NONE);
  EXPECT_EQ(r.out->checks, 2u) << "the current list of each issuer";
}

/* The same for expired answers, which the store keeps when they revoke. */
TEST(RevPath, ExpiredAnswersNeverSpendWhatTheListsInForceNeed) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca, w.root};
  r.policy.soft_fail = 1;
  for (int k = 0; k < 70; k++) {
    r.load_ocsp(expired_ocsp(w, 1, 2 + k, kStrangerKey));
  }
  r.load_crl(root_list());
  r.fetched = {fetched_crl(0, numbered(1000, {crlb::entry(5, 4)}, false))};
  EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(r.at(0).reason_code, 4);
  EXPECT_EQ(r.at(0).stale, 0);
  EXPECT_LE(r.out->checks, 2u);
  /* Nor do answers in force by their own dates whose responder's certificate
   * has expired since. */
  const Bytes gone = pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey, kCaKey,
      {ocspb::eku_extension({ocspb::kOidOcspSigning})}, 4, kNow - 9 * kDay, kNow - kDay);
  PathRun o;
  o.path = r.path;
  o.policy.soft_fail = 1;
  for (int k = 0; k < 70; k++) {
    ocspb::Response a = delegated(w);
    a.signer = kStrangerKey;
    a.certs = {gone};
    a.singles[0].status = GCERT_OCSP_REVOKED;
    a.singles[0].reason = 1;
    a.singles[0].this_update = kNow - 2 * kDay - k;
    o.load_ocsp(ocspb::build(a));
  }
  o.load_crl(root_list());
  o.fetched = r.fetched;
  EXPECT_EQ(o.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(o.at(0).reason_code, 4);
  EXPECT_LE(o.out->checks, 2u);
}

/* The other direction. However much evidence there is, a revocation the budget
 * leaves unread is never reported as nothing found, and never accepted. */
TEST(RevPath, ABudgetSpentWithARevocationUnreadRefuses) {
  World w;
  /* Forged lists in force stand before the genuine one: each has a greater
   * number, so each is tried first. */
  auto forged = [&](uint64_t number, std::vector<crlb::Entry> e, bool stale) {
    crlb::Crl c = list_of("ca", kStrangerKey);
    c.extensions = {crlb::number_ext(number)};
    c.entries = e;
    if (stale) {
      c.this_update = kNow - 40 * kDay;
      c.next_update = kNow - 39 * kDay;
    }
    return crlb::build(c);
  };
  for (int stale = 0; stale < 2; stale++) {
    SCOPED_TRACE(stale);
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.policy.soft_fail = 1;
    r.load_crl(root_list());
    for (int k = 0; k < 100; k++) {
      r.load_crl(forged(100 + k, {crlb::entry(5, 1)}, stale != 0));
    }
    r.load_crl(expired_list(7, {crlb::entry(5, 1)}, 60));
    r.go();
    EXPECT_NE(r.out->verdict, GCERT_PATH_UNCHECKED_SOFT) << "not accepted";
    EXPECT_NE(r.out->verdict, GCERT_PATH_CHECKED) << "not accepted";
    EXPECT_EQ(r.at(0).unread, GCERT_UNREAD_REVOCATION);
    EXPECT_EQ(r.out->verdict, GCERT_PATH_UNREAD_REVOCATION);
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_LIMIT);
    EXPECT_EQ(r.out->checks, 64u);
    /* Every forgery is tried once: the store remembers, and the revocation
     * is reached. */
    r.go();
    EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
    EXPECT_EQ(r.at(0).unread, GCERT_UNREAD_NONE);
    EXPECT_EQ(r.at(0).stale, 1);
  }
  /* Beside a good staple the same, whether what is left unread has expired or
   * not. */
  for (int stale = 0; stale < 2; stale++) {
    SCOPED_TRACE(stale);
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.policy.soft_fail = 1;
    r.staples = {staple(0, good_staple(w))};
    r.load_crl(root_list());
    for (int k = 0; k < 100; k++) {
      r.load_crl(forged(100 + k, {crlb::entry(5, 1)}, stale != 0));
    }
    r.go();
    EXPECT_EQ(r.out->verdict, GCERT_PATH_UNREAD_REVOCATION);
    EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_USABLE);
  }
  /* What is left unread does not name the leaf: nothing in it could have
   * revoked it, so soft fail accepts, and the outcome says that the check was
   * cut short. */
  PathRun q;
  q.path = {w.leaf, w.ca, w.root};
  q.policy.soft_fail = 1;
  q.load_crl(root_list());
  for (int k = 0; k < 100; k++) {
    q.load_crl(forged(100 + k, {crlb::entry(9, 1)}, false));
  }
  EXPECT_EQ(q.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
  EXPECT_EQ(q.at(0).reason, GCERT_REVOCATION_LIMIT);
  EXPECT_EQ(q.at(0).unread, GCERT_UNREAD_OTHER);
  PathRun hq;
  hq.path = {w.leaf, w.ca, w.root};
  hq.load_crl(root_list());
  hq.max_checks = 1;
  hq.load_crl(forged(100, {crlb::entry(9, 1)}, false));
  hq.load_crl(forged(101, {crlb::entry(9, 1)}, false));
  EXPECT_EQ(hq.go().verdict, GCERT_PATH_UNCHECKED_HARD);
  /* An answer left unread counts by the same rule. */
  for (int reason : {-1, 1, 6}) {
    for (int old = 0; old < 2; old++) {
      SCOPED_TRACE(::testing::Message() << "reason " << reason << " old " << old);
      PathRun o;
      o.path = {w.leaf, w.ca, w.root};
      o.policy.soft_fail = 1;
      o.max_checks = 1;
      o.fetched = {fetched_ocsp(0, ocspb::build([&] {
        ocspb::Response f = by_issuer(w.ca, kCaKey, w.leaf);
        f.signer = kStrangerKey;
        f.singles[0].this_update = kNow - 1;
        return f;
      }())), fetched_ocsp(0, revoked_ocsp(w, reason, old != 0))};
      o.go();
      if (o.at(0).status == GCERT_OUTCOME_REVOKED) {
        continue;  /* read first: nothing was left unread */
      }
      EXPECT_EQ(o.out->verdict, old && reason != 1 ? GCERT_PATH_UNCHECKED_SOFT
                                                   : GCERT_PATH_UNREAD_REVOCATION);
    }
  }
}

/* --- A list that cannot decide never displaces one that can ---------------- */

TEST(RevPath, AListThatCannotDecideNeverRemovesOneThatRevokes) {
  World w;
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  crlb::Entry other_issuer = crlb::entry(9);
  other_issuer.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
  const std::vector<std::pair<std::string, std::vector<crlb::Entry>>> faults = {
      {"a critical entry extension", {strange}},
      {"certificateIssuer, not indirect", {other_issuer}},
      {"the leaf twice", {crlb::entry(5, 1), crlb::entry(5, 1)}},
  };
  for (const auto & f : faults) {
    for (int delta = 0; delta < 2; delta++) {
      for (int stale = 0; stale < 2; stale++) {
        SCOPED_TRACE(::testing::Message() << f.first << (delta ? " delta" : "")
                                          << (stale ? " stale" : ""));
        PathRun r;
        r.path = {w.leaf, w.ca, w.root};
        r.policy.soft_fail = 1;
        r.load_crl(delta ? delta_no(7, 6, {crlb::entry(5, 1)}, stale != 0)
                         : numbered(7, {crlb::entry(5, 1)}, stale != 0));
        r.load_crl(delta ? delta_no(8, 6, f.second, false) : numbered(8, f.second, false));
        r.load_crl(root_list());
        for (int again = 0; again < 3; again++) {
          EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << again;
          EXPECT_EQ(r.entries(), 3u) << again;
        }
      }
    }
  }
}

/* --- The store displaces only for what every policy calls in force --------- */

TEST(RevPath, AListNotYetInForceUnderThePolicyRemovesNothing) {
  World w;
  for (int stale = 0; stale < 2; stale++) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.policy.soft_fail = 1;
    r.policy.clock_skew = 1;
    r.load_crl(numbered(7, {crlb::entry(5, 1)}, stale != 0));
    crlb::Crl next = list_of("ca", kCaKey);
    next.extensions = {crlb::number_ext(8)};
    next.this_update = kNow + 200;
    r.load_crl(crlb::build(next));
    r.load_crl(root_list());
    for (int again = 0; again < 3; again++) {
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << stale << again;
      EXPECT_EQ(r.entries(), 3u) << stale << again;
    }
    /* Its time comes: it decides, and the older list goes. */
    r.go(kNow + 200);
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD) << stale;
    EXPECT_EQ(r.entries(), 2u) << stale;
  }
}

/* --- A refusal that newer evidence could undo names that evidence ---------- */

TEST(RevPath, AStaleOrLoneRevocationStillSaysWhatToFetch) {
  World w;
  const std::vector<std::pair<std::string, Bytes>> held = {
      {"stale list", numbered(1, {crlb::entry(5, 1)}, true)},
      {"stale delta", delta_no(7, 6, {crlb::entry(5, 1)}, true)},
      {"delta alone", delta_no(7, 6, {crlb::entry(5, 1)}, false)},
  };
  for (const auto & h : held) {
    for (int soft = 0; soft < 2; soft++) {
      SCOPED_TRACE(::testing::Message() << h.first << " soft " << soft);
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.policy.soft_fail = soft;
      r.load_crl(h.second);
      r.load_crl(root_list());
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      ASSERT_EQ(r.out->target_count, 1u);
      EXPECT_EQ(r.out->targets[0].position, 0u);
      EXPECT_EQ(r.out->targets[0].depth, 0);
      EXPECT_EQ(r.out->targets[0].url_count, 4u);
      /* What the target names decides. */
      r.fetched = {fetched_crl(0, numbered(9, {}, false))};
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      EXPECT_EQ(r.out->target_count, 0u);
    }
  }
  /* A stale answer the same; a revocation in force has nothing to fetch. */
  PathRun o;
  o.path = {w.leaf, w.ca, w.root};
  o.load_ocsp(revoked_ocsp(w, 1, true));
  o.load_crl(root_list());
  EXPECT_EQ(o.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(o.out->target_count, 1u);
  PathRun n;
  n.path = {w.leaf, w.ca, w.root};
  n.load_crl(numbered(1, {crlb::entry(5, 1)}, false));
  n.load_crl(root_list());
  EXPECT_EQ(n.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(n.out->target_count, 0u);
}

/* --- A permanent revocation is final --------------------------------------- */

TEST(RevPath, NoLaterAnswerTakesBackAPermanentRevocation) {
  World w;
  auto good_at = [&](int64_t at, const pki::Key & key = kCaKey, const Bytes * who = nullptr) {
    ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
    if (who != nullptr) {
      r.responder_id = ocspb::by_subject(x509(*who));
      r.signer = key;
    }
    r.singles[0].this_update = at;
    return ocspb::build(r);
  };
  const std::vector<std::pair<std::string, Answer>> stale = {
      {"list", fetched_crl(0, numbered(1, {crlb::entry(5, 1)}, true))},
      {"answer", fetched_ocsp(0, revoked_ocsp(w, 1, true))},
      {"delta", fetched_crl(0, delta_no(7, 6, {crlb::entry(5, 1)}, true))},
  };
  for (const auto & s : stale) {
    for (int stored = 0; stored < 2; stored++) {
      SCOPED_TRACE(::testing::Message() << s.first << (stored ? " stored" : " handed in"));
      auto start = [&](PathRun & r) {
        r.path = {w.leaf, w.ca, w.root};
        r.policy.soft_fail = 1;
        r.load_crl(root_list());
        if (!stored) {
          r.fetched = {s.second};
        } else if (s.second.kind == GCERT_EVIDENCE_CRL) {
          r.load_crl(s.second.der);
        } else {
          r.load_ocsp(s.second.der);
        }
      };
      /* The control: it revokes. */
      PathRun c;
      start(c);
      EXPECT_EQ(c.go().verdict, GCERT_PATH_REVOKED);
      /* A good staple, issued after it, with it or before; the same with a
       * responder of the caller's own, which says good too; a good answer in
       * the store; and a list of another scope that covers the leaf for every
       * reason and does not name it. */
      for (int64_t at : {kNow - 60, kNow - 3 * kDay, kNow - 4 * kDay}) {
        PathRun a;
        start(a);
        a.staples = {staple(0, good_at(at))};
        EXPECT_EQ(a.go().verdict, GCERT_PATH_REVOKED) << at;
        EXPECT_EQ(a.at(0).stale, 1);
        a.locals = {w.local};
        a.load_ocsp(good_at(kNow - 3600, kLocalKey, &w.local));
        EXPECT_EQ(a.go().verdict, GCERT_PATH_REVOKED) << at;
        EXPECT_EQ(a.at(0).stale, 1);
      }
      PathRun d;
      start(d);
      d.load_ocsp(good_staple(w));
      crlb::Crl user = list_of("ca", kCaKey);
      crlb::Idp idp;
      idp.only_user = true;
      user.extensions = {crlb::number_ext(1), crlb::idp_ext(idp)};
      d.load_crl(crlb::build(user));
      EXPECT_EQ(d.go().verdict, GCERT_PATH_REVOKED);
    }
  }
  /* In force, a revocation wins whatever is newer, for any reason. */
  for (int reason : {-1, 0, 1, 6}) {
    PathRun f;
    f.path = {w.leaf, w.ca, w.root};
    f.policy.soft_fail = 1;
    f.load_crl(root_list());
    f.staples = {staple(0, good_at(kNow - 60))};
    f.load_ocsp(revoked_ocsp(w, reason, false));
    EXPECT_EQ(f.go().verdict, GCERT_PATH_REVOKED) << reason;
    EXPECT_EQ(f.at(0).stale, 0) << reason;
  }
}

/* Two expired lists that revoke the leaf, a good answer issued between them and
 * still in force, and a delta that could bring only the earlier list forward:
 * neither which list is read first nor what the delta is may matter. */
TEST(RevPath, NoOrderOfTheEvidenceUndoesARevocation) {
  World w;
  ocspb::Response between = by_issuer(w.ca, kCaKey, w.leaf);
  between.singles[0].this_update = kNow - 20 * kDay;
  between.singles[0].next_update = kNow + 20 * kDay;
  const Bytes good = ocspb::build(between);
  const Bytes seven = expired_list(7, {crlb::entry(5, 1)}, 30);
  const Bytes nine = expired_list(9, {crlb::entry(5, 1)}, 10);
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  auto delta = [](const pki::Key & key, std::vector<crlb::Entry> entries) {
    crlb::Crl c = list_of("ca", key);
    c.extensions = {crlb::number_ext(8), crlb::delta_ext(7)};
    c.entries = entries;
    return crlb::build(c);
  };
  const std::vector<std::pair<std::string, std::vector<Bytes>>> deltas = {
      {"none", {}},
      {"forged", {delta(kStrangerKey, {})}},
      {"genuine", {delta(kCaKey, {})}},
      {"genuine, unusable", {delta(kCaKey, {strange})}},
  };
  for (const auto & d : deltas) {
    for (int soft = 0; soft < 2; soft++) {
      for (int stored = 0; stored < 2; stored++) {
        SCOPED_TRACE(::testing::Message() << d.first << " soft " << soft << " stored " << stored);
        PathRun r;
        r.path = {w.leaf, w.ca, w.root};
        r.policy.soft_fail = soft;
        r.load_crl(root_list());
        std::vector<Bytes> lists = {seven, nine};
        lists.insert(lists.end(), d.second.begin(), d.second.end());
        for (const Bytes & l : lists) {
          if (stored) {
            r.load_crl(l);
          } else {
            r.fetched.push_back(fetched_crl(0, l));
          }
        }
        if (stored) {
          r.load_ocsp(good);
        } else {
          r.staples = {staple(0, good)};
        }
        for (int again = 0; again < 3; again++) {
          EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << again;
          /* The genuine delta keeps the first list in force. */
          EXPECT_EQ(r.at(0).stale, d.first != "genuine") << again;
        }
      }
    }
  }
}

/* --- What nothing has verified --------------------------------------------- */

namespace {

/* A forged list in force, about @p cn's scope @p i, naming @p entries. */
Bytes forged_list(uint64_t i, std::vector<crlb::Entry> entries, bool stale = false) {
  crlb::Crl c = list_of("ca", kStrangerKey);
  c.extensions = {crlb::number_ext(100 + i)};
  c.entries = entries;
  if (stale) {
    c.this_update = kNow - 40 * kDay;
    c.next_update = kNow - 39 * kDay;
  }
  return crlb::build(c);
}

Bytes forged_answer(const World & w, int64_t at) {
  ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
  r.signer = kStrangerKey;
  r.singles[0].this_update = at;
  return ocspb::build(r);
}

/* gcert_revstore_add_fetched for the path of @p r, whose fetched answers are
 * @p answers. */
GCERT_Result keep(PathRun & r, const std::vector<Answer> & answers, size_t * held) {
  std::vector<GCERT_X509> xs;
  for (const Bytes & b : r.path) {
    xs.push_back(x509(b));
  }
  std::vector<GCERT_RevocationAnswer> fe;
  for (const Answer & a : answers) {
    GCERT_RevocationAnswer one;
    std::memset(&one, 0, sizeof one);
    one.position = a.position;
    one.kind = a.kind;
    one.der = a.der.data();
    one.len = a.der.size();
    one.nonce = a.nonce.empty() ? nullptr : a.nonce.data();
    one.nonce_len = a.nonce.size();
    fe.push_back(one);
  }
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = xs.data();
  in.path_len = xs.size();
  in.fetched = fe.data();
  in.fetched_count = fe.size();
  in.store = r.store;
  in.policy = &r.policy;
  in.nonce = r.nonce;
  in.max_revocation_checks = r.max_checks;
#ifdef REVPATH_P256_SWEEP
  /* What is remembered must stay the same in both stores (PathRun::go). */
  if (r.store != nullptr) {
    in.store = r.shadow_s();
    size_t mirrored = 0;
    (void)gcert_revstore_add_fetched(&in, kNow, &mirrored);
    in.store = r.store;
  }
#endif
  return gcert_revstore_add_fetched(&in, kNow, held);
}

}  // namespace

/* However much forged evidence one source offers, or all of them do, what the
 * caller loaded and what has verified is still read. */
TEST(RevPath, UnverifiedEvidenceNeverSpendsTheWholeBudget) {
  World w;
  for (int kind = 0; kind < 3; kind++) {
    for (int stale = 0; stale < 2; stale++) {
      SCOPED_TRACE(::testing::Message() << "kind " << kind << " stale " << stale);
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.policy.soft_fail = 1;
      r.load_crl(root_list());
      r.load_crl(expired_list(1, {crlb::entry(5, 1)}, 60));
      for (int k = 0; k < 100; k++) {
        const Bytes l = forged_list(k, {crlb::entry(5, 1)}, stale != 0);
        if (kind == 0) {
          int stored = 0;
          ASSERT_EQ(gcert_revstore_add_crl(r.s(), l.data(), l.size(), GCERT_STORE_FETCHED, kNow,
              &stored), GCERT_OK);
        } else if (kind == 1) {
          r.fetched.push_back(fetched_crl(0, l));
        } else {
          r.fetched.push_back(fetched_ocsp(0, forged_answer(w, kNow - 1 - k)));
        }
      }
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      EXPECT_EQ(r.at(0).stale, 1);
      EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD) << "the CA's status is read too";
      EXPECT_LE(r.out->checks, 32u + 2u);
      EXPECT_GE(r.out->checks, 32u);
    }
  }
  /* Two sources together: three quarters. */
  PathRun b;
  b.path = {w.leaf, w.ca, w.root};
  b.policy.soft_fail = 1;
  b.load_crl(root_list());
  b.load_crl(expired_list(1, {crlb::entry(5, 1)}, 60));
  for (int k = 0; k < 100; k++) {
    const Bytes l = forged_list(k, {crlb::entry(5, 1)});
    int stored = 0;
    ASSERT_EQ(gcert_revstore_add_crl(b.s(), l.data(), l.size(), GCERT_STORE_FETCHED, kNow,
        &stored), GCERT_OK);
    b.fetched.push_back(fetched_ocsp(0, forged_answer(w, kNow - 1 - k)));
  }
  EXPECT_EQ(b.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_LE(b.out->checks, 48u + 2u);
  EXPECT_GT(b.out->checks, 32u + 2u);
}

/* The way into the store for what was fetched: only what a check could use. */
TEST(RevPath, AddFetchedKeepsOnlyWhatVerifies) {
  World w;
  PathRun r;
  r.path = {w.leaf, w.ca};
  size_t held = 9;
  EXPECT_EQ(keep(r, {fetched_crl(0, ca_list())}, &held), GCERT_ERR_INVALID) << "no store";
  EXPECT_EQ(held, 0u);
  EXPECT_EQ(gcert_revstore_add_fetched(nullptr, kNow, &held), GCERT_ERR_INVALID);
  r.s();
  crlb::Crl delta = list_of("ca", kStrangerKey);
  delta.extensions = {crlb::number_ext(8), crlb::delta_ext(7)};
  delta.entries = {crlb::entry(5, 1)};
  const std::vector<std::pair<std::string, Answer>> refused = {
      {"a forged list", fetched_crl(0, forged_list(1, {}))},
      {"a forged list that revokes", fetched_crl(0, forged_list(1, {crlb::entry(5, 1)}))},
      {"a forged delta", fetched_crl(0, crlb::build(delta))},
      {"a forged answer", fetched_ocsp(0, forged_answer(w, kNow - 60))},
      {"another issuer's list", fetched_crl(0, root_list())},
      {"an expired list that revokes nothing", fetched_crl(0, expired_list(7, {}, 9))},
      {"no list at all", fetched_crl(0, Bytes{0x30, 0x00})},
  };
  for (const auto & a : refused) {
    held = 9;
    EXPECT_EQ(keep(r, {a.second}, &held), GCERT_OK) << a.first;
    EXPECT_EQ(held, 0u) << a.first;
    EXPECT_EQ(r.entries(), 0u) << a.first;
  }
  /* What passes, beside what does not; and again. */
  for (int again = 0; again < 2; again++) {
    EXPECT_EQ(keep(r, {fetched_crl(0, forged_list(1, {})), fetched_crl(0, ca_list()),
        fetched_ocsp(0, good_staple(w))}, &held), GCERT_OK);
    EXPECT_EQ(held, 2u);
    EXPECT_EQ(r.entries(), 2u);
  }
  EXPECT_EQ(keep(r, {fetched_crl(0, ca_list())}, nullptr), GCERT_OK) << "held may be NULL";
  /* The store has them, and what it knows of them. */
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.out->checks, 0u);
  /* No room for one that passed is said. */
  GCERT_Limits none;
  gcert_limits_default(&none);
  none.max_store_bytes = 16;
  PathRun t;
  t.store_limits = &none;
  t.path = {w.leaf, w.ca};
  t.s();
  EXPECT_EQ(keep(t, {fetched_crl(0, ca_list())}, &held), GCERT_ERR_LIMIT);
  EXPECT_EQ(held, 0u);
}

/* Both at once, in a store with little room: a flood of forged lists, added as
 * fetched and handed in, large ones among them, with the forged delta, against
 * two expired lists that have verified and a good answer between them. */
TEST(RevPath, AFloodOfForgedListsHidesNoRevocation) {
  World w;
  std::vector<crlb::Entry> many;
  for (int k = 0; k < 300; k++) {
    many.push_back(crlb::entry(1000 + k, 1));
  }
  ocspb::Response between = by_issuer(w.ca, kCaKey, w.leaf);
  between.singles[0].this_update = kNow - 20 * kDay;
  between.singles[0].next_update = kNow + 20 * kDay;
  for (int soft = 0; soft < 2; soft++) {
    for (int verified = 0; verified < 2; verified++) {
      SCOPED_TRACE(::testing::Message() << soft << " " << verified);
      GCERT_Limits small;
      gcert_limits_default(&small);
      small.max_store_bytes = 40000;
      PathRun r;
      r.store_limits = &small;
      r.path = {w.leaf, w.ca, w.root};
      r.policy.soft_fail = soft;
      r.load_crl(root_list());
      const std::vector<Answer> lists = {fetched_crl(0, expired_list(7, {crlb::entry(5, 1)}, 30)),
          fetched_crl(0, expired_list(9, {crlb::entry(5, 1)}, 10))};
      if (verified) {
        size_t held = 0;
        for (const Answer & a : lists) {  /* one by one, as they come */
          EXPECT_EQ(keep(r, {a}, &held), GCERT_OK);
          EXPECT_EQ(held, 1u);
        }
      } else {
        for (const Answer & a : lists) {
          r.load_crl(a.der);
        }
      }
      r.staples = {staple(0, ocspb::build(between))};
      crlb::Crl delta = list_of("ca", kStrangerKey);
      delta.extensions = {crlb::number_ext(8), crlb::delta_ext(7)};
      std::vector<Bytes> flood = {crlb::build(delta)};
      for (int k = 0; k < 100; k++) {
        flood.push_back(forged_list(k, k % 4 ? std::vector<crlb::Entry>{} : many, k % 3 == 0));
      }
      for (const Bytes & l : flood) {
        (void)gcert_revstore_add_crl(r.s(), l.data(), l.size(), GCERT_STORE_FETCHED, kNow,
            nullptr);
        r.fetched.push_back(fetched_crl(0, l));
      }
      for (int again = 0; again < 3; again++) {
        EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << again;
        EXPECT_EQ(r.at(0).stale, 1) << again;
        EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD) << again;
      }
      GCERT_RevocationStoreStats st;
      ASSERT_EQ(gcert_revstore_stats(r.s(), &st), GCERT_OK);
      EXPECT_EQ(st.lost, 0u);
    }
  }
}

/* --- What the store keeps for a policy ------------------------------------- */

/* The store answers as the same evidence in hand does, whatever times the
 * policy allows, and also when the evidence came before the policy. */
TEST(RevPath, TheStoreKeepsWhatThePolicyCallsFresh) {
  World w;
  auto past = [](std::vector<crlb::Entry> entries, bool next) {
    crlb::Crl c = list_of("ca", kCaKey);
    c.extensions = {crlb::number_ext(3)};
    c.entries = entries;
    c.this_update = next ? kNow - 3 * kDay : kNow - 20 * kDay;
    c.next_update = next ? kNow - 3600 : 0;
    return crlb::build(c);
  };
  auto answer = [&](unsigned status, int reason, bool next) {
    ocspb::Response r = by_issuer(w.ca, kCaKey, w.leaf);
    r.singles[0].status = status;
    r.singles[0].reason = reason;
    r.singles[0].this_update = next ? kNow - 3 * kDay : kNow - 20 * kDay;
    r.singles[0].has_next = next;
    r.singles[0].next_update = kNow - 3600;
    r.produced_at = r.singles[0].this_update;
    return ocspb::build(r);
  };
  struct Case {
    const char * what;
    Answer a;
    GCERT_PathVerdict want;
  };
  const Case cases[] = {
      {"a hold on a list", fetched_crl(0, past({crlb::entry(5, 6)}, true)), GCERT_PATH_REVOKED},
      {"and another revoked", fetched_crl(0, past({crlb::entry(5, 6), crlb::entry(9, 1)}, true)),
          GCERT_PATH_REVOKED},
      {"a hold by OCSP", fetched_ocsp(0, answer(GCERT_OCSP_REVOKED, 6, true)),
          GCERT_PATH_REVOKED},
      {"a list without the leaf", fetched_crl(0, past({}, true)), GCERT_PATH_CHECKED},
      {"no nextUpdate, on hold", fetched_crl(0, past({crlb::entry(5, 6)}, false)),
          GCERT_PATH_REVOKED},
      {"no nextUpdate, on hold by OCSP", fetched_ocsp(0, answer(GCERT_OCSP_REVOKED, 6, false)),
          GCERT_PATH_REVOKED},
  };
  for (const Case & c : cases) {
    /* In hand; loaded before the first check; loaded once the store has served
     * the default policy as well. */
    for (int how = 0; how < 3; how++) {
      SCOPED_TRACE(::testing::Message() << c.what << " " << how);
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.load_crl(root_list());
      if (how == 2) {
        r.go();
      }
      r.policy.clock_skew = 2 * kDay;
      r.policy.max_age = 30 * kDay;
      if (how == 2) {
        ASSERT_EQ(gcert_revstore_serve(r.s(), &r.policy), GCERT_OK);
      }
      if (how == 0) {
        r.fetched = {c.a};
      } else if (c.a.kind == GCERT_EVIDENCE_CRL) {
        r.load_crl(c.a.der);
      } else {
        r.load_ocsp(c.a.der);
      }
      EXPECT_EQ(r.go().verdict, c.want);
      (void)gcert_revstore_expire(r.s(), kNow);
      EXPECT_EQ(r.go().verdict, c.want) << "after expiring the store";
      /* The default policy calls it stale, wherever it is. */
      r.fetched.clear();
      r.policy.clock_skew = 0;
      r.policy.max_age = 0;
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
    }
  }
}

/* A responder that states "unspecified" says no more than one that states no
 * reason, and neither proves that the revocation is permanent. */
TEST(RevPath, AStaleUnspecifiedAnswerIsNoEvidence) {
  World w;
  for (int reason : {-1, 0}) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.load_crl(root_list());
    r.load_crl(ca_list());
    r.staples = {staple(0, good_staple(w))};
    r.fetched = {fetched_ocsp(0, expired_ocsp(w, reason, 30))};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED) << reason;
    r.staples.clear();
    r.fetched.push_back(fetched_ocsp(0, revoked_ocsp(w, reason, false)));
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << reason << ": in force it revokes";
  }
}

/* A list for the reason certificateHold only can say nothing permanent. */
TEST(RevPath, AStaleListOfHoldsIsNoEvidence) {
  World w;
  for (int reason : {-1, 0, 6}) {
    for (int delta = 0; delta < 2; delta++) {
      SCOPED_TRACE(::testing::Message() << reason << (delta ? " delta" : ""));
      crlb::Crl c = list_of("ca", kCaKey);
      crlb::Idp idp;
      idp.some_reasons_set = true;
      idp.some_reasons = crlb::kHold;
      c.extensions = {crlb::number_ext(7), crlb::idp_ext(idp)};
      if (delta) {
        c.extensions.push_back(crlb::delta_ext(6));
      } else {
        c.this_update = kNow - 3 * kDay;
        c.next_update = kNow - 2 * kDay;
      }
      c.entries = {crlb::entry(5, reason)};
      PathRun r;
      r.path = {w.leaf, w.ca, w.root};
      r.policy.soft_fail = 1;
      r.staples = {staple(0, good_staple(w))};
      r.load_crl(root_list());
      r.fetched = {fetched_crl(0, crlb::build(c))};
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      r.staples.clear();
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
    }
  }
}

/* --- A store without room for what comes next ----------------------------- */

namespace {

GCERT_RevocationStoreStats stats_of(PathRun & r) {
  GCERT_RevocationStoreStats st;
  EXPECT_EQ(gcert_revstore_stats(r.s(), &st), GCERT_OK);
  return st;
}

/* What the store counts for @p der. */
size_t bytes_of(const Bytes & der) {
  PathRun r;
  r.load_crl(der);
  return stats_of(r).bytes;
}

/* 300 entries on hold and @p more: a list that states nothing permanent of
 * its own, and is larger than any other here. */
std::vector<crlb::Entry> large(std::vector<crlb::Entry> more) {
  for (int k = 0; k < 300; k++) {
    more.push_back(crlb::entry(1000 + k, 6));
  }
  return more;
}

struct Successor {
  const char * what;
  std::vector<crlb::Entry> entries;
  GCERT_OutcomeStatus says;
};

}  // namespace

/* A store that holds one list, which it may not forget, and has room for one:
 * the list's successor takes its place, larger than it or not. */
TEST(RevPath, AFullStoreTakesItsOwnListsSuccessor) {
  World w;
  const crlb::Entry other = crlb::entry(99, 1);
  const Bytes first = numbered(7, {other}, false);
  const Successor cases[] = {
      {"that revokes the leaf", {other, crlb::entry(5, 1)}, GCERT_OUTCOME_REVOKED},
      {"that puts it on hold", {other, crlb::entry(5, 6)}, GCERT_OUTCOME_REVOKED},
      {"with nothing new", {other}, GCERT_OUTCOME_GOOD},
      {"larger, that revokes it", large({other, crlb::entry(5, 1)}), GCERT_OUTCOME_REVOKED},
      {"larger, with nothing on the leaf", large({other}), GCERT_OUTCOME_GOOD},
  };
  for (const Successor & c : cases) {
    for (int by_bytes = 0; by_bytes < 2; by_bytes++) {
      for (int in_check = 0; in_check < 2; in_check++) {
        SCOPED_TRACE(::testing::Message() << c.what << by_bytes << in_check);
        const Bytes next = numbered(8, c.entries, false);
        GCERT_Limits lim;
        gcert_limits_default(&lim);
        if (by_bytes) {
          lim.max_store_bytes = bytes_of(next);
        } else {
          lim.max_store_entries = 1;
        }
        PathRun r;
        r.store_limits = &lim;
        r.path = {w.leaf, w.ca};
        r.s();
        size_t held = 0;
        ASSERT_EQ(keep(r, {fetched_crl(0, first)}, &held), GCERT_OK);
        ASSERT_EQ(held, 1u);
        r.go();
        EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
        if (in_check) {
          r.fetched = {fetched_crl(0, next)};
          r.go();
          EXPECT_EQ(r.at(0).status, c.says);
          EXPECT_EQ(r.out->not_stored, 0u);
          r.fetched.clear();
        } else {
          EXPECT_EQ(keep(r, {fetched_crl(0, next)}, &held), GCERT_OK);
          EXPECT_EQ(held, 1u);
        }
        EXPECT_EQ(stats_of(r).entries, 1u);
        EXPECT_EQ(stats_of(r).lost, 0u);
        EXPECT_EQ(stats_of(r).evicted, 0u);
        r.go();
        EXPECT_EQ(r.at(0).status, c.says);
        EXPECT_EQ(r.out->checks, 0u) << "the store knows who verified it";
      }
    }
  }
  /* An answer that repeats an expired one, the same. */
  GCERT_Limits one;
  gcert_limits_default(&one);
  one.max_store_entries = 1;
  PathRun o;
  o.store_limits = &one;
  o.path = {w.leaf, w.ca};
  gcert_revstore_serve(o.s(), nullptr);
  size_t held = 0;
  ASSERT_EQ(keep(o, {fetched_ocsp(0, expired_ocsp(w, 1, 9))}, &held), GCERT_OK);
  ASSERT_EQ(held, 1u);
  EXPECT_EQ(keep(o, {fetched_ocsp(0, revoked_ocsp(w, 1, false))}, &held), GCERT_OK);
  EXPECT_EQ(held, 1u);
  EXPECT_EQ(stats_of(o).entries, 1u);
  o.go();
  EXPECT_EQ(o.at(0).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(o.at(0).stale, 0);
}

/* The successor does not fit even in the older list's place, or may not take
 * it: the older one stays, revokes what it revokes, and says good of nothing. */
TEST(RevPath, AListWhoseSuccessorDoesNotFitNoLongerSaysGood) {
  World w;
  const crlb::Entry other = crlb::entry(99, 1);
  const Bytes first = numbered(7, {other}, false);
  const Successor cases[] = {
      {"that revokes the leaf", large({crlb::entry(5, 1)}), GCERT_OUTCOME_REVOKED},
      {"that puts it on hold", large({crlb::entry(5, 6)}), GCERT_OUTCOME_REVOKED},
      {"with nothing on the leaf", large({}), GCERT_OUTCOME_GOOD},
  };
  for (const Successor & c : cases) {
    for (int loaded = 0; loaded < 2; loaded++) {
      for (int soft = 0; soft < 2; soft++) {
        SCOPED_TRACE(::testing::Message() << c.what << " loaded " << loaded << " soft " << soft);
        GCERT_Limits lim;
        gcert_limits_default(&lim);
        if (loaded) {
          lim.max_store_entries = 1;
        } else {
          lim.max_store_bytes = bytes_of(first) + 100;
        }
        PathRun r;
        r.store_limits = &lim;
        r.policy.soft_fail = soft;
        r.path = {w.leaf, w.ca};
        size_t held = 0;
        if (loaded) {
          r.load_crl(first);
        } else {
          r.s();
          ASSERT_EQ(keep(r, {fetched_crl(0, first)}, &held), GCERT_OK);
          ASSERT_EQ(held, 1u);
        }
        EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
        EXPECT_EQ(r.out->not_stored, 0u);
        for (size_t round = 1; round < 3; round++) {
          r.fetched = {fetched_crl(0, numbered(8, c.entries, false))};
          r.go();
          EXPECT_EQ(r.at(0).status, c.says);
          EXPECT_EQ(r.out->not_stored, 1u);
          EXPECT_EQ(stats_of(r).lost, round);
          EXPECT_EQ(stats_of(r).entries, 1u);
          r.fetched.clear();
          EXPECT_EQ(r.go().verdict, soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
          EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
          EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_STALE);
          EXPECT_EQ(r.out->target_count, 1u) << "it is fetched for again";
          EXPECT_EQ(r.out->not_stored, 0u);
        }
      }
    }
  }
  /* What the older list revokes, for good or on hold, it still revokes. */
  for (int reason : {1, 6}) {
    GCERT_Limits lim;
    gcert_limits_default(&lim);
    lim.max_store_entries = 1;
    PathRun r;
    r.store_limits = &lim;
    r.path = {w.leaf, w.ca};
    r.load_crl(numbered(7, {crlb::entry(5, reason)}, false));
    r.fetched = {fetched_crl(0, numbered(8, {}, false))};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    r.fetched.clear();
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED) << reason;
  }
}

/* The same with a delta: a list, or a list and its delta, that a later delta
 * the store has no room for would have brought up to date. With that one
 * beside it again the list says good. */
TEST(RevPath, AListWhoseDeltaDoesNotFitNoLongerSaysGood) {
  World w;
  for (int older = 0; older < 2; older++) {
    SCOPED_TRACE(older);
    GCERT_Limits lim;
    gcert_limits_default(&lim);
    lim.max_store_entries = older ? 2 : 1;
    PathRun r;
    r.store_limits = &lim;
    r.path = {w.leaf, w.ca};
    r.load_crl(numbered(7, {}, false));
    if (older) {
      r.load_crl(delta_no(8, 7, {}, false));
    }
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    for (int round = 0; round < 2; round++) {
      r.fetched = {fetched_crl(0, delta_no(9, 7, {}, false))};
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      EXPECT_EQ(r.out->not_stored, 1u);
      r.fetched.clear();
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
      EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_STALE);
    }
  }
  /* A later list that was stored, and had to make room for another issue's. */
  GCERT_Limits two;
  gcert_limits_default(&two);
  two.max_store_entries = 2;
  PathRun e;
  e.store_limits = &two;
  e.path = {w.leaf, w.ca};
  e.load_crl(numbered(7, {}, false));
  size_t held = 0;
  ASSERT_EQ(keep(e, {fetched_crl(0, numbered(8, {}, false))}, &held), GCERT_OK);
  ASSERT_EQ(held, 1u);
  EXPECT_EQ(e.go().verdict, GCERT_PATH_CHECKED);
  e.path = {w.responder, w.ca};
  ASSERT_EQ(keep(e, {fetched_crl(0, responder_list({crlb::entry(77, 1)}))}, &held), GCERT_OK);
  ASSERT_EQ(held, 1u);
  ASSERT_EQ(stats_of(e).evicted, 1u);
  e.path = {w.leaf, w.ca};
  EXPECT_EQ(e.go().verdict, GCERT_PATH_UNCHECKED_HARD);
}

/* A good answer in a full store, when one that revokes finds no room. */
TEST(RevPath, AGoodAnswerWhoseRevocationDoesNotFitNoLongerSaysGood) {
  World w;
  struct Case {
    int reason;
    int64_t at;
    GCERT_OutcomeStatus then;
  };
  /* A permanent one is final whatever the dates; an earlier hold was lifted. */
  const Case cases[] = {
      {1, kNow - 60, GCERT_OUTCOME_UNCHECKED},
      {1, kNow - 7200, GCERT_OUTCOME_UNCHECKED},
      {6, kNow - 60, GCERT_OUTCOME_UNCHECKED},
      {6, kNow - 7200, GCERT_OUTCOME_GOOD},
  };
  GCERT_Limits one;
  gcert_limits_default(&one);
  one.max_store_entries = 1;
  for (const Case & c : cases) {
    SCOPED_TRACE(::testing::Message() << c.reason << " " << (kNow - c.at));
    ocspb::Response good = by_issuer(w.ca, kCaKey, w.leaf);
    good.singles[0].this_update = kNow - 3600;
    ocspb::Response bad = good;
    bad.singles[0].this_update = c.at;
    bad.singles[0].status = GCERT_OCSP_REVOKED;
    bad.singles[0].reason = c.reason;
    PathRun r;
    r.store_limits = &one;
    r.path = {w.leaf, w.ca};
    r.load_ocsp(ocspb::build(good));
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    r.fetched = {fetched_ocsp(0, ocspb::build(bad))};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
    EXPECT_EQ(r.out->not_stored, 1u);
    EXPECT_EQ(stats_of(r).lost, 1u);
    r.fetched.clear();
    r.go();
    EXPECT_EQ(r.at(0).status, c.then);
  }
  /* From a local responder whose key nothing can be remembered under. */
  ocspb::Response local = by_issuer(w.ca, kCaKey, w.leaf);
  local.responder_id = ocspb::by_subject(x509(w.local));
  local.signer = kLocalKey;
  PathRun r;
  r.store_limits = &one;
  r.path = {w.leaf, w.ca};
  r.locals = {w.local};
  r.edit_local = [](GCERT_X509 * x) {
    x->spki = nullptr;
    x->spki_len = 0;
  };
  r.load_ocsp(ocspb::build(local));
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  local.singles[0].status = GCERT_OCSP_REVOKED;
  local.singles[0].reason = 1;
  r.fetched = {fetched_ocsp(0, ocspb::build(local))};
  EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  r.fetched.clear();
  EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
}

/* The successor finds no memory, whichever allocation fails: what the store
 * knows afterwards is what it knows when it finds no room. */
TEST(RevPath, EvidenceWhoseSuccessorFindsNoMemoryNoLongerSaysGood) {
  World w;
  ocspb::Response good = by_issuer(w.ca, kCaKey, w.leaf);
  good.singles[0].this_update = kNow - 3600;
  const Bytes held_first[] = {numbered(7, {}, false), ocspb::build(good)};
  const Answer next[] = {fetched_crl(0, numbered(8, {crlb::entry(5, 6)}, false)),
      fetched_ocsp(0, revoked_ocsp(w, 1, false))};
  for (int kind = 0; kind < 2; kind++) {
    SCOPED_TRACE(kind ? "ocsp" : "crl");
    size_t unchecked = 0;
    bool stored = false;
    for (size_t at = 1; at < 100 && !stored; at++) {
      SCOPED_TRACE(at);
      Counter count;
      GCERT_Allocator a = counting(&count);
      PathRun r;
      ASSERT_EQ(gcert_revstore_new(nullptr, &a, &r.store), GCERT_OK);
      r.path = {w.leaf, w.ca};
      if (kind) {
        r.load_ocsp(held_first[kind]);
      } else {
        r.load_crl(held_first[kind]);
      }
      ASSERT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      size_t held = 0;
      count.fail_at = count.calls + at;
      const GCERT_Result res = keep(r, {next[kind]}, &held);
      count.fail_at = 0;
      stored = held == 1;
      const GCERT_OutcomeStatus says = (r.go(), r.at(0).status);
      if (stored) {
        EXPECT_EQ(res, GCERT_OK);
        EXPECT_EQ(says, GCERT_OUTCOME_REVOKED);
        continue;
      }
      EXPECT_EQ(res, GCERT_ERR_OOM);
      if (says == GCERT_OUTCOME_GOOD) {
        EXPECT_EQ(unchecked, 0u) << "it failed before anything had verified";
        continue;
      }
      unchecked++;
      EXPECT_EQ(says, GCERT_OUTCOME_UNCHECKED);
      EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_STALE);
      EXPECT_EQ(stats_of(r).entries, 1u);
      /* The next time there is memory. */
      EXPECT_EQ(keep(r, {next[kind]}, &held), GCERT_OK);
      EXPECT_EQ(held, 1u);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
    }
    EXPECT_TRUE(stored);
    EXPECT_GE(unchecked, 3u);
  }
}

/* --- A responder whose certificate has expired ----------------------------- */

/* A permanent revocation outlives the certificate of the responder that signed
 * it, which was in force at the answer's thisUpdate, when it was accepted by
 * then or the application loads it; nothing else does, and nothing else asked
 * of the responder is let go. */
TEST(RevPath, APermanentRevocationOutlivesItsRespondersCertificate) {
  World w;
  const Bytes signing = ocspb::eku_extension({ocspb::kOidOcspSigning});
  const Bytes nocheck = ocspb::nocheck_extension();
  auto responder = [&](int64_t from, int64_t to, const pki::Key & by, const std::vector<Bytes> & exts) {
    return pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey, by, exts, 4, from, to);
  };
  auto answer = [&](const Bytes & cert, unsigned status, int reason) {
    ocspb::Response r = delegated(w);
    r.certs = {cert};
    r.singles[0].status = status;
    r.singles[0].reason = reason;
    r.singles[0].this_update = kNow;
    r.singles[0].next_update = kNow + 7 * kDay;
    return ocspb::build(r);
  };
  auto status = [&](PathRun & r, const Bytes & der, int64_t day, bool load = false) {
    r.path = {w.leaf, w.ca};
    r.policy.soft_fail = 1;
    r.s();
    if (load) {
      r.load_ocsp(der);
    } else {
      r.fetched = {fetched_ocsp(0, der)};
    }
    r.go(kNow + day * kDay);
    return r.at(0).status;
  };
  const Bytes two_days = responder(kNow - kDay, kNow + 2 * kDay, kCaKey, {signing, nocheck});
  for (int64_t day : {0, 1, 3, 6, 9}) {   /* the answer's own week ends between the last two */
    SCOPED_TRACE(day);
    const Bytes says = answer(two_days, GCERT_OCSP_REVOKED, 1);
    for (int how = 0; how < 2; how++) {
      PathRun r;
      if (how) {
        EXPECT_EQ(status(r, says, day, true), GCERT_OUTCOME_REVOKED) << "loaded";
      } else {
        EXPECT_EQ(status(r, says, 0), GCERT_OUTCOME_REVOKED) << "accepted on day 0";
        r.fetched.clear();
        EXPECT_EQ(r.go(kNow + day * kDay).verdict, GCERT_PATH_REVOKED);
      }
      EXPECT_EQ(r.at(0).stale, day > 2);
      if (day > 2) {
        EXPECT_LE(r.at(0).expires, kNow + day * kDay);
        EXPECT_EQ(r.out->target_count, 1u);
      }
      EXPECT_EQ(r.go(kNow + 20 * kDay).verdict, GCERT_PATH_REVOKED);
    }
    /* First seen that day. */
    PathRun r;
    EXPECT_EQ(status(r, says, day), day > 2 ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_REVOKED);
    r.fetched.clear();
    EXPECT_EQ(r.go(kNow + 20 * kDay).verdict, day > 2 ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_REVOKED);
    EXPECT_EQ(stats_of(r).entries, day > 2 ? 0u : 1u);
  }
  struct Said {
    const char * what;
    unsigned status;
    int reason;
    GCERT_OutcomeStatus at_once;
  };
  for (const Said & c : {Said{"good", GCERT_OCSP_GOOD, -1, GCERT_OUTCOME_GOOD},
           Said{"on hold", GCERT_OCSP_REVOKED, 6, GCERT_OUTCOME_REVOKED},
           Said{"no reason", GCERT_OCSP_REVOKED, -1, GCERT_OUTCOME_REVOKED},
           Said{"unspecified", GCERT_OCSP_REVOKED, 0, GCERT_OUTCOME_REVOKED}}) {
    SCOPED_TRACE(c.what);
    PathRun r;
    EXPECT_EQ(status(r, answer(two_days, c.status, c.reason), 0), c.at_once);
    PathRun later;
    EXPECT_EQ(status(later, answer(two_days, c.status, c.reason), 3, true), GCERT_OUTCOME_UNCHECKED);
  }
  const std::vector<std::pair<std::string, Bytes>> never = {
      {"expired before the answer", responder(kNow - 9 * kDay, kNow - kDay, kCaKey, {signing, nocheck})},
      {"not yet in force at it", responder(kNow + kDay, kNow + 2 * kDay, kCaKey, {signing, nocheck})},
      {"not issued by the CA", responder(kNow - kDay, kNow + 2 * kDay, kStrangerKey, {signing, nocheck})},
      {"not for OCSP signing", responder(kNow - kDay, kNow + 2 * kDay, kCaKey, {nocheck})},
  };
  for (const auto & n : never) {
    SCOPED_TRACE(n.first);
    PathRun r;
    EXPECT_EQ(status(r, answer(n.second, GCERT_OCSP_REVOKED, 1), 3, true), GCERT_OUTCOME_UNCHECKED);
  }
  /* Its own revocation counts as before. */
  PathRun k;
  k.load_crl(responder_list({crlb::entry(4, 1)}));
  EXPECT_EQ(status(k, answer(responder(kNow - kDay, kNow + 2 * kDay, kCaKey,
      {signing, cdp({"http://ca.example/resp.crl"})}), GCERT_OCSP_REVOKED, 1), 3, true),
      GCERT_OUTCOME_UNCHECKED);
}

/* --- A CRL issuer whose certificate has expired --------------------------- */

namespace {

/* ica's indirect list about ca's certificates. */
struct IndirectList {
  std::vector<crlb::Entry> entries;
  int64_t from = kNow - 3 * kDay;
  int64_t to = kNow - 2 * kDay;
  uint64_t number = 7;
  uint64_t base = 0;                /* of a delta */
  unsigned reasons = 0;             /* onlySomeReasons */
  pki::Key signer = kIcaKey;
  std::string name = "ica";
  std::string of = "ca";            /* the issuer of the certificates it lists */

  Bytes der() const {
    crlb::Crl c = list_of(name, signer);
    crlb::Idp idp;
    idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
    idp.indirect = true;
    idp.some_reasons_set = reasons != 0;
    idp.some_reasons = reasons;
    c.extensions = {crlb::idp_ext(idp), crlb::number_ext(number)};
    if (base != 0) {
      c.extensions.push_back(crlb::delta_ext(base));
    }
    c.this_update = from;
    c.next_update = to;
    c.entries = entries;
    for (crlb::Entry & e : c.entries) {
      e.cert_issuer = crlb::names({pki::gn_dir(pki::name(of))});
    }
    return crlb::build(c);
  }
};

/* ica's certificate, in force between two times. */
Bytes ica_cert(int64_t from, int64_t to, const std::string & issuer = "root",
    const pki::Key & signer = kRootKey, unsigned usage = crlb::kKuCrlSign, unsigned serial = 3) {
  return pki::raw_cert(pki::name("ica"), pki::name(issuer), kIcaKey, signer,
      {crlb::ku_extension(usage), cdp({"http://root.example/ica.crl"})}, serial, from, to);
}

/* The indirect leaf under a soft policy: @p pool, @p lists loaded. */
void indirect_run(PathRun & r, const std::vector<Bytes> & pool, const std::vector<Bytes> & lists) {
  World w;
  r.path = {w.indirect_leaf, w.ca, w.root};
  r.policy.soft_fail = 1;
  r.pool = pool;
  for (const Bytes & l : lists) {
    r.load_crl(l);
  }
  r.go();
}

}  // namespace

/* A permanent revocation outlives the certificate of the CRL issuer that
 * signed it, whose path was valid at the list's thisUpdate, whether the list
 * itself has expired or not, when it was accepted by then or is loaded. */
TEST(RevPath, APermanentRevocationOutlivesItsCrlIssuersCertificate) {
  const Bytes ended = ica_cert(kNow - 30 * kDay, kNow - kDay);
  const int64_t until[] = {kNow - 2 * kDay, kNow + 4 * kDay};
  for (int64_t to : until) {
    for (int reason : {1, -1}) {
      for (uint64_t base : {0, 6}) {
        SCOPED_TRACE(::testing::Message() << (to > kNow ? "fresh" : "expired") << " reason " << reason
            << " base " << base);
        IndirectList l;
        l.to = to;
        l.base = base;
        l.entries = {crlb::entry(5, reason)};
        PathRun r;
        r.load_crl(root_list());
        indirect_run(r, {ended}, {l.der()});
        EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
        EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_REVOKED);
        EXPECT_EQ(r.at(0).stale, 1);
        EXPECT_EQ(r.at(0).delta_only, base != 0);
        EXPECT_LE(r.at(0).expires, kNow);
        EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
        /* With a forged one, later, beside it. */
        IndirectList forged = l;
        forged.signer = kStrangerKey;
        forged.from = kNow - 2 * kDay;
        forged.number = 8;
        r.fetched = {fetched_crl(0, forged.der())};
        EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
        /* No verification to be had for it is said. */
        PathRun few;
        few.max_checks = 1;
        indirect_run(few, {ended}, {l.der()});
        EXPECT_EQ(few.out->verdict, GCERT_PATH_UNREAD_REVOCATION);
        /* Fetched: in time, and only now. */
        PathRun f;
        crlb::Crl long_since = list_of("root", kRootKey);
        long_since.this_update = kNow - 4 * kDay;
        f.load_crl(crlb::build(long_since));
        f.path = r.path;
        f.pool = r.pool;
        f.policy.soft_fail = 1;
        size_t held = 0;
        EXPECT_EQ(keep(f, {fetched_crl(0, l.der())}, &held), GCERT_OK);
        EXPECT_EQ(held, 0u);
        f.fetched = {fetched_crl(0, l.der())};
        EXPECT_EQ(f.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
        f.fetched.clear();
        const Bytes in_time = l.der();
        for (int raw = 0; raw < 2; raw++) {   /* fetched for a check, or in the store for it to verify */
          SCOPED_TRACE(raw);
          PathRun early;
          early.path = f.path;
          early.pool = f.pool;
          early.load_crl(crlb::build(long_since));
          if (raw) {
            EXPECT_EQ(gcert_revstore_add_crl(early.s(), in_time.data(), in_time.size(), GCERT_STORE_FETCHED,
                kNow - 5 * kDay / 2, nullptr), GCERT_OK);
          } else {
            early.fetched = {fetched_crl(0, in_time)};
          }
          EXPECT_EQ(early.go(kNow - 5 * kDay / 2).verdict, GCERT_PATH_REVOKED);
          EXPECT_EQ(early.at(0).stale, 0);
          early.fetched.clear();
          EXPECT_EQ(early.go().verdict, GCERT_PATH_REVOKED);
          EXPECT_EQ(early.at(0).stale, 1);
        }
      }
    }
  }
  /* The certificate in force and one above it not, or no longer. */
  const pki::Key mid_key = pki::key(0x60);
  auto mid = [&](int64_t from, int64_t to) {
    return pki::raw_cert(pki::name("mid"), pki::name("root"), mid_key, kRootKey, {pki::ca_extension()}, 20,
        from, to);
  };
  const Bytes under = ica_cert(kNow - 30 * kDay, kNow + kDay, "mid", mid_key);
  crlb::Crl of_mid = list_of("mid", mid_key);
  IndirectList l;
  l.entries = {crlb::entry(5, 1)};
  for (int then = 0; then < 2; then++) {
    SCOPED_TRACE(then);
    PathRun r;
    r.load_crl(root_list());
    r.load_crl(crlb::build(of_mid));
    indirect_run(r, {under, mid(kNow - 30 * kDay, then ? kNow - kDay : kNow - 4 * kDay)}, {l.der()});
    EXPECT_EQ(r.at(0).status, then ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_UNCHECKED);
    if (then) {
      PathRun few;
      few.max_checks = 1;   /* the path alone takes two */
      indirect_run(few, r.pool, {l.der()});
      EXPECT_EQ(few.out->verdict, GCERT_PATH_UNREAD_REVOCATION);
    }
  }
}

/* The CRL issuer is on the path, above the certificate's issuer: the store is
 * asked for the list that says how it stands itself, as for one in the pool. */
TEST(RevPath, TheStoreSaysHowACrlIssuerOnThePathStands) {
  World w;
  const pki::Key sub_key = pki::key(0x61);
  const Bytes sub = pki::raw_cert(pki::name("sub"), pki::name("ca"), sub_key, kCaKey, {pki::ca_extension()}, 6);
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/sub.crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("sub"), kLeafKey, sub_key,
      {crlb::cdp_extension({dp})}, 5);
  crlb::Crl c = list_of("ca", kCaKey);
  crlb::Idp idp;
  idp.name = dp.name;
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  for (int revoked = 0; revoked < 2; revoked++) {
    SCOPED_TRACE(revoked);
    c.entries.clear();
    if (revoked) {
      c.entries = {crlb::entry(5, 1)};
      c.entries[0].cert_issuer = crlb::names({pki::gn_dir(pki::name("sub"))});
    }
    PathRun r;
    r.path = {leaf, sub, w.ca, w.root};
    r.load_crl(root_list());
    r.load_crl(ca_list());
    r.load_crl(crlb::build(c));
    r.go();
    EXPECT_EQ(r.at(0).status, revoked ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  }
}

/* Nothing else outlives it, and nothing else asked of the CRL issuer is let go. */
TEST(RevPath, AnExpiredCrlIssuerSaysNothingElse) {
  const Bytes ended = ica_cert(kNow - 30 * kDay, kNow - kDay);
  const int64_t at = kNow - 3 * kDay;
  for (int64_t to : {kNow - 2 * kDay, kNow + 4 * kDay}) {
    SCOPED_TRACE(to > kNow ? "fresh" : "expired");
    IndirectList revokes;
    revokes.to = to;
    revokes.entries = {crlb::entry(5, 1)};
    IndirectList silent = revokes;
    silent.entries = {crlb::entry(9, 1)};
    IndirectList hold = revokes;
    hold.entries = {crlb::entry(5, 6)};
    IndirectList partition = revokes;
    partition.entries = {crlb::entry(5, -1)};
    partition.reasons = crlb::kHold | crlb::kKeyCompromise;
    IndirectList stranger = revokes;
    stranger.signer = kStrangerKey;
    struct Case {
      const char * what;
      Bytes ica;
      IndirectList list;
      GCERT_OutcomeStatus says;
    };
    const Case cases[] = {
        {"control", ended, revokes, GCERT_OUTCOME_REVOKED},
        {"does not name it", ended, silent, GCERT_OUTCOME_UNCHECKED},
        {"on hold", ended, hold, GCERT_OUTCOME_UNCHECKED},
        {"no reason, on a partition with holds", ended, partition, GCERT_OUTCOME_UNCHECKED},
        {"signed by another key", ended, stranger, GCERT_OUTCOME_UNCHECKED},
        {"ended before it", ica_cert(kNow - 30 * kDay, at - kDay), revokes, GCERT_OUTCOME_UNCHECKED},
        {"ended just before it", ica_cert(kNow - 30 * kDay, at - kSkew), revokes, GCERT_OUTCOME_REVOKED},
        {"ended past the skew", ica_cert(kNow - 30 * kDay, at - kSkew - 1), revokes, GCERT_OUTCOME_UNCHECKED},
        {"began just after it", ica_cert(at + kSkew, kNow - kDay), revokes, GCERT_OUTCOME_REVOKED},
        {"began past the skew", ica_cert(at + kSkew + 1, kNow - kDay), revokes, GCERT_OUTCOME_UNCHECKED},
        {"not issued under the anchor", ica_cert(kNow - 30 * kDay, kNow - kDay, "root", kStrangerKey), revokes,
            GCERT_OUTCOME_UNCHECKED},
        {"not for signing lists", ica_cert(kNow - 30 * kDay, kNow - kDay, "root", kRootKey, 1u), revokes,
            GCERT_OUTCOME_UNCHECKED},
    };
    for (const Case & c : cases) {
      SCOPED_TRACE(c.what);
      PathRun r;
      r.load_crl(root_list());
      indirect_run(r, {c.ica}, {c.list.der()});
      EXPECT_EQ(r.at(0).status, c.says);
      EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
    }
    /* A path that held for a later list, which is forged, is none for this. */
    IndirectList forged = stranger;
    forged.from = kNow - 3 * kDay / 2;
    forged.to = kNow - kDay;
    forged.number = 8;
    PathRun two;
    two.load_crl(root_list());
    indirect_run(two, {ica_cert(kNow - 2 * kDay, kNow - kDay)}, {forged.der(), revokes.der()});
    EXPECT_EQ(two.at(0).status, GCERT_OUTCOME_UNCHECKED);
    /* Its own revocation counts as before, and is asked for. */
    PathRun gone;
    gone.load_crl(root_list({crlb::entry(3, 1)}));
    indirect_run(gone, {ended}, {revokes.der()});
    EXPECT_EQ(gone.at(0).status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(gone.at(0).reason, GCERT_REVOCATION_SIGNER);
    PathRun unknown;
    indirect_run(unknown, {ended}, {revokes.der()});
    EXPECT_EQ(unknown.at(0).status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(unknown.at(0).reason, GCERT_REVOCATION_SIGNER_UNCHECKED);
    EXPECT_EQ(Bytes(unknown.at(0).responder, unknown.at(0).responder + unknown.at(0).responder_len), ended);
  }
}

/* The CRL issuer's certificate was renewed with its key: its current list
 * takes the place of the older ones whichever certificate they are read with. */
TEST(RevPath, ARenewedCrlIssuersCurrentListTakesTheOlderOnesPlace) {
  const Bytes ended = ica_cert(kNow - 30 * kDay, kNow - kDay);
  const Bytes renewed = ica_cert(kNow - 2 * kDay, kNow + 30 * kDay, "root", kRootKey, crlb::kKuCrlSign, 13);
  const Bytes other = ica_cert(kNow - 30 * kDay, kNow + 30 * kDay);
  IndirectList now;
  now.from = kNow - 3600;
  now.to = kNow + kDay;
  now.number = 8;
  for (int order = 0; order < 2; order++) {
    for (int reason : {1, 6}) {
      for (bool both : {false, true}) {   /* both certificates in force */
        SCOPED_TRACE(::testing::Message() << order << " reason " << reason << (both ? " both" : ""));
        IndirectList older;
        older.entries = {crlb::entry(5, reason)};
        older.to = reason == 6 ? kNow + kDay : older.to;
        const Bytes first = both ? other : ended;
        PathRun r;
        r.load_crl(root_list());
        indirect_run(r, order ? std::vector<Bytes>{renewed, first} : std::vector<Bytes>{first, renewed},
            {older.der(), now.der()});
        EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
        /* Alone, the older one says what it says. */
        PathRun alone;
        alone.load_crl(root_list());
        indirect_run(alone, {first, renewed}, {older.der()});
        EXPECT_EQ(alone.at(0).status, GCERT_OUTCOME_REVOKED);
      }
    }
  }
}

/* Two certificates with the CRL issuer's key, one of them revoked as
 * superseded: the other is found, whichever comes first, in force or not. */
TEST(RevPath, ARevokedCertificateOfACrlIssuerHidesNoOther) {
  const Bytes revoked = ica_cert(kNow - 30 * kDay, kNow + 30 * kDay, "root", kRootKey, crlb::kKuCrlSign, 13);
  const Bytes of_another_key = pki::raw_cert(pki::name("ica"), pki::name("root"), kStrangerKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://root.example/ica.crl"})}, 14);
  for (int over = 0; over < 2; over++) {             /* the good one has expired */
    const Bytes good = ica_cert(kNow - 30 * kDay, over ? kNow - kDay : kNow + 30 * kDay);
    for (int order = 0; order < 2; order++) {
      const std::vector<Bytes> pool = order ? std::vector<Bytes>{good, revoked} : std::vector<Bytes>{revoked, good};
      for (int64_t to : {kNow - 2 * kDay, kNow + 4 * kDay}) {
        for (uint64_t base : {0, 6}) {
          SCOPED_TRACE(::testing::Message() << (over ? "expired" : "in force") << " order " << order
              << (to > kNow ? " fresh" : " stale") << " base " << base);
          IndirectList l;
          l.to = to;
          l.base = base;
          l.entries = {crlb::entry(5, 1)};
          PathRun r;
          r.load_crl(root_list({crlb::entry(13, 4)}));
          indirect_run(r, pool, {l.der()});
          EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
          EXPECT_EQ(r.at(0).stale, over || to < kNow);
          /* Whatever the budget, no word of it lets the leaf through. */
          for (uint32_t n = 1; n < 12; n++) {
            SCOPED_TRACE(n);
            PathRun few;
            few.load_crl(root_list({crlb::entry(13, 4)}));
            few.max_checks = n;
            indirect_run(few, pool, {l.der()});
            EXPECT_TRUE(few.out->verdict == GCERT_PATH_REVOKED ||
                few.out->verdict == GCERT_PATH_UNREAD_REVOCATION) << few.out->verdict;
          }
          /* The revoked one alone does not stand. */
          PathRun alone;
          alone.load_crl(root_list({crlb::entry(13, 4)}));
          indirect_run(alone, {revoked, of_another_key}, {l.der()});
          EXPECT_EQ(alone.at(0).status, GCERT_OUTCOME_UNCHECKED);
          EXPECT_EQ(alone.at(0).reason, GCERT_REVOCATION_SIGNER);
        }
      }
    }
  }
  /* Nor when the other's status is only not known: it is what to fetch. */
  const pki::Key mid_key = pki::key(0x60);
  const Bytes mid = pki::raw_cert(pki::name("mid"), pki::name("root"), mid_key, kRootKey, {pki::ca_extension()},
      20);
  const Bytes unknown = ica_cert(kNow - 30 * kDay, kNow + 30 * kDay, "mid", mid_key);
  IndirectList l;
  l.to = kNow + 4 * kDay;
  l.entries = {crlb::entry(5, 1)};
  for (int order = 0; order < 2; order++) {
    SCOPED_TRACE(order);
    PathRun r;
    r.load_crl(root_list({crlb::entry(13, 4)}));
    indirect_run(r, order ? std::vector<Bytes>{unknown, revoked, mid} : std::vector<Bytes>{revoked, unknown, mid},
        {l.der()});
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_SIGNER_UNCHECKED);
    EXPECT_EQ(Bytes(r.at(0).responder, r.at(0).responder + r.at(0).responder_len), unknown);
  }
  /* The budget may end between the two. */
  const Bytes good = ica_cert(kNow - 30 * kDay, kNow + 30 * kDay);
  for (uint32_t n = 1; n < 12; n++) {
    SCOPED_TRACE(n);
    PathRun r;
    r.load_crl(root_list());
    r.max_checks = n;
    indirect_run(r, {unknown, good, mid}, {l.der()});
    EXPECT_TRUE(r.out->verdict == GCERT_PATH_REVOKED || r.out->verdict == GCERT_PATH_UNREAD_REVOCATION)
        << r.out->verdict;
  }
}

/* A list whose signer is revoked decides nothing, and takes the place of no
 * other: what the same key said before, under a certificate that stands,
 * counts. */
TEST(RevPath, ARevokedCrlIssuersLaterListHidesNoRevocation) {
  const Bytes revoked = ica_cert(kNow - 30 * kDay, kNow + 30 * kDay, "root", kRootKey, crlb::kKuCrlSign, 13);
  const Bytes ended = ica_cert(kNow - 30 * kDay, kNow - kDay);
  IndirectList older;
  older.entries = {crlb::entry(5, 1)};
  IndirectList later;
  later.from = kNow - 3600;
  later.to = kNow + kDay;
  later.number = 8;
  for (int order = 0; order < 2; order++) {
    SCOPED_TRACE(order);
    PathRun r;
    r.load_crl(root_list({crlb::entry(13, 4)}));
    indirect_run(r, order ? std::vector<Bytes>{ended, revoked} : std::vector<Bytes>{revoked, ended}, {older.der()});
    ASSERT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
    r.fetched = {fetched_crl(0, later.der())};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
    r.fetched.clear();
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  }
}

/* The same when the later list lies in the store, where a check verifies it: it
 * takes the older one's place when a check accepts it, and not before. */
TEST(RevPath, ARevokedCrlIssuersListInTheStoreRemovesNoRevocation) {
  auto root_at = [](int64_t from, int64_t to, std::vector<crlb::Entry> entries) {
    crlb::Crl c = list_of("root", kRootKey);
    c.this_update = from;
    c.next_update = to;
    c.entries = entries;
    return crlb::build(c);
  };
  auto raw = [](PathRun & r, const Bytes & der) {
    return gcert_revstore_add_crl(r.s(), der.data(), der.size(), GCERT_STORE_FETCHED, kNow, nullptr);
  };
  IndirectList older;
  older.number = 3;
  older.from = kNow - 7200;
  older.to = kNow + kDay;
  older.entries = {crlb::entry(5, 1)};
  IndirectList later;
  later.number = 9;
  later.from = kNow - 60;
  later.to = kNow + 5 * kDay;
  for (int soft = 0; soft < 2; soft++) {
    const GCERT_PathVerdict unchecked = soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD;
    for (int with = 0; with < 2; with++) {
      SCOPED_TRACE(::testing::Message() << (soft ? "soft" : "hard") << (with ? "" : ", without the later list"));
      {
        /* Its certificate ends, and its CA drops the entry about it. */
        PathRun r;
        r.load_crl(root_at(kNow - 7200, kNow + kDay, {}));
        indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow + 2 * kDay)}, {});
        r.policy.soft_fail = soft;
        r.fetched = {fetched_crl(0, older.der())};
        ASSERT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
        r.fetched.clear();
        r.load_crl(root_at(kNow - 3600, kNow + kDay, {crlb::entry(3, 1)}));
        if (with) {
          ASSERT_EQ(raw(r, later.der()), GCERT_OK);
        }
        EXPECT_EQ(r.go().verdict, unchecked);
        EXPECT_EQ(r.go().verdict, unchecked);
        r.load_crl(root_at(kNow + 5 * kDay / 2, kNow + 4 * kDay, {}));
        EXPECT_EQ(r.go(kNow + 3 * kDay).verdict, GCERT_PATH_REVOKED);
        EXPECT_EQ(r.go(kNow + 3 * kDay).verdict, GCERT_PATH_REVOKED);
      }
      {
        /* Another certificate with its key stands, and has expired. */
        IndirectList stale = older;
        stale.from = kNow - 3 * kDay;
        stale.to = kNow - 2 * kDay;
        PathRun r;
        r.load_crl(root_list({crlb::entry(13, 4)}));
        indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow + 30 * kDay, "root", kRootKey, crlb::kKuCrlSign, 13),
            ica_cert(kNow - 30 * kDay, kNow - kDay)}, {stale.der()});
        r.policy.soft_fail = soft;
        if (with) {
          ASSERT_EQ(raw(r, later.der()), GCERT_OK);
        }
        EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
        EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
        EXPECT_EQ(r.entries(), 2u + static_cast<size_t>(with));
      }
    }
    SCOPED_TRACE(soft ? "soft" : "hard");
    {
      /* One in good standing replaces its list, whatever the next one drops. */
      PathRun r;
      r.load_crl(root_list());
      indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow + 30 * kDay)}, {});
      r.policy.soft_fail = soft;
      ASSERT_EQ(raw(r, older.der()), GCERT_OK);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      ASSERT_EQ(raw(r, later.der()), GCERT_OK);
      EXPECT_EQ(r.entries(), 3u);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      EXPECT_EQ(r.entries(), 2u);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    }
    {
      /* A full store refuses the later list, and keeps what it verified. */
      GCERT_Limits lim;
      gcert_limits_default(&lim);
      lim.max_store_entries = 2;
      PathRun r;
      r.store_limits = &lim;
      r.load_crl(root_list());
      indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow + 30 * kDay)}, {});
      r.policy.soft_fail = soft;
      ASSERT_EQ(raw(r, older.der()), GCERT_OK);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      EXPECT_EQ(raw(r, later.der()), GCERT_ERR_LIMIT);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      EXPECT_EQ(r.entries(), 2u);
    }
  }
}

/* A list the application loaded after its CRL issuer's certificate ended counts
 * for what it revokes. Its signer does not stand, so it takes no list's place. */
TEST(RevPath, AListLoadedAfterItsSignerEndedRemovesNoRevocation) {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  const Bytes other = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 6);
  IndirectList older;
  older.entries = {crlb::entry(5, 1)};
  IndirectList later;
  later.number = 9;
  later.to = kNow + 4 * kDay;
  later.entries = {crlb::entry(6, 1)};
  PathRun r;
  r.load_crl(root_list());
  indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow - kDay)}, {older.der(), later.der()});
  EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
  const Bytes leaf = r.path[0];
  r.path[0] = other;
  EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  r.path[0] = leaf;
  EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  EXPECT_EQ(r.entries(), 3u);
}

/* A CRL signer with cRLSign that says it is no CA, on the path: only the leaf can
 * be one, and it signs the list that ca's distribution point sends to it. ca issued
 * it, so that list may revoke ca and does not call it good. */
TEST(RevPath, ALeafWithCrlSignSignsTheListOfAnotherCertificate) {
  World w;
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  const Bytes ca = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), crlb::cdp_extension({dp})}, 2);
  for (unsigned usage : {crlb::kKuCrlSign | crlb::kKuDigitalSignature, crlb::kKuDigitalSignature}) {
    for (bool revokes : {false, true}) {
      SCOPED_TRACE(::testing::Message() << "usage " << usage << (revokes ? " revokes" : ""));
      PathRun r;
      r.path = {pki::raw_cert(pki::name("ica"), pki::name("ca"), kIcaKey, kCaKey,
                    {pki::not_ca_extension(), crlb::ku_extension(usage)}, 5),
          ca, w.root};
      IndirectList l;
      l.of = "root";
      l.from = kNow - 7200;
      l.to = kNow + kDay;
      if (revokes) {
        l.entries = {crlb::entry(2, 1)};
      }
      r.load_crl(crlb::build(list_of("ca", kCaKey)));
      r.load_crl(l.der());
      const bool may = (usage & crlb::kKuCrlSign) != 0;
      r.go();
      EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.at(1).status, may && revokes ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_UNCHECKED);
    }
  }
}

/* The certificate under check is not good by a list its own key signed, whether
 * its own distribution point names it as the CRL issuer or its name is its
 * issuer's, and whether the list is read from it or from another certificate
 * with its key. Nor does one that names it, read from the certificate itself:
 * its signer is then revoked. */
TEST(RevPath, NoCertificateIsGoodByItsOwnKeysList) {
  World w;
  for (int which = 0; which < 24; which++) {
    const bool direct = (which & 1) != 0;       /* the leaf has its CA's name, no cRLIssuer */
    const bool twin = (which & 2) != 0;
    const bool revokes = (which & 4) != 0;
    const int basic = which / 8;                /* none; no CA; a CA */
    SCOPED_TRACE(::testing::Message() << (direct ? "direct" : "indirect") << (twin ? " twin" : "")
                                      << (revokes ? " revokes" : "") << " basic " << basic);
    std::vector<Bytes> ext{crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature)};
    if (basic != 0) {
      ext.push_back(basic == 1 ? pki::not_ca_extension() : pki::ca_extension());
    }
    std::vector<Bytes> plain = ext;
    if (!direct) {
      crlb::Dp dp;
      dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
      dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
      ext.push_back(crlb::cdp_extension({dp}));
    }
    const pki::Key key = kIcaKey;
    const std::string name = direct ? "ca" : "ica";
    PathRun r;
    r.path = {pki::raw_cert(pki::name(name), pki::name("ca"), key, kCaKey, ext, 5), w.ca, w.root};
    if (twin) {
      r.pool = {pki::raw_cert(pki::name(name), pki::name("root"), key, kRootKey, plain, 9)};
    }
    IndirectList l;
    l.from = kNow - 7200;
    l.to = kNow + kDay;
    crlb::Crl by_name = list_of("ca", key);
    if (revokes) {
      l.entries = {crlb::entry(5, 1)};
      by_name.entries = {crlb::entry(5, 1)};
    }
    r.load_crl(root_list());
    r.load_crl(direct ? crlb::build(by_name) : l.der());
    r.fetched = {fetched_crl(0, root_list())};   /* the twin stands */
    const GCERT_RevocationResult & res = r.go();
    if (revokes && twin) {
      EXPECT_EQ(res.verdict, GCERT_PATH_REVOKED);
    } else if (basic == 2 && twin && direct) {
      EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED) << "a CA's key, by its other certificate";
    } else {
      EXPECT_EQ(res.verdict, GCERT_PATH_UNCHECKED_HARD);
      EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
      if (!direct || !twin) {   /* there the store alone is reported: the twin not asked about */
        EXPECT_EQ(r.at(0).reason, direct ? GCERT_REVOCATION_BAD_SIGNATURE : GCERT_REVOCATION_SIGNER);
      }
      r.policy.soft_fail = 1;
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_SOFT);
      if (direct) {
        r.load_crl(crlb::build(list_of("ca", kCaKey)));
        EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED) << "its CA's own list";
      }
    }
  }
}

/* A certificate that ca issued under the name of ca's own issuer signs a list of
 * that name which leaves ca out: its path goes through ca, which would then
 * answer for itself. With the root's own list ca is revoked. */
TEST(RevPath, NoCertificateIsGoodByAListOfOneItIssued) {
  World w;
  for (int which = 0; which < 12; which++) {
    const bool pooled = (which & 1) != 0;
    const bool genuine = (which & 2) != 0;
    const int basic = which / 4;               /* none; no CA; a CA */
    SCOPED_TRACE(::testing::Message() << (pooled ? "pool" : "leaf") << (genuine ? " genuine" : "")
                                      << " basic " << basic);
    std::vector<Bytes> ext{crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature)};
    if (basic != 0) {
      ext.push_back(basic == 1 ? pki::not_ca_extension() : pki::ca_extension());
    }
    const Bytes rogue = pki::raw_cert(pki::name("root"), pki::name("ca"), kIcaKey, kCaKey, ext, 7);
    for (bool fetched : {false, true}) {
      PathRun r;
      r.path = {pooled ? w.leaf : rogue, w.ca, w.root};
      if (pooled) {
        r.pool = {rogue};
      }
      r.load_crl(crlb::build(list_of("ca", kCaKey)));
      const Bytes forged = crlb::build(list_of("root", kIcaKey));
      if (fetched) {
        r.fetched = {fetched_crl(1, forged), fetched_crl(1, crlb::build(list_of("ca", kCaKey)))};
      } else {
        r.load_crl(forged);
      }
      if (genuine) {
        r.load_crl(root_list({crlb::entry(2, 1)}));
      }
      EXPECT_EQ(r.go().verdict, genuine ? GCERT_PATH_REVOKED : GCERT_PATH_UNCHECKED_HARD)
          << (fetched ? "fetched" : "in the store");
    }
  }
}

/* Another key of the leaf's own CA, certified by the CA above, signs the list:
 * what that one says of the certificate is looked for in the store too. */
TEST(RevPath, ASeparateCrlKeyCertifiedAboveTheIssuerIsAskedAboutFromTheStore) {
  World w;
  const Bytes key = pki::raw_cert(pki::name("ca"), pki::name("root"), kIcaKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://root.example/ica.crl"})}, 9);
  for (int which = 0; which < 4; which++) {
    const bool lists_leaf = (which & 1) != 0;
    const bool key_revoked = (which & 2) != 0;
    SCOPED_TRACE(::testing::Message() << (lists_leaf ? "leaf listed" : "") << (key_revoked ? " key revoked" : ""));
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    r.pool = {key};
    r.policy.soft_fail = 1;
    crlb::Crl root = list_of("root", kRootKey);
    if (key_revoked) {
      root.entries = {crlb::entry(9, 1)};
    }
    crlb::Crl list = list_of("ca", kIcaKey);
    if (lists_leaf) {
      list.entries = {crlb::entry(5, 1)};
    }
    r.load_crl(crlb::build(root));
    r.load_crl(crlb::build(list));
    EXPECT_EQ(r.go().verdict, key_revoked ? GCERT_PATH_UNCHECKED_SOFT
                                          : lists_leaf ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED);
  }
  /* Of the CA itself nobody asks that: the root's list is no evidence about the leaf. */
  for (bool copy : {false, true}) {
    PathRun r;
    r.path = {w.leaf, w.ca, w.root};
    if (copy) {
      r.pool = {w.ca};
    }
    r.load_crl(root_list());
    EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_NONE);
    EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
  }
}

/* A revoked CA, x, certifies a key under the name of another CA, or of the leaf's
 * CRL issuer, and that key signs a list without the revoked leaf. The status of a
 * list's signer is asked for, and here x's list calls it good; that of the CAs
 * above the signer is not. So:
 * - On a path that is checked whole, x is one of the certificates in question, and
 *   the path is refused once x is known to be revoked.
 * - The accepted cases are the documented behavior. The pool is the application's
 *   choice, so nobody else can put the rogue certificate there. With only the leaf
 *   in scope nobody asks about x at all, and x could as well issue a new leaf. */
TEST(RevPath, AKeyThatARevokedCaNamedLikeAnotherCallsALeafGood) {
  World w;
  const pki::Key kX = pki::key(0x61);
  const pki::Key kRogue = pki::key(0x62);
  const Bytes x = pki::raw_cert(pki::name("x"), pki::name("root"), kX, kRootKey, {pki::ca_extension()}, 12);
  for (int which = 0; which < 64; which++) {
    const bool on_path = (which & 1) != 0;
    const bool indirect = (which & 2) != 0;
    const bool leaf_only = (which & 4) != 0;
    const bool hard = (which & 8) != 0;
    const bool fetched = (which & 16) != 0;
    const bool x_known = (which & 32) != 0;    /* the root's list, which revokes x */
    SCOPED_TRACE(::testing::Message() << (on_path ? "path" : "pool") << (indirect ? " indirect" : " direct")
                                      << (leaf_only ? " leaf only" : "") << (hard ? " hard" : " soft")
                                      << (fetched ? " fetched" : "") << (x_known ? " x known revoked" : ""));
    const std::string name = indirect ? "ica" : "ca";
    const Bytes rogue = pki::raw_cert(pki::name(name), pki::name("x"), kRogue, kX, {pki::ca_extension()}, 13);
    PathRun r;
    if (on_path) {   /* the CA's own key, which is public, certified again below the rogue */
      r.path = {indirect ? w.indirect_leaf : w.leaf, pki::raw_cert(pki::name("ca"), pki::name(name), kCaKey,
                    kRogue, {pki::ca_extension()}, 14), rogue, x, w.root};
    } else {
      r.path = {indirect ? w.indirect_leaf : w.leaf, w.ca, w.root};
      r.pool = {rogue, x};
    }
    r.policy.soft_fail = hard ? 0 : 1;
    r.scope = leaf_only ? GCERT_SCOPE_LEAF : GCERT_SCOPE_PATH;
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    l.signer = kRogue;
    std::vector<Bytes> lists{crlb::build(list_of(name, kRogue)), crlb::build(list_of("x", kX))};
    if (indirect) {
      lists.push_back(l.der());
    }
    if (x_known) {
      lists.push_back(root_list({crlb::entry(12, 1)}));
    }
    for (const Bytes & der : lists) {
      if (!fetched) {
        r.load_crl(der);
        continue;
      }
      for (size_t at = 0; at + 1 < r.path.size(); at++) {
        r.fetched.push_back(fetched_crl(at, der));
      }
    }
    const GCERT_PathVerdict unknown = hard ? GCERT_PATH_UNCHECKED_HARD : GCERT_PATH_UNCHECKED_SOFT;
    EXPECT_EQ(r.go().verdict, leaf_only ? GCERT_PATH_CHECKED
                              : !x_known ? unknown
                              : on_path ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED);
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
  }
}

/* The status of a CRL issuer comes from lists whose own signer is asked nothing:
 * the check goes one level down and no further. Such a list decides there, and
 * takes the place of no other in the store, whichever way it came. */
TEST(RevPath, AListWhoseSignerWasNotAskedAboutRemovesNoRevocation) {
  auto root_at = [](int64_t from, int64_t to, std::vector<crlb::Entry> entries) {
    crlb::Crl c = list_of("root", kRootKey);
    c.this_update = from;
    c.next_update = to;
    c.entries = entries;
    return crlb::build(c);
  };
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("second"))});
  const Bytes by_second = crlb::cdp_extension({dp});
  /* The second CRL issuer issued the first one, and its lists are about that one
   * and about a leaf. */
  const Bytes first = pki::raw_cert(pki::name("ica"), pki::name("second"), kIcaKey, kStrangerKey,
      {crlb::ku_extension(crlb::kKuCrlSign), by_second}, 3);
  const Bytes second = pki::raw_cert(pki::name("second"), pki::name("root"), kStrangerKey, kRootKey,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuKeyCertSign),
          cdp({"http://root.example/ica.crl"})},
      14, kNow - 30 * kDay,
      kNow + 2 * kDay);
  const Bytes other = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey, {by_second}, 6);
  IndirectList of_first;
  of_first.from = kNow - 7200;
  of_first.to = kNow + kDay;
  IndirectList older = of_first;
  older.name = "second";
  older.signer = kStrangerKey;
  older.number = 3;
  older.entries = {crlb::entry(6, 1)};
  IndirectList later = older;
  later.number = 9;
  later.from = kNow - 60;
  later.to = kNow + 5 * kDay;
  later.entries.clear();
  for (int soft = 0; soft < 2; soft++) {
    for (int how = 0; how < 3; how++) {   /* no later list; in the store; fetched */
      SCOPED_TRACE(::testing::Message() << (soft ? "soft " : "hard ") << how);
      PathRun r;
      r.load_crl(root_at(kNow - 7200, kNow + kDay, {}));
      indirect_run(r, {first, second}, {of_first.der()});
      const Bytes leaf = r.path[0];
      r.policy.soft_fail = soft;
      r.path[0] = other;
      r.fetched = {fetched_crl(0, older.der())};
      ASSERT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
      r.fetched.clear();
      r.load_crl(root_at(kNow - 3600, kNow + kDay, {crlb::entry(14, 1)}));
      const Bytes list = later.der();
      if (how == 1) {
        ASSERT_EQ(gcert_revstore_add_crl(r.s(), list.data(), list.size(), GCERT_STORE_FETCHED, kNow, nullptr),
            GCERT_OK);
      } else if (how == 2) {
        r.fetched = {fetched_crl(0, list)};
      }
      const size_t held = r.entries();
      r.path[0] = leaf;
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      r.fetched.clear();
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED) << "again, from the store";
      EXPECT_EQ(r.entries(), held - 1 + (how == 2)) << "of the root's lists the later is left";
      r.path[0] = other;
      EXPECT_EQ(r.go().verdict, soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
      /* Its certificate ends, and its CA drops the entry about it. */
      r.load_crl(root_at(kNow + 5 * kDay / 2, kNow + 4 * kDay, {}));
      EXPECT_EQ(r.go(kNow + 3 * kDay).verdict, GCERT_PATH_REVOKED);
      EXPECT_EQ(r.go(kNow + 3 * kDay).verdict, GCERT_PATH_REVOKED);
    }
  }
}

/* A certificate of the path is what the check is about, so a list it signs about
 * a CRL issuer is accepted as any other, and takes its older one's place. */
TEST(RevPath, AListOfThePathsOwnAboutACrlIssuerTakesTheOlderOnesPlace) {
  PathRun r;
  r.scope = GCERT_SCOPE_LEAF;
  crlb::Crl older = list_of("root", kRootKey);
  older.this_update = kNow - 7200;
  older.entries = {crlb::entry(77, 1)};
  crlb::Crl later = older;
  later.this_update = kNow - 3600;
  r.load_crl(crlb::build(older));
  IndirectList of_leaf;
  of_leaf.from = kNow - 7200;
  of_leaf.to = kNow + kDay;
  indirect_run(r, {ica_cert(kNow - 30 * kDay, kNow + 30 * kDay)}, {of_leaf.der()});
  EXPECT_EQ(r.out->verdict, GCERT_PATH_CHECKED);
  r.load_crl(crlb::build(later));
  EXPECT_EQ(r.entries(), 3u);
  EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.entries(), 2u) << "the leaf's list, and the root's later one";
}

/* --- Who may vouch ----------------------------------------------------------
 *
 * What says that a certificate of the path is good is signed by the anchor, by
 * a certificate nearer the anchor, or by one of the caller's with a path through
 * those. Any other list only revokes. */

namespace {

/* @p cn's list for one distribution point, which it speaks for alone. */
Bytes point_list(const std::string & cn, const pki::Key & key, const std::string & uri,
    std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = list_of(cn, key);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri(uri)});
  c.extensions = {crlb::idp_ext(idp)};
  c.entries = std::move(entries);
  return crlb::build(c);
}

/* A cRLDistributionPoints whose point names the CRL issuer "ica". */
Bytes at_ica() {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  return crlb::cdp_extension({dp});
}

Bytes good_answer(const std::string & issuer_cn, const pki::Key & key, const Bytes & issuer,
    const Bytes & cert) {
  ocspb::Response r;
  GCERT_X509 i = x509(issuer);
  EXPECT_EQ(Bytes(i.subject, i.subject + i.subject_len), pki::name(issuer_cn));
  r.responder_id = ocspb::by_subject(i);
  r.signer = key;
  r.singles.push_back(ocspb::single_for(i, x509(cert)));
  return ocspb::build(r);
}

void give(PathRun & r, const Bytes & crl, bool fetched) {
  if (!fetched) {
    r.load_crl(crl);
    return;
  }
  for (size_t at = 0; at + 1 < r.path.size(); at++) {
    r.fetched.push_back(fetched_crl(at, crl));
  }
}

}  // namespace

/* A revoked CA certifies the public key of the CA above it, under its name, so
 * that a path of the CRL issuer that revokes it can be drawn through it. The list
 * revokes it all the same; and the application's having such a certificate leaves
 * a good CA good. */
TEST(RevPath, ACaCannotPutItselfOnThePathOfTheListThatRevokesIt) {
  const pki::Key kPol = pki::key(0x61);
  const pki::Key kT = pki::key(0x62);
  const pki::Key kInter = pki::key(0x63);
  const Bytes root = World().root;
  const Bytes pol = pki::raw_cert(pki::name("pol"), pki::name("root"), kPol, kRootKey, {pki::ca_extension()}, 2);
  const Bytes t = pki::raw_cert(pki::name("pol"), pki::name("pol"), kT, kPol,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://pol.example/t.crl"})}, 3);
  const Bytes inter = pki::raw_cert(pki::name("inter"), pki::name("pol"), kInter, kPol, {pki::ca_extension()}, 4);
  const Bytes back = pki::raw_cert(pki::name("pol"), pki::name("inter"), kPol, kInter, {pki::ca_extension()}, 5);
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("inter"), kLeafKey, kInter, {}, 6);
  for (int which = 0; which < 96; which++) {
    const bool hard = (which & 1) != 0;
    const bool fetched = (which & 2) != 0;
    const bool older_good = (which & 4) != 0;
    const bool stapled = (which & 8) != 0;
    const bool loop = (which & 16) != 0;        /* on the path; otherwise in the pool */
    const int says = which / 32;                /* nothing: no list; good; revoked */
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (fetched ? " fetched" : " stored")
                                      << (older_good ? stapled ? " staple" : " answer" : "")
                                      << (loop ? " loop" : " pool") << " says " << says);
    for (bool first : {false, true}) {
      PathRun r;
      r.policy.soft_fail = hard ? 0 : 1;
      r.path = loop ? std::vector<Bytes>{leaf, inter, back, inter, pol, root}
                    : std::vector<Bytes>{leaf, inter, pol, root};
      r.pool = {t};
      if (!loop) {
        r.pool.insert(first ? r.pool.begin() : r.pool.end(), back);
      } else if (first) {
        r.pool.push_back(pol);
      }
      r.load_crl(root_list());
      r.load_crl(crlb::build(list_of("inter", kInter)));
      r.load_crl(point_list("pol", kPol, "http://pol.example/t.crl"));
      if (older_good) {
        const Bytes good = good_answer("pol", kPol, pol, inter);
        for (size_t at = 0; at < r.path.size(); at++) {
          if (stapled && r.path[at] == inter) {
            r.staples.push_back(staple(at, good));
          }
        }
        if (!stapled) {
          r.load_ocsp(good);
        }
      }
      if (says != 0) {
        crlb::Crl list = list_of("pol", kT);
        if (says == 2) {
          list.entries = {crlb::entry(4, 1)};
        }
        give(r, crlb::build(list), fetched);
      }
      const GCERT_PathVerdict want = says == 2 ? GCERT_PATH_REVOKED
                                     : says == 1 || older_good ? GCERT_PATH_CHECKED
                                     : hard ? GCERT_PATH_UNCHECKED_HARD : GCERT_PATH_UNCHECKED_SOFT;
      EXPECT_EQ(r.go().verdict, want);
      r.fetched.clear();
      EXPECT_EQ(r.go().verdict, want) << "again, from the store";
    }
  }
}

/* gcert_crl_check on its own: the caller answers for the pool, whatever places its
 * certificates have on any path. Only a path through the certificate asked about,
 * or through another with its key, does not vouch, and it hides no other. */
TEST(RevPath, AListsSignerIsNotVouchedForThroughTheKeyOfTheCertificate) {
  const pki::Key kPol = pki::key(0x61);
  const pki::Key kT = pki::key(0x62);
  const pki::Key kInter = pki::key(0x63);
  auto ca = [](const std::string & cn, const std::string & by, const pki::Key & key, const pki::Key & signer,
                unsigned serial) {
    return pki::raw_cert(pki::name(cn), pki::name(by), key, signer, {pki::ca_extension()}, serial);
  };
  const Bytes root = World().root;
  const Bytes pol = ca("pol", "root", kPol, kRootKey, 2);
  const Bytes t = pki::raw_cert(pki::name("pol"), pki::name("pol"), kT, kPol,
      {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://pol.example/t.crl"})}, 3);
  const Bytes inter = ca("inter", "pol", kInter, kPol, 4);
  const Bytes twin = ca("inter", "root", kInter, kRootKey, 7);     /* its key, by the anchor */
  const Bytes back = ca("pol", "inter", kPol, kInter, 5);
  struct {
    std::vector<Bytes> pool;
    bool good;       /* by a list that does not name it */
    bool revoked;    /* by one that does */
  } const rows[] = {
    {{t, pol}, true, true},
    {{t, inter, back, pol}, true, true},
    {{back, pol, t, inter}, true, true},
    {{back, twin, t, pol}, true, true},
    {{t, back, twin}, false, true},
    {{t}, false, false},
  };
  const GCERT_X509 cert = x509(inter);
  const GCERT_X509 issuer = x509(pol);
  for (size_t n = 0; n < sizeof rows / sizeof rows[0]; n++) {
    for (bool revoked : {false, true}) {
      SCOPED_TRACE(::testing::Message() << "row " << n << (revoked ? " revoked" : ""));
      crlb::Crl list = list_of("pol", kT);
      if (revoked) {
        list.entries = {crlb::entry(4, 1)};
      }
      const Bytes der[2] = {crlb::build(list), point_list("pol", kPol, "http://pol.example/t.crl")};
      GCERT_Crl parsed[2];
      GCERT_CrlCandidate given[2];
      for (int i = 0; i < 2; i++) {
        ASSERT_EQ(gcert_crl_parse(der[i].data(), der[i].size(), nullptr, &parsed[i]), GCERT_OK);
        given[i] = {&parsed[i], nullptr};
      }
      std::vector<const void *> ders;
      std::vector<size_t> lens;
      for (const Bytes & c : rows[n].pool) {
        ders.push_back(c.data());
        lens.push_back(c.size());
      }
      GCERT_CrlOptions opt;
      std::memset(&opt, 0, sizeof opt);
      opt.anchor = root.data();
      opt.anchor_len = root.size();
      opt.pool = ders.data();
      opt.pool_lens = lens.data();
      opt.pool_count = ders.size();
      GCERT_Revocation r;
      ASSERT_EQ(gcert_crl_check(&cert, &issuer, given, 2, &opt, kNow, &r), GCERT_OK);
      EXPECT_EQ(r.status == GCERT_REVOCATION_GOOD, !revoked && rows[n].good) << r.status;
      EXPECT_EQ(r.status == GCERT_REVOCATION_REVOKED, revoked && rows[n].revoked) << r.status;
    }
  }
}

/* A revoked CA whose point names a CRL issuer certifies a key under that name,
 * which signs a list without it. That list says nothing of the CA. */
TEST(RevPath, ACaIsNotGoodByTheListOfACrlIssuerItCertified) {
  World w;
  const pki::Key kCrls = pki::key(0x61);
  const Bytes inter = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), at_ica()}, 2);
  const Bytes crls = pki::raw_cert(pki::name("ica"), pki::name("ca"), kCrls, kCaKey, {pki::ca_extension()}, 8);
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ica"), kLeafKey, kCrls, {at_ica()}, 5);
  for (int which = 0; which < 24; which++) {
    const bool hard = (which & 1) != 0;
    const bool fetched = (which & 2) != 0;
    const bool rogue = (which & 4) != 0;
    const int genuine = which / 8;              /* no list; its signer unknown; a candidate */
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (fetched ? " fetched" : " stored")
                                      << (rogue ? " rogue" : "") << " genuine " << genuine);
    PathRun r;
    r.policy.soft_fail = hard ? 0 : 1;
    r.path = {leaf, crls, inter, w.root};
    r.load_crl(root_list());
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    if (genuine != 0) {
      l.of = "root";
      l.entries = {crlb::entry(2, 1)};
      give(r, l.der(), fetched);
      l.entries.clear();
      if (genuine == 2) {
        r.pool = {w.ica};
      }
    }
    if (rogue) {
      l.signer = kCrls;
      l.number = 99;
      give(r, l.der(), fetched);
      give(r, crlb::build(list_of("ca", kCaKey)), fetched);
    }
    /* The root's own list is of the wrong issuer for inter, whose point says ica's. */
    const GCERT_PathVerdict want = genuine == 2 ? GCERT_PATH_REVOKED
                                   : hard ? GCERT_PATH_UNCHECKED_HARD : GCERT_PATH_UNCHECKED_SOFT;
    EXPECT_EQ(r.go().verdict, want);
    EXPECT_NE(r.at(2).status, GCERT_OUTCOME_GOOD);
    if (rogue) {
      EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
      EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_GOOD);
    }
    r.fetched.clear();
    EXPECT_EQ(r.go().verdict, want) << "again, from the store";
  }
}

/* Nor does its word that the CRL issuer that revokes it is itself revoked take
 * the revocation away. Of a good CA it takes away the good. */
TEST(RevPath, ACaCannotRevokeTheCrlIssuerThatRevokesIt) {
  World w;
  const pki::Key kRogue = pki::key(0x61);
  const Bytes inter = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), at_ica()}, 2);
  const Bytes rogue = pki::raw_cert(pki::name("root"), pki::name("ca"), kRogue, kCaKey, {pki::ca_extension()}, 8);
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("root"), kLeafKey, kRogue, {}, 5);
  for (int which = 0; which < 32; which++) {
    const bool hard = (which & 1) != 0;
    const bool fetched = (which & 2) != 0;
    const bool revoked = (which & 4) != 0;
    const bool older_good = (which & 8) != 0;
    const bool lies = (which & 16) != 0;
    SCOPED_TRACE(::testing::Message() << (hard ? "hard" : "soft") << (fetched ? " fetched" : " stored")
                                      << (revoked ? " revoked" : " good") << (older_good ? " answer" : "")
                                      << (lies ? " lies" : ""));
    PathRun r;
    r.policy.soft_fail = hard ? 0 : 1;
    r.path = {leaf, rogue, inter, w.root};
    r.pool = {w.ica};
    r.load_crl(root_list());
    r.load_crl(crlb::build(list_of("ca", kCaKey)));
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    l.of = "root";
    if (revoked) {
      l.entries = {crlb::entry(2, 1)};
    }
    r.load_crl(l.der());
    if (older_good) {
      r.load_ocsp(good_answer("root", kRootKey, w.root, inter));
    }
    crlb::Crl of_rogue = list_of("root", kRogue);
    if (lies) {
      of_rogue.entries = {crlb::entry(3, 1)};   /* ica's */
    }
    give(r, crlb::build(of_rogue), fetched);
    const GCERT_PathVerdict want = revoked ? GCERT_PATH_REVOKED
                                   : older_good || !lies ? GCERT_PATH_CHECKED
                                   : hard ? GCERT_PATH_UNCHECKED_HARD : GCERT_PATH_UNCHECKED_SOFT;
    /* What is fetched says it at once, and is in the store the next time. */
    EXPECT_EQ(r.go().verdict, want);
    r.fetched.clear();
    EXPECT_EQ(r.go().verdict, want) << "again, from the store";
  }
}

/* Nor does a CA speak for the CRL issuer that speaks for it, one level down: a good
 * answer would go round in a circle. */
TEST(RevPath, ACaDoesNotVouchForTheCrlIssuerThatVouchesForIt) {
  const pki::Key kX = pki::key(0x61);
  const Bytes x = pki::raw_cert(pki::name("x"), pki::name("root"), kX, kRootKey, {pki::ca_extension(), at_ica()}, 2);
  for (bool by_x : {true, false}) {              /* who says how the CRL issuer stands: x, or the root */
    SCOPED_TRACE(by_x ? "x" : "root");
    crlb::Dp dp;
    dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
    dp.crl_issuer = crlb::names({pki::gn_dir(pki::name(by_x ? "x" : "root"))});
    PathRun r;
    r.path = {pki::raw_cert(pki::name("leaf"), pki::name("x"), kLeafKey, kX, {}, 5), x, World().root};
    r.pool = {pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey,
        {crlb::ku_extension(crlb::kKuCrlSign), crlb::cdp_extension({dp})}, 3)};
    r.load_crl(crlb::build(list_of("x", kX)));
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    r.load_crl(l.der());
    l.name = by_x ? "x" : "root";
    l.signer = by_x ? kX : kRootKey;
    r.fetched = {fetched_crl(1, l.der())};   /* read for every certificate of the path */
    EXPECT_EQ(r.go().verdict, by_x ? GCERT_PATH_UNCHECKED_HARD : GCERT_PATH_CHECKED);
    EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
    EXPECT_EQ(r.at(1).status, by_x ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
  }
}

/* A CRL issuer that the application has, with no path but one through the CA that
 * its list is about: the list revokes that CA, and does not call it good. */
TEST(RevPath, ACrlIssuerBelowACaMayRevokeIt) {
  const pki::Key kX = pki::key(0x61);
  const pki::Key kY = pki::key(0x62);
  for (bool revokes : {false, true}) {
    PathRun r;
    r.path = {pki::raw_cert(pki::name("leaf"), pki::name("y"), kLeafKey, kY, {}, 5),
        pki::raw_cert(pki::name("y"), pki::name("x"), kY, kX, {pki::ca_extension()}, 4),
        pki::raw_cert(pki::name("x"), pki::name("root"), kX, kRootKey, {pki::ca_extension(), at_ica()}, 2),
        World().root};
    r.pool = {pki::raw_cert(pki::name("ica"), pki::name("y"), kIcaKey, kY, {crlb::ku_extension(crlb::kKuCrlSign)}, 3)};
    r.load_crl(crlb::build(list_of("x", kX)));
    r.load_crl(crlb::build(list_of("y", kY)));
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    l.of = "root";
    if (revokes) {
      l.entries = {crlb::entry(2, 1)};
    }
    r.load_crl(l.der());
    EXPECT_EQ(r.go().verdict, revokes ? GCERT_PATH_REVOKED : GCERT_PATH_UNCHECKED_HARD);
    EXPECT_EQ(r.at(2).status, revokes ? GCERT_OUTCOME_REVOKED : GCERT_OUTCOME_UNCHECKED);
  }
}

/* A list that may only revoke takes the place of no other, in the check or in the
 * store: a later one that only holds the CA leaves the older one's revocation. */
TEST(RevPath, AListThatOnlyRevokesTakesNoPlace) {
  PathRun r;
  r.path = {pki::raw_cert(pki::name("ica"), pki::name("ca"), kIcaKey, kCaKey,
                {pki::not_ca_extension(), crlb::ku_extension(crlb::kKuCrlSign)}, 5),
      pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey, {pki::ca_extension(), at_ica()}, 2),
      World().root};
  r.load_crl(crlb::build(list_of("ca", kCaKey)));
  IndirectList l;
  l.of = "root";
  l.to = kNow + kDay;
  l.from = kNow - 7200;
  l.number = 1;
  l.entries = {crlb::entry(2, 1)};
  r.load_crl(l.der());
  l.from = kNow - 3600;
  l.number = 2;
  l.entries = {crlb::entry(2, 6)};
  r.load_crl(l.der());
  for (int again = 0; again < 2; again++) {
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
    EXPECT_EQ(r.at(1).reason_code, 1);
    EXPECT_EQ(r.entries(), 3u);
  }
}

/* Every short path on which one CA is revoked, and every certificate that its
 * holder could put at or below it: any name of the path or the CRL issuer's, with
 * a key of its own or the public key of a certificate that has that name. Where
 * the revocation is to be found, the path is revoked, whatever the holder's lists
 * say and with an older good answer in hand; and where it is not, those lists do
 * not make the path good. */
TEST(RevPath, NothingARevokedCaCanIssueHidesItsRevocationOrMakesItGood) {
  const pki::Key kFresh = pki::key(0x71);
  const pki::Key kMiddle = pki::key(0x72);
  const pki::Key kEnd = pki::key(0x73);
  const Bytes root = World().root;
  enum By { kIssuer, kOtherKey, kOtherKeyAbove, kIndirect, kBys };
  struct Ca {
    std::string cn;
    pki::Key key;
    Bytes der;
  };
  size_t paths = 0;
  size_t controls = 0;
  size_t checked = 0;
  for (size_t length = 1; length <= 3; length++) {
    for (size_t bad = length == 3 ? 2 : 1; bad <= (length == 3 ? 2 : length); bad++) {
      for (int by = 0; by < kBys; by++) {
        if (by == kOtherKeyAbove && bad < 2) {
          continue;                             /* nothing is above the root */
        }
        /* cas[0] is the root, and cas[bad] the revoked one, with serial 40 + bad. */
        std::vector<Ca> cas{{"root", kRootKey, root}};
        for (size_t j = 1; j <= length; j++) {
          Ca c;
          c.cn = "ca" + std::to_string(j);
          c.key = pki::key(static_cast<unsigned char>(0x50 + j));
          std::vector<Bytes> ext{pki::ca_extension()};
          if (j == bad && by == kIndirect) {
            ext.push_back(at_ica());
          }
          c.der = pki::raw_cert(pki::name(c.cn), pki::name(cas[j - 1].cn), c.key, cas[j - 1].key, ext,
              static_cast<unsigned>(40 + j));
          cas.push_back(c);
        }
        const Ca & x = cas[bad];
        const Ca & up = cas[bad - 1];
        /* Who signs the list that revokes it. */
        std::vector<Bytes> pool;
        std::vector<Bytes> standing;            /* how that one stands, and what else is good */
        Bytes revoking;
        Bytes clean;                            /* the same, naming nothing */
        const std::vector<Bytes> signer_ext{crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://signer.example/crl"})};
        std::string signer_issuer;
        if (by == kIndirect) {
          pool = {pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey, signer_ext, 60)};
          signer_issuer = "root";
          standing.push_back(point_list("root", kRootKey, "http://signer.example/crl"));
          IndirectList l;
          l.from = kNow - 3600;
          l.to = kNow + kDay;
          l.of = up.cn;
          l.entries = {crlb::entry(40 + bad, 1)};
          revoking = l.der();
          l.entries.clear();
          clean = l.der();
        } else {
          crlb::Crl l = list_of(up.cn, by == kIssuer ? up.key : kIcaKey);
          l.entries = {crlb::entry(40 + bad, 1)};
          revoking = crlb::build(l);
          l.entries.clear();
          clean = crlb::build(l);
          if (by != kIssuer) {
            const Ca & over = by == kOtherKey ? up : cas[bad - 2];
            pool = {pki::raw_cert(pki::name(up.cn), pki::name(over.cn), kIcaKey, over.key, signer_ext, 60)};
            signer_issuer = over.cn;
            standing.push_back(point_list(over.cn, over.key, "http://signer.example/crl"));
          }
        }
        for (size_t j = 1; j <= length; j++) {
          if (j != bad) {                       /* each of the others, by a list that says nothing of x */
            crlb::Crl l = list_of(cas[j - 1].cn, cas[j - 1].key);
            standing.push_back(crlb::build(l));
          }
        }
        if (length > bad || by == kIssuer) {
          standing.push_back(crlb::build(list_of(cas[length].cn, cas[length].key)));
        }
        const Bytes good = good_answer(up.cn, up.key, up.der, x.der);

        /* The paths: the one x's own chain has, then each with the holder's certificate in it. */
        std::vector<std::vector<Bytes>> all;    /* leaf first */
        std::vector<std::vector<Bytes>> theirs; /* the lists that go with it */
        std::vector<Bytes> above;
        for (size_t j = bad; j > 0; j--) {
          above.push_back(cas[j].der);
        }
        above.push_back(root);
        auto lists_by = [&](const std::string & cn, const pki::Key & key) {
          /* Two that list nothing, one of them indirect, and two that revoke the CRL issuer. */
          std::vector<Bytes> out{crlb::build(list_of(cn, key))};
          crlb::Crl against = list_of(cn, key);
          against.entries = {crlb::entry(60, 1)};
          against.this_update = kNow - 60;
          IndirectList l;
          l.from = kNow - 60;
          l.to = kNow + kDay;
          l.name = cn;
          l.signer = key;
          l.number = 99;
          out.push_back(l.der());
          l.number = 100;
          l.of = signer_issuer.empty() ? "root" : signer_issuer;
          l.entries = {crlb::entry(60, 1)};
          out.push_back(crlb::build(against));
          out.push_back(l.der());
          return out;
        };
        std::vector<std::string> names{"ica", "leaf"};
        for (const Ca & c : cas) {
          names.push_back(c.cn);
        }
        for (const std::string & cn : names) {
          for (int gap = 0; gap < (length == 1 ? 2 : 1); gap++) {   /* issued by x, or by one that x issued */
            const Bytes middle = pki::raw_cert(pki::name("middle"), pki::name(x.cn), kMiddle, x.key,
                {pki::ca_extension()}, 70);
            const std::string by_cn = gap ? "middle" : x.cn;
            const pki::Key by_key = gap ? kMiddle : x.key;
            std::vector<Bytes> base = above;
            if (gap) {
              base.insert(base.begin(), middle);
            }
            std::vector<Bytes> more = lists_by(x.cn, x.key);
            for (const Bytes & l : lists_by("middle", kMiddle)) {
              more.push_back(l);
            }
            /* A key of its own: it issues the leaf, or a CA that does. */
            for (bool indirect_point : {false, true}) {
              std::vector<Bytes> ext{pki::ca_extension()};
              if (indirect_point) {
                ext.push_back(at_ica());
              }
              const Bytes rogue = pki::raw_cert(pki::name(cn), pki::name(by_cn), kFresh, by_key, ext, 71);
              std::vector<Bytes> own = more;
              for (const Bytes & l : lists_by(cn, kFresh)) {
                own.push_back(l);
              }
              std::vector<Bytes> p = base;
              p.insert(p.begin(), rogue);
              std::vector<Bytes> q = p;
              p.insert(p.begin(), pki::raw_cert(pki::name("leaf"), pki::name(cn), kLeafKey, kFresh, {}, 72));
              all.push_back(p);
              theirs.push_back(own);
              q.insert(q.begin(), pki::raw_cert(pki::name("end"), pki::name(cn), kEnd, kFresh, {pki::ca_extension()}, 73));
              q.insert(q.begin(), pki::raw_cert(pki::name("leaf"), pki::name("end"), kLeafKey, kEnd, {}, 74));
              for (const Bytes & l : lists_by("end", kEnd)) {
                own.push_back(l);
              }
              all.push_back(q);
              theirs.push_back(own);
            }
            /* The public key of the CA that has the name, which then leads down to
             * x's chain again, as it was issued. */
            for (size_t j = 0; j <= length; j++) {
              if (cas[j].cn != cn) {
                continue;
              }
              std::vector<Bytes> p = base;
              p.insert(p.begin(), pki::raw_cert(pki::name(cn), pki::name(by_cn), cas[j].key, by_key,
                  {pki::ca_extension()}, 75));
              for (size_t d = j + 1; d <= length; d++) {
                p.insert(p.begin(), cas[d].der);
              }
              p.insert(p.begin(), pki::raw_cert(pki::name("leaf"), pki::name(cas[length].cn), kLeafKey,
                  cas[length].key, {}, 76));
              if (p.size() <= GCERT_X509_CHAIN_MAX + 2) {
                all.push_back(p);
                theirs.push_back(more);
              }
            }
          }
        }
        for (size_t n = 0; n < all.size(); n++) {
          for (int how = 0; how < (length == 3 ? 2 : 5); how++) {
            const bool control = how == 4;      /* it does not name x, and the holder's list nothing */
            const bool known = how < 2;         /* the list that revokes x is in the store */
            const bool fetched = (how & 1) != 0;
            const bool answered = known && fetched;
            PathRun r;
            r.path = all[n];
            r.pool = pool;
            r.policy.soft_fail = known ? 1 : 0;
            for (const Bytes & l : standing) {
              r.load_crl(l);
            }
            if (known || control) {
              r.load_crl(known ? revoking : clean);
            }
            if (answered) {
              r.load_ocsp(good);
            }
            r.max_checks = 1000;
            for (size_t m = 0; m < theirs[n].size(); m++) {
              const Bytes & l = theirs[n][m];
              if (control && m % 4 >= 2) {
                continue;
              }
              if (fetched) {
                r.fetched.push_back(fetched_crl(0, l));
              } else {
                EXPECT_EQ(gcert_revstore_add_crl(r.s(), l.data(), l.size(), GCERT_STORE_FETCHED, kNow, nullptr),
                    GCERT_OK);
              }
            }
            const GCERT_PathVerdict got = r.go().verdict;
            if (control) {
              controls++;
              checked += got == GCERT_PATH_CHECKED;
              continue;
            }
            paths++;
            if (known ? got != GCERT_PATH_REVOKED : got == GCERT_PATH_CHECKED) {
              ADD_FAILURE() << "verdict " << got << ": " << length << " CAs, revoked " << bad << ", by " << by
                            << ", path " << n << " of " << all.size() << ", how " << how;
            }
          }
        }
      }
    }
  }
  EXPECT_EQ(paths, 1300u);
  EXPECT_EQ(controls, 269u);
  EXPECT_GT(checked, controls / 2) << "without the revocation most of them are good";
}

/* --- What the check counts --------------------------------------------------- */

#if !defined(_WIN32)
namespace {

std::atomic<unsigned long> verified{0};

/* CRL issuers of one name on offer, the one that signed the list the last. */
std::vector<Bytes> issuers_of_one_name(const std::string & issuer_cn, const pki::Key & issuer_key, int n) {
  std::vector<Bytes> out;
  for (int i = 1; i <= n; i++) {
    out.push_back(pki::raw_cert(pki::name("ica"), pki::name(issuer_cn),
        i == n ? kIcaKey : pki::key(static_cast<unsigned char>(0x80 + i)), issuer_key,
        {crlb::ku_extension(crlb::kKuCrlSign), cdp({"http://root.example/ica.crl"})},
        static_cast<unsigned>(80 + i)));
  }
  return out;
}

}  // namespace

/* This program's own definition is the one the library calls: it counts, and
 * hands on. */
extern "C" GSEC_Result gsec_ed25519_verify(const void * public_key, const void * message,
    size_t message_len, const void * signature) {
  typedef GSEC_Result (*Verify)(const void *, const void *, size_t, const void *);
#define NAME_OF(x) #x
#define NAME(x) NAME_OF(x)
  static const Verify real = reinterpret_cast<Verify>(dlsym(RTLD_NEXT, NAME(gsec_ed25519_verify)));
#undef NAME
#undef NAME_OF
  verified++;
  return real(public_key, message, message_len, signature);
}

/* Every signature that a check verifies is one of the number it reports, those
 * of a CRL issuer's path too, however many certificates have the wanted name and
 * however many paths there are to try. */
TEST(RevPath, EveryVerificationIsCounted) {
  World w;
  const pki::Key kX = pki::key(0x61);
  for (int hostile = 0; hostile < 3; hostile++) {   /* an ordinary path; a long one; and no path is valid */
    for (int n : {0, 1, 4, 22}) {
      for (uint32_t budget : {0u, 10u, 1000u}) {
        SCOPED_TRACE(::testing::Message() << hostile << " with " << n << " candidates, budget " << budget);
        GCERT_Limits lim;
        gcert_limits_default(&lim);
        lim.max_chain_pool = 64;
        PathRun r;
        r.limits = &lim;
        r.max_checks = budget;
        if (hostile == 0) {
          r.path = {w.indirect_leaf, w.ca, w.root};
          r.pool = issuers_of_one_name("root", kRootKey, n);
        } else {
          std::vector<Bytes> ext{pki::ca_extension()};
          if (hostile == 2) {
            ext.push_back(pki::nc_extension({}, {pki::gn_dir(pki::name("ica"))}));
          }
          r.path = {pki::raw_cert(pki::name("leaf"), pki::name("x"), kLeafKey, kX, {at_ica()}, 5)};
          for (unsigned i = GCERT_X509_CHAIN_MAX; i > 1; i--) {
            r.path.push_back(pki::raw_cert(pki::name("x"), pki::name("x"), kX, kX, ext, 10 + i));
          }
          r.path.push_back(pki::raw_cert(pki::name("x"), pki::name("root"), kX, kRootKey, ext, 9));
          r.path.push_back(w.root);
          r.pool = issuers_of_one_name("x", kX, n);
          r.load_crl(crlb::build(list_of("x", kX)));
        }
        r.load_crl(root_list());
        IndirectList l;
        l.from = kNow - 3600;
        l.to = kNow + kDay;
        r.load_crl(l.der());
        const unsigned long before = verified;
        const GCERT_RevocationResult & res = r.go();
        const unsigned long made = verified - before;
        EXPECT_EQ(res.checks, made);
        EXPECT_LE(res.checks, budget != 0 ? budget : GCERT_REVOCATION_CHECKS_DEFAULT);
        if (n != 0 && hostile != 2 && budget != 10) {
          EXPECT_EQ(res.verdict, GCERT_PATH_CHECKED);
        }
      }
    }
  }
}

/* A budget that ends in the path of a CRL issuer leaves a revocation on its list
 * unread, and says so. */
TEST(RevPath, ABudgetSpentOnACrlIssuersPathLeavesTheRevocationUnread) {
  const pki::Key kX = pki::key(0x61);
  World w;
  const Bytes x = pki::raw_cert(pki::name("x"), pki::name("root"), kX, kRootKey, {pki::ca_extension()}, 9);
  for (uint32_t budget = 1; budget <= 12; budget++) {
    PathRun r;
    r.max_checks = budget;
    r.policy.soft_fail = 1;
    r.path = {w.indirect_leaf, w.ca, w.root};
    r.pool = issuers_of_one_name("x", kX, 1);
    r.pool.push_back(x);
    r.load_crl(root_list());
    r.load_crl(crlb::build(list_of("x", kX)));
    IndirectList l;
    l.from = kNow - 3600;
    l.to = kNow + kDay;
    l.entries = {crlb::entry(5, 1)};
    r.load_crl(l.der());
    const unsigned long before = verified;
    const GCERT_PathVerdict got = r.go().verdict;
    EXPECT_EQ(r.out->checks, verified - before);
    /* The issuer's certificate and its CA's, the list, and the list about the issuer. */
    EXPECT_EQ(got, budget < 4 ? GCERT_PATH_UNREAD_REVOCATION : GCERT_PATH_REVOKED) << budget;
  }
}
#endif

/* --- The key of an expired signer ------------------------------------------ */

/* Whoever has the key of an expired responder or CRL issuer dates what they
 * sign as they like. Evidence that comes only after the certificate ended
 * revokes nothing, however it comes; loaded by the application it does. */
TEST(RevPath, TheKeyOfAnExpiredSignerRevokesNothingNew) {
  World w;
  for (int crl = 0; crl < 2; crl++) {
    for (int nocheck = 0; nocheck < 2 - crl; nocheck++) {
      Answer forged;
      PathRun r;
      if (crl) {
        IndirectList l;
        l.from = kNow - 5 * kDay;
        l.to = kNow + 4 * kDay;
        l.entries = {crlb::entry(5, 1)};
        forged = fetched_crl(0, l.der());
        r.path = {w.indirect_leaf, w.ca, w.root};
        r.pool = {ica_cert(kNow - 30 * kDay, kNow - 2 * kDay)};
      } else {
        const Bytes cert = pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey, kCaKey,
            {ocspb::eku_extension({ocspb::kOidOcspSigning}),
             nocheck ? ocspb::nocheck_extension() : cdp({"http://ca.example/resp.crl"})}, 4,
            kNow - 30 * kDay, kNow - 2 * kDay);
        ocspb::Response a = delegated(w);
        a.certs = {cert};
        a.singles[0].status = GCERT_OCSP_REVOKED;
        a.singles[0].reason = 1;
        a.singles[0].this_update = kNow - 5 * kDay;
        a.singles[0].next_update = kNow + 4 * kDay;
        forged = fetched_ocsp(0, ocspb::build(a));
        r.path = {w.leaf, w.ca, w.root};
      }
      const auto add = crl ? gcert_revstore_add_crl : gcert_revstore_add_ocsp;
      for (int soft = 0; soft < 2; soft++) {
        SCOPED_TRACE(::testing::Message() << (crl ? "crl" : "ocsp") << " nocheck " << nocheck << " soft " << soft);
        r.drop_store();
        r.policy.soft_fail = soft;
        r.staples.clear();
        r.fetched.clear();
        r.load_crl(root_list());
        r.load_crl(ca_list());   /* in force, and it does not list the responder */
        const GCERT_PathVerdict before = r.go().verdict;
        EXPECT_EQ(before, !crl ? GCERT_PATH_CHECKED : soft ? GCERT_PATH_UNCHECKED_SOFT
                                                           : GCERT_PATH_UNCHECKED_HARD);
        size_t held = 9;
        EXPECT_EQ(keep(r, {forged}, &held), GCERT_OK);
        EXPECT_EQ(held, 0u);
        EXPECT_EQ(r.go().verdict, before) << "add_fetched";
        r.fetched = {forged};
        EXPECT_EQ(r.go().verdict, before) << "fetched";
        r.staples = {staple(0, good_staple(w))};
        EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED) << "fetched, beside a good staple";
        r.staples.clear();
        r.fetched.clear();
        if (!crl) {
          r.staples = {staple(0, forged.der)};
          r.go();
          EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD) << "a staple";
          EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_BAD);
          r.staples.clear();
        }
#ifdef REVPATH_P256_SWEEP
        (void)add(r.shadow_s(), forged.der.data(), forged.der.size(), GCERT_STORE_FETCHED, kNow, nullptr);
#endif
        EXPECT_EQ(add(r.s(), forged.der.data(), forged.der.size(), GCERT_STORE_FETCHED, kNow, nullptr),
            GCERT_OK);
        EXPECT_EQ(r.go().verdict, before) << "in the store, as fetched";
        /* The application's word for it. */
#ifdef REVPATH_P256_SWEEP
        (void)add(r.shadow_s(), forged.der.data(), forged.der.size(), GCERT_STORE_LOADED, kNow, nullptr);
#endif
        EXPECT_EQ(add(r.s(), forged.der.data(), forged.der.size(), GCERT_STORE_LOADED, kNow, nullptr),
            GCERT_OK);
        EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
        EXPECT_EQ(r.at(0).stale, 1);
      }
    }
  }
}

/* What a check refused while the signer was in force, since it was revoked, is
 * not known by that: its CA drops the entry once the certificate has ended.
 * What it took is, also when its budget left the signer's own status unread. */
TEST(RevPath, WhatARevokedResponderSaidIsNotKnown) {
  World w;
  for (int listed = 0; listed < 2; listed++) {
    SCOPED_TRACE(listed);
    ocspb::Response a = delegated(w);
    a.certs = {pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey, kCaKey,
        {ocspb::eku_extension({ocspb::kOidOcspSigning}), cdp({"http://ca.example/resp.crl"})}, 4, kNow - kDay,
        kNow + kDay)};
    a.singles[0].status = GCERT_OCSP_REVOKED;
    a.singles[0].reason = 1;
    a.singles[0].this_update = kNow - 60;
    a.singles[0].next_update = kNow + 9 * kDay;
    const Bytes der = ocspb::build(a);
    PathRun r;
    r.path = {w.leaf, w.ca};
    r.policy.soft_fail = 1;
    const Bytes list = numbered(7, listed ? std::vector<crlb::Entry>{crlb::entry(4, 1)} : std::vector<crlb::Entry>{},
        false);
    EXPECT_EQ(gcert_revstore_add_crl(r.s(), list.data(), list.size(),
        listed ? GCERT_STORE_LOADED : GCERT_STORE_FETCHED, kNow, nullptr), GCERT_OK);
    EXPECT_EQ(gcert_revstore_add_ocsp(r.s(), der.data(), der.size(), GCERT_STORE_FETCHED, kNow, nullptr), GCERT_OK);
    r.max_checks = listed ? 0 : 4;   /* half of it for what the store has not verified */
    r.go();
    EXPECT_EQ(r.at(0).status, listed ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_REVOKED);
    r.max_checks = 0;
    crlb::Crl next = list_of("ca", kCaKey);
    next.extensions = {crlb::number_ext(8)};
    next.this_update = kNow + 2 * kDay;
    next.next_update = kNow + 5 * kDay;
    r.load_crl(crlb::build(next));
    r.go(kNow + 3 * kDay);
    EXPECT_EQ(r.at(0).status, listed ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_REVOKED);
  }
}

/* --- Another CA's evidence -------------------------------------------------- */

/* The store has room for one: what another CA under the root signs, a list
 * under this CA's name or an answer that also speaks of this CA's certificate,
 * does not make this CA's evidence old, loaded and not verified yet or not.
 * This CA's own does, also after the other's. */
TEST(RevPath, AnotherCasEvidenceMakesNothingOutdated) {
  World w;
  const pki::Key other_key = pki::key(0x62);
  auto other_ca = [&](const char * cn) {
    return pki::raw_cert(pki::name(cn), pki::name("root"), other_key, kRootKey, {pki::ca_extension()}, 30);
  };
  auto other_leaf = [&](const char * cn) {
    return pki::raw_cert(pki::name("other leaf"), pki::name(cn), kLeafKey, other_key, {}, 31);
  };
  GCERT_Limits one;
  gcert_limits_default(&one);
  one.max_store_entries = 1;
  ocspb::Response good = by_issuer(w.ca, kCaKey, w.leaf);
  good.singles[0].this_update = kNow - 3600;
  crlb::Crl nine = list_of("ca", other_key);
  nine.extensions = {crlb::number_ext(9)};
  ocspb::Response both = by_issuer(other_ca("other"), other_key, other_leaf("other"));
  both.singles.push_back(ocspb::single_for(x509(w.ca), x509(w.leaf)));
  both.singles[1].status = GCERT_OCSP_REVOKED;
  both.singles[1].reason = 1;
  for (int ocsp = 0; ocsp < 2; ocsp++) {
    const char * cn = ocsp ? "other" : "ca";
    const Answer theirs = ocsp ? fetched_ocsp(0, ocspb::build(both)) : fetched_crl(0, crlb::build(nine));
    const Answer ours = ocsp ? fetched_ocsp(0, revoked_ocsp(w, 1, false))
                             : fetched_crl(0, numbered(8, {crlb::entry(5, 6)}, false));
    for (int used = 0; used < 2; used++) {
      SCOPED_TRACE(::testing::Message() << (ocsp ? "ocsp" : "crl") << (used ? " used" : " only loaded"));
      PathRun r;
      r.store_limits = &one;
      r.path = {w.leaf, w.ca};
      if (ocsp) {
        r.load_ocsp(ocspb::build(good));
      } else {
        r.load_crl(numbered(7, {}, false));
      }
      if (used) {
        EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      }
      auto refused = [&](const std::vector<Bytes> & path, const Answer & a) {
        size_t held = 9;
        r.path = path;
        EXPECT_EQ(keep(r, {a}, &held), GCERT_ERR_LIMIT);
        EXPECT_EQ(held, 0u);
        r.path = {w.leaf, w.ca};
      };
      refused({other_leaf(cn), other_ca(cn)}, theirs);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
      refused({w.leaf, w.ca}, ours);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
      /* Ours after theirs, before anything is read. */
      r.drop_store();
      if (ocsp) {
        r.load_ocsp(ocspb::build(good));
      } else {
        r.load_crl(numbered(7, {}, false));
      }
      refused({other_leaf(cn), other_ca(cn)}, theirs);
      refused({w.leaf, w.ca}, ours);
      EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
    }
  }
}

/* --- Deltas ---------------------------------------------------------------- */

/* A later lone delta takes the place of an earlier one only when it repeats
 * what that one revokes for good. */
TEST(RevPath, ALaterLoneDeltaKeepsWhatTheEarlierOneRevokes) {
  World w;
  for (int repeats = 0; repeats < 2; repeats++) {
    SCOPED_TRACE(repeats);
    PathRun r;
    r.policy.soft_fail = 1;
    r.path = {w.leaf, w.ca};
    r.s();
    size_t held = 0;
    ASSERT_EQ(keep(r, {fetched_crl(0, delta_no(8, 7, {crlb::entry(5, 1)}, false))}, &held), GCERT_OK);
    ASSERT_EQ(held, 1u);
    std::vector<crlb::Entry> next = {crlb::entry(4, 1)};
    if (repeats) {
      next.push_back(crlb::entry(5, 1));
    }
    r.path = {w.responder, w.ca};
    ASSERT_EQ(keep(r, {fetched_crl(0, delta_no(9, 7, next, false))}, &held), GCERT_OK);
    ASSERT_EQ(held, 1u);
    EXPECT_EQ(r.entries(), repeats ? 1u : 2u);
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
    r.path = {w.leaf, w.ca};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_REVOKED);
  }
}

/* RFC 5280 6.3.3 (k): removeFromCRL on the delta in force that updates a list
 * makes the certificate not revoked, whatever reason the list gives. */
TEST(RevPath, RemovedOnTheDeltaInForceIsNotRevokedWhateverTheReason) {
  World w;
  for (int reason : {-1, 1, 6}) {
    for (int stale = 0; stale < 2; stale++) {
      SCOPED_TRACE(::testing::Message() << reason << " stale " << stale);
      PathRun r;
      r.path = {w.leaf, w.ca};
      r.fetched = {fetched_crl(0, numbered(7, {crlb::entry(5, reason)}, stale != 0)),
          fetched_crl(0, delta_no(8, 7, {crlb::entry(5, 8)}, false))};
      EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    }
  }
}

/* --- A CRL issuer's revocation learned by fetch ---------------------------- */

/* The store's lists alone say which answers it had, and a CRL issuer that a
 * fetched list revokes is revoked for them too: its stored list says good of
 * nothing, in the check that learns of it and in the next. */
TEST(RevPath, AFetchedRevocationOfACrlIssuerUndoesTheStoresGoodAtOnce) {
  World w;
  IndirectList clean;
  clean.from = kNow - 3600;
  clean.to = kNow + kDay;
  for (size_t position : {0u, 1u}) {
    for (int soft = 0; soft < 2; soft++) {
      for (bool revoked : {false, true}) {
        SCOPED_TRACE(::testing::Message() << "position " << position << " soft " << soft
            << (revoked ? " revoked" : " clean"));
        PathRun r;
        r.path = {w.indirect_leaf, w.ca, w.root};
        r.pool = {w.ica};
        r.policy.soft_fail = soft;
        r.load_crl(clean.der());
        r.load_crl(root_list());
        ASSERT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
        r.fetched = {fetched_crl(position, revoked ? root_list({crlb::entry(3, 1)}) : root_list())};
        for (int next = 0; next < 2; next++) {
          SCOPED_TRACE(next ? "the next check" : "the check that fetched");
          const GCERT_PathVerdict got = r.go().verdict;
          if (!revoked) {
            EXPECT_EQ(got, GCERT_PATH_CHECKED);
            EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_GOOD);
          } else {
            EXPECT_EQ(got, soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
            EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
            EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_SIGNER);
          }
          r.fetched.clear();
        }
      }
    }
  }
  /* Nor under any budget that reads it. */
  for (uint32_t budget = 1; budget <= 8; budget++) {
    SCOPED_TRACE(budget);
    PathRun r;
    r.path = {w.indirect_leaf, w.ca, w.root};
    r.pool = {w.ica};
    r.load_crl(clean.der());
    r.load_crl(root_list());
    ASSERT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    r.max_checks = budget;
    r.fetched = {fetched_crl(0, root_list({crlb::entry(3, 1)}))};
    r.go();
    /* Good only when the fetched list could not be read, which is said. */
    EXPECT_TRUE(r.at(0).status != GCERT_OUTCOME_GOOD || r.at(0).unread != GCERT_UNREAD_NONE);
  }
}

/* The same for a CRL issuer that a fetched list leaves only doubted: one whose
 * signer may only revoke says that it is revoked, so it says good of nothing. */
TEST(RevPath, AFetchedDoubtAboutACrlIssuerUndoesTheStoresGoodAtOnce) {
  World w;
  const pki::Key kMidKey = pki::key(0x61);
  const pki::Key kOtherRootKey = pki::key(0x62);
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  const Bytes mid = pki::raw_cert(pki::name("mid"), pki::name("ca"), kMidKey, kCaKey,
      {pki::ca_extension(), crlb::cdp_extension({dp})}, 5);
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("mid"), kLeafKey, kMidKey, {}, 9);
  /* A CRL key of the root's name that only the checked certificate certified. */
  const Bytes below = pki::raw_cert(pki::name("root"), pki::name("mid"), kOtherRootKey, kMidKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 11);
  IndirectList of_mid;
  of_mid.from = kNow - 3600;
  of_mid.to = kNow + kDay;
  of_mid.entries = {};
  crlb::Crl doubt = list_of("root", kOtherRootKey);
  doubt.entries = {crlb::entry(3, 1)};
  PathRun r;
  r.path = {leaf, mid, w.ca, w.root};
  r.pool = {w.ica, below};
  r.load_crl(of_mid.der());
  r.load_crl(root_list());
  r.load_crl(ca_list());
  r.load_crl(crlb::build(list_of("mid", kMidKey)));
  ASSERT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
  r.fetched = {fetched_crl(1, crlb::build(doubt))};
  for (int next = 0; next < 2; next++) {
    SCOPED_TRACE(next ? "the next check" : "the check that fetched");
    EXPECT_EQ(r.go().verdict, GCERT_PATH_UNCHECKED_HARD);
    EXPECT_EQ(r.at(1).status, GCERT_OUTCOME_UNCHECKED);
    r.fetched.clear();
  }
}

/* --- A responder that answers for its own key ------------------------------ */

namespace {

/* A certificate of @p subject and @p key that ca issued, may sign OCSP answers,
 * and names ca's CRL. */
Bytes signing_cert(const std::string & subject, const pki::Key & key, unsigned serial,
    bool nocheck, bool is_ca = false) {
  std::vector<Bytes> exts = {ocspb::eku_extension({ocspb::kOidOcspSigning}),
      cdp({"http://ca.example/ca.crl"}), aia_ocsp("http://ocsp.example/")};
  if (nocheck) {
    exts.push_back(ocspb::nocheck_extension());
  }
  if (is_ca) {
    exts.push_back(pki::ca_extension());
  }
  return pki::raw_cert(pki::name(subject), pki::name("ca"), key, kCaKey, exts, serial);
}

/* ca's certificate @p responder, with its key, answers about @p cert. */
Bytes answer_by(const World & w, const Bytes & responder, const pki::Key & key, const Bytes & cert,
    unsigned status = GCERT_OCSP_GOOD, int64_t next_update = kNow + kDay) {
  ocspb::Response a = by_issuer(w.ca, kCaKey, cert);
  a.responder_id = ocspb::by_subject(x509(responder));
  a.signer = key;
  a.certs = {responder};
  a.singles[0].status = status;
  a.singles[0].this_update = kNow - 3600;
  a.singles[0].next_update = next_update;
  if (status == GCERT_OCSP_REVOKED) {
    a.singles[0].reason = 1;
  }
  return ocspb::build(a);
}

}  // namespace

/* Whoever holds a certificate's key may not call that certificate good, whatever
 * the certificate says it may sign: the answer counts as none, stapled, fetched
 * or in the store, and the CRL is still asked for. A revocation so signed
 * counts. */
TEST(RevPath, ADelegatedResponderDoesNotCallItsOwnKeyGood) {
  World w;
  enum How { kStapled, kFetched, kStored };
  for (int nocheck = 0; nocheck < 2; nocheck++) {
    for (int other_cert = 0; other_cert < 2; other_cert++) {
      for (int is_ca = 0; is_ca < 2; is_ca++) {
        const Bytes asked = signing_cert("leaf", kLeafKey, 5, nocheck != 0, is_ca != 0);
        /* Another certificate, another name, the same key. */
        const Bytes signer = other_cert ? signing_cert("twin", kLeafKey, 12, nocheck != 0) : asked;
        for (How how : {kStapled, kFetched, kStored}) {
          for (int soft = 0; soft < 2; soft++) {
            for (unsigned status : {GCERT_OCSP_GOOD, GCERT_OCSP_REVOKED}) {
              SCOPED_TRACE(::testing::Message() << "nocheck " << nocheck << " other " << other_cert
                  << " ca " << is_ca << " how " << how << " soft " << soft << " status " << status);
              const Bytes der = answer_by(w, signer, kLeafKey, asked, status);
              PathRun r;
              r.path = {asked, w.ca, w.root};
              r.policy.soft_fail = soft;
              r.load_crl(root_list());
              if (how == kStapled) {
                r.staples = {staple(0, der)};
              } else if (how == kFetched) {
                r.fetched = {fetched_ocsp(0, der)};
              } else {
                r.load_ocsp(der);
              }
              const GCERT_RevocationResult & res = r.go();
              if (status == GCERT_OCSP_REVOKED) {
                /* Without nocheck the responder's own status is not needed to
                 * believe a revocation. */
                EXPECT_EQ(res.verdict, GCERT_PATH_REVOKED);
                continue;
              }
              EXPECT_EQ(res.verdict, soft ? GCERT_PATH_UNCHECKED_SOFT : GCERT_PATH_UNCHECKED_HARD);
              EXPECT_EQ(r.at(0).status, GCERT_OUTCOME_UNCHECKED);
              EXPECT_EQ(r.at(0).reason, GCERT_REVOCATION_OWN_KEY);
              EXPECT_EQ(r.at(0).bad_staple, 0);
              EXPECT_EQ(r.at(0).staple_status, GCERT_STAPLE_NONE);
              ASSERT_EQ(res.target_count, 1u);
              EXPECT_EQ(res.targets[0].depth, 0);
              ASSERT_GE(res.targets[0].url_count, 2u);
              EXPECT_EQ(url(res.targets[0].urls[1]), "http://ca.example/ca.crl");
              /* The CRL decides. */
              for (bool listed : {false, true}) {
                r.fetched.push_back(fetched_crl(0,
                    listed ? ca_list({crlb::entry(5, 1)}) : ca_list()));
                EXPECT_EQ(r.go().verdict, listed ? GCERT_PATH_REVOKED : GCERT_PATH_CHECKED);
                r.fetched.pop_back();
              }
            }
          }
        }
      }
    }
  }
  /* A stale one is a bad staple, as any stale staple is. */
  const Bytes asked = signing_cert("leaf", kLeafKey, 5, true);
  PathRun s;
  s.path = {asked, w.ca, w.root};
  s.load_crl(root_list());
  s.staples = {staple(0, answer_by(w, asked, kLeafKey, asked, GCERT_OCSP_GOOD, kNow - 1800))};
  EXPECT_EQ(s.go().verdict, GCERT_PATH_BAD_STAPLE);
}

/* What the rule leaves alone: a delegated responder with a key of its own, the
 * issuer, and a responder the application configured. */
TEST(RevPath, OtherSignersStillSayThatASigningCertificateIsGood) {
  World w;
  const Bytes asked = signing_cert("leaf", kLeafKey, 5, true);
  const Bytes other = signing_cert("other", kResponderKey, 12, true);
  struct {
    const char * name;
    Bytes der;
    bool local;
  } cases[] = {
      {"another key", answer_by(w, other, kResponderKey, asked), false},
      {"the issuer", ocspb::build(by_issuer(w.ca, kCaKey, asked)), false},
      {"configured", answer_by(w, asked, kLeafKey, asked), true},
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    PathRun r;
    r.path = {asked, w.ca, w.root};
    r.load_crl(root_list());
    if (c.local) {
      r.locals = {asked};
    }
    r.staples = {staple(0, c.der)};
    EXPECT_EQ(r.go().verdict, GCERT_PATH_CHECKED);
    EXPECT_EQ(r.at(0).source, c.local ? GCERT_SOURCE_LOCAL_RESPONDER : GCERT_SOURCE_STAPLE);
  }
}
