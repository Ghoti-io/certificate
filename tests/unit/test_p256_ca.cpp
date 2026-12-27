/**
 * @file
 *
 * GCERT_PolicyInputs::refuse_p256_ca_keys and
 * GCERT_RevocationPolicy::refuse_p256_ca_keys: off, P-256 CA keys are taken
 * as any other; on, a path with one is refused wherever in it the key stands,
 * and what such a key says good about revocation is not believed. Turning it
 * on only ever takes away. avoid_p256_ca_keys chooses among paths, and with
 * both set a path without such a key is looked for.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"
#include "p256_compare.h"
#include "../../src/revocation/refuse_int.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace {

using pki::Bytes;
using pki::Key;
using pki::kNow;

const Key k256 = pki::ec_key(GCERT_X509_P256, 0x11);
const Key k256b = pki::ec_key(GCERT_X509_P256, 0x12);
const Key k256c = pki::ec_key(GCERT_X509_P256, 0x13);
const Key k384 = pki::ec_key(GCERT_X509_P384, 0x21);
const Key k384b = pki::ec_key(GCERT_X509_P384, 0x22);
const Key k384c = pki::ec_key(GCERT_X509_P384, 0x23);
const Key k384d = pki::ec_key(GCERT_X509_P384, 0x24);
const Key kEd = pki::key(7);

Bytes ca(const std::string & name, const std::string & issuer, const Key & key,
    const Key & signer, unsigned serial = 1) {
  return pki::raw_cert(pki::name(name), pki::name(issuer), key, signer,
      {pki::ca_extension()}, serial);
}

Bytes ee(const std::string & issuer, const Key & key, const Key & signer, unsigned serial = 5,
    const std::vector<Bytes> & extensions = {}) {
  return pki::raw_cert(pki::name("leaf"), pki::name(issuer), key, signer, extensions, serial);
}

GCERT_X509 x509(const Bytes & der) {
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  return x;
}

GCERT_PolicyInputs inputs(bool refuse) {
  GCERT_PolicyInputs p;
  std::memset(&p, 0, sizeof p);
  p.refuse_p256_ca_keys = refuse;
  return p;
}

/* @p mids is in gcert_x509_path's order, the anchor's side first. */
GCERT_Result path(const Bytes & leaf, const std::vector<Bytes> & mids, const Bytes & anchor,
    const GCERT_PolicyInputs * p) {
  std::vector<const void *> v;
  std::vector<size_t> n;
  for (const Bytes & m : mids) {
    v.push_back(m.data());
    n.push_back(m.size());
  }
  return gcert_x509_path_policy(leaf.data(), leaf.size(), v.data(), n.data(), v.size(),
      anchor.data(), anchor.size(), kNow, 0, p, nullptr, nullptr, nullptr);
}

/* Accepted without the setting, by each way of leaving it off, and refused
 * with it, or accepted with it too. */
void expect_path(const Bytes & leaf, const std::vector<Bytes> & mids, const Bytes & anchor,
    bool refused, const char * what) {
  SCOPED_TRACE(what);
  GCERT_PolicyInputs off = inputs(false);
  GCERT_PolicyInputs on = inputs(true);
  EXPECT_EQ(path(leaf, mids, anchor, nullptr), GCERT_OK);
  EXPECT_EQ(path(leaf, mids, anchor, &off), GCERT_OK);
  EXPECT_EQ(path(leaf, mids, anchor, &on), refused ? GCERT_ERR_UNSUPPORTED : GCERT_OK);
}

struct Built {
  GCERT_Result result;
  GCERT_Chain chain;
};

Built build(const Bytes & leaf, const std::vector<Bytes> & anchors,
    const std::vector<Bytes> & pool, bool refuse, uint32_t attempts = 0, bool avoid = false) {
  GCERT_TrustStore * store = nullptr;
  EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &store), GCERT_OK);
  for (const Bytes & a : anchors) {
    EXPECT_EQ(gcert_trust_add_der(store, a.data(), a.size()), GCERT_OK);
  }
  std::vector<const void *> v;
  std::vector<size_t> n;
  for (const Bytes & c : pool) {
    v.push_back(c.data());
    n.push_back(c.size());
  }
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  if (attempts != 0) {
    limits.max_chain_attempts = attempts;
  }
  GCERT_PolicyInputs p = inputs(refuse);
  p.avoid_p256_ca_keys = avoid;
  Built b;
  b.result = gcert_chain_build_policy(store, leaf.data(), leaf.size(), v.data(), n.data(),
      v.size(), kNow, 0, &p, &limits, &b.chain, nullptr);
  gcert_trust_free(store);
  return b;
}

} /* namespace */

/* --- The path ------------------------------------------------------------- */

TEST(P256CaPath, TheAnchor) {
  Bytes root = ca("root", "root", k256, k256);
  expect_path(ee("root", k384, k256), {}, root, true, "a P-256 anchor");
  Bytes other = ca("root", "root", k384, k384);
  expect_path(ee("root", k256, k384), {}, other, false, "a P-384 anchor, a P-256 leaf");
  expect_path(ee("root", kEd, kEd), {}, ca("root", "root", kEd, kEd), false, "Ed25519");
}

TEST(P256CaPath, AnIntermediateAtEachDepth) {
  Bytes root = ca("root", "root", k384, k384);
  Bytes upper = ca("upper", "root", k256, k384);
  Bytes lower = ca("lower", "upper", k384b, k256);
  expect_path(ee("lower", k384c, k384b), {upper, lower}, root, true, "under the anchor");
  upper = ca("upper", "root", k384b, k384);
  lower = ca("lower", "upper", k256, k384b);
  expect_path(ee("lower", k384c, k256), {upper, lower}, root, true, "above the leaf");
  lower = ca("lower", "upper", k384c, k384b);
  expect_path(ee("lower", k256, k384c), {upper, lower}, root, false, "none but the leaf");
}

/* A self-issued certificate is exempt from pathLenConstraint and name
 * constraints, and not from this: its key signs what is below it. */
TEST(P256CaPath, ASelfIssuedRollover) {
  Bytes root = ca("root", "root", k384, k384);
  Bytes old_key = ca("ca", "root", k384b, k384);
  Bytes new_key = ca("ca", "ca", k256, k384b, 2);
  expect_path(ee("ca", k384c, k256), {old_key, new_key}, root, true, "self-issued");
}

/* The leaf's key is not a CA key, whatever the leaf says of itself. */
TEST(P256CaPath, ALeafThatSaysItIsACa) {
  Bytes root = ca("root", "root", k384, k384);
  Bytes leaf = ee("root", k256, k384, 5, {pki::ca_extension()});
  expect_path(leaf, {}, root, false, "cA on the leaf");
}

/* --- The chain build ------------------------------------------------------ */

TEST(P256CaChain, APathWithOneIsNotFound) {
  Bytes root = ca("root", "root", k384, k384);
  Bytes mid = ca("int", "root", k256, k384);
  Bytes leaf = ee("int", k384b, k256);
  EXPECT_EQ(build(leaf, {root}, {mid}, false).result, GCERT_OK);
  Built b = build(leaf, {root}, {mid}, true);
  EXPECT_EQ(b.result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(b.chain.failure, GCERT_CHAIN_REJECTED);

  Bytes root256 = ca("root", "root", k256, k256);
  Bytes direct = ee("root", k384, k256);
  EXPECT_EQ(build(direct, {root256}, {}, false).result, GCERT_OK);
  b = build(direct, {root256}, {}, true);
  EXPECT_EQ(b.result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(b.chain.failure, GCERT_CHAIN_REJECTED);
}

/* One intermediate cross-certified by two roots, the P-256 root first.
 * Refusing alone judges the path the search finds; with the preference too the
 * other one is found. */
TEST(P256CaChain, GoesRoundToTheOtherRoot) {
  Bytes old_root = ca("old", "old", k256, k256);
  Bytes new_root = ca("new", "new", k384, k384);
  Bytes from_old = ca("int", "old", k384b, k256, 2);
  Bytes from_new = ca("int", "new", k384b, k384, 3);
  Bytes leaf = ee("int", k384c, k384b);
  Built b = build(leaf, {old_root, new_root}, {from_old, from_new}, false);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.anchor, 0u);
  b = build(leaf, {old_root, new_root}, {from_old, from_new}, true);
  EXPECT_EQ(b.result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(b.chain.failure, GCERT_CHAIN_REJECTED);
  b = build(leaf, {old_root, new_root}, {from_old, from_new}, true, 0, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.anchor, 1u);
  ASSERT_EQ(b.chain.mid_count, 1u);
  EXPECT_EQ(b.chain.mid[0], 1u);
}

/* In the search for a path without such a key, what is passed over costs the
 * one attempt its signature would have. The plain search here takes the first
 * path, under the P-256 root, and never reaches the three candidates that the
 * second search passes over. That search's bound is its own: passing it
 * refuses, or leaves the first path, and is not reported. */
TEST(P256CaChain, PoolCandidatesPassedOverCostOneAttempt) {
  std::vector<Bytes> anchors = {ca("root", "root", k384, k384), ca("root", "root", k256, k256)};
  Bytes under_p256 = ca("int", "root", k384b, k256, 1);
  Bytes good = ca("int", "root", k384b, k384, 9);
  std::vector<Bytes> pool = {under_p256, ca("int", "root", k256, k384, 2),
      ca("int", "root", k256b, k384, 3), ca("int", "root", k256c, k384, 4), good};
  Bytes leaf = ee("int", k384c, k384b);
  /* The first: its signature, one anchor that did not sign it, the other and
   * the path's validation. */
  ASSERT_EQ(build(leaf, anchors, pool, false, 4).result, GCERT_OK);
  Built b = build(leaf, anchors, pool, false, 9, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.mid[0], 4u);
  b = build(leaf, anchors, pool, false, 8, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.mid[0], 0u);
  b = build(leaf, anchors, pool, true, 8, true);
  EXPECT_EQ(b.result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(b.chain.failure, GCERT_CHAIN_REJECTED);
}

/* A refused anchor costs the same one attempt. */
TEST(P256CaChain, AnchorsPassedOverCostOneAttempt) {
  std::vector<Bytes> anchors = {ca("root", "root", k256, k256), ca("root", "root", k256b, k256b),
      ca("root", "root", k256c, k256c), ca("root", "root", k384, k384)};
  std::vector<Bytes> pool = {ca("int", "root", k384b, k256, 1),
      ca("int", "root", k384b, k384, 9)};
  Bytes leaf = ee("int", k384c, k384b);
  ASSERT_EQ(build(leaf, anchors, pool, false, 3).result, GCERT_OK);
  Built b = build(leaf, anchors, pool, false, 11, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.mid[0], 1u);
  EXPECT_EQ(b.chain.anchor, 3u);
  b = build(leaf, anchors, pool, false, 10, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.mid[0], 0u);
}

/* At no bound does either setting find a path that the search without it does
 * not: candidates that sign, candidates that do not, and refused anchors. */
TEST(P256CaChain, NoBoundOnAttemptsLetsRefusingFindMore) {
  std::vector<Bytes> anchors = {ca("root", "root", k256, k256), ca("root", "root", k384, k384)};
  std::vector<Bytes> pool = {
      /* Signs the leaf, under the P-256 root: the first path without the
       * setting. */
      ca("int", "root", k384b, k256, 2),
      ca("int", "root", k256b, k384, 3),
      ca("int", "root", k384b, k384, 4),
  };
  Bytes leaf = ee("int", k384c, k384b);
  size_t both = 0;
  for (uint32_t attempts = 1; attempts <= 12; attempts++) {
    SCOPED_TRACE(attempts);
    const GCERT_Result off = build(leaf, anchors, pool, false, attempts).result;
    const GCERT_Result on = build(leaf, anchors, pool, true, attempts, true).result;
    if (on == GCERT_OK) {
      EXPECT_EQ(off, GCERT_OK);
      both++;
    }
  }
  EXPECT_GT(both, 0u);
}

/* A P-256 candidate with an expensive subtree that leads nowhere, tried before
 * the one good path. Passing it over costs far less than searching under it,
 * so a search that refuses as it goes gets to the good path at bounds where the
 * plain search does not. Neither setting may. */
TEST(P256CaChain, ARefusedSubtreeDoesNotFreeAttempts) {
  Bytes root = ca("root", "root", k384, k384);
  std::vector<Bytes> pool = {
      ca("int", "y", k384b, k256b, 2),   /* signed by y, a P-256 CA */
      ca("y", "z", k256b, k384c, 3),
  };
  for (unsigned serial = 10; serial < 17; serial++) {
    pool.push_back(ca("z", "nowhere", k384c, k384d, serial));
  }
  pool.push_back(ca("int", "root", k384b, k384, 4));
  Bytes leaf = ee("int", k384d, k384b);
  size_t limited = 0;
  size_t found = 0;
  for (uint32_t attempts = 1; attempts <= 40; attempts++) {
    SCOPED_TRACE(attempts);
    const Built off = build(leaf, {root}, pool, false, attempts);
    limited += off.result == GCERT_ERR_LIMIT;
    found += off.result == GCERT_OK;
    for (bool refuse : {false, true}) {
      const Built on = build(leaf, {root}, pool, refuse, attempts, true);
      EXPECT_EQ(on.result, off.result);
      EXPECT_EQ(on.chain.failure, off.chain.failure);
    }
    EXPECT_EQ(build(leaf, {root}, pool, true, attempts).result, off.result);
  }
  EXPECT_GT(limited, 0u);
  EXPECT_GT(found, 0u);
}

/* --- The preference ------------------------------------------------------- */

TEST(P256CaPrefer, TakesTheOtherPathAndSettlesForTheOnlyOne) {
  Bytes old_root = ca("old", "old", k256, k256);
  Bytes new_root = ca("new", "new", k384, k384);
  Bytes from_old = ca("int", "old", k384b, k256, 2);
  Bytes from_new = ca("int", "new", k384b, k384, 3);
  Bytes leaf = ee("int", k384c, k384b);
  Built b = build(leaf, {old_root, new_root}, {from_old, from_new}, false, 0, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.anchor, 1u);
  EXPECT_EQ(b.chain.mid[0], 1u);
  b = build(leaf, {old_root}, {from_old}, false, 0, true);
  ASSERT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.chain.anchor, 0u);
  EXPECT_EQ(b.chain.mid[0], 0u);
  /* Refusing is the stronger of the two. */
  EXPECT_EQ(build(leaf, {old_root}, {from_old}, true, 0, true).result, GCERT_ERR_MISMATCH);
}

/* A path is validated by gcert_x509_path_policy whichever way. */
TEST(P256CaPrefer, ThePathCheckIgnoresIt) {
  Bytes root = ca("root", "root", k256, k256);
  GCERT_PolicyInputs p = inputs(false);
  p.avoid_p256_ca_keys = 1;
  EXPECT_EQ(path(ee("root", k384, k256), {}, root, &p), GCERT_OK);
}

/* Whatever there is to find and however few the attempts, the preference
 * answers as the search without it does, and fails as it does. */
TEST(P256CaPrefer, NeverChangesTheAnswer) {
  Bytes r256 = ca("root", "root", k256, k256);
  Bytes r384 = ca("root", "root", k384, k384);
  Bytes under256 = ca("int", "root", k384b, k256, 2);
  Bytes under384 = ca("int", "root", k384b, k384, 4);
  Bytes decoy = ca("int", "root", k256b, k384, 3);
  Bytes leaf = ee("int", k384c, k384b);
  const std::vector<std::vector<Bytes>> anchors = {{r256}, {r384}, {r256, r384}, {r384, r256}};
  const std::vector<std::vector<Bytes>> pools = {{}, {under256}, {under384}, {decoy},
      {under256, decoy, under384}, {decoy, under256}};
  for (size_t a = 0; a < anchors.size(); a++) {
    for (size_t p = 0; p < pools.size(); p++) {
      for (uint32_t attempts = 1; attempts <= 10; attempts++) {
        SCOPED_TRACE(std::to_string(a) + "/" + std::to_string(p) + "/" + std::to_string(attempts));
        const Built off = build(leaf, anchors[a], pools[p], false, attempts);
        const Built on = build(leaf, anchors[a], pools[p], false, attempts, true);
        EXPECT_EQ(on.result, off.result);
        if (off.result != GCERT_OK) {
          EXPECT_EQ(on.chain.failure, off.chain.failure);
        }
      }
    }
  }
}

/* --- Revocation: the certificate's issuer --------------------------------- */

namespace {

GCERT_RevocationPolicy policy(bool refuse) {
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  EXPECT_EQ(p.refuse_p256_ca_keys, 0);
  p.refuse_p256_ca_keys = refuse;
  return p;
}

GCERT_Revocation crl_check(const Bytes & cert, const Bytes & issuer,
    const std::vector<Bytes> & lists, bool refuse, const Bytes & anchor = Bytes(),
    const std::vector<Bytes> & pool = {}) {
  GCERT_X509 c = x509(cert);
  GCERT_X509 i = x509(issuer);
  std::vector<GCERT_Crl> crls(lists.size());
  std::vector<GCERT_CrlCandidate> cands(lists.size());
  for (size_t k = 0; k < lists.size(); k++) {
    EXPECT_EQ(gcert_crl_parse(lists[k].data(), lists[k].size(), nullptr, &crls[k]), GCERT_OK);
    cands[k] = {&crls[k], nullptr};
  }
  std::vector<const void *> v;
  std::vector<size_t> n;
  for (const Bytes & p : pool) {
    v.push_back(p.data());
    n.push_back(p.size());
  }
  GCERT_RevocationPolicy p = policy(refuse);
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  opt.anchor = anchor.empty() ? nullptr : anchor.data();
  opt.anchor_len = anchor.size();
  opt.pool = v.empty() ? nullptr : v.data();
  opt.pool_lens = n.empty() ? nullptr : n.data();
  opt.pool_count = v.size();
  GCERT_Revocation r;
  EXPECT_EQ(gcert_crl_check(&c, &i, cands.data(), cands.size(), &opt, kNow, &r), GCERT_OK);
  return r;
}

Bytes list_of(const std::string & issuer, const Key & signer,
    const std::vector<unsigned> & revoked = {}, int64_t good_for = pki::kDay) {
  crlb::Crl c;
  c.next_update = kNow + good_for;
  c.issuer = pki::name(issuer);
  c.signer = signer;
  for (unsigned s : revoked) {
    c.entries.push_back(crlb::entry(s, 1));
  }
  return crlb::build(c);
}

Bytes response(const Bytes & issuer, const Bytes & cert, const Key & signer, bool revoked,
    const Bytes & responder = Bytes()) {
  GCERT_X509 i = x509(issuer);
  GCERT_X509 c = x509(cert);
  ocspb::Response r;
  if (responder.empty()) {
    r.responder_id = ocspb::by_subject(i);
  } else {
    GCERT_X509 who = x509(responder);
    r.responder_id = ocspb::by_subject(who);
    r.certs = {responder};
  }
  ocspb::Single s = ocspb::single_for(i, c);
  if (revoked) {
    s.status = GCERT_OCSP_REVOKED;
    s.reason = 1;
  }
  r.singles = {s};
  r.signer = signer;
  return ocspb::build(r);
}

GCERT_Revocation ocsp_check(const Bytes & der, const Bytes & issuer, const Bytes & cert,
    bool refuse, const Bytes & local = Bytes()) {
  GCERT_X509 i = x509(issuer);
  GCERT_X509 c = x509(cert);
  GCERT_Ocsp ocsp;
  EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  GCERT_RevocationPolicy p = policy(refuse);
  GCERT_OcspOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  GCERT_X509 who;
  GCERT_OcspLocalResponder mine = {&who, nullptr};
  if (!local.empty()) {
    who = x509(local);
    opt.local_responders = &mine;
    opt.local_count = 1;
  }
  GCERT_Revocation r;
  EXPECT_EQ(gcert_ocsp_check(&ocsp, &i, &c, kNow, &opt, &r), GCERT_OK);
  return r;
}

void expect_status(const GCERT_Revocation & r, GCERT_RevocationStatus status,
    GCERT_RevocationReason reason, const std::string & what) {
  EXPECT_EQ(r.status, status) << what;
  EXPECT_EQ(r.reason, reason) << what;
}

Bytes responder(const std::string & issuer, const Key & key, const Key & signer) {
  return pki::raw_cert(pki::name("responder"), pki::name(issuer), key, signer,
      {ocspb::eku_extension({ocspb::kOidOcspSigning}), ocspb::nocheck_extension()}, 8);
}

} /* namespace */

TEST(P256CaRevocation, TheIssuersList) {
  for (const Key * key : {&k256, &k384}) {
    const bool p256 = key == &k256;
    Bytes issuer = ca("ca", "ca", *key, *key);
    Bytes cert = ee("ca", k256b, *key);
    Bytes clean = list_of("ca", *key);
    Bytes naming = list_of("ca", *key, {5});
    for (bool refuse : {false, true}) {
      SCOPED_TRACE(std::string(p256 ? "P-256" : "P-384") + (refuse ? ", refusing" : ""));
      const bool refused = p256 && refuse;
      expect_status(crl_check(cert, issuer, {clean}, refuse),
          refused ? GCERT_REVOCATION_UNUSABLE : GCERT_REVOCATION_GOOD,
          refused ? GCERT_REVOCATION_KEY_REFUSED : GCERT_REVOCATION_NONE, "not listed");
      expect_status(crl_check(cert, issuer, {naming}, refuse), GCERT_REVOCATION_REVOKED,
          GCERT_REVOCATION_NONE, "listed");
    }
  }
}

TEST(P256CaRevocation, TheIssuersOwnOcspAnswer) {
  for (const Key * key : {&k256, &k384}) {
    const bool p256 = key == &k256;
    Bytes issuer = ca("ca", "ca", *key, *key);
    Bytes cert = ee("ca", k384b, *key);
    for (bool refuse : {false, true}) {
      SCOPED_TRACE(std::string(p256 ? "P-256" : "P-384") + (refuse ? ", refusing" : ""));
      const bool refused = p256 && refuse;
      expect_status(ocsp_check(response(issuer, cert, *key, false), issuer, cert, refuse),
          refused ? GCERT_REVOCATION_UNUSABLE : GCERT_REVOCATION_GOOD,
          refused ? GCERT_REVOCATION_KEY_REFUSED : GCERT_REVOCATION_NONE, "good");
      expect_status(ocsp_check(response(issuer, cert, *key, true), issuer, cert, refuse),
          GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE, "revoked");
    }
  }
}

/* The issuer's key certified the responder, so a refused issuer's responder
 * calls nothing good; a responder's own key is no CA key. */
TEST(P256CaRevocation, ADelegatedResponder) {
  Bytes issuer = ca("ca", "ca", k256, k256);
  Bytes cert = ee("ca", k384, k256);
  Bytes who = responder("ca", kEd, k256);
  expect_status(ocsp_check(response(issuer, cert, kEd, false, who), issuer, cert, false),
      GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE, "default");
  expect_status(ocsp_check(response(issuer, cert, kEd, false, who), issuer, cert, true),
      GCERT_REVOCATION_UNUSABLE, GCERT_REVOCATION_KEY_REFUSED, "under a P-256 CA");
  expect_status(ocsp_check(response(issuer, cert, kEd, true, who), issuer, cert, true),
      GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE, "revoked under a P-256 CA");

  issuer = ca("ca", "ca", k384, k384);
  cert = ee("ca", k384b, k384);
  who = responder("ca", k256, k384);
  expect_status(ocsp_check(response(issuer, cert, k256, false, who), issuer, cert, true),
      GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE, "a P-256 responder under a P-384 CA");
}

TEST(P256CaRevocation, ALocalResponderRestsOnTheCaller) {
  Bytes issuer = ca("ca", "ca", k256, k256);
  Bytes cert = ee("ca", k384, k256);
  Bytes mine = responder("elsewhere", k256b, k256b);
  expect_status(ocsp_check(response(issuer, cert, k256b, false, mine), issuer, cert, true, mine),
      GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE, "trusted locally");
}

/* --- Revocation: a CRL issuer that is not the certificate's issuer -------- */

namespace {

/* root -> ca -> leaf, and an indirect CRL issuer whose list the leaf's
 * distribution point names, certified by root or by an intermediate under
 * root. Every certificate has its list. */
struct Indirect {
  Key root_key, ca_key, mid_key, signer_key;
  bool through_mid = false;
  Bytes root, ca_cert, mid, signer, leaf;

  Indirect(const Key & r, const Key & s, const Key * m = nullptr, const Key & c = k384d)
      : root_key(r), ca_key(c), mid_key(m != nullptr ? *m : r), signer_key(s),
        through_mid(m != nullptr) {
    root = ca("root", "root", root_key, root_key);
    ca_cert = ca("ca", "root", ca_key, root_key, 2);
    mid = ca("mid", "root", mid_key, root_key, 3);
    signer = pki::raw_cert(pki::name("signer"), pki::name(through_mid ? "mid" : "root"),
        signer_key, through_mid ? mid_key : root_key, {crlb::ku_extension(crlb::kKuCrlSign)}, 4);
    crlb::Dp dp;
    dp.name = crlb::full({pki::gn_uri("http://signer.example/crl")});
    dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("signer"))});
    leaf = ee("ca", kEd, ca_key, 5, {crlb::cdp_extension({dp})});
  }

  /* How long after the check the signer's list says it is good. */
  int64_t list_for = pki::kDay;

  Bytes list(bool revoke) const {
    crlb::Crl c;
    c.next_update = kNow + list_for;
    c.issuer = pki::name("signer");
    c.signer = signer_key;
    crlb::Idp idp;
    idp.name = crlb::full({pki::gn_uri("http://signer.example/crl")});
    idp.indirect = true;
    c.extensions = {crlb::idp_ext(idp)};
    if (revoke) {
      crlb::Entry e = crlb::entry(5, 1);
      e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
      c.entries = {e};
    }
    return crlb::build(c);
  }

  std::vector<Bytes> lists(bool revoke) const {
    std::vector<Bytes> v = {list(revoke), list_of("root", root_key)};
    if (through_mid) {
      v.push_back(list_of("mid", mid_key));
    }
    return v;
  }

  GCERT_Revocation check(bool revoke, bool refuse) const {
    std::vector<Bytes> pool = {ca_cert, signer};
    if (through_mid) {
      pool.push_back(mid);
    }
    return crl_check(leaf, ca_cert, lists(revoke), refuse, root, pool);
  }
};

void expect_indirect(const Indirect & w, bool refused, const char * what) {
  SCOPED_TRACE(what);
  expect_status(w.check(false, false), GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE, "default");
  expect_status(w.check(true, false), GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE,
      "default, listed");
  expect_status(w.check(false, true),
      refused ? GCERT_REVOCATION_UNUSABLE : GCERT_REVOCATION_GOOD,
      refused ? GCERT_REVOCATION_SIGNER : GCERT_REVOCATION_NONE, "refusing");
  expect_status(w.check(true, true), GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE,
      "refusing, listed");
}

} /* namespace */

TEST(P256CaRevocation, AnIndirectIssuersKeyAndPath) {
  expect_indirect(Indirect(k384, k384b), false, "no P-256");
  expect_indirect(Indirect(k384, k256), true, "the CRL issuer's own key");
  expect_indirect(Indirect(k384, k384b, &k256), true, "an intermediate of its path");
  /* The whole world under it too: its status, and the certificate's CA, come
   * from the refused anchor, and the revocation still counts. */
  expect_indirect(Indirect(k256, k384b), true, "the anchor");
}

/* Two certificates for one signing key: the path through the P-256
 * intermediate is listed first, and the other one is taken. */
TEST(P256CaRevocation, ASignerWithAnotherPath) {
  Indirect w(k384, k384b, &k256);
  Bytes direct = pki::raw_cert(pki::name("signer"), pki::name("root"), w.signer_key, w.root_key,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 6);
  expect_status(crl_check(w.leaf, w.ca_cert, w.lists(false), true, w.root,
      {w.ca_cert, w.signer, w.mid, direct}), GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE, "");
}

/* The anchor as the CRL issuer of a certificate another CA issued. */
TEST(P256CaRevocation, TheAnchorSignsTheList) {
  for (const Key * root_key : {&k256, &k384}) {
    const bool p256 = root_key == &k256;
    SCOPED_TRACE(p256 ? "P-256" : "P-384");
    Bytes root = ca("root", "root", *root_key, *root_key);
    Bytes mid = ca("ca", "root", k384b, *root_key, 2);
    crlb::Dp dp;
    dp.name = crlb::full({pki::gn_uri("http://root.example/crl")});
    dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("root"))});
    Bytes leaf = ee("ca", kEd, k384b, 5, {crlb::cdp_extension({dp})});
    auto list = [&](bool revoke) {
      crlb::Crl c;
      c.issuer = pki::name("root");
      c.signer = *root_key;
      crlb::Idp idp;
      idp.name = dp.name;
      idp.indirect = true;
      c.extensions = {crlb::idp_ext(idp)};
      if (revoke) {
        crlb::Entry e = crlb::entry(5, 1);
        e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
        c.entries = {e};
      }
      return crlb::build(c);
    };
    for (bool refuse : {false, true}) {
      const bool refused = p256 && refuse;
      expect_status(crl_check(leaf, mid, {list(false)}, refuse, root, {mid, root}),
          refused ? GCERT_REVOCATION_UNUSABLE : GCERT_REVOCATION_GOOD,
          refused ? GCERT_REVOCATION_SIGNER : GCERT_REVOCATION_NONE, "not listed");
      expect_status(crl_check(leaf, mid, {list(true)}, refuse, root, {mid, root}),
          GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE, "listed");
    }
  }
}

/* --- The path check ------------------------------------------------------- */

namespace {

struct Verdict {
  GCERT_PathVerdict verdict;
  GCERT_OutcomeStatus status;
  GCERT_RevocationReason reason;
  int bad_staple;
};

/* The leaf's outcome of a check of @p certs (leaf first, anchor last) with
 * one staple for the leaf, or fetched lists. */
Verdict check_path(const std::vector<Bytes> & certs, const Bytes & staple,
    const std::vector<Bytes> & lists, const std::vector<Bytes> & pool, bool refuse) {
  std::vector<GCERT_X509> path;
  for (const Bytes & c : certs) {
    path.push_back(x509(c));
  }
  GCERT_RevocationAnswer stapled = {0, GCERT_EVIDENCE_OCSP, staple.data(), staple.size(),
      nullptr, 0};
  std::vector<GCERT_RevocationAnswer> fetched;
  for (const Bytes & l : lists) {
    fetched.push_back({0, GCERT_EVIDENCE_CRL, l.data(), l.size(), nullptr, 0});
  }
  std::vector<const void *> v;
  std::vector<size_t> n;
  for (const Bytes & p : pool) {
    v.push_back(p.data());
    n.push_back(p.size());
  }
  GCERT_RevocationPolicy p = policy(refuse);
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = path.data();
  in.path_len = path.size();
  in.staples = staple.empty() ? nullptr : &stapled;
  in.staple_count = staple.empty() ? 0 : 1;
  in.fetched = fetched.empty() ? nullptr : fetched.data();
  in.fetched_count = fetched.size();
  in.pool = v.empty() ? nullptr : v.data();
  in.pool_lens = n.empty() ? nullptr : n.data();
  in.pool_count = v.size();
  in.policy = &p;
  in.scope = GCERT_SCOPE_LEAF;
  GCERT_RevocationResult * out = nullptr;
  Verdict result = {GCERT_PATH_CHECKED, GCERT_OUTCOME_UNCHECKED, GCERT_REVOCATION_NONE, 0};
  EXPECT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_OK);
  if (out != nullptr) {
    result = {out->verdict, out->outcomes[0].status, out->outcomes[0].reason,
        out->outcomes[0].bad_staple};
    gcert_revocation_result_free(out);
  }
  return result;
}

} /* namespace */

TEST(P256CaRevPath, AStapleAndAList) {
  Bytes issuer = ca("ca", "ca", k256, k256);
  Bytes cert = ee("ca", k384, k256);
  Bytes good = response(issuer, cert, k256, false);
  Bytes revoked = response(issuer, cert, k256, true);

  Verdict v = check_path({cert, issuer}, good, {}, {}, false);
  EXPECT_EQ(v.verdict, GCERT_PATH_CHECKED);
  v = check_path({cert, issuer}, good, {}, {}, true);
  EXPECT_EQ(v.verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(v.status, GCERT_OUTCOME_BAD_STAPLE);
  EXPECT_EQ(v.reason, GCERT_REVOCATION_KEY_REFUSED);
  v = check_path({cert, issuer}, revoked, {}, {}, true);
  EXPECT_EQ(v.verdict, GCERT_PATH_REVOKED);

  v = check_path({cert, issuer}, {}, {list_of("ca", k256)}, {}, false);
  EXPECT_EQ(v.verdict, GCERT_PATH_CHECKED);
  v = check_path({cert, issuer}, {}, {list_of("ca", k256)}, {}, true);
  EXPECT_EQ(v.verdict, GCERT_PATH_UNCHECKED_HARD);
  EXPECT_EQ(v.reason, GCERT_REVOCATION_KEY_REFUSED);
  v = check_path({cert, issuer}, {}, {list_of("ca", k256, {5})}, {}, true);
  EXPECT_EQ(v.verdict, GCERT_PATH_REVOKED);
}

/* The path check's own way to a CRL issuer, with the pool it was handed. */
TEST(P256CaRevPath, AnIndirectList) {
  struct Case {
    Indirect w;
    const char * what;
  } cases[] = {{Indirect(k384, k256), "the CRL issuer's own key"},
      {Indirect(k384, k384b, &k256), "an intermediate of its path"},
      {Indirect(k256, k384b), "the anchor"}};
  for (const Case & c : cases) {
    SCOPED_TRACE(c.what);
    const Indirect & w = c.w;
    std::vector<Bytes> certs = {w.leaf, w.ca_cert, w.root};
    std::vector<Bytes> pool = {w.signer};
    if (w.through_mid) {
      pool.push_back(w.mid);
    }
    EXPECT_EQ(check_path(certs, {}, w.lists(false), pool, false).verdict, GCERT_PATH_CHECKED);
    Verdict v = check_path(certs, {}, w.lists(false), pool, true);
    EXPECT_EQ(v.verdict, GCERT_PATH_UNCHECKED_HARD);
    EXPECT_EQ(v.status, GCERT_OUTCOME_UNCHECKED);
    EXPECT_EQ(check_path(certs, {}, w.lists(true), pool, true).verdict, GCERT_PATH_REVOKED);
  }
}

/* --- Turning it on only takes away ---------------------------------------- */

namespace {

/* One check of a whole path, with fetched lists. */
struct Whole {
  GCERT_RevocationResult * out = nullptr;
  uint32_t max_checks = 0;
  ~Whole() { gcert_revocation_result_free(out); }
  void go(const std::vector<Bytes> & certs, const std::vector<Bytes> & lists,
      const std::vector<Bytes> & pool, const std::vector<std::pair<size_t, Bytes>> & staples,
      bool refuse, bool soft, int64_t now, GCERT_RevocationStore * store) {
    std::vector<GCERT_X509> path;
    for (const Bytes & c : certs) {
      path.push_back(x509(c));
    }
    std::vector<GCERT_RevocationAnswer> fetched;
    for (const Bytes & l : lists) {
      fetched.push_back({0, GCERT_EVIDENCE_CRL, l.data(), l.size(), nullptr, 0});
    }
    std::vector<GCERT_RevocationAnswer> stapled;
    for (const auto & s : staples) {
      stapled.push_back({s.first, GCERT_EVIDENCE_OCSP, s.second.data(), s.second.size(), nullptr,
          0});
    }
    std::vector<const void *> v;
    std::vector<size_t> n;
    for (const Bytes & p : pool) {
      v.push_back(p.data());
      n.push_back(p.size());
    }
    GCERT_RevocationPolicy p = policy(refuse);
    p.soft_fail = soft;
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = path.data();
    in.path_len = path.size();
    in.fetched = fetched.empty() ? nullptr : fetched.data();
    in.fetched_count = fetched.size();
    in.staples = stapled.empty() ? nullptr : stapled.data();
    in.staple_count = stapled.size();
    in.pool = v.empty() ? nullptr : v.data();
    in.pool_lens = n.empty() ? nullptr : n.data();
    in.pool_count = v.size();
    in.policy = &p;
    in.store = store;
    in.scope = GCERT_SCOPE_PATH;
    in.max_revocation_checks = max_checks;
    gcert_revocation_result_free(out);
    out = nullptr;
    ASSERT_EQ(gcert_revocation_check_path(&in, now, &out), GCERT_OK);
  }
};

/* A certificate whose status is kept by the indirect CRL issuer "signer". */
Bytes pointed(const std::string & subject, const std::string & issuer, const Key & key,
    const Key & signer, unsigned serial, bool is_ca) {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://signer.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("signer"))});
  std::vector<Bytes> extensions = {crlb::cdp_extension({dp})};
  if (is_ca) {
    extensions.insert(extensions.begin(), pki::ca_extension());
  }
  return pki::raw_cert(pki::name(subject), pki::name(issuer), key, signer, extensions, serial);
}

/* signer's list, naming serial @p serial of issuer @p of unless it is 0. */
Bytes indirect_list(const Key & signer, const std::string & of, unsigned serial) {
  crlb::Crl c;
  c.issuer = pki::name("signer");
  c.signer = signer;
  c.next_update = kNow + 400 * pki::kDay;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://signer.example/crl")});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  if (serial != 0) {
    crlb::Entry e = crlb::entry(serial, 1);
    e.cert_issuer = crlb::names({pki::gn_dir(pki::name(of))});
    c.entries = {e};
  }
  return crlb::build(c);
}

Bytes long_list(const std::string & issuer, const Key & signer,
    const std::vector<unsigned> & revoked = {}) {
  crlb::Crl c;
  c.issuer = pki::name(issuer);
  c.signer = signer;
  c.next_update = kNow + 400 * pki::kDay;
  for (unsigned s : revoked) {
    c.entries.push_back(crlb::entry(s, 1));
  }
  return crlb::build(c);
}

Bytes crl_signer(const std::string & issuer, const Key & key, const Key & by, unsigned serial,
    int64_t not_after = kNow + 30 * pki::kDay) {
  return pki::raw_cert(pki::name("signer"), pki::name(issuer), key, by,
      {crlb::ku_extension(crlb::kKuCrlSign)}, serial, kNow - 30 * pki::kDay, not_after);
}

} /* namespace */

/* root -> int -> leaf, int revoked by an indirect CRL issuer under root. int's
 * key holder names the leaf as the root, allows it cRLSign, and signs a "root"
 * list with it that revokes the CRL issuer. That must not remove int's
 * revocation, whichever key the CRL issuer has and whatever is refused. */
TEST(P256CaRevPath, ALowerCertificateCannotRidTheSignerOfItsStanding) {
  for (const Key * sk : {&k384b, &k256}) {
    Bytes root = ca("root", "root", k384, k384);
    Bytes signer = crl_signer("root", *sk, k384, 4);
    Bytes mid = pointed("int", "root", k384d, k384, 2, true);
    Bytes leaf = pki::raw_cert(pki::name("root"), pki::name("int"), k384c, k384d,
        {crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature)}, 5);
    std::vector<Bytes> lists = {indirect_list(*sk, "root", 2), long_list("root", k384),
        long_list("int", k384d)};
    for (bool forged : {false, true}) {
      if (forged) {
        lists.push_back(long_list("root", k384c, {4}));
      }
      for (bool refuse : {false, true}) {
        for (bool soft : {false, true}) {
          SCOPED_TRACE(std::string(sk == &k256 ? "P-256" : "P-384") + (refuse ? " refuse" : "") +
              (forged ? " forged" : "") + (soft ? " soft" : ""));
          Whole w;
          w.go({leaf, mid, root}, lists, {signer}, {}, refuse, soft, kNow, nullptr);
          ASSERT_NE(w.out, nullptr);
          EXPECT_EQ(w.out->verdict, GCERT_PATH_REVOKED);
          EXPECT_EQ(w.out->outcomes[1].status, GCERT_OUTCOME_REVOKED);
        }
      }
    }
  }
}

/* A permanent revocation by an indirect issuer, kept in a store, holds after
 * that issuer's certificate has ended. */
TEST(P256CaRevPath, APermanentRevocationOutlivesARefusedSigner) {
  for (const Key * sk : {&k384b, &k256}) {
    Bytes root = ca("root", "root", k384, k384);
    Bytes signer = crl_signer("root", *sk, k384, 4, kNow + 2 * pki::kDay);
    Bytes mid = ca("ca", "root", k384d, k384, 2);
    Bytes leaf = pointed("leaf", "ca", k384c, k384d, 5, false);
    std::vector<Bytes> lists = {indirect_list(*sk, "ca", 5), long_list("root", k384),
        long_list("ca", k384d)};
    for (bool refuse : {false, true}) {
      SCOPED_TRACE(std::string(sk == &k256 ? "P-256" : "P-384") + (refuse ? " refuse" : ""));
      GCERT_RevocationStore * store = nullptr;
      ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
      Whole w;
      w.go({leaf, mid, root}, lists, {signer}, {}, refuse, false, kNow, store);
      ASSERT_NE(w.out, nullptr);
      EXPECT_EQ(w.out->outcomes[0].status, GCERT_OUTCOME_REVOKED);
      w.go({leaf, mid, root}, {}, {signer}, {}, refuse, false, kNow + 3 * pki::kDay, store);
      ASSERT_NE(w.out, nullptr);
      EXPECT_EQ(w.out->outcomes[0].status, GCERT_OUTCOME_REVOKED);
      gcert_revstore_free(store);
    }
  }
}

/* The CA's own list says good with a key that is refused. A CRL issuer with
 * another key would serve instead, but it is revoked, by a list of a P-256 key
 * the root keeps for signing lists. Refusing that key does not bring the CRL
 * issuer back. */
TEST(P256CaRevocation, ARevocationByARefusedKeyStillBarsItsCrlIssuer) {
  Bytes root = ca("root", "root", k384, k384);
  Bytes issuer = ca("ca", "root", k256, k384, 2);
  Bytes list_key = pki::raw_cert(pki::name("root"), pki::name("root"), k256b, k384,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 7);
  Bytes signer = crl_signer("root", k384c, k384, 6);
  crlb::Dp own;
  own.name = crlb::full({pki::gn_uri("http://ca.example/crl")});
  crlb::Dp other;
  other.name = crlb::full({pki::gn_uri("http://signer.example/crl")});
  other.crl_issuer = crlb::names({pki::gn_dir(pki::name("signer"))});
  Bytes leaf = ee("ca", kEd, k256, 5, {crlb::cdp_extension({own, other})});
  std::vector<Bytes> lists = {list_of("ca", k256), indirect_list(k384c, "ca", 0),
      list_of("root", k384), list_of("root", k256b, {6})};
  std::vector<Bytes> pool = {issuer, signer, list_key};
  expect_status(crl_check(leaf, issuer, lists, false, root, pool), GCERT_REVOCATION_GOOD,
      GCERT_REVOCATION_NONE, "off");
  GCERT_Revocation on = crl_check(leaf, issuer, lists, true, root, pool);
  EXPECT_EQ(on.status, GCERT_REVOCATION_UNUSABLE);
  /* Without that revocation the CRL issuer serves. */
  lists.back() = list_of("root", k256b);
  expect_status(crl_check(leaf, issuer, lists, true, root, pool), GCERT_REVOCATION_GOOD,
      GCERT_REVOCATION_NONE, "not revoked");
}

/* Every combination of who has a P-256 key, how the CRL issuer is certified,
 * what each list and staple says, and a second look from the store after the
 * CRL issuer has ended: with the setting nothing is accepted that was not
 * without it, every revocation is the same, and the store holds the same. */
TEST(P256CaRevPath, SweepOfCrlIssuerTopologies) {
  const Key & other = kEd;  /* a key that is not refused, and fast */
  const Key intk = pki::key(0x31);
  const Key leafk = pki::key(0x32);
  size_t compared = 0;
  size_t downgraded = 0;
  size_t revoked = 0;
  for (unsigned bits = 0; bits < (1u << 10); bits++) {
    const bool p_root = bits & 1u;
    const bool p_signer = bits & 2u;
    const bool through_mid = bits & 4u;
    const bool second_path = bits & 8u;
    const bool int_listed = bits & 16u;
    const bool signer_listed = bits & 32u;
    const bool leaf_listed = bits & 64u;
    const bool forged = bits & 128u;
    const bool staple_int = bits & 256u;
    const bool soft = bits & 512u;
    if (second_path && !through_mid) {
      continue;
    }
    for (bool p_mid : {false, true}) {
      if (p_mid && !through_mid) {
        continue;
      }
      SCOPED_TRACE("bits " + std::to_string(bits) + (p_mid ? " p256 mid" : ""));
      const Key & rk = p_root ? k256 : other;
      const Key & sk = p_signer ? k256b : k384b;
      const Key & mk = p_mid ? k256c : k384c;
      Bytes root = ca("root", "root", rk, rk);
      Bytes mid = ca("mid", "root", mk, rk, 3);
      Bytes signer = crl_signer(through_mid ? "mid" : "root", sk, through_mid ? mk : rk, 4,
          kNow + 2 * pki::kDay);
      Bytes direct = crl_signer("root", sk, rk, 6, kNow + 2 * pki::kDay);
      Bytes intermediate = pointed("int", "root", intk, rk, 2, true);
      Bytes leaf = pki::raw_cert(pki::name("root"), pki::name("int"), leafk, intk,
          {crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature)}, 5);
      std::vector<Bytes> pool = {signer};
      std::vector<Bytes> lists = {indirect_list(sk, "root", int_listed ? 2 : 0),
          long_list("root", rk, signer_listed ? std::vector<unsigned>{4} : std::vector<unsigned>{}),
          long_list("int", intk, leaf_listed ? std::vector<unsigned>{5} : std::vector<unsigned>{})};
      if (through_mid) {
        pool.push_back(mid);
        lists.push_back(long_list("mid", mk));
      }
      if (second_path) {
        pool.push_back(direct);
      }
      if (forged) {
        lists.push_back(long_list("root", leafk, {4, 6}));
      }
      std::vector<std::pair<size_t, Bytes>> staples;
      if (staple_int) {
        staples.push_back({1, response(root, intermediate, rk, false)});
      }
      GCERT_RevocationStore * stores[2] = {nullptr, nullptr};
      for (GCERT_RevocationStore *& s : stores) {
        ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
      }
      const std::vector<Bytes> none;
      for (int look = 0; look < 2; look++) {
        SCOPED_TRACE(look);
        Whole w[2];
        for (int on = 0; on < 2; on++) {
          w[on].go({leaf, intermediate, root}, look == 0 ? lists : none, pool,
              look == 0 ? staples : std::vector<std::pair<size_t, Bytes>>{}, on != 0, soft,
              kNow + look * 3 * pki::kDay, stores[on]);
          ASSERT_NE(w[on].out, nullptr);
        }
        p256cmp::outcomes(*w[0].out, *w[1].out);
        EXPECT_TRUE(p256cmp::same_stores(stores[0], stores[1]));
        compared++;
        for (size_t i = 0; i < 2; i++) {
          revoked += w[1].out->outcomes[i].status == GCERT_OUTCOME_REVOKED;
          downgraded += w[0].out->outcomes[i].status == GCERT_OUTCOME_GOOD &&
              w[1].out->outcomes[i].status != GCERT_OUTCOME_GOOD;
        }
      }
      for (GCERT_RevocationStore * s : stores) {
        gcert_revstore_free(s);
      }
    }
  }
  /* The sweep reaches both what the setting is for and what it must keep. */
  EXPECT_GT(compared, 1000u);
  EXPECT_GT(downgraded, 100u);
  EXPECT_GT(revoked, 100u);
}

/* --- What the setting may make of an outcome ------------------------------- */

namespace {

GCERT_RevocationOutcome outcome(GCERT_OutcomeStatus status, GCERT_EvidenceSource source,
    int64_t expires, const unsigned char * who = nullptr) {
  GCERT_RevocationOutcome o;
  std::memset(&o, 0, sizeof o);
  o.status = status;
  o.source = source;
  o.expires = expires;
  o.reason_code = GCERT_REVOCATION_NO_REASON;
  o.responder = who;
  o.responder_len = who != nullptr ? 1 : 0;
  return o;
}

GCERT_RevocationOutcome merged(const GCERT_RevocationOutcome & plain,
    const GCERT_RevocationOutcome & strict) {
  GCERT_RevocationOutcome out;
  gcert_refuse_merge(&plain, &strict, &out);
  return out;
}

const unsigned char kOne[] = {1};
const unsigned char kTwo[] = {2};

} /* namespace */

/* Good twice: the second reading's source with its own responder, and the
 * earlier expiry of the two. */
TEST(P256CaMerge, TheEarlierExpiryAndOneSource) {
  const auto plain = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STORE, 100, kOne);
  const auto early = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STAPLE, 50);
  GCERT_RevocationOutcome o = merged(plain, early);
  EXPECT_EQ(o.status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(o.expires, 50);
  EXPECT_EQ(o.source, GCERT_SOURCE_STAPLE);
  EXPECT_EQ(o.responder, nullptr);
  EXPECT_EQ(o.responder_len, 0u);
  const auto late = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_FETCHED, 200, kTwo);
  o = merged(plain, late);
  EXPECT_EQ(o.expires, 100);
  EXPECT_EQ(o.source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(o.responder, kTwo);
}

/* Whatever else the second reading says of a good answer takes it away, and
 * makes no revocation. */
TEST(P256CaMerge, ARevocationInTheSecondReadingOnlyTakesAway) {
  const auto plain = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STORE, 100);
  auto strict = outcome(GCERT_OUTCOME_REVOKED, GCERT_SOURCE_STORE, 90);
  strict.revoked_at = 7;
  strict.reason_code = 1;
  const GCERT_RevocationOutcome o = merged(plain, strict);
  EXPECT_EQ(o.status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(o.reason, GCERT_REVOCATION_SIGNER);
  EXPECT_EQ(o.revoked_at, 0);
  EXPECT_EQ(o.reason_code, GCERT_REVOCATION_NO_REASON);
}

/* The second reading's budget is not the check's, and is not reported as it. */
TEST(P256CaMerge, ItsBoundIsNotTheChecks) {
  const auto plain = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STORE, 100);
  auto strict = outcome(GCERT_OUTCOME_UNCHECKED, GCERT_SOURCE_NONE, 0);
  strict.reason = GCERT_REVOCATION_LIMIT;
  strict.unread = GCERT_UNREAD_REVOCATION;
  const GCERT_RevocationOutcome o = merged(plain, strict);
  EXPECT_EQ(o.status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(o.reason, GCERT_REVOCATION_KEY_REFUSED);
  EXPECT_EQ(o.unread, GCERT_UNREAD_NONE);
}

TEST(P256CaMerge, AStapleOnlyTurnsBad) {
  auto plain = outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STORE, 100);
  plain.staple_status = GCERT_STAPLE_USABLE;
  auto strict = plain;
  strict.bad_staple = 1;
  strict.staple_status = GCERT_STAPLE_BAD;
  strict.staple_reason = GCERT_REVOCATION_BAD_SIGNATURE;
  GCERT_RevocationOutcome o = merged(plain, strict);
  EXPECT_EQ(o.status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(o.bad_staple, 1);
  EXPECT_EQ(o.staple_status, GCERT_STAPLE_BAD);
  EXPECT_EQ(o.staple_reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* One it could not judge is not shown to be usable. */
  strict = plain;
  strict.staple_status = GCERT_STAPLE_UNJUDGED;
  o = merged(plain, strict);
  EXPECT_EQ(o.bad_staple, 1);
  EXPECT_EQ(o.staple_reason, GCERT_REVOCATION_KEY_REFUSED);
  /* A bad one stays as it was found, and nothing is made of a revocation. */
  auto bad = plain;
  bad.bad_staple = 1;
  bad.staple_status = GCERT_STAPLE_BAD;
  bad.staple_reason = GCERT_REVOCATION_STALE;
  o = merged(bad, plain);
  EXPECT_EQ(o.bad_staple, 1);
  EXPECT_EQ(o.staple_reason, GCERT_REVOCATION_STALE);
  const auto revoked = outcome(GCERT_OUTCOME_REVOKED, GCERT_SOURCE_STORE, 100);
  o = merged(revoked, outcome(GCERT_OUTCOME_GOOD, GCERT_SOURCE_STAPLE, 5));
  EXPECT_EQ(o.status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(o.expires, 100);
}

/* --- The same through the path check --------------------------------------- */

namespace {

/* The check without and with the setting, over two stores given the same. */
struct Both {
  Whole off;
  Whole on;
  GCERT_RevocationStore * stores[2] = {nullptr, nullptr};
  Both() {
    for (GCERT_RevocationStore *& s : stores) {
      EXPECT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
    }
  }
  ~Both() {
    for (GCERT_RevocationStore * s : stores) {
      gcert_revstore_free(s);
    }
  }
  void go(const std::vector<Bytes> & certs, const std::vector<Bytes> & lists,
      const std::vector<Bytes> & pool, const std::vector<std::pair<size_t, Bytes>> & staples,
      uint32_t max_checks = 0, int64_t now = kNow) {
    off.max_checks = max_checks;
    on.max_checks = max_checks;
    off.go(certs, lists, pool, staples, false, false, now, stores[0]);
    on.go(certs, lists, pool, staples, true, false, now, stores[1]);
    ASSERT_NE(off.out, nullptr);
    ASSERT_NE(on.out, nullptr);
    p256cmp::outcomes(*off.out, *on.out);
    EXPECT_TRUE(p256cmp::same_stores(stores[0], stores[1]));
  }
};

} /* namespace */

/* The list of a P-256 CRL issuer is good for longer than the CA's own staple.
 * With the setting the answer lasts as long as what it can rest on. */
TEST(P256CaRevPath, TheExpiryIsOfWhatItRestsOn) {
  Indirect w(k384, k256);
  w.list_for = 2 * pki::kDay;
  Both b;
  /* The CRL issuer's own status is from the root's list, which bounds it. */
  b.go({w.leaf, w.ca_cert, w.root},
      {w.list(false), list_of("root", w.root_key, {}, 3 * pki::kDay)}, {w.signer},
      {{0, response(w.ca_cert, w.leaf, w.ca_key, false)}});
  EXPECT_EQ(b.off.out->verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(b.off.out->outcomes[0].source, GCERT_SOURCE_FETCHED);
  EXPECT_EQ(b.on.out->outcomes[0].source, GCERT_SOURCE_STAPLE);
  EXPECT_LT(b.on.out->outcomes[0].expires, b.off.out->outcomes[0].expires);
}

/* The leaf is good by a CRL issuer with no P-256 key, and its staple is the
 * P-256 CA's: the certificate is good and the staple is not. */
TEST(P256CaRevPath, AStapleBadOnlyWithTheSetting) {
  Indirect w(k384, k384b, nullptr, k256);
  Both b;
  b.go({w.leaf, w.ca_cert, w.root}, w.lists(false), {w.signer},
      {{0, response(w.ca_cert, w.leaf, w.ca_key, false)}});
  EXPECT_EQ(b.off.out->verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(b.on.out->verdict, GCERT_PATH_BAD_STAPLE);
  EXPECT_EQ(b.on.out->outcomes[0].status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(b.on.out->outcomes[0].bad_staple, 1);
}

/* At every budget the check without the setting is what it was, count and all;
 * and at the count it needed, the second reading has as much again: here it
 * takes the CRL issuer's other path, which is a verification of its own. */
TEST(P256CaRevPath, TheSecondReadingHasItsOwnBudget) {
  Indirect w(k384, k384b, &k256);
  Bytes direct = pki::raw_cert(pki::name("signer"), pki::name("root"), w.signer_key, w.root_key,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 6);
  const std::vector<Bytes> certs = {w.leaf, w.ca_cert, w.root};
  const std::vector<Bytes> pool = {w.signer, w.mid, direct};
  uint32_t needed = 0;
  {
    Both b;
    b.go(certs, w.lists(false), pool, {});
    ASSERT_EQ(b.off.out->verdict, GCERT_PATH_CHECKED);
    EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
    needed = b.off.out->checks;
  }
  ASSERT_GT(needed, 0u);
  for (uint32_t max = 1; max <= needed + 2; max++) {
    SCOPED_TRACE(max);
    Both b;
    b.go(certs, w.lists(false), pool, {}, max);
    if (max >= needed) {
      EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
    }
    for (size_t i = 0; i < b.on.out->outcome_count; i++) {
      if (b.off.out->outcomes[i].status == GCERT_OUTCOME_GOOD) {
        EXPECT_NE(b.on.out->outcomes[i].reason, GCERT_REVOCATION_LIMIT);
      }
    }
  }
}

/* A second look from a store that remembers every signature spends nothing
 * without the setting, and with it takes what the store remembers along. */
TEST(P256CaRevPath, TheSecondReadingReadsWhatTheStoreRemembers) {
  Indirect w(k384, k384b);
  const std::vector<Bytes> certs = {w.leaf, w.ca_cert, w.root};
  Both b;
  b.go(certs, w.lists(false), {w.signer}, {});
  EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
  b.go(certs, {}, {w.signer}, {}, 1);
  EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
}

/* One certificate of a CRL issuer with two paths, the one found first through
 * a P-256 CA: the second reading takes the other. */
TEST(P256CaRevPath, ACrlIssuersOtherPathIsTaken) {
  Indirect w(k384, k384b, &k384c);
  Bytes hop = ca("hop", "root", k256, w.root_key, 7);
  Bytes by_hop = ca("mid", "hop", w.mid_key, k256, 8);
  std::vector<Bytes> lists = w.lists(false);
  lists.push_back(list_of("hop", k256));
  Both b;
  b.go({w.leaf, w.ca_cert, w.root}, lists, {w.signer, by_hop, hop, w.mid}, {});
  EXPECT_EQ(b.off.out->verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(b.on.out->verdict, GCERT_PATH_CHECKED);
}

/* The second reading leaves nothing in the store: with a P-256 CRL issuer
 * passed over, it tries the other certificate of the name against the stored
 * list, and a later check must not find that remembered. */
TEST(P256CaRevPath, TheSecondReadingLeavesNothingInTheStore) {
  Indirect w(k384, k256);
  Bytes other = pki::raw_cert(pki::name("signer"), pki::name("root"), k384c, w.root_key,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 6);
  const std::vector<Bytes> certs = {w.leaf, w.ca_cert, w.root};
  Both b;
  b.go(certs, w.lists(false), {w.signer}, {});
  b.go(certs, {}, {w.signer, other}, {});
  EXPECT_EQ(b.off.out->verdict, GCERT_PATH_CHECKED);
  /* Both now without the setting, and without the CRL issuer's certificate. */
  Whole later[2];
  for (int i = 0; i < 2; i++) {
    later[i].go(certs, {}, {other}, {}, false, false, kNow, b.stores[i]);
    ASSERT_NE(later[i].out, nullptr);
  }
  EXPECT_GT(later[0].out->checks, 0u);
  EXPECT_EQ(later[0].out->checks, later[1].out->checks);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
