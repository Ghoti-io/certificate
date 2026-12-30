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
 * What MD5 and SHA-1 signatures on revocation evidence are worth
 * (GCERT_RevocationPolicy::allow_sha1): MD5 nothing, SHA-1 a revocation and no
 * more unless the policy allows it. The evidence is in tests/data/weak, signed
 * by OpenSSL (tools/make-weak-fixtures.py).
 */

#include "test_helpers.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

const int64_t kNow = 1700000000;

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/weak/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

struct Cert {
  Bytes der;
  GCERT_X509 x;
  explicit Cert(const std::string & name) : der(load(name + ".der")) {
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK) << name;
  }
};

struct List {
  Bytes der;
  GCERT_Crl crl;
  explicit List(const std::string & name) : der(load(name + ".crl")) {
    EXPECT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, &crl), GCERT_OK) << name;
  }
};

GCERT_RevocationPolicy policy(int allow_sha1) {
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.allow_sha1 = allow_sha1;
  return p;
}

struct Verdict {
  GCERT_RevocationStatus status;
  GCERT_RevocationReason reason;
  int stale;
};

Verdict crls(const std::string & cert, std::initializer_list<const char *> names,
    int allow_sha1 = 0, bool with_signer = false) {
  Cert ca("ca");
  Cert c(cert);
  Cert signer("signer");
  std::vector<std::unique_ptr<List>> lists;
  std::vector<GCERT_CrlCandidate> cands;
  for (const char * n : names) {
    lists.emplace_back(new List(n));
    cands.push_back({&lists.back()->crl, nullptr});
  }
  GCERT_RevocationPolicy p = policy(allow_sha1);
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  const void * pool[1] = {signer.der.data()};
  const size_t pool_lens[1] = {signer.der.size()};
  if (with_signer) {
    opt.anchor = ca.der.data();
    opt.anchor_len = ca.der.size();
    opt.pool = pool;
    opt.pool_lens = pool_lens;
    opt.pool_count = 1;
  }
  GCERT_Revocation out;
  EXPECT_EQ(gcert_crl_check(&c.x, &ca.x, cands.data(), cands.size(), &opt, kNow, &out),
      GCERT_OK);
  return {out.status, out.reason, out.stale};
}

Verdict ocsp(const std::string & cert, const std::string & name, int allow_sha1 = 0,
    const char * responder = nullptr, const char * responder_crl = nullptr) {
  Cert ca("ca");
  Cert c(cert);
  Bytes der = load(name + ".ocsp");
  GCERT_Ocsp r;
  EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &r), GCERT_OK) << name;
  GCERT_RevocationPolicy p = policy(allow_sha1);
  GCERT_OcspOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  std::unique_ptr<Cert> handed;
  if (responder != nullptr) {
    handed.reset(new Cert(responder));
    opt.responder = &handed->x;
  }
  std::unique_ptr<List> list;
  const GCERT_Crl * one[1] = {nullptr};
  if (responder_crl != nullptr) {
    list.reset(new List(responder_crl));
    one[0] = &list->crl;
    opt.responder_crls = one;
    opt.responder_crl_count = 1;
  }
  GCERT_Revocation out;
  EXPECT_EQ(gcert_ocsp_check(&r, &ca.x, &c.x, kNow, &opt, &out), GCERT_OK);
  return {out.status, out.reason, out.stale};
}

#define EXPECT_GOOD(v) \
  do { \
    const Verdict got = (v); \
    EXPECT_EQ(got.status, GCERT_REVOCATION_GOOD) << "reason " << got.reason; \
  } while (0)
#define EXPECT_REVOKED(v) \
  do { \
    const Verdict got = (v); \
    EXPECT_EQ(got.status, GCERT_REVOCATION_REVOKED) << "reason " << got.reason; \
  } while (0)
#define EXPECT_WEAK(v) \
  do { \
    const Verdict got = (v); \
    EXPECT_EQ(got.status, GCERT_REVOCATION_UNUSABLE); \
    EXPECT_EQ(got.reason, GCERT_REVOCATION_WEAK_SIGNATURE); \
  } while (0)

} /* namespace */

TEST(WeakSignature, AListSignedWithSha1RevokesAndCallsNothingGood) {
  EXPECT_GOOD(crls("good", {"list-sha256"}));
  EXPECT_REVOKED(crls("bad", {"list-sha256"}));
  for (const char * name : {"list-sha1", "list-mgf1"}) {
    SCOPED_TRACE(name);
    EXPECT_REVOKED(crls("bad", {name}));
    EXPECT_WEAK(crls("good", {name}));
    EXPECT_GOOD(crls("good", {name}, 1));
    EXPECT_REVOKED(crls("bad", {name}, 1));
  }
}

TEST(WeakSignature, AListSignedWithMd5IsNoEvidence) {
  for (int allow : {0, 1}) {
    EXPECT_WEAK(crls("bad", {"list-md5"}, allow));
    EXPECT_WEAK(crls("good", {"list-md5"}, allow));
  }
}

TEST(WeakSignature, ADeltaSignedWithSha1LiftsNoHold) {
  EXPECT_GOOD(crls("bad", {"hold-sha256", "delta-lift-sha256"}));
  EXPECT_REVOKED(crls("bad", {"hold-sha256", "delta-lift-sha1"}));
  EXPECT_GOOD(crls("bad", {"hold-sha256", "delta-lift-sha1"}, 1));
  EXPECT_REVOKED(crls("bad", {"hold-sha256", "delta-lift-md5"}));
  EXPECT_REVOKED(crls("bad", {"hold-sha256", "delta-lift-md5"}, 1));
}

TEST(WeakSignature, ADeltaSignedWithSha1AddsRevocations) {
  for (const char * list : {"list-sha256", "list-sha1"}) {
    SCOPED_TRACE(list);
    EXPECT_REVOKED(crls("good", {list, "delta-add-sha256"}));
    EXPECT_REVOKED(crls("good", {list, "delta-add-sha1"}));
  }
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-add-md5"}));
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha256"}));
  EXPECT_WEAK(crls("good", {"list-sha256", "delta-empty-sha1"}));
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha1"}, 1));
}

TEST(WeakSignature, ADeltaSignedWithSha1KeepsNoStaleListInForce) {
  EXPECT_GOOD(crls("good", {"old-sha256", "delta-empty-sha256"}));
  EXPECT_EQ(crls("good", {"old-sha256"}).status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(crls("good", {"old-sha256", "delta-empty-sha1"}).status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_GOOD(crls("good", {"old-sha256", "delta-empty-sha1"}, 1));
  /* What it revokes is then read as from a stale list, and not otherwise. */
  EXPECT_EQ(crls("bad", {"old-sha256", "delta-empty-sha256"}).stale, 0);
  const Verdict kept = crls("bad", {"old-sha256", "delta-empty-sha1"});
  EXPECT_EQ(kept.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(kept.stale, 1);
  /* A stale weak list under a fresh strong delta stands for what it revokes. */
  EXPECT_WEAK(crls("good", {"old-sha1", "delta-empty-sha256"}));
  EXPECT_REVOKED(crls("bad", {"old-sha1", "delta-empty-sha256"}));
}

TEST(WeakSignature, AWeakListTakesNoStrongOnesPlace) {
  EXPECT_GOOD(crls("good", {"list-sha256", "empty-sha1"}));
  /* The hold the older list states stays: the newer cannot lift it. */
  EXPECT_REVOKED(crls("bad", {"hold-sha256", "empty-sha1"}));
  EXPECT_GOOD(crls("bad", {"hold-sha256", "empty-sha256"}));
  EXPECT_GOOD(crls("bad", {"hold-sha256", "empty-sha1"}, 1));
}

/* The CA's second key lists `bad`; a newer CA list lists that key's
 * certificate. When the newer list may only revoke, it does not take the second
 * key's revocations away with it. */
TEST(WeakSignature, ASignerRevokedBySha1KeepsWhatItRevokes) {
  /* "plain-sha256" is an older list of the CA's, which lists nobody. */
  EXPECT_REVOKED(crls("bad", {"by-signer", "plain-sha256"}, 0, true));
  EXPECT_GOOD(crls("bad", {"by-signer", "plain-sha256", "no-signer-sha256"}, 0, true));
  EXPECT_REVOKED(crls("bad", {"by-signer", "plain-sha256", "no-signer-sha1"}, 0, true));
  EXPECT_GOOD(crls("bad", {"by-signer", "plain-sha256", "no-signer-sha1"}, 1, true));
  /* With nothing strong about the signer, it is not known to stand. */
  const Verdict alone = crls("bad", {"by-signer", "no-signer-sha1"}, 0, true);
  EXPECT_EQ(alone.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(alone.reason, GCERT_REVOCATION_SIGNER_UNCHECKED);
}

TEST(WeakSignature, AResponseSignedWithSha1RevokesAndCallsNothingGood) {
  EXPECT_GOOD(ocsp("good", "good-sha256"));
  EXPECT_REVOKED(ocsp("bad", "revoked-sha256"));
  for (const char * how : {"sha1", "mgf1"}) {
    SCOPED_TRACE(how);
    EXPECT_WEAK(ocsp("good", std::string("good-") + how));
    EXPECT_GOOD(ocsp("good", std::string("good-") + how, 1));
    EXPECT_REVOKED(ocsp("bad", std::string("revoked-") + how));
  }
}

TEST(WeakSignature, AResponseSignedWithMd5IsNoEvidence) {
  for (int allow : {0, 1}) {
    EXPECT_WEAK(ocsp("good", "good-md5", allow));
    EXPECT_WEAK(ocsp("bad", "revoked-md5", allow));
  }
}

TEST(WeakSignature, AResponderCertifiedWithSha1MayOnlyRevoke) {
  EXPECT_GOOD(ocsp("good", "delegated-good-sha256"));
  EXPECT_REVOKED(ocsp("bad", "delegated-revoked-sha256"));
  EXPECT_WEAK(ocsp("good", "delegated-good-sha1"));
  EXPECT_GOOD(ocsp("good", "delegated-good-sha1", 1));
  EXPECT_REVOKED(ocsp("bad", "delegated-revoked-sha1"));
}

TEST(WeakSignature, AResponderCertifiedWithMd5IsNoResponder) {
  for (int allow : {0, 1}) {
    EXPECT_WEAK(ocsp("good", "delegated-good-md5", allow));
    EXPECT_WEAK(ocsp("bad", "delegated-revoked-md5", allow));
  }
}

/* A responder sends its old certificate beside its new one. */
TEST(WeakSignature, TheStrongResponderCertificateIsPreferred) {
  EXPECT_GOOD(ocsp("good", "delegated-good-both"));
  /* One handed in comes before those in the response, the weak one among
   * them. */
  EXPECT_GOOD(ocsp("good", "delegated-good-sha1", 0, "resp-sha256"));
  EXPECT_WEAK(ocsp("good", "delegated-good-sha1", 0, "resp-sha1"));
}

TEST(WeakSignature, TheRespondersOwnListIsHeldToTheSamePolicy) {
  EXPECT_GOOD(ocsp("good", "delegated-good-checked", 0, nullptr, "list-sha256"));
  const Verdict v = ocsp("good", "delegated-good-checked", 0, nullptr, "list-sha1");
  EXPECT_EQ(v.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(v.reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  EXPECT_GOOD(ocsp("good", "delegated-good-checked", 1, nullptr, "list-sha1"));
}

/* --- The path check and the store ----------------------------------------- */

namespace {

struct PathAnswer {
  GCERT_OutcomeStatus status;
  GCERT_RevocationReason reason;
};

/* The path [@p cert, ca], with @p fetched ("name.crl" or "name.ocsp") and
 * @p store. */
PathAnswer path(const std::string & cert, std::initializer_list<const char *> fetched,
    GCERT_RevocationStore * store, int allow_sha1 = 0) {
  Cert leaf(cert);
  Cert ca("ca");
  GCERT_X509 chain[2] = {leaf.x, ca.x};
  std::vector<Bytes> bytes;
  std::vector<GCERT_RevocationAnswer> answers;
  for (const char * n : fetched) {
    bytes.push_back(load(n));
  }
  for (const Bytes & b : bytes) {
    GCERT_RevocationAnswer a;
    std::memset(&a, 0, sizeof a);
    const std::string n = fetched.begin()[answers.size()];
    a.kind = n.find(".crl") == std::string::npos ? GCERT_EVIDENCE_OCSP : GCERT_EVIDENCE_CRL;
    a.der = b.data();
    a.len = b.size();
    answers.push_back(a);
  }
  GCERT_RevocationPolicy p = policy(allow_sha1);
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = chain;
  in.path_len = 2;
  in.store = store;
  in.fetched = answers.empty() ? nullptr : answers.data();
  in.fetched_count = answers.size();
  in.policy = &p;
  GCERT_RevocationResult * out = nullptr;
  EXPECT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_OK);
  PathAnswer r = {GCERT_OUTCOME_UNCHECKED, GCERT_REVOCATION_NONE};
  if (out != nullptr) {
    EXPECT_GE(out->outcome_count, 1u);
    r = {out->outcomes[0].status, out->outcomes[0].reason};
  }
  gcert_revocation_result_free(out);
  return r;
}

struct Store {
  GCERT_RevocationStore * s = nullptr;
  Store() {
    EXPECT_EQ(gcert_revstore_new(nullptr, nullptr, &s), GCERT_OK);
    EXPECT_EQ(gcert_revstore_serve(s, nullptr), GCERT_OK);
  }
  ~Store() { gcert_revstore_free(s); }
  size_t entries() {
    GCERT_RevocationStoreStats st;
    EXPECT_EQ(gcert_revstore_stats(s, &st), GCERT_OK);
    return st.entries;
  }
};

} /* namespace */

TEST(WeakSignature, ThePathCheckReportsIt) {
  Store a, b;
  EXPECT_EQ(path("good", {"good-sha256.ocsp"}, a.s).status, GCERT_OUTCOME_GOOD);
  const PathAnswer weak = path("good", {"good-sha1.ocsp"}, b.s);
  EXPECT_EQ(weak.status, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(weak.reason, GCERT_REVOCATION_WEAK_SIGNATURE);
  EXPECT_EQ(path("good", {"good-sha1.ocsp"}, b.s, 1).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(path("bad", {"revoked-sha1.ocsp"}, b.s).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(path("bad", {"list-sha1.crl"}, nullptr).status, GCERT_OUTCOME_REVOKED);
}

/* A later list that may only revoke is kept beside the list it would replace,
 * not in its place. */
TEST(WeakSignature, AWeakListDoesNotReplaceAStrongOneInAStore) {
  for (const char * newer : {"newer-sha256.crl", "newer-sha1.crl"}) {
    SCOPED_TRACE(newer);
    const bool weak = std::strstr(newer, "sha1") != nullptr;
    Store s;
    ASSERT_EQ(path("good", {"list-sha256.crl"}, s.s).status, GCERT_OUTCOME_GOOD);
    ASSERT_EQ(s.entries(), 1u);
    EXPECT_EQ(path("good", {newer}, s.s).status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(s.entries(), weak ? 2u : 1u);
  }
}

/* A revocation a SHA-1 response states is kept, and outlasts the older good
 * answer the store holds. */
TEST(WeakSignature, ARevocationSignedWithSha1StaysInAStore) {
  Store s;
  ASSERT_EQ(path("good", {"good-sha256.ocsp"}, s.s).status, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(path("good", {"revokes-good-sha1.ocsp"}, s.s).status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(path("good", {}, s.s).status, GCERT_OUTCOME_REVOKED);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
