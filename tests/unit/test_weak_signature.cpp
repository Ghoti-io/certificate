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

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <map>
#include <memory>
#include <string>
#include <utility>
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
  int weak;
  int permanent;
  int64_t revoked_at;
  int reason_code;
};

Verdict verdict(const GCERT_Revocation & r) {
  return {r.status, r.reason, r.stale, r.weak, r.permanent, r.revoked_at, r.reason_code};
}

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
  return verdict(out);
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
  return verdict(out);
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
  /* One that lists none of those is not read. */
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha1"}));
}

TEST(WeakSignature, ADeltaSignedWithSha1KeepsNoStaleListInForce) {
  EXPECT_GOOD(crls("good", {"old-sha256", "delta-empty-sha256"}));
  EXPECT_EQ(crls("good", {"old-sha256"}).status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_WEAK(crls("good", {"old-sha256", "delta-empty-sha1"}));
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
  /* A weak list that names nobody may still be what says the signer stands,
   * and what the signer's list revokes is then revoked on weak evidence. */
  const Verdict heard = crls("bad", {"by-signer", "empty-sha1"}, 0, true);
  EXPECT_EQ(heard.status, GCERT_REVOCATION_REVOKED) << "reason " << heard.reason;
  EXPECT_EQ(heard.weak, 1);
  /* With nothing strong about the signer, it is not known to stand, and the one
   * list of the CA's is weak. */
  const Verdict alone = crls("bad", {"by-signer", "no-signer-sha1"}, 0, true);
  EXPECT_EQ(alone.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(alone.reason, GCERT_REVOCATION_WEAK_SIGNATURE);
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

/* --- The bound on reading weak lists ------------------------------------- */

namespace {

/* A list of the fixtures, or with @p forged one whose signature does not
 * verify. */
struct Held {
  const char * name;
  bool forged;
};

struct Bounded {
  GCERT_Result result;
  Verdict v;
  GCERT_Revocation out;
};

/* @p with_signer: the CA's second key is in the pool. */
Bounded bounded(const char * cert, const std::vector<Held> & names, uint32_t work,
    bool with_signer = false) {
  Cert ca("ca");
  Cert signer("signer");
  Cert c(cert);
  std::vector<std::unique_ptr<Bytes>> der;
  std::vector<std::unique_ptr<GCERT_Crl>> parsed;
  std::vector<GCERT_CrlCandidate> cands;
  for (const Held & h : names) {
    der.emplace_back(new Bytes(load(std::string(h.name) + ".crl")));
    if (h.forged) {
      der.back()->back() ^= 1;
    }
    parsed.emplace_back(new GCERT_Crl);
    EXPECT_EQ(gcert_crl_parse(der.back()->data(), der.back()->size(), nullptr,
                  parsed.back().get()),
        GCERT_OK)
        << h.name;
    cands.push_back({parsed.back().get(), nullptr});
  }
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_crl_weak_work = work;
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.limits = &limits;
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
  const GCERT_Result r =
      gcert_crl_check(&c.x, &ca.x, cands.data(), cands.size(), &opt, kNow, &out);
  return {r, verdict(out), out};
}

GCERT_Result soft_verdict(const std::vector<GCERT_Revocation> & evidence) {
  GCERT_RevocationPolicy soft;
  gcert_revocation_policy_default(&soft);
  soft.soft_fail = 1;
  return gcert_revocation_verdict(evidence.data(), evidence.size(), &soft);
}

void expect_refused(const Bounded & b) {
  EXPECT_EQ(b.result, GCERT_ERR_LIMIT);
  EXPECT_EQ(b.v.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(b.v.reason, GCERT_REVOCATION_LIMIT);
  /* A caller that ignores the result is refused too. */
  EXPECT_EQ(soft_verdict({b.out}), GCERT_ERR_MISMATCH);
}

void expect_answer(const Bounded & b, GCERT_RevocationStatus status) {
  EXPECT_EQ(b.result, GCERT_OK);
  EXPECT_EQ(b.v.status, status) << "reason " << b.v.reason;
}

/* The later of the two is dated ahead and says nothing yet; the earlier,
 * stale, revokes `bad` for good. */
const Held kAhead = {"future-sha1", false};
const Held kOld = {"old-sha1", false};

} /* namespace */

TEST(WeakBound, AnUnreadListThatNamesTheCertificateRefusesTheCheck) {
  expect_answer(bounded("bad", {kAhead, kOld}, 0), GCERT_REVOCATION_REVOKED);
  expect_answer(bounded("bad", {kAhead, kOld}, 2), GCERT_REVOCATION_REVOKED);
  /* One reading is always made, and it is the later list's. */
  expect_refused(bounded("bad", {kAhead, kOld}, 1));
  expect_refused(bounded("bad", {kOld, kAhead}, 1));
  /* A strong list counts in the work: two readings of two lists. */
  expect_answer(bounded("bad", {{"plain-sha256", false}, kAhead, kOld}, 4),
      GCERT_REVOCATION_REVOKED);
  expect_refused(bounded("bad", {{"plain-sha256", false}, kAhead, kOld}, 3));
}

TEST(WeakBound, AnAnswerStoppedByTheBoundOutweighsAGoodOne) {
  const Bounded stopped = bounded("bad", {kAhead, kOld}, 1);
  const Bounded good = bounded("good", {{"list-sha256", false}}, 0);
  ASSERT_EQ(good.v.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(soft_verdict({good.out}), GCERT_OK);
  EXPECT_EQ(soft_verdict({good.out, stopped.out}), GCERT_ERR_MISMATCH);
  EXPECT_EQ(soft_verdict({stopped.out, good.out}), GCERT_ERR_MISMATCH);
}

/* A reading costs more with certificates to try each list against, and more
 * than in proportion with more lists. */
TEST(WeakBound, ACostlierReadingSpendsMore) {
  expect_answer(bounded("bad", {kAhead, kOld}, 2), GCERT_REVOCATION_REVOKED);
  expect_refused(bounded("bad", {kAhead, kOld}, 2, true));
  /* 301 lists a reading: 301 + 301 * 301 / 256 = 654, and a little for their
   * bytes, where the count alone would be 301. */
  std::vector<Held> set(300, Held{"plain-sha256", false});
  set.push_back(kAhead);
  set.push_back(kOld);
  expect_answer(bounded("bad", set, 1500), GCERT_REVOCATION_REVOKED);
  expect_refused(bounded("bad", set, 1307));
}

TEST(WeakBound, ARevocationFoundWithinTheBoundIsTheAnswer) {
  std::vector<Held> many(20, Held{"list-sha1", false});
  const Bounded b = bounded("bad", many, 1);
  expect_answer(b, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(b.v.weak, 1);
}

TEST(WeakBound, ARevocationStrongListsStateNeedsNoRoom) {
  std::vector<Held> many(20, Held{"delta-rehold-sha1", false});
  many.push_back({"list-sha256", false});
  const Bounded b = bounded("bad", many, 1);
  expect_answer(b, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(b.v.weak, 0);
}

TEST(WeakBound, AListThatChangesNothingCostsNothing) {
  /* Ones that name nobody, beside strong lists that do not name `good`. */
  std::vector<Held> many(20, Held{"delta-empty-sha1", false});
  many.push_back({"list-sha256", false});
  expect_answer(bounded("good", many, 1), GCERT_REVOCATION_GOOD);
  /* Forged ones that name `bad`, later than the list that revokes it. */
  std::vector<Held> forged(20, Held{"delta-rehold-sha1", true});
  forged.push_back(kOld);
  expect_answer(bounded("bad", forged, 1), GCERT_REVOCATION_REVOKED);
}

/* A good answer the unread lists could withdraw is not given: here they name
 * the CA's CRL signer, not the certificate asked about. */
TEST(WeakBound, AnUnreadListThatCouldWithdrawAGoodAnswerRefuses) {
  const std::vector<Held> set = {{"plain-sha256", false}, {"by-signer", false},
      {"no-signer-sha1", false}, {"no-signer-sha1", false}};
  expect_answer(bounded("good", set, 0, true), GCERT_REVOCATION_GOOD);
  expect_refused(bounded("good", set, 1, true));
}

/* A responder's own lists are bounded too: nothing is called good, and what
 * the response states revoked stays so. */
TEST(WeakBound, AResponseStatingARevocationKeepsItPastTheBound) {
  Cert ca("ca");
  List ahead("future-responder-sha1");
  List old("old-no-responder-sha1");
  const GCERT_Crl * lists[2] = {&ahead.crl, &old.crl};
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_crl_weak_work = 1;
  GCERT_OcspOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.responder_crls = lists;
  opt.responder_crl_count = 2;
  opt.limits = &limits;
  for (const char * which : {"good", "bad"}) {
    SCOPED_TRACE(which);
    const bool bad = which[0] == 'b';
    Cert c(which);
    Bytes der = load(bad ? "delegated-revoked-checked.ocsp" : "delegated-good-checked.ocsp");
    GCERT_Ocsp r;
    ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &r), GCERT_OK);
    GCERT_Revocation out;
    const GCERT_Result result = gcert_ocsp_check(&r, &ca.x, &c.x, kNow, &opt, &out);
    if (bad) {
      EXPECT_EQ(result, GCERT_OK);
      EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED) << "reason " << out.reason;
    } else {
      EXPECT_EQ(result, GCERT_ERR_LIMIT);
      EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
      EXPECT_EQ(out.reason, GCERT_REVOCATION_LIMIT);
      /* With room, the unread list is found to revoke the responder. */
      limits.max_crl_weak_work = 0;
      EXPECT_EQ(gcert_ocsp_check(&r, &ca.x, &c.x, kNow, &opt, &out), GCERT_OK);
      EXPECT_EQ(out.reason, GCERT_REVOCATION_RESPONDER);
      limits.max_crl_weak_work = 1;
    }
  }
}

/* Over random sets of the fixtures' lists, each in two orders: whatever the
 * room, a revocation is reported as one or refused, never anything else; nothing
 * is good that would not be with all the room; and the order chooses nothing. */
TEST(WeakBound, NoRoomMakesAnAnswerBetter) {
  static const char * const names[] = {"plain-sha256", "list-sha256", "hold-sha256",
      "empty-sha256", "delta-lift-sha256", "delta-empty-sha256", "old-sha256",
      "by-signer", "no-signer-sha256", "list-sha1", "old-sha1", "empty-sha1",
      "newer-sha1", "delta-add-sha1", "delta-lift-sha1", "delta-hold-sha1",
      "delta-rehold-sha1", "delta-later-sha1", "delta-empty-sha1", "no-signer-sha1",
      "newer-hold-sha1", "delta-nine-sha1"};
  const size_t count = sizeof names / sizeof names[0];
  uint32_t state = 1;
  const auto next = [&state](uint32_t below) {
    state = state * 1103515245u + 12345u;
    return (state >> 16) % below;
  };
  size_t refusals = 0;
  for (int round = 0; round < 600; round++) {
    std::vector<Held> set;
    const uint32_t n = 1 + next(6);
    for (uint32_t i = 0; i < n; i++) {
      set.push_back({names[next(count)], next(8) == 0});
    }
    const bool pool = next(2) != 0;
    const char * cert = next(2) != 0 ? "bad" : "good";
    const Bounded all = bounded(cert, set, UINT32_MAX, pool);
    ASSERT_EQ(all.result, GCERT_OK) << round;
    std::vector<Held> reversed(set.rbegin(), set.rend());
    for (uint32_t work : {1u, 2u, 4u, 8u}) {
      SCOPED_TRACE(testing::Message() << "round " << round << " work " << work);
      const Bounded some = bounded(cert, set, work, pool);
      const Bounded back = bounded(cert, reversed, work, pool);
      EXPECT_EQ(some.result, back.result);
      EXPECT_EQ(some.v.status, back.v.status);
      EXPECT_EQ(some.v.reason_code, back.v.reason_code);
      EXPECT_EQ(some.v.revoked_at, back.v.revoked_at);
      if (some.result != GCERT_OK) {
        expect_refused(some);
        refusals++;
        continue;
      }
      EXPECT_EQ(some.v.status == GCERT_REVOCATION_REVOKED,
          all.v.status == GCERT_REVOCATION_REVOKED);
      if (some.v.status == GCERT_REVOCATION_GOOD) {
        EXPECT_EQ(all.v.status, GCERT_REVOCATION_GOOD);
      }
      if (some.v.status == GCERT_REVOCATION_REVOKED && all.v.weak == 0) {
        EXPECT_EQ(some.v.weak, 0);
        EXPECT_EQ(some.v.revoked_at, all.v.revoked_at);
        EXPECT_EQ(some.v.reason_code, all.v.reason_code);
      }
    }
  }
  /* The bound was met often enough for the above to mean something. */
  EXPECT_GT(refusals, 20u);
}

/* The point of the bound: with thousands of each, the default stops the work
 * long before their product. Without the bound this is an answer. */
TEST(WeakBound, ThousandsOfEachAreRefusedByDefault) {
  std::vector<Held> many(3000, Held{"empty-sha256", false});
  many.insert(many.end(), 3000, Held{"delta-rehold-sha1", false});
  expect_refused(bounded("bad", many, 0));
}

/* --- The path check and the store ----------------------------------------- */

namespace {

struct PathAnswer {
  GCERT_OutcomeStatus status;
  GCERT_RevocationReason reason;
  int stale;
  int weak;
  int64_t revoked_at;
  int reason_code;
  GCERT_Unread unread;
  uint32_t checks;
};

/* Beyond the path and the evidence: when, with which CRL signers, and how many
 * signatures may be verified. */
struct With {
  int64_t now = kNow;
  const char * pool = nullptr;
  const char * pool_also = nullptr;
  uint32_t checks = 0;
};

/* The path [@p cert, ca], with @p fetched ("name.crl" or "name.ocsp") and
 * @p store. */
PathAnswer path_of(const std::string & cert, const std::vector<const char *> & fetched,
    GCERT_RevocationStore * store, int allow_sha1 = 0, With with = With()) {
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
    const std::string n = fetched[answers.size()];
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
  in.max_revocation_checks = with.checks;
  std::vector<std::unique_ptr<Cert>> signers;
  std::vector<const void *> pool;
  std::vector<size_t> pool_lens;
  for (const char * n : {with.pool, with.pool_also}) {
    if (n != nullptr) {
      signers.emplace_back(new Cert(n));
      pool.push_back(signers.back()->der.data());
      pool_lens.push_back(signers.back()->der.size());
    }
  }
  if (!pool.empty()) {
    in.pool = pool.data();
    in.pool_lens = pool_lens.data();
    in.pool_count = pool.size();
  }
  GCERT_RevocationResult * out = nullptr;
  EXPECT_EQ(gcert_revocation_check_path(&in, with.now, &out), GCERT_OK);
  PathAnswer r = {};
  if (out != nullptr) {
    EXPECT_GE(out->outcome_count, 1u);
    const GCERT_RevocationOutcome & o = out->outcomes[0];
    r = {o.status, o.reason, o.stale, o.weak, o.revoked_at, o.reason_code, o.unread,
        out->checks};
  }
  gcert_revocation_result_free(out);
  return r;
}

/* A NULL item is nothing fetched. */
PathAnswer path(const std::string & cert, std::initializer_list<const char *> fetched,
    GCERT_RevocationStore * store, int allow_sha1 = 0, With with = With()) {
  std::vector<const char *> in;
  for (const char * n : fetched) {
    if (n != nullptr) {
      in.push_back(n);
    }
  }
  return path_of(cert, in, store, allow_sha1, with);
}

struct Store {
  GCERT_RevocationStore * s = nullptr;
  explicit Store(const GCERT_Limits * limits = nullptr) {
    EXPECT_EQ(gcert_revstore_new(limits, nullptr, &s), GCERT_OK);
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

/* --- What may only revoke changes nothing the rest says ---------------------- */

/* A delta of a higher number that may only revoke does not become "the delta
 * that applies": the entry the other delta adds, or the hold, stands. */
TEST(WeakSignature, ALaterWeakDeltaDisplacesNoStrongOne) {
  EXPECT_REVOKED(crls("good", {"list-sha256", "delta-add-sha256", "delta-empty-sha1"}));
  /* Nor does an older one add what a later strong one does not say. */
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-later-sha256", "delta-add-sha1"}));
  /* Where no strong one says otherwise, what a weak one adds is said. */
  const Verdict added = crls("good", {"list-sha256", "delta-hold-sha1"});
  EXPECT_EQ(added.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(added.reason_code, 6);
  EXPECT_EQ(added.weak, 1);
  /* A weak delta of no higher a number than the strong one takes nothing
   * from the good that one states. */
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha256", "delta-empty-sha1"}));
  for (const char * strong : {"delta-add-sha256", "delta-hold-sha256"}) {
    SCOPED_TRACE(strong);
    const Verdict v = crls("good", {"list-sha256", strong, "delta-later-sha1"});
    EXPECT_EQ(v.status, GCERT_REVOCATION_REVOKED) << "reason " << v.reason;
    EXPECT_EQ(v.weak, 0);
    EXPECT_EQ(path("good", {"list-sha256.crl", (std::string(strong) + ".crl").c_str(),
                               "delta-later-sha1.crl", "good-sha256.ocsp"},
                  nullptr).status,
        GCERT_OUTCOME_REVOKED);
  }
  /* A newer delta that may only revoke, and lists nobody, takes nothing
   * away. */
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha256", "delta-later-sha1"}));
  EXPECT_EQ(path("good", {"list-sha256.crl", "delta-empty-sha256.crl", "delta-later-sha1.crl",
                             "good-sha256.ocsp"},
                nullptr).status,
      GCERT_OUTCOME_GOOD);
  EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha256", "delta-later-sha1"}, 1));
}

TEST(WeakSignature, AWeakEntryRewritesNoStrongOne) {
  for (const char * other : {"delta-rehold-sha1", "newer-hold-sha1"}) {
    SCOPED_TRACE(other);
    const Verdict v = crls("bad", {"list-sha256", other});
    EXPECT_EQ(v.status, GCERT_REVOCATION_REVOKED);
    EXPECT_EQ(v.reason_code, 1);
    EXPECT_EQ(v.revoked_at, kNow - 86400);
    EXPECT_EQ(v.permanent, 1);
    EXPECT_EQ(v.weak, 0);
  }
  /* Nor does a weak permanent one rewrite a strong hold. */
  const Verdict held = crls("bad", {"hold-sha256", "list-sha1"});
  EXPECT_EQ(held.reason_code, 6);
  EXPECT_EQ(held.weak, 0);
  /* Nor a weak hold in force a strong permanent one that is stale. */
  const Verdict stale = crls("bad", {"newer-hold-sha1", "old-sha256"});
  EXPECT_EQ(stale.reason_code, 1);
  EXPECT_EQ(stale.stale, 1);
  EXPECT_EQ(stale.weak, 0);
  /* A weak delta's removal of an entry is no revocation of its own. */
  const Verdict removed = crls("bad", {"list-sha1", "delta-lift-sha1"});
  EXPECT_EQ(removed.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(removed.reason_code, 1);
  /* What a stale weak list revokes is marked as such. */
  const Verdict old = crls("bad", {"old-sha1"});
  EXPECT_EQ(old.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(old.stale, 1);
  EXPECT_EQ(old.weak, 1);
  /* Alone, it is what is said. */
  const Verdict alone = crls("bad", {"newer-hold-sha1"});
  EXPECT_EQ(alone.reason_code, 6);
  EXPECT_EQ(alone.weak, 1);
}

TEST(WeakSignature, ThePathCheckPrefersWhatMayDoMoreThanRevoke) {
  const int64_t listed = kNow - 86400;
  for (const char * list : {"list-sha256.crl", "old-sha256.crl"}) {
    SCOPED_TRACE(list);
    const PathAnswer r = path("bad", {list, "holds-bad-sha1.ocsp"}, nullptr);
    EXPECT_EQ(r.status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(r.reason_code, 1);
    EXPECT_EQ(r.revoked_at, listed);
    EXPECT_EQ(r.weak, 0);
  }
  const PathAnswer alone = path("bad", {"holds-bad-sha1.ocsp"}, nullptr);
  EXPECT_EQ(alone.status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(alone.reason_code, 6);
  EXPECT_EQ(alone.weak, 1);
}

/* A list that may only revoke takes a delegated responder's good answer away,
 * and not its revocation. */
TEST(WeakSignature, AResponderRevokedBySha1KeepsTheRevocationItStates) {
  EXPECT_REVOKED(ocsp("bad", "delegated-revoked-checked", 0, nullptr, "list-sha256"));
  const Verdict strong =
      ocsp("bad", "delegated-revoked-checked", 0, nullptr, "no-responder-sha256");
  EXPECT_EQ(strong.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(strong.reason, GCERT_REVOCATION_RESPONDER);
  EXPECT_REVOKED(ocsp("bad", "delegated-revoked-checked", 0, nullptr, "no-responder-sha1"));
  const Verdict good =
      ocsp("good", "delegated-good-checked", 0, nullptr, "no-responder-sha1");
  EXPECT_EQ(good.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(good.reason, GCERT_REVOCATION_RESPONDER);
  /* Allowed, SHA-1 says all of it. */
  EXPECT_EQ(ocsp("bad", "delegated-revoked-checked", 1, nullptr, "no-responder-sha1").reason,
      GCERT_REVOCATION_RESPONDER);
}

/* A permanent revocation is still read once the certificate of the CRL signer
 * or responder that signed it has ended, whatever it was signed with. */
TEST(WeakSignature, APermanentRevocationOutlivesItsSignerWhenSignedWithSha1) {
  With then;
  then.pool = "signer-short";
  With later = then;
  later.now = kNow + 7200;
  for (const char * list : {"short-sha256.crl", "short-sha1.crl"}) {
    SCOPED_TRACE(list);
    /* "plain-sha256", the CA's own, is what says the signer stands. */
    Store s;
    ASSERT_EQ(path("bad", {list, "plain-sha256.crl"}, s.s, 0, then).status,
        GCERT_OUTCOME_REVOKED);
    const PathAnswer r = path("bad", {}, s.s, 0, later);
    EXPECT_EQ(r.status, GCERT_OUTCOME_REVOKED) << "reason " << r.reason;
    EXPECT_EQ(r.stale, 1);
    /* One never taken in time is not: it may have been dated back. */
    EXPECT_NE(path("bad", {list, "plain-sha256.crl"}, nullptr, 0, later).status,
        GCERT_OUTCOME_REVOKED);
  }
  With after;
  after.now = kNow + 7200;
  Store s;
  ASSERT_EQ(path("bad", {"delegated-revoked-short-sha1.ocsp"}, s.s).status,
      GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(path("bad", {}, s.s, 0, after).status, GCERT_OUTCOME_REVOKED);
}

/* A response that may only revoke takes no stored one's place, though it says
 * all that one says for longer. */
TEST(WeakSignature, AWeakResponseReplacesNoStrongOneInAStore) {
  With later;
  later.now = kNow + 2 * 86400;
  for (const char * newer : {"revoked-later-sha256.ocsp", "revoked-later-sha1.ocsp"}) {
    SCOPED_TRACE(newer);
    const bool weak = std::strstr(newer, "sha1") != nullptr;
    Store s;
    ASSERT_EQ(path("bad", {"revoked-sha256.ocsp"}, s.s).status, GCERT_OUTCOME_REVOKED);
    ASSERT_EQ(s.entries(), 1u);
    EXPECT_EQ(path("bad", {newer}, s.s, 0, later).status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(s.entries(), weak ? 2u : 1u);
  }
}

/* A list the application added as fetched is known once a check has taken a
 * revocation from it, SHA-1 or not. */
TEST(WeakSignature, AWeakListAlreadyInAStoreIsKnownOnceRead) {
  With then;
  then.pool = "signer-short";
  With later = then;
  later.now = kNow + 7200;
  for (const char * name : {"short-sha256.crl", "short-sha1.crl"}) {
    SCOPED_TRACE(name);
    const Bytes list = load(name);
    Store s;
    ASSERT_EQ(gcert_revstore_add_crl(s.s, list.data(), list.size(), GCERT_STORE_FETCHED, kNow,
                  nullptr),
        GCERT_OK);
    ASSERT_EQ(path("bad", {"plain-sha256.crl"}, s.s, 0, then).status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(path("bad", {}, s.s, 0, later).status, GCERT_OUTCOME_REVOKED);
  }
}

/* MD5 says nothing, a revocation included: not from a delta, not from one of a
 * higher number than a usable one, not from anything stale; and it costs no
 * signature verification. */
TEST(WeakSignature, Md5EvidenceRevokesNothingAnywhere) {
  for (int allow : {0, 1}) {
    EXPECT_GOOD(crls("good", {"list-sha256", "delta-empty-sha256", "delta-later-md5"}, allow));
    EXPECT_GOOD(crls("good", {"list-sha256", "delta-later-md5"}, allow));
    EXPECT_NE(crls("good", {"delta-later-md5"}, allow).status, GCERT_REVOCATION_REVOKED);
    EXPECT_NE(crls("bad", {"old-md5"}, allow).status, GCERT_REVOCATION_REVOKED);
  }
  const PathAnswer without = path("good", {"old-sha256.crl"}, nullptr);
  const PathAnswer with = path("good", {"old-sha256.crl", "delta-later-md5.crl"}, nullptr);
  EXPECT_EQ(with.status, without.status);
  EXPECT_EQ(with.checks, without.checks);
}

/* A weak delta of the CA's, whether it lists nobody or the CRL signer, takes
 * away nothing that the signer's own list states. */
TEST(WeakSignature, AWeakDeltaTakesNoRevocationOfACrlSigners) {
  With w;
  w.pool = "signer";
  for (const char * third : {"delta-nine-sha1", "delta-no-signer-sha1", "newer-no-signer-sha1"}) {
    SCOPED_TRACE(third);
    const Verdict v = crls("bad", {"empty-sha256", "by-signer", third}, 0, true);
    EXPECT_EQ(v.status, GCERT_REVOCATION_REVOKED) << "reason " << v.reason;
    EXPECT_EQ(v.weak, 0);
    EXPECT_EQ(path("bad", {"empty-sha256.crl", "by-signer.crl",
                              (std::string(third) + ".crl").c_str()},
                  nullptr, 0, w)
                  .status,
        GCERT_OUTCOME_REVOKED);
  }
}

/* A store with room for one entry keeps the strong one. */
TEST(WeakSignature, AWeakListEvictsNoStrongOneFromAFullStore) {
  /* Nor a response whose delegated responder's certificate is weak. */
  {
    GCERT_Limits lim;
    gcert_limits_default(&lim);
    lim.max_store_entries = 1;
    Store s(&lim);
    ASSERT_EQ(path("bad", {"hold-sha256.crl"}, s.s).status, GCERT_OUTCOME_REVOKED);
    path("bad", {"delegated-revoked-sha1.ocsp"}, s.s);
    const PathAnswer r = path("bad", {}, s.s);
    EXPECT_EQ(r.weak, 0);
    EXPECT_EQ(r.reason_code, 6);
  }
  for (size_t cap : {1, 2}) {
    for (const char * other : {"newer-sha1.crl", "list-sha1.crl", "list-mgf1.crl"}) {
      SCOPED_TRACE(std::string(other) + " cap " + std::to_string(cap));
      GCERT_Limits lim;
      gcert_limits_default(&lim);
      lim.max_store_entries = cap;
      Store s(&lim);
      ASSERT_EQ(path("bad", {"hold-sha256.crl"}, s.s).status, GCERT_OUTCOME_REVOKED);
      path("good", {other}, s.s);
      const PathAnswer r = path("bad", {}, s.s);
      EXPECT_EQ(r.status, GCERT_OUTCOME_REVOKED);
      EXPECT_EQ(r.weak, 0);
    }
  }
}

/* A hold the newer strong list lifted comes back only on weak evidence, and
 * says so. */
TEST(WeakSignature, ALiftedHoldThatOnlyWeakEvidenceStatesIsWeak) {
  Store s;
  ASSERT_EQ(path("bad", {"hold-sha256.crl"}, s.s).status, GCERT_OUTCOME_REVOKED);
  const PathAnswer r = path("bad", {"empty-sha256.crl", "newer-hold-sha1.crl"}, s.s);
  EXPECT_EQ(r.status, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(r.weak, 1);
  EXPECT_EQ(r.reason_code, 6);
}

/* A CRL signer that may not vouch for the certificate may revoke and do nothing
 * else: what it lists changes neither the reason nor the date the CA gives, on
 * a fresh list or a stale one. Its signature is not weak. */
TEST(WeakSignature, ASignerThatMayOnlyRevokeRewritesNoRevocation) {
  Cert ca("ca");
  Cert mid("mid");
  Cert signer("mid-signer");
  GCERT_RevocationPolicy p = policy(0);
  const void * pool[2] = {signer.der.data(), mid.der.data()};
  const size_t pool_lens[2] = {signer.der.size(), mid.der.size()};
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  opt.anchor = ca.der.data();
  opt.anchor_len = ca.der.size();
  opt.pool = pool;
  opt.pool_lens = pool_lens;
  opt.pool_count = 2;
  With w;
  w.pool = "mid-signer";
  w.pool_also = "mid";
  struct Case {
    const char * of_ca;
    const char * of_signer;
    int reason_code;
    int weak;
    int stale;
  };
  const Case cases[] = {{"mid-revoked", "mid-signer-hold", 1, 0, 0},
      {"mid-revoked", "mid-signer-early", 1, 0, 0},
      {"mid-revoked-old", "mid-signer-hold", 1, 0, 1},
      {"mid-revoked-old", "mid-signer-early", 1, 0, 1},
      /* Alone, it revokes, and the result says on what. */
      {nullptr, "mid-signer-hold", 6, 1, 0}};
  for (const Case & c : cases) {
    SCOPED_TRACE(std::string(c.of_ca != nullptr ? c.of_ca : "-") + " " + c.of_signer);
    std::vector<const char *> names = {"mid-empty", c.of_signer};
    if (c.of_ca != nullptr) {
      names.push_back(c.of_ca);
    }
    std::vector<std::unique_ptr<List>> lists;
    std::vector<GCERT_CrlCandidate> cands;
    std::vector<std::string> files;
    for (const char * n : names) {
      lists.emplace_back(new List(n));
      cands.push_back({&lists.back()->crl, nullptr});
      files.push_back(std::string(n) + ".crl");
    }
    GCERT_Revocation out;
    ASSERT_EQ(gcert_crl_check(&mid.x, &ca.x, cands.data(), cands.size(), &opt, kNow, &out),
        GCERT_OK);
    EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED) << "reason " << out.reason;
    EXPECT_EQ(out.reason_code, c.reason_code);
    EXPECT_EQ(out.weak, c.weak);
    EXPECT_EQ(out.stale, c.stale);
    std::vector<const char *> fetched;
    for (const std::string & f : files) {
      fetched.push_back(f.c_str());
    }
    const PathAnswer a = path_of("mid", fetched, nullptr, 0, w);
    EXPECT_EQ(a.status, GCERT_OUTCOME_REVOKED) << "reason " << a.reason;
    EXPECT_EQ(a.reason_code, c.reason_code);
    EXPECT_EQ(a.weak, c.weak);
    EXPECT_EQ(a.stale, c.stale);
  }
}

/* The store's limit (documentation/design.md): weak entries take room from
 * each other, and from no strong one. */
TEST(WeakSignature, InAFullStoreWeakEntriesCompeteOnlyWithEachOther) {
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_store_entries = 1;
  const Bytes loaded = load("good-sha1.ocsp");
  {
    Store s(&lim);
    ASSERT_EQ(gcert_revstore_add_ocsp(s.s, loaded.data(), loaded.size(), GCERT_STORE_LOADED, kNow,
                  nullptr),
        GCERT_OK);
    EXPECT_EQ(path("bad", {"list-sha1.crl"}, s.s).status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(path("bad", {}, s.s).status, GCERT_OUTCOME_UNCHECKED);
  }
  {
    Store s(&lim);
    ASSERT_EQ(gcert_revstore_add_ocsp(s.s, loaded.data(), loaded.size(), GCERT_STORE_LOADED, kNow,
                  nullptr),
        GCERT_OK);
    EXPECT_EQ(path("bad", {"list-sha256.crl"}, s.s).status, GCERT_OUTCOME_REVOKED);
    const PathAnswer a = path("bad", {}, s.s);
    EXPECT_EQ(a.status, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(a.weak, 0);
  }
}

/* gcert_crl_check verifies each signature once, however many of its readings
 * look at it: hundreds of lists of each kind would otherwise cost their
 * product in verifications. Each copy is a list of its own. The strong ones are
 * the newest, list the certificate and carry damaged signatures, so that every
 * reading tries them all. */
TEST(WeakSignature, ManyListsOfBothKindsAreVerifiedOnceEach) {
  Cert ca("ca");
  Cert good("good");
  std::vector<std::unique_ptr<List>> lists;
  std::vector<GCERT_CrlCandidate> cands;
  for (int i = 0; i < 800; i++) {
    lists.emplace_back(new List(i % 2 != 0 ? "empty-sha1" : "newer-sha256"));
    if (i % 2 == 0) {
      lists.back()->der.back() ^= 1;
    }
    cands.push_back({&lists.back()->crl, nullptr});
  }
  /* Room for all 400 readings, past the default bound. */
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_crl_weak_work = UINT32_MAX;
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.limits = &limits;
  GCERT_Revocation out;
  const auto start = std::chrono::steady_clock::now();
  ASSERT_EQ(gcert_crl_check(&good.x, &ca.x, cands.data(), cands.size(), &opt, kNow, &out),
      GCERT_OK);
  /* A fraction of a second; verifying anew in each reading is ten. */
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(5));
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
}

/* Weak evidence spends verifications of its own: however few are allowed, it
 * uses up none that strong evidence needs, so a strong revocation is still
 * read. A good answer may become unchecked, when weak evidence that could take
 * it away went unread. */
TEST(WeakSignature, WeakEvidenceSpendsNoneOfTheStrongAllowance) {
  int revoked = 0;
  for (const char * cert : {"good", "bad"}) {
    for (const char * strong : {"list-sha256.crl", "hold-sha256.crl", "good-sha256.ocsp",
             "revoked-sha256.ocsp"}) {
      for (uint32_t checks = 1; checks <= 4; checks++) {
        SCOPED_TRACE(std::string(cert) + " " + strong + " " + std::to_string(checks));
        With w;
        w.checks = checks;
        const PathAnswer without = path(cert, {strong}, nullptr, 0, w);
        const PathAnswer with = path(cert,
            {"list-sha1.crl", "newer-sha1.crl", "empty-sha1.crl", "old-sha1.crl",
                "good-sha1.ocsp", "revoked-sha1.ocsp", strong},
            nullptr, 0, w);
        if (without.status == GCERT_OUTCOME_REVOKED) {
          revoked++;
          EXPECT_EQ(with.status, without.status);
          EXPECT_EQ(with.reason_code, without.reason_code);
          EXPECT_EQ(with.weak, 0);
        } else if (without.status != GCERT_OUTCOME_GOOD) {
          EXPECT_NE(with.status, GCERT_OUTCOME_GOOD);
        }
      }
    }
  }
  EXPECT_GT(revoked, 0);
}

/* --- The rule, over every small set of the evidence ----------------------- */

namespace {

/* documentation/design.md, "The rule weak evidence is held to". */
struct Seen {
  int status;
  int reason_code;
  int64_t revoked_at;
  int stale;
  int weak;
};

std::string show(const Seen & s) {
  return "status " + std::to_string(s.status) + " code " + std::to_string(s.reason_code) +
      " at " + std::to_string(s.revoked_at - kNow) + " stale " + std::to_string(s.stale) +
      " weak " + std::to_string(s.weak);
}

/* What @p with must be, given @p without and one weak item more. */
void holds(const Seen & without, const Seen & with, int revoked, int good,
    const std::string & what) {
  if (without.status == revoked) {
    ASSERT_EQ(with.status, revoked) << what << "\n" << show(without) << "\n" << show(with);
    if (!without.weak) {
      ASSERT_TRUE(with.weak == 0 && with.reason_code == without.reason_code &&
          with.revoked_at == without.revoked_at && with.stale == without.stale)
          << what << "\n" << show(without) << "\n" << show(with);
    }
  } else if (without.status != good) {
    ASSERT_NE(with.status, good) << what << "\n" << show(without) << "\n" << show(with);
  }
}

bool same(const Seen & a, const Seen & b) {
  return a.status == b.status && a.reason_code == b.reason_code &&
      a.revoked_at == b.revoked_at && a.stale == b.stale && a.weak == b.weak;
}

typedef std::vector<size_t> Set;

/* Every set of at most @p most of the indices below @p n. */
std::vector<Set> sets_of(size_t n, size_t most) {
  std::vector<Set> all(1);
  for (size_t at = 0; at < all.size(); at++) {
    if (all[at].size() < most) {
      for (size_t i = all[at].empty() ? 0 : all[at].back() + 1; i < n; i++) {
        Set next = all[at];
        next.push_back(i);
        all.push_back(next);
      }
    }
  }
  return all;
}

struct Lists {
  std::vector<std::unique_ptr<List>> v;
  explicit Lists(std::initializer_list<const char *> names) {
    for (const char * n : names) {
      v.emplace_back(new List(n));
    }
  }
};

} /* namespace */

/* gcert_crl_check: the CA's lists, deltas and the CRL signer's, and the
 * signer's status, in every combination of up to three strong, and of one
 * strong and one weak; then one weak list more. Each set is read in two
 * orders. */
TEST(WeakSignature, NoWeakListChangesWhatTheRestSay) {
  const Lists strong({"list-sha256", "hold-sha256", "empty-sha256", "old-sha256", "newer-sha256",
      "delta-add-sha256", "delta-lift-sha256", "delta-hold-sha256", "delta-empty-sha256",
      "delta-later-sha256", "by-signer", "plain-sha256", "no-signer-sha256", "short-sha256"});
  const Lists weak({"list-sha1", "list-mgf1", "list-md5", "old-sha1", "old-md5", "empty-sha1",
      "newer-sha1", "newer-hold-sha1", "newer-no-signer-sha1", "delta-add-sha1",
      "delta-lift-sha1", "delta-hold-sha1", "delta-rehold-sha1", "delta-empty-sha1",
      "delta-later-sha1", "delta-later-md5", "delta-nine-sha1", "delta-no-signer-sha1",
      "no-signer-sha1", "short-sha1"});
  Cert ca("ca");
  Cert good("good");
  Cert bad("bad");
  Cert signer("signer");
  GCERT_RevocationPolicy p = policy(0);
  const void * pool[1] = {signer.der.data()};
  const size_t pool_lens[1] = {signer.der.size()};
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = &p;
  opt.anchor = ca.der.data();
  opt.anchor_len = ca.der.size();
  opt.pool = pool;
  opt.pool_lens = pool_lens;
  opt.pool_count = 1;
  size_t checked = 0;
  for (const Cert * cert : {&good, &bad}) {
    std::map<std::pair<Set, Set>, Seen> memo;
    auto read = [&](const Set & s, const Set & w) -> Seen {
      const auto key = std::make_pair(s, w);
      auto found = memo.find(key);
      if (found != memo.end()) {
        return found->second;
      }
      std::vector<GCERT_CrlCandidate> cands;
      for (size_t i : s) {
        cands.push_back({&strong.v[i]->crl, nullptr});
      }
      for (size_t i : w) {
        cands.push_back({&weak.v[i]->crl, nullptr});
      }
      Seen seen = {};
      for (int order = 0; order < 2; order++) {
        GCERT_Revocation out;
        EXPECT_EQ(gcert_crl_check(&cert->x, &ca.x, cands.data(), cands.size(), &opt, kNow, &out),
            GCERT_OK);
        const Seen one = {(int)out.status, out.reason_code, out.revoked_at, out.stale, out.weak};
        if (order == 0) {
          seen = one;
          std::reverse(cands.begin(), cands.end());
        } else {
          EXPECT_TRUE(same(seen, one)) << show(seen) << "\n" << show(one);
        }
      }
      memo[key] = seen;
      return seen;
    };
    /* (strong, weak) at most, before the one added. */
    for (const auto & most : {std::make_pair(3, 0), std::make_pair(1, 1)}) {
      for (const Set & s : sets_of(strong.v.size(), most.first)) {
        for (const Set & w : sets_of(weak.v.size(), most.second)) {
          const Seen without = read(s, w);
          for (size_t i = 0; i < weak.v.size(); i++) {
            if (std::find(w.begin(), w.end(), i) != w.end()) {
              continue;
            }
            Set more = w;
            more.insert(std::upper_bound(more.begin(), more.end(), i), i);
            std::string what = cert == &good ? "good:" : "bad:";
            for (size_t k : s) {
              what += " s" + std::to_string(k);
            }
            for (size_t k : more) {
              what += " w" + std::to_string(k);
            }
            what += " (added w" + std::to_string(i) + ")";
            ASSERT_NO_FATAL_FAILURE(holds(without, read(s, more), GCERT_REVOCATION_REVOKED,
                GCERT_REVOCATION_GOOD, what));
            checked++;
            ASSERT_FALSE(HasFailure()) << what;
          }
        }
      }
    }
  }
  EXPECT_GT(checked, 20000u);
}

/* The same rule for a check of a past instant: the path check, over every
 * pair of strong lists with a weak one beside them, then one weak list more. */
TEST(WeakSignature, NoWeakListChangesWhatAPastInstantWasToldByTheRest) {
  const std::vector<std::string> strong{"list-sha256", "hold-sha256", "empty-sha256",
      "old-sha256", "newer-sha256", "plain-sha256", "delta-add-sha256", "delta-lift-sha256"};
  const std::vector<std::string> weak{"list-sha1", "list-md5", "old-sha1", "empty-sha1",
      "newer-sha1", "newer-hold-sha1", "delta-add-sha1", "delta-lift-sha1"};
  Cert ca("ca");
  Cert good("good");
  Cert bad("bad");
  size_t checked = 0;
  for (const Cert * cert : {&good, &bad}) {
    const GCERT_X509 path[2] = {cert->x, ca.x};
    auto read = [&](const std::vector<std::string> & names, int64_t at) {
      std::vector<Bytes> ders;
      for (const std::string & n : names) {
        ders.push_back(load(n + ".crl"));
      }
      std::vector<GCERT_RevocationEvidence> e;
      for (const Bytes & d : ders) {
        e.push_back({GCERT_EVIDENCE_CRL, d.data(), d.size(), 0});
      }
      GCERT_RevocationCheck in;
      std::memset(&in, 0, sizeof in);
      in.path = path;
      in.path_len = 2;
      in.at = at;
      in.evidence = e.data();
      in.evidence_count = e.size();
      GCERT_RevocationResult * out = nullptr;
      GCERT_RevocationOutcome o = {};
      EXPECT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_OK);
      if (out != nullptr) {
        o = out->outcomes[0];
        gcert_revocation_result_free(out);
      }
      return o;
    };
    for (const int64_t at : {kNow - 3600, kNow - 3 * 86400, kNow}) {
      for (size_t a = 0; a < strong.size(); a++) {
        for (size_t b = a; b < strong.size(); b++) {
          for (size_t w = 0; w <= weak.size(); w++) {
            std::vector<std::string> names{strong[a], strong[b]};
            if (w < weak.size()) {
              names.push_back(weak[w]);
            }
            const GCERT_RevocationOutcome without = read(names, at);
            for (const std::string & more : weak) {
              std::vector<std::string> with = names;
              with.push_back(more);
              const GCERT_RevocationOutcome after = read(with, at);
              const std::string what = std::string(cert == &good ? "good " : "bad ") +
                  strong[a] + " " + strong[b] + " " + (w < weak.size() ? weak[w] : "-") +
                  " +" + more + " at " + std::to_string(at);
              if (without.status == GCERT_OUTCOME_REVOKED) {
                ASSERT_EQ(after.status, GCERT_OUTCOME_REVOKED) << what;
                if (!without.weak) {
                  ASSERT_EQ(after.revoked_at, without.revoked_at) << what;
                  ASSERT_EQ(after.reason_code, without.reason_code) << what;
                }
              } else if (without.status != GCERT_OUTCOME_GOOD) {
                ASSERT_NE(after.status, GCERT_OUTCOME_GOOD) << what;
              }
              checked++;
            }
          }
        }
      }
    }
  }
  EXPECT_GT(checked, 10000u);
}

/* gcert_ocsp_check with the responder's CA lists: every response, under up to
 * two lists, then one weak list more. A weak response is never good. */
TEST(WeakSignature, NoWeakListChangesWhatAResponseSays) {
  const char * lists[] = {"list-sha256", "plain-sha256", "no-responder-sha256",
      "no-responder-sha1", "list-sha1", "delta-empty-sha1"};
  const bool weak_list[] = {false, false, false, true, true, true};
  struct R {
    const char * name;
    const char * cert;
    bool weak;
  };
  const R responses[] = {{"good-sha256", "good", false}, {"revoked-sha256", "bad", false},
      {"delegated-good-checked", "good", false}, {"delegated-revoked-checked", "bad", false},
      {"good-sha1", "good", true}, {"revoked-sha1", "bad", true},
      {"revokes-good-sha1", "good", true}, {"delegated-good-sha1", "good", true},
      {"delegated-revoked-sha1", "bad", true}, {"good-md5", "good", true}};
  Cert ca("ca");
  GCERT_RevocationPolicy p = policy(0);
  for (const R & r : responses) {
    Cert c(r.cert);
    Bytes der = load(std::string(r.name) + ".ocsp");
    GCERT_Ocsp ocsp_view;
    ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp_view), GCERT_OK);
    for (const Set & s : sets_of(6, 2)) {
      for (size_t i = 0; i < 6; i++) {
        if (!weak_list[i] || std::find(s.begin(), s.end(), i) != s.end()) {
          continue;
        }
        Seen seen[2];
        for (int with = 0; with < 2; with++) {
          std::vector<std::unique_ptr<List>> held;
          std::vector<const GCERT_Crl *> views;
          for (size_t k : s) {
            held.emplace_back(new List(lists[k]));
          }
          if (with) {
            held.emplace_back(new List(lists[i]));
          }
          for (const auto & h : held) {
            views.push_back(&h->crl);
          }
          GCERT_OcspOptions opt;
          std::memset(&opt, 0, sizeof opt);
          opt.policy = &p;
          opt.responder_crls = views.empty() ? nullptr : views.data();
          opt.responder_crl_count = views.size();
          GCERT_Revocation out;
          ASSERT_EQ(gcert_ocsp_check(&ocsp_view, &ca.x, &c.x, kNow, &opt, &out), GCERT_OK);
          seen[with] = {(int)out.status, out.reason_code, out.revoked_at, out.stale, out.weak};
        }
        const std::string what = std::string(r.name) + " + " + lists[i];
        ASSERT_NO_FATAL_FAILURE(holds(seen[0], seen[1], GCERT_REVOCATION_REVOKED,
            GCERT_REVOCATION_GOOD, what));
        if (r.weak) {
          EXPECT_NE(seen[1].status, GCERT_REVOCATION_GOOD) << what;
        }
      }
    }
  }
}

/* gcert_revocation_check_path: checks one after another, into a store of any
 * size or into none, with one weak item more in one of them, or loaded into
 * the store before them. */
TEST(WeakSignature, NoWeakEvidenceChangesWhatAPathCheckSays) {
  const char * strong[] = {"list-sha256.crl", "hold-sha256.crl", "empty-sha256.crl",
      "old-sha256.crl", "newer-sha256.crl", "delta-add-sha256.crl", "delta-lift-sha256.crl",
      "by-signer.crl", "no-signer-sha256.crl", "good-sha256.ocsp", "revoked-sha256.ocsp",
      "delegated-good-checked.ocsp", "delegated-revoked-checked.ocsp"};
  const char * weak[] = {"list-sha1.crl", "empty-sha1.crl", "old-sha1.crl", "newer-sha1.crl",
      "newer-hold-sha1.crl", "delta-lift-sha1.crl", "delta-nine-sha1.crl",
      "delta-no-signer-sha1.crl", "no-responder-sha1.crl", "list-md5.crl", "good-sha1.ocsp",
      "holds-bad-sha1.ocsp", "revoked-later-sha1.ocsp", "delegated-revoked-sha1.ocsp",
      "revoked-md5.ocsp"};
  const size_t ns = sizeof strong / sizeof *strong;
  const size_t nw = sizeof weak / sizeof *weak;
  struct Step {
    const char * cert;
    const char * item;  /* or NULL: nothing fetched */
  };
  With w;
  w.pool = "signer";
  auto see = [&](const PathAnswer & a) -> Seen {
    return {(int)a.status, a.reason_code, a.revoked_at, a.stale, a.weak};
  };
  /* @p caps: 0 for no store, else its max_store_entries. */
  auto run = [&](const std::vector<Step> & steps, size_t cap, const char * loaded,
                 const std::vector<std::string> & fetched, int64_t now) -> Seen {
    GCERT_Limits lim;
    gcert_limits_default(&lim);
    lim.max_store_entries = cap;
    std::unique_ptr<Store> s;
    if (cap != 0) {
      s.reset(new Store(&lim));
      if (loaded != nullptr) {
        const Bytes der = load(loaded);
        const bool crl = std::strstr(loaded, ".crl") != nullptr;
        const GCERT_Result r = crl
            ? gcert_revstore_add_crl(s->s, der.data(), der.size(), GCERT_STORE_LOADED, kNow,
                  nullptr)
            : gcert_revstore_add_ocsp(s->s, der.data(), der.size(), GCERT_STORE_LOADED, kNow,
                  nullptr);
        EXPECT_TRUE(r == GCERT_OK || r == GCERT_ERR_LIMIT) << loaded;
      }
      for (const Step & step : steps) {
        path(step.cert, {step.item}, s->s, 0, w);
      }
    }
    With then = w;
    then.now = now;
    std::vector<const char *> in;
    for (const std::string & f : fetched) {
      in.push_back(f.c_str());
    }
    return see(path_of("bad", in, s != nullptr ? s->s : nullptr, 0, then));
  };
  const int revoked = GCERT_OUTCOME_REVOKED;
  const int good = GCERT_OUTCOME_GOOD;
  /* In one check, with no store. */
  for (const Set & s : sets_of(ns, 3)) {
    std::vector<std::string> in;
    for (size_t i : s) {
      in.push_back(strong[i]);
    }
    const Seen without = run({}, 0, nullptr, in, kNow);
    for (size_t i = 0; i < nw; i++) {
      std::vector<std::string> more = in;
      more.push_back(weak[i]);
      std::string what = weak[i];
      for (const std::string & f : in) {
        what += " " + f;
      }
      const Seen with = run({}, 0, nullptr, more, kNow);
      ASSERT_NO_FATAL_FAILURE(holds(without, with, revoked, good, what));
      std::reverse(more.begin(), more.end());
      ASSERT_TRUE(same(with, run({}, 0, nullptr, more, kNow))) << what;
    }
  }
  /* Into a store first: one or two strong items in earlier checks or in this
   * one, the weak item before, between or after them, or loaded. */
  std::vector<std::vector<size_t>> pairs;
  for (size_t a = 0; a < ns; a++) {
    pairs.push_back({a});
    for (size_t b = 0; b < ns; b++) {
      if (a != b) {
        pairs.push_back({a, b});
      }
    }
  }
  const auto cert_of = [](const char * item) -> const char * {
    return std::strncmp(item, "good", 4) == 0 || std::strstr(item, "delegated-good") != nullptr
        ? "good"
        : "bad";
  };
  size_t checked = 0;
  for (const auto & chosen : pairs) {
    std::vector<Step> steps;
    for (size_t i : chosen) {
      steps.push_back({cert_of(strong[i]), strong[i]});
    }
    for (size_t cap : {size_t(1), size_t(2), size_t(64)}) {
      for (int64_t now : {kNow, kNow + 2 * 86400}) {
        if (chosen.size() == 2 && now != kNow) {
          continue;
        }
        const Seen without = run(steps, cap, nullptr, {}, now);
        for (size_t i = 0; i < nw; i++) {
          const std::string what = std::string(weak[i]) + " after " + strong[chosen.front()] +
              " " + strong[chosen.back()] + " cap " + std::to_string(cap) + " now " +
              std::to_string(now - kNow);
          /* In this check. */
          ASSERT_NO_FATAL_FAILURE(holds(without, run(steps, cap, nullptr, {weak[i]}, now),
              revoked, good, what + " fetched"));
          /* Loaded before anything. */
          ASSERT_NO_FATAL_FAILURE(holds(without, run(steps, cap, weak[i], {}, now), revoked,
              good, what + " loaded"));
          /* In a check of its own, about either certificate. */
          for (size_t at = 0; at <= steps.size(); at++) {
            for (const char * cert : {"good", "bad"}) {
              std::vector<Step> more = steps;
              more.insert(more.begin() + at, {cert, weak[i]});
              ASSERT_NO_FATAL_FAILURE(holds(without, run(more, cap, nullptr, {}, now), revoked,
                  good, what + " at " + std::to_string(at) + " for " + cert));
              checked++;
            }
          }
        }
      }
    }
  }
  EXPECT_GT(checked, 40000u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
