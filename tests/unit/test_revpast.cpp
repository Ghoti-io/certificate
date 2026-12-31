/**
 * @file
 *
 * gcert_revocation_check_path at a past instant (GCERT_RevocationCheck::at):
 * evidence issued after the instant, revocations dated on each side of it,
 * holds, expired certificates, signers whose certificates have ended,
 * delegated responders, bare BasicOCSPResponses, and what the result says
 * about evidence that did not serve.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"

#include <algorithm>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <vector>

namespace {

using pki::Bytes;
using pki::kDay;
using pki::kNow;

const int64_t kAt = kNow - 10 * kDay;

const pki::Key kRootKey = pki::key(0x51);
const pki::Key kCaKey = pki::key(0x52);
const pki::Key kLeafKey = pki::key(0x53);
const pki::Key kResponderKey = pki::key(0x54);
const pki::Key kStrangerKey = pki::key(0x55);

Bytes root_cert() {
  return pki::raw_cert(pki::name("root"), pki::name("root"), kRootKey, kRootKey,
      {pki::ca_extension()}, 1, kNow - 100 * kDay, kNow + 100 * kDay);
}

Bytes ca_cert(int64_t not_after = kNow + 30 * kDay) {
  return pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension()}, 2, kNow - 100 * kDay, not_after);
}

Bytes leaf_cert(int64_t not_after = kNow + 30 * kDay) {
  return pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey, {}, 5,
      kNow - 100 * kDay, not_after);
}

GCERT_X509 x509(const Bytes & der) {
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  return x;
}

struct Ev {
  unsigned kind;
  Bytes der;
  int64_t proven_at;
  Ev(unsigned k, const Bytes & d, int64_t p = 0) : kind(k), der(d), proven_at(p) {}
};

/* A CRL issued at @p issued and in force for a day. */
crlb::Crl list(const std::string & cn, const pki::Key & key, int64_t issued,
    std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c;
  c.issuer = pki::name(cn);
  c.signer = key;
  c.this_update = issued;
  c.next_update = issued + kDay;
  c.entries = entries;
  return c;
}

Ev crl(const crlb::Crl & c, int64_t proven_at = 0) {
  return Ev(GCERT_EVIDENCE_CRL, crlb::build(c), proven_at);
}

/* The root's list about the CA, in force at kAt. */
Ev root_list() {
  crlb::Crl c = list("root", kRootKey, kAt - 60);
  return crl(c);
}

crlb::Entry entry(int64_t revoked, int reason = -1) {
  crlb::Entry e = crlb::entry(5, reason);
  e.revoked = revoked;
  return e;
}

crlb::Crl ca_list(int64_t issued, std::vector<crlb::Entry> entries = {}) {
  return list("ca", kCaKey, issued, entries);
}

/* The CA's answer about the leaf, issued at @p issued. */
ocspb::Response response(const Bytes & ca, const Bytes & leaf, int64_t issued) {
  GCERT_X509 i = x509(ca);
  GCERT_X509 c = x509(leaf);
  ocspb::Response r;
  r.responder_id = ocspb::by_subject(i);
  r.signer = kCaKey;
  r.produced_at = issued;
  r.singles.push_back(ocspb::single_for(i, c));
  r.singles[0].this_update = issued;
  r.singles[0].next_update = issued + kDay;
  return r;
}

Ev ocsp(const ocspb::Response & r, int64_t proven_at = 0) {
  return Ev(GCERT_EVIDENCE_OCSP, ocspb::build(r), proven_at);
}

/* Everything inside the OCSPResponse: the BasicOCSPResponse. */
Bytes basic_of(const Bytes & der) {
  auto inside = [](const Bytes & b, size_t at, size_t * len) {
    size_t n = b[at + 1];
    size_t head = 2;
    if (n >= 0x80) {
      size_t octets = n & 0x7f;
      n = 0;
      for (size_t i = 0; i < octets; i++) {
        n = (n << 8) | b[at + 2 + i];
      }
      head += octets;
    }
    *len = n;
    return at + head;
  };
  size_t n = 0;
  size_t at = inside(der, 0, &n);   /* OCSPResponse */
  at += 3;                          /* responseStatus */
  at = inside(der, at, &n);         /* [0] */
  at = inside(der, at, &n);         /* ResponseBytes */
  at = inside(der, at, &n);         /* responseType */
  at += n;
  at = inside(der, at, &n);         /* response */
  return Bytes(der.begin() + static_cast<std::ptrdiff_t>(at),
      der.begin() + static_cast<std::ptrdiff_t>(at + n));
}

struct Past {
  std::vector<Bytes> path;
  std::vector<Ev> evidence;
  int64_t at = kAt;
  int after_at = 0;
  GCERT_RevocationPolicy policy;
  uint32_t max_checks = 0;
  std::vector<Bytes> pool;
  Bytes local;  /* a locally trusted responder, when not empty */
  GCERT_Result result = GCERT_OK;
  GCERT_RevocationResult * out = nullptr;

  Past(const Bytes & leaf = leaf_cert(), const Bytes & ca = ca_cert()) {
    path = {leaf, ca, root_cert()};
    gcert_revocation_policy_default(&policy);
    evidence.push_back(root_list());
  }
  ~Past() { gcert_revocation_result_free(out); }
  Past(const Past &) = delete;
  Past & operator=(const Past &) = delete;

  Past & with(const Ev & e) {
    evidence.push_back(e);
    return *this;
  }

  const GCERT_RevocationResult * check(int64_t now = kNow) {
    std::vector<GCERT_X509> x;
    for (const Bytes & b : path) {
      x.push_back(x509(b));
    }
    std::vector<GCERT_RevocationEvidence> e;
    for (const Ev & v : evidence) {
      e.push_back({v.kind, v.der.data(), v.der.size(), v.proven_at});
    }
    std::vector<const void *> p;
    std::vector<size_t> pl;
    for (const Bytes & b : pool) {
      p.push_back(b.data());
      pl.push_back(b.size());
    }
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = x.data();
    in.path_len = x.size();
    in.policy = &policy;
    in.at = at;
    in.evidence = e.empty() ? nullptr : e.data();
    in.evidence_count = e.size();
    in.evidence_after_at = after_at;
    in.max_revocation_checks = max_checks;
    in.pool = p.empty() ? nullptr : p.data();
    in.pool_lens = pl.empty() ? nullptr : pl.data();
    in.pool_count = p.size();
    GCERT_X509 l;
    GCERT_OcspLocalResponder responder;
    if (!local.empty()) {
      l = x509(local);
      responder = {&l, nullptr};
      in.local_responders = &responder;
      in.local_count = 1;
    }
    gcert_revocation_result_free(out);
    out = nullptr;
    result = gcert_revocation_check_path(&in, now, &out);
    return out;
  }

  /* The leaf's outcome. */
  GCERT_RevocationOutcome leaf() {
    GCERT_RevocationOutcome none;
    std::memset(&none, 0xff, sizeof none);
    const GCERT_RevocationResult * r = check();
    EXPECT_EQ(result, GCERT_OK);
    return r != nullptr ? r->outcomes[0] : none;
  }

  /* Why evidence @p e did not serve the leaf; -1 when it is not listed. */
  int why(size_t e) {
    for (size_t i = 0; out != nullptr && i < out->unused_count; i++) {
      if (out->unused[i].position == 0 && out->unused[i].evidence == e) {
        return out->unused[i].reason;
      }
    }
    return -1;
  }
};

#define EXPECT_STATUS(o, s) \
  EXPECT_EQ((o).status, (s)) << "reason " << (o).reason << " revoked_at " << (o).revoked_at
#define EXPECT_UNCHECKED(o, r) \
  do { \
    const GCERT_RevocationOutcome got_ = (o); \
    EXPECT_EQ(got_.status, GCERT_OUTCOME_UNCHECKED); \
    EXPECT_EQ(got_.reason, (r)); \
  } while (0)

TEST(RevPast, EvidenceIssuedAfterTheInstantCounts) {
  Past r;
  r.with(crl(ca_list(kNow - 3600)));
  const GCERT_RevocationOutcome o = r.leaf();
  EXPECT_STATUS(o, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(o.source, GCERT_SOURCE_EVIDENCE);
  EXPECT_EQ(o.revoked_at, 0);
  EXPECT_EQ(o.reason_code, GCERT_REVOCATION_NO_REASON);
  EXPECT_EQ(r.out->verdict, GCERT_PATH_CHECKED);
  EXPECT_EQ(r.out->target_count, 0u);
  EXPECT_EQ(r.out->unused_count, 0u);
}

TEST(RevPast, EvidenceInForceAtTheInstantCounts) {
  Past r;
  r.with(crl(ca_list(kAt - 60)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
  r.after_at = 1;
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_STALE);
  EXPECT_EQ(r.why(1), GCERT_REVOCATION_STALE);
  r.with(crl(ca_list(kAt + 60)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

TEST(RevPast, EvidenceStaleBeforeTheInstantDoesNot) {
  Past r;
  r.with(crl(ca_list(kAt - 3 * kDay)));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_STALE);
}

TEST(RevPast, ARevocationBeforeTheInstantRevokes) {
  Past r;
  r.with(crl(ca_list(kNow - 3600, {entry(kAt - kDay, 1)})));
  const GCERT_RevocationOutcome o = r.leaf();
  EXPECT_STATUS(o, GCERT_OUTCOME_REVOKED);
  EXPECT_EQ(o.revoked_at, kAt - kDay);
  EXPECT_EQ(o.reason_code, 1);
  EXPECT_EQ(r.out->verdict, GCERT_PATH_REVOKED);
}

TEST(RevPast, ARevocationAfterTheInstantIsGoodThen) {
  Past r;
  r.with(crl(ca_list(kNow - 3600, {entry(kAt + kDay, 1)})));
  const GCERT_RevocationOutcome o = r.leaf();
  EXPECT_STATUS(o, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(o.revoked_at, kAt + kDay);
  EXPECT_EQ(o.reason_code, 1);
}

TEST(RevPast, AnInvalidityDateBeforeTheInstantRevokes) {
  Past r;
  crlb::Entry e = entry(kAt + kDay, 1);
  e.invalidity = kAt - kDay;
  r.with(crl(ca_list(kNow - 3600, {e})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

TEST(RevPast, AnEarlierListThatOmitsItDoesNotUnrevoke) {
  Past r;
  r.with(crl(ca_list(kAt - 60)));
  r.with(crl(ca_list(kAt + kDay, {entry(kAt - kDay)})));
  r.with(crl(ca_list(kNow - 3600)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* Both in force at the instant: the newer one takes the older one's place in
 * a check of the present, and here does not lose what it revoked for good. */
TEST(RevPast, ANewerListInForceDoesNotUnrevoke) {
  Past r;
  r.with(crl(ca_list(kAt - 120, {entry(kAt - kDay, 1)})));
  r.with(crl(ca_list(kAt - 60)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* A hold is lifted by what was issued after it and by the instant. A release
 * known only from after the instant does not say the hold had ended by then. */
TEST(RevPast, AHoldIsLiftedByWhatSaidSoByTheInstant) {
  Past r;
  r.with(crl(ca_list(kAt - 3600, {entry(kAt - kDay, 6)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.with(crl(ca_list(kNow - 3600)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.with(crl(ca_list(kAt - 2 * 3600)));  /* issued before the hold */
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.with(ocsp(response(ca_cert(), leaf_cert(), kAt - 3600)));  /* at the same time */
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.with(crl(ca_list(kAt - 60)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

TEST(RevPast, AHoldNotLiftedStands) {
  Past r;
  r.with(crl(ca_list(kAt - 60, {entry(kAt - kDay, 6)})));
  r.with(crl(ca_list(kNow - 3600, {entry(kAt - kDay, 6)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* A list issued after the certificate expired may have dropped its entry. */
TEST(RevPast, AListIssuedAfterExpiryNeedsExpiredCertsOnCrl) {
  const int64_t expiry = kNow - 2 * kDay;
  {
    Past r(leaf_cert(expiry));
    r.with(crl(ca_list(kNow - 3600)));
    EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_EXPIRED_CERT);
    EXPECT_EQ(r.why(1), GCERT_REVOCATION_EXPIRED_CERT);
  }
  for (const int64_t since : {expiry - kDay, expiry, expiry + 1}) {
    Past r(leaf_cert(expiry));
    crlb::Crl c = ca_list(kNow - 3600);
    c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x3c}, false, pki::gen_time(since))};
    r.with(crl(c));
    const GCERT_RevocationOutcome o = r.leaf();
    EXPECT_STATUS(o, since <= expiry ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED) << since;
  }
  {
    /* A revocation is believed whatever. */
    Past r(leaf_cert(expiry));
    r.with(crl(ca_list(kNow - 3600, {entry(kAt - kDay)})));
    EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  }
}

TEST(RevPast, AResponseIssuedAfterExpiryNeedsAnArchiveCutoff) {
  const int64_t expiry = kNow - 2 * kDay;
  const Bytes leaf = leaf_cert(expiry);
  const Bytes oid{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x06};
  {
    Past r(leaf);
    r.with(ocsp(response(ca_cert(), leaf, kNow - 3600)));
    EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_EXPIRED_CERT);
  }
  for (const bool critical : {false, true}) {
    for (const int64_t since : {expiry, expiry + 1}) {
      Past r(leaf);
      ocspb::Response a = response(ca_cert(), leaf, kNow - 3600);
      a.singles[0].extensions = {pki::extension(oid, critical, pki::gen_time(since))};
      r.with(ocsp(a));
      const GCERT_RevocationOutcome o = r.leaf();
      EXPECT_STATUS(o, since <= expiry ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED) << since;
    }
  }
}

/* The CA's certificate ended after it signed the list: by the caller's clock
 * alone, whoever holds its key now could have made the list. */
TEST(RevPast, AnEndedSignerNeedsProofOfTime) {
  const Bytes ca = ca_cert(kNow - 2 * kDay);
  const int64_t issued = kNow - 4 * kDay;
  Past r(leaf_cert(), ca);
  r.with(crl(ca_list(issued)));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
  EXPECT_EQ(r.why(1), GCERT_REVOCATION_UNPROVEN);

  r.evidence[1].proven_at = kNow - 3 * kDay;
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
  /* Proven only once the certificate had ended. */
  r.evidence[1].proven_at = kNow - kDay;
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
  /* A proof older than what it proves is none. */
  r.evidence[1].proven_at = issued - kDay;
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
}

TEST(RevPast, AnEndedSignerStillRevokes) {
  const Bytes ca = ca_cert(kNow - 2 * kDay);
  Past r(leaf_cert(), ca);
  r.with(crl(ca_list(kNow - 4 * kDay, {entry(kAt - kDay)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

TEST(RevPast, AResponseFromAnEndedCaNeedsProofOfTime) {
  const Bytes ca = ca_cert(kNow - 2 * kDay);
  const Bytes leaf = leaf_cert();
  Past r(leaf, ca);
  r.with(ocsp(response(ca, leaf, kNow - 4 * kDay)));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
  r.evidence[1].proven_at = kNow - 3 * kDay;
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

TEST(RevPast, AResponseIssuedAfterTheInstantCounts) {
  const Bytes leaf = leaf_cert();
  Past r(leaf);
  r.with(ocsp(response(ca_cert(), leaf, kNow - 3600)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

TEST(RevPast, ABareBasicResponseIsRead) {
  const Bytes leaf = leaf_cert();
  const Bytes whole = ocspb::build(response(ca_cert(), leaf, kNow - 3600));
  Past r(leaf);
  r.with(Ev(GCERT_EVIDENCE_OCSP, basic_of(whole)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

/* A response whose lengths need one octet, and two: a delegated responder's
 * certificate makes it the longer one. */
TEST(RevPast, ALongBareBasicResponseIsRead) {
  const Bytes leaf = leaf_cert();
  for (const size_t extra : {0u, 1u, 2u, 3u, 40u}) {
    ocspb::Response a = response(ca_cert(), leaf, kNow - 3600);
    for (size_t i = 0; i < extra; i++) {
      a.certs.push_back(ca_cert());
    }
    const Bytes basic = basic_of(ocspb::build(a));
    Past r(leaf);
    r.with(Ev(GCERT_EVIDENCE_OCSP, basic));
    EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD) << basic.size();
  }
}

/* The responder's own status comes from a list issued after its answer, one
 * for the responder's distribution point alone, which says nothing about the
 * leaf. */
TEST(RevPast, AResponderIsVouchedForByALaterList) {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/resp.crl")});
  const Bytes responder = pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey,
      kCaKey, {ocspb::eku_extension({ocspb::kOidOcspSigning}), crlb::cdp_extension({dp})}, 4);
  const Bytes leaf = leaf_cert();
  ocspb::Response a = response(ca_cert(), leaf, kAt + kDay);
  a.responder_id = ocspb::by_subject(x509(responder));
  a.signer = kResponderKey;
  a.certs = {responder};
  Past r(leaf);
  r.with(ocsp(a));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_RESPONDER_UNCHECKED);
  /* What to fetch: the leaf's own answer, and the responder's status. */
  ASSERT_EQ(r.out->target_count, 2u);
  EXPECT_EQ(r.out->targets[1].depth, 1);
  crlb::Crl c = ca_list(kAt + kDay + 3600);
  crlb::Idp idp;
  idp.name = dp.name;
  c.extensions = {crlb::idp_ext(idp)};
  r.with(crl(c));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

/* Many lists after the instant: the earliest and the latest are read. */
TEST(RevPast, TheEarliestAndTheLatestListsAreReadAt) {
  Past r;
  const int count = 3 * static_cast<int>(GCERT_REVOCATION_INSTANTS_MAX);
  for (int i = 0; i < count; i++) {
    std::vector<crlb::Entry> e;
    if (i == count - 1) {
      e.push_back(entry(kAt - kDay, 1));
    }
    r.with(crl(ca_list(kAt + 2 * kDay + i * 3600, e)));
  }
  r.max_checks = 1000;
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

TEST(RevPast, TheBudgetBoundsTheChecks) {
  Past r;
  for (int i = 0; i < 60; i++) {
    crlb::Crl c = ca_list(kAt + i * 3600);
    c.signer = kStrangerKey;
    r.with(crl(c));
  }
  r.max_checks = 8;
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_LIMIT);
  EXPECT_LE(r.out->checks, 16u);
}

TEST(RevPast, TheResultSaysWhatIsMissingAndWhy) {
  Past r;
  r.with(Ev(GCERT_EVIDENCE_CRL, Bytes{0x30, 0x00}));
  r.with(crl(list("other", kStrangerKey, kNow - 3600)));
  r.with(ocsp(response(ca_cert(), leaf_cert(), kNow + 2 * kDay)));
  r.policy.require_nonce = 1;  /* which what is fetched here cannot carry */
  const GCERT_RevocationOutcome o = r.leaf();
  EXPECT_STATUS(o, GCERT_OUTCOME_UNCHECKED);
  EXPECT_EQ(r.out->verdict, GCERT_PATH_UNCHECKED_HARD);
  ASSERT_EQ(r.out->unused_count, 4u);
  EXPECT_EQ(r.why(1), GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(r.why(2), GCERT_REVOCATION_WRONG_ISSUER);
  EXPECT_EQ(r.why(3), GCERT_REVOCATION_NOT_YET_VALID);
  ASSERT_EQ(r.out->target_count, 1u);
  EXPECT_EQ(r.out->targets[0].position, 0u);
  EXPECT_NE(r.out->targets[0].request, nullptr);
  EXPECT_EQ(r.out->targets[0].nonce, nullptr);
}

TEST(RevPast, AMalformedCallIsRefused) {
  {
    Past r;
    r.at = 0;
    EXPECT_EQ(r.check(), nullptr);
    EXPECT_EQ(r.result, GCERT_ERR_INVALID);
  }
  {
    Past r;
    r.at = kNow + 3600;
    EXPECT_EQ(r.check(), nullptr);
    EXPECT_EQ(r.result, GCERT_ERR_INVALID);
  }
  {
    Past r;
    r.evidence[0].proven_at = kNow + 3600;
    EXPECT_EQ(r.check(), nullptr);
    EXPECT_EQ(r.result, GCERT_ERR_INVALID);
  }
  {
    Past r;
    r.evidence[0].kind = 9;
    EXPECT_EQ(r.check(), nullptr);
    EXPECT_EQ(r.result, GCERT_ERR_INVALID);
  }
  {
    Past r;
    r.evidence.assign(GCERT_REVOCATION_ANSWERS_MAX + 1, root_list());
    EXPECT_EQ(r.check(), nullptr);
    EXPECT_EQ(r.result, GCERT_ERR_LIMIT);
  }
  {
    GCERT_RevocationStore * store = nullptr;
    ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
    const Bytes leaf = leaf_cert();
    const Bytes ca = ca_cert();
    GCERT_X509 x[2] = {x509(leaf), x509(ca)};
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = x;
    in.path_len = 2;
    in.at = kAt;
    in.store = store;
    GCERT_RevocationResult * out = nullptr;
    EXPECT_EQ(gcert_revocation_check_path(&in, kNow, &out), GCERT_ERR_INVALID);
    size_t held = 0;
    EXPECT_EQ(gcert_revstore_add_fetched(&in, kNow, &held), GCERT_ERR_INVALID);
    gcert_revstore_free(store);
  }
}

/* Evidence signed with SHA-1 revokes and calls nothing good, here as in a
 * check of the present, and adding it changes no good answer. */
Bytes weak_file(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/weak/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

TEST(RevPast, WeakEvidenceCallsNothingGood) {
  const Bytes ca = weak_file("ca.der");
  const Bytes cert = weak_file("good.der");
  GCERT_X509 x[2] = {x509(cert), x509(ca)};
  const Bytes sha1 = weak_file("list-sha1.crl");
  const Bytes sha256 = weak_file("list-sha256.crl");
  GCERT_RevocationEvidence e[2] = {
    {GCERT_EVIDENCE_CRL, sha1.data(), sha1.size(), 0},
    {GCERT_EVIDENCE_CRL, sha256.data(), sha256.size(), 0},
  };
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = x;
  in.path_len = 2;
  in.at = 1700000000 - 3600;
  in.evidence = e;
  for (size_t n = 1; n <= 2; n++) {
    in.evidence_count = n;
    GCERT_RevocationResult * out = nullptr;
    ASSERT_EQ(gcert_revocation_check_path(&in, 1700000000, &out), GCERT_OK);
    if (n == 1) {
      EXPECT_UNCHECKED(out->outcomes[0], GCERT_REVOCATION_WEAK_SIGNATURE);
    } else {
      EXPECT_STATUS(out->outcomes[0], GCERT_OUTCOME_GOOD);
    }
    gcert_revocation_result_free(out);
  }
}

/* A revocation dated by evidence signed with SHA-1 does not replace the date a
 * strong answer gives, so it cannot move a later revocation before the instant.
 * The fixtures are tools/make-past-fixtures.sh's. */
Bytes past_file(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/past/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

TEST(RevPast, AWeakDateDoesNotReplaceAStrongOne) {
  const Bytes ca = past_file("ca.der");
  const Bytes leaf = past_file("leaf.der");
  const Bytes strong = past_file("revoked-1113-sha256.ocsp");
  const Bytes weak = past_file("revoked-1110-sha1.ocsp");
  const int64_t nov10 = 1699574400;
  const int64_t nov13 = 1699833600;
  const int64_t now = 1893456000; /* 2030: after the responses were made */
  GCERT_X509 x[2] = {x509(leaf), x509(ca)};
  struct Row {
    bool use_strong;
    bool use_weak;
    int64_t at;
    GCERT_OutcomeStatus status;
    int64_t revoked_at;
  };
  for (const Row & row : {
           Row{true, false, nov10 + kDay, GCERT_OUTCOME_GOOD, nov13},
           Row{false, true, nov10 + kDay, GCERT_OUTCOME_REVOKED, nov10},
           Row{true, true, nov10 + kDay, GCERT_OUTCOME_GOOD, nov13},
           Row{true, true, nov13 + kDay, GCERT_OUTCOME_REVOKED, nov13},
       }) {
    std::vector<GCERT_RevocationEvidence> e;
    if (row.use_strong) {
      e.push_back({GCERT_EVIDENCE_OCSP, strong.data(), strong.size(), 0});
    }
    if (row.use_weak) {
      e.push_back({GCERT_EVIDENCE_OCSP, weak.data(), weak.size(), 0});
    }
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = x;
    in.path_len = 2;
    in.at = row.at;
    in.evidence = e.data();
    in.evidence_count = e.size();
    GCERT_RevocationResult * out = nullptr;
    ASSERT_EQ(gcert_revocation_check_path(&in, now, &out), GCERT_OK);
    EXPECT_STATUS(out->outcomes[0], row.status) << row.use_strong << row.use_weak;
    EXPECT_EQ(out->outcomes[0].revoked_at, row.revoked_at) << row.use_strong << row.use_weak;
    gcert_revocation_result_free(out);
  }
}

/* A list with its own nextUpdate. */
crlb::Crl lasting(int64_t issued, int64_t next, std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = ca_list(issued, entries);
  c.next_update = next;
  return c;
}

/* The CA's answer about the leaf: revoked at @p at, issued at @p issued. */
ocspb::Response revoked_answer(int64_t issued, int64_t at, int reason = -1) {
  ocspb::Response r = response(ca_cert(), leaf_cert(), issued);
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].revoked_at = at;
  r.singles[0].reason = reason;
  return r;
}

Bytes invalidity_ext(int64_t t, bool critical = false) {
  return pki::extension(Bytes{0x55, 0x1d, 0x18}, critical, pki::gen_time(t));
}

crlb::Entry invalid_since(int64_t revoked, int64_t since, int reason = 1) {
  crlb::Entry e = entry(revoked, reason);
  e.invalidity = since;
  return e;
}

/* A delta to the CA's list number 1. */
crlb::Crl delta(int64_t issued, int64_t next, std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = lasting(issued, next, entries);
  c.extensions = {crlb::number_ext(2), crlb::delta_ext(1)};
  return c;
}

/* The base list number 1, which says it has deltas. */
crlb::Crl base(int64_t issued, int64_t next, std::vector<crlb::Entry> entries = {}) {
  crlb::Crl c = lasting(issued, next, entries);
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  c.extensions = {crlb::number_ext(1), crlb::freshest_ext({dp})};
  return c;
}

/* Every ordering of @p n things when that is few, and otherwise them as they
 * come, reversed, and from the middle. */
std::vector<std::vector<size_t>> orderings(size_t n) {
  std::vector<size_t> v(n);
  for (size_t i = 0; i < n; i++) {
    v[i] = i;
  }
  std::vector<std::vector<size_t>> out;
  if (n <= 3) {
    do {
      out.push_back(v);
    } while (std::next_permutation(v.begin(), v.end()));
    return out;
  }
  out.push_back(v);
  out.emplace_back(v.rbegin(), v.rend());
  std::rotate(v.begin(), v.begin() + static_cast<std::ptrdiff_t>(n / 2), v.end());
  out.push_back(v);
  return out;
}

struct Named {
  const char * name;
  Ev ev;
};

/* Evidence that calls the leaf good, or revoked only after the instant; none
 * of it releases a hold that was issued at kAt - 3 days or later. */
std::vector<Named> goods() {
  return {
      {"list in force", crl(lasting(kAt - 5 * kDay, kAt + 35 * kDay))},
      {"list issued after", crl(ca_list(kNow - 3600))},
      {"response issued after", ocsp(response(ca_cert(), leaf_cert(), kNow - 3600))},
      {"revoked later", crl(ca_list(kNow - 7200, {entry(kAt + kDay, 1)}))},
      {"answered revoked later", ocsp(revoked_answer(kNow - 7200, kAt + kDay, 1))},
  };
}

/* A CRL entry revoking the leaf with an invalidityDate that is no time. */
crlb::Entry unreadable_since(int64_t revoked) {
  crlb::Entry e = entry(revoked, 1);
  e.extra = {pki::extension(Bytes{0x55, 0x1d, 0x18}, false, Bytes{0x05, 0x00})};
  return e;
}

/* One response with two entries for the leaf, issued at @p issued: the first
 * revoked at @p first, the second at @p second, or good when that is 0. */
ocspb::Response twice(int64_t issued, int64_t first, int first_reason, int64_t second,
    int second_reason) {
  ocspb::Response r = revoked_answer(issued, first, first_reason);
  r.singles.push_back(r.singles[0]);
  if (second == 0) {
    r.singles[1].status = GCERT_OCSP_GOOD;
  } else {
    r.singles[1].revoked_at = second;
  }
  r.singles[1].reason = second_reason;
  return r;
}

/* Evidence that states the leaf revoked at or before the instant. */
std::vector<Named> revocations() {
  ocspb::Response inval = revoked_answer(kNow - 3600, kAt + kDay, 1);
  inval.singles[0].extensions = {invalidity_ext(kAt - kDay)};
  crlb::Crl part = lasting(kAt - 3 * kDay, kAt - 2 * kDay, {entry(kAt - 4 * kDay, 1)});
  crlb::Idp idp;
  idp.some_reasons_set = true;
  idp.some_reasons = crlb::kKeyCompromise;
  part.extensions = {crlb::idp_ext(idp)};
  auto stale_answer = [](int reason) {
    ocspb::Response r = revoked_answer(kAt - 3 * kDay, kAt - 4 * kDay, reason);
    r.singles[0].next_update = kAt - 2 * kDay;
    return ocsp(r);
  };
  auto stale_list = [](int reason) {
    return crl(lasting(kAt - 3 * kDay, kAt - 2 * kDay, {entry(kAt - 4 * kDay, reason)}));
  };
  return {
      {"stale response, no reason", stale_answer(-1)},
      {"stale response, unspecified", stale_answer(0)},
      {"stale response, hold", stale_answer(6)},
      {"stale list, no reason", stale_list(-1)},
      {"stale list, hold", stale_list(6)},
      {"stale list, keyCompromise", stale_list(1)},
      {"delta alone", crl(delta(kAt - 3 * kDay, kAt - 2 * kDay, {entry(kAt - 4 * kDay)}))},
      {"delta alone, hold", crl(delta(kAt - 3 * kDay, kAt - 2 * kDay,
                               {entry(kAt - 4 * kDay, 6)}))},
      {"delta in force", crl(delta(kAt - 3 * kDay, kAt + kDay, {entry(kAt - 4 * kDay)}))},
      {"partition", crl(part)},
      {"invalidity, list", crl(ca_list(kNow - 3600, {invalid_since(kAt + kDay, kAt - kDay)}))},
      {"invalidity, response", ocsp(inval)},
      {"listed after", crl(ca_list(kNow - 1800, {entry(kAt - kDay)}))},
      {"never issued", ocsp(revoked_answer(kAt - 3600, 0, 6))},
      {"entry with no readable invalidityDate",
          crl(ca_list(kNow - 3600, {unreadable_since(kAt - 4 * kDay)}))},
      {"answered twice over",
          ocsp(twice(kNow - 3600, kAt - 4 * kDay, 1, kAt - 3 * kDay, 1))},
      {"answered revoked and good", ocsp(twice(kNow - 3600, kAt - 4 * kDay, 1, 0, -1))},
  };
}

/* Adding evidence that states a revocation in effect at the instant never
 * yields good, whatever else there is, in any order, and however little the
 * budget allows. */
TEST(RevPast, NoEvidenceOutweighsARevocationStated) {
  const std::vector<Named> g = goods();
  const std::vector<Named> rs = revocations();
  for (const Named & rev : rs) {
    for (unsigned mask = 0; mask < (1u << g.size()); mask++) {
      std::vector<const Ev *> set{&rev.ev};
      for (size_t i = 0; i < g.size(); i++) {
        if (mask & (1u << i)) {
          set.push_back(&g[i].ev);
        }
      }
      for (const std::vector<size_t> & order : orderings(set.size())) {
        Past r;
        r.max_checks = 1000;
        for (size_t i : order) {
          r.with(*set[i]);
        }
        const GCERT_RevocationOutcome o = r.leaf();
        ASSERT_EQ(o.status, GCERT_OUTCOME_REVOKED)
            << rev.name << " with goods " << mask << " first " << order[0] << " reason "
            << o.reason;
      }
    }
    for (uint32_t budget = 1; budget <= 24; budget++) {
      Past r;
      r.max_checks = budget;
      for (const Named & n : g) {
        r.with(n.ev);
      }
      r.with(rev.ev);
      ASSERT_NE(r.leaf().status, GCERT_OUTCOME_GOOD) << rev.name << " budget " << budget;
    }
  }
}

/* And the goods are good, so that the rule above is not met by refusing. */
TEST(RevPast, TheGoodEvidenceIsGoodInEveryOrder) {
  const std::vector<Named> g = goods();
  for (unsigned mask = 1; mask < (1u << g.size()); mask++) {
    std::vector<const Ev *> set;
    for (size_t i = 0; i < g.size(); i++) {
      if (mask & (1u << i)) {
        set.push_back(&g[i].ev);
      }
    }
    for (const std::vector<size_t> & order : orderings(set.size())) {
      Past r;
      for (size_t i : order) {
        r.with(*set[i]);
      }
      const GCERT_RevocationOutcome o = r.leaf();
      ASSERT_EQ(o.status, GCERT_OUTCOME_GOOD) << mask << " reason " << o.reason;
      ASSERT_EQ(o.revoked_at, (mask & 0x18u) != 0 ? kAt + kDay : 0) << mask;
    }
  }
}

/* One way for an answer to fall short of good, as a check built from the
 * answer: @p later, the certificate revoked after the instant; otherwise not
 * revoked. */
struct Shortfall {
  const char * name;
  GCERT_OutcomeStatus status;
  GCERT_RevocationReason reason;
  std::function<void(Past &, bool later)> build;
};

crlb::Crl said(crlb::Crl c, bool later) {
  if (later) {
    c.entries.push_back(entry(kAt + kDay, 1));
  }
  return c;
}

ocspb::Response said(ocspb::Response r, bool later) {
  if (later) {
    r.singles[0].status = GCERT_OCSP_REVOKED;
    r.singles[0].revoked_at = kAt + kDay;
    r.singles[0].reason = 1;
  }
  return r;
}

/* A certificate for the CA's name and another key, to sign its lists or for a
 * responder's. */
Bytes other_signer(const Bytes & issuer, const pki::Key & issuer_key, int64_t not_after) {
  return pki::raw_cert(pki::name("ca"), issuer, kStrangerKey, issuer_key,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuCrlSign)}, 21, kNow - 100 * kDay, not_after);
}

Bytes responder_cert(const pki::Key & key, int64_t not_after, bool nocheck) {
  std::vector<Bytes> ext{ocspb::eku_extension({ocspb::kOidOcspSigning})};
  if (nocheck) {
    ext.push_back(ocspb::nocheck_extension());
  }
  return pki::raw_cert(pki::name("responder"), pki::name("ca"), key, kCaKey, ext, 4,
      kNow - 100 * kDay, not_after);
}

ocspb::Response delegated(ocspb::Response r, const Bytes & responder, const pki::Key & key) {
  r.responder_id = ocspb::by_subject(x509(responder));
  r.signer = key;
  r.certs = {responder};
  return r;
}

/* The path under a P-256 CA, whose key the policy refuses. */
void p256_path(Past & p, const pki::Key & ca_key) {
  const Bytes ca = pki::raw_cert(pki::name("ca"), pki::name("root"), ca_key, kRootKey,
      {pki::ca_extension()}, 2, kNow - 100 * kDay, kNow + 30 * kDay);
  const Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, ca_key, {}, 5,
      kNow - 100 * kDay, kNow + 30 * kDay);
  p.path = {leaf, ca, root_cert()};
  p.policy.refuse_p256_ca_keys = 1;
}

std::vector<Shortfall> shortfalls() {
  const int64_t issued = kNow - 3600;
  const GCERT_OutcomeStatus no = GCERT_OUTCOME_UNCHECKED;
  return {
      {"none, list", GCERT_OUTCOME_GOOD, GCERT_REVOCATION_NONE,
          [=](Past & p, bool l) { p.with(crl(said(ca_list(issued), l))); }},
      {"none, response", GCERT_OUTCOME_GOOD, GCERT_REVOCATION_NONE,
          [=](Past & p, bool l) {
            p.with(ocsp(said(response(ca_cert(), leaf_cert(), issued), l)));
          }},
      {"responder unchecked", no, GCERT_REVOCATION_RESPONDER_UNCHECKED,
          [=](Past & p, bool l) {
            const Bytes c = responder_cert(kResponderKey, kNow + 30 * kDay, false);
            p.with(ocsp(said(delegated(response(ca_cert(), leaf_cert(), issued), c,
                kResponderKey), l)));
          }},
      {"responder with the certificate's key", no, GCERT_REVOCATION_OWN_KEY,
          [=](Past & p, bool l) {
            const Bytes c = responder_cert(kLeafKey, kNow + 30 * kDay, true);
            p.with(ocsp(said(delegated(response(ca_cert(), leaf_cert(), issued), c, kLeafKey),
                l)));
          }},
      {"refused key, response", no, GCERT_REVOCATION_KEY_REFUSED,
          [=](Past & p, bool l) {
            const pki::Key k = pki::ec_key(GCERT_X509_P256, 0x61);
            p256_path(p, k);
            ocspb::Response r = response(p.path[1], p.path[0], issued);
            r.signer = k;
            p.with(ocsp(said(r, l)));
          }},
      {"refused key, list", no, GCERT_REVOCATION_KEY_REFUSED,
          [=](Past & p, bool l) {
            const pki::Key k = pki::ec_key(GCERT_X509_P256, 0x61);
            p256_path(p, k);
            crlb::Crl c = ca_list(issued);
            c.signer = k;
            p.with(crl(said(c, l)));
          }},
      {"expired, list", no, GCERT_REVOCATION_EXPIRED_CERT,
          [=](Past & p, bool l) {
            p.path[0] = leaf_cert(kNow - 2 * kDay);
            p.with(crl(said(ca_list(issued), l)));
          }},
      {"expired, response", no, GCERT_REVOCATION_EXPIRED_CERT,
          [=](Past & p, bool l) {
            p.path[0] = leaf_cert(kNow - 2 * kDay);
            p.with(ocsp(said(response(ca_cert(), p.path[0], issued), l)));
          }},
      {"ended CA, list", no, GCERT_REVOCATION_UNPROVEN,
          [=](Past & p, bool l) {
            p.path[1] = ca_cert(kNow - 2 * kDay);
            p.with(crl(said(ca_list(kNow - 4 * kDay), l)));
          }},
      {"ended CA, response", no, GCERT_REVOCATION_UNPROVEN,
          [=](Past & p, bool l) {
            p.path[1] = ca_cert(kNow - 2 * kDay);
            p.with(ocsp(said(response(p.path[1], p.path[0], kNow - 4 * kDay), l)));
          }},
      {"ended responder", no, GCERT_REVOCATION_UNPROVEN,
          [=](Past & p, bool l) {
            const Bytes c = responder_cert(kResponderKey, kNow - 2 * kDay, true);
            p.with(ocsp(said(delegated(response(ca_cert(), leaf_cert(), kNow - 4 * kDay), c,
                kResponderKey), l)));
          }},
      {"before the instant, list", no, GCERT_REVOCATION_STALE,
          [=](Past & p, bool l) {
            p.after_at = 1;
            p.with(crl(said(ca_list(kAt - 60), l)));
          }},
      {"before the instant, response", no, GCERT_REVOCATION_STALE,
          [=](Past & p, bool l) {
            p.after_at = 1;
            p.with(ocsp(said(response(ca_cert(), leaf_cert(), kAt - 60), l)));
          }},
      {"stale list", no, GCERT_REVOCATION_STALE,
          [=](Past & p, bool l) { p.with(crl(said(ca_list(kAt - 3 * kDay), l))); }},
      {"stale response", no, GCERT_REVOCATION_STALE,
          [=](Past & p, bool l) {
            p.with(ocsp(said(response(ca_cert(), leaf_cert(), kAt - 3 * kDay), l)));
          }},
      {"delta alone", no, GCERT_REVOCATION_SCOPE,
          [=](Past & p, bool l) { p.with(crl(said(delta(issued, kNow + kDay), l))); }},
      {"some reasons", no, GCERT_REVOCATION_REASONS,
          [=](Past & p, bool l) {
            crlb::Crl c = ca_list(issued);
            crlb::Idp idp;
            idp.some_reasons_set = true;
  idp.some_reasons = crlb::kKeyCompromise;
            c.extensions = {crlb::idp_ext(idp)};
            p.with(crl(said(c, l)));
          }},
      {"unchecked list signer", no, GCERT_REVOCATION_SIGNER_UNCHECKED,
          [=](Past & p, bool l) {
            p.evidence.clear();
            p.pool = {other_signer(pki::name("root"), kRootKey, kNow + 30 * kDay)};
            crlb::Crl c = ca_list(issued);
            c.signer = kStrangerKey;
            p.with(crl(said(c, l)));
          }},
  };
}

/* A revocation dated after the instant leads to good only where a good answer
 * would have: it is read by the same checks. */
TEST(RevPast, ALaterRevocationPassesWhatAGoodAnswerPasses) {
  for (const Shortfall & s : shortfalls()) {
    for (const bool later : {false, true}) {
      Past p;
      s.build(p, later);
      const GCERT_RevocationOutcome o = p.leaf();
      EXPECT_EQ(o.status, s.status) << s.name << " later " << later << " reason " << o.reason;
      EXPECT_EQ(o.reason, s.reason) << s.name << " later " << later;
      EXPECT_EQ(o.revoked_at,
          later && o.status == GCERT_OUTCOME_GOOD ? kAt + kDay : 0) << s.name;
    }
  }
}

/* The CRL and the OCSP form of one statement come to the same. */
TEST(RevPast, AListAndAResponseSayingTheSameCountTheSame) {
  struct Dates {
    int64_t revoked;
    int64_t invalid;
    bool critical;
    GCERT_OutcomeStatus status;
  };
  for (const Dates & d : {
           Dates{kAt - kDay, 0, false, GCERT_OUTCOME_REVOKED},
           Dates{kAt - kDay, kAt + kDay, false, GCERT_OUTCOME_REVOKED},
           Dates{kAt + kDay, 0, false, GCERT_OUTCOME_GOOD},
           Dates{kAt + kDay, kAt - kDay, false, GCERT_OUTCOME_REVOKED},
           Dates{kAt + kDay, kAt - kDay, true, GCERT_OUTCOME_REVOKED},
           Dates{kAt + 2 * kDay, kAt + kDay, false, GCERT_OUTCOME_GOOD},
       }) {
    Past a;
    crlb::Entry e = entry(d.revoked, 1);
    if (d.invalid != 0) {
      e.extra = {invalidity_ext(d.invalid, d.critical)};
    }
    a.with(crl(ca_list(kNow - 3600, {e})));
    Past b;
    ocspb::Response r = revoked_answer(kNow - 3600, d.revoked, 1);
    if (d.invalid != 0) {
      r.singles[0].extensions = {invalidity_ext(d.invalid, d.critical)};
    }
    b.with(ocsp(r));
    const GCERT_RevocationOutcome x = a.leaf();
    const GCERT_RevocationOutcome y = b.leaf();
    for (const GCERT_RevocationOutcome & o : {x, y}) {
      EXPECT_STATUS(o, d.status) << d.invalid;
      EXPECT_EQ(o.revoked_at, d.revoked);
      EXPECT_EQ(o.invalidity_date, d.invalid);
      EXPECT_EQ(o.reason_code, 1);
    }
  }
}

/* An invalidityDate that cannot be read may be an earlier one. */
TEST(RevPast, AnUnreadableInvalidityDateGivesNoGood) {
  const Bytes bad = pki::extension(Bytes{0x55, 0x1d, 0x18}, false, Bytes{0x18, 0x01, 'x'});
  Past r;
  ocspb::Response a = revoked_answer(kNow - 3600, kAt + kDay, 1);
  a.singles[0].extensions = {bad};
  r.with(ocsp(a));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_MALFORMED);
  Past s;
  a = revoked_answer(kNow - 3600, kAt - kDay, 1);
  a.singles[0].extensions = {bad};
  s.with(ocsp(a));
  EXPECT_STATUS(s.leaf(), GCERT_OUTCOME_REVOKED);
}

/* Each list a good answer relies on meets the same rules of time, a delta
 * included. */
TEST(RevPast, ADeltaNeedsTheProofItsListNeeds) {
  const Bytes ca = ca_cert(kNow - 2 * kDay);
  /* The list is past its nextUpdate at the instant, and only the delta keeps
   * it in force. */
  Past r(leaf_cert(), ca);
  r.with(crl(base(kAt - 5 * kDay, kAt - 4 * kDay), kNow - 3 * kDay));
  r.with(crl(delta(kAt - 60, kNow + kDay)));
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
  r.evidence[2].proven_at = kNow - 3 * kDay;
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
  r.evidence[1].proven_at = 0;
  EXPECT_UNCHECKED(r.leaf(), GCERT_REVOCATION_UNPROVEN);
}

/* And each of a list and its delta that is issued after the certificate
 * expired says it keeps such entries. */
TEST(RevPast, AListAndItsDeltaEachKeepExpiredEntries) {
  const int64_t expiry = kNow - 2 * kDay;
  const Bytes keeps =
      pki::extension(Bytes{0x55, 0x1d, 0x3c}, false, pki::gen_time(expiry - kDay));
  /* A list issued before the certificate expired is stale at the instant, so
   * that only with its delta does it say anything. */
  const int64_t before = kAt - 5 * kDay;
  const int64_t after = kNow - 36 * 3600;
  struct Row {
    int64_t base_issued;
    bool base_keeps;
    bool delta_keeps;
    bool good;
  };
  for (const Row & row : {
           Row{before, false, true, true},
           Row{before, false, false, false},
           Row{before, true, false, false},
           Row{after, false, true, false},
           Row{after, false, false, false},
           Row{after, true, true, true},
       }) {
    Past r(leaf_cert(expiry));
    crlb::Crl b = base(row.base_issued, row.base_issued + 3600);
    crlb::Crl d = delta(kNow - 3600, kNow + kDay);
    if (row.base_keeps) {
      b.extensions.push_back(keeps);
    }
    if (row.delta_keeps) {
      d.extensions.push_back(keeps);
    }
    r.with(crl(b)).with(crl(d));
    const GCERT_RevocationOutcome o = r.leaf();
    EXPECT_STATUS(o, row.good ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED)
        << row.base_issued << row.base_keeps << row.delta_keeps;
  }
}

/* "After notAfter" is by the second. */
TEST(RevPast, EvidenceIssuedAtNotAfterNeedsNothingMore) {
  const int64_t issued = kNow - 2 * kDay;
  for (const int64_t expiry : {issued, issued - 1}) {
    Past r(leaf_cert(expiry));
    r.with(crl(ca_list(issued)));
    Past s(leaf_cert(expiry));
    s.with(ocsp(response(ca_cert(), leaf_cert(expiry), issued)));
    const GCERT_OutcomeStatus want =
        expiry == issued ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED;
    EXPECT_STATUS(r.leaf(), want);
    EXPECT_STATUS(s.leaf(), want);
  }
}

/* Of several entries for one certificate, all keep expired ones or the answer
 * does not, and from the latest of their cutoffs. */
TEST(RevPast, EveryEntryOfAResponseKeepsExpiredEntries) {
  const int64_t expiry = kNow - 2 * kDay;
  const Bytes oid{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x06};
  const Bytes leaf = leaf_cert(expiry);
  struct Row {
    int64_t first;
    int64_t second;  /* 0: no cutoff */
    bool good;
  };
  for (const Row & row : {
           Row{expiry - kDay, expiry, true},
           Row{expiry - kDay, 0, false},
           Row{0, expiry - kDay, false},
           Row{expiry - kDay, expiry + 1, false},
           Row{expiry + 1, expiry - kDay, false},
       }) {
    ocspb::Response a = response(ca_cert(), leaf, kNow - 3600);
    a.singles.push_back(a.singles[0]);
    for (size_t i = 0; i < 2; i++) {
      const int64_t since = i == 0 ? row.first : row.second;
      if (since != 0) {
        a.singles[i].extensions = {pki::extension(oid, false, pki::gen_time(since))};
      }
    }
    Past r(leaf);
    r.with(ocsp(a));
    const GCERT_RevocationOutcome o = r.leaf();
    EXPECT_STATUS(o, row.good ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_UNCHECKED)
        << row.first << " " << row.second;
  }
}

/* The certificates on a CRL signer's path are held to the proof, not only the
 * signer's own. */
TEST(RevPast, ACrlSignersWholePathNeedsProof) {
  const pki::Key mid_key = pki::key(0x56);
  for (const int64_t mid_ends : {kNow + 30 * kDay, kNow - 2 * kDay}) {
    const Bytes mid = pki::raw_cert(pki::name("mid"), pki::name("root"), mid_key, kRootKey,
        {pki::ca_extension()}, 20, kNow - 100 * kDay, mid_ends);
    const Bytes signer = other_signer(pki::name("mid"), mid_key, kNow + 30 * kDay);
    Past r;
    r.pool = {signer, mid};
    crlb::Crl about = lasting(kNow - 4 * kDay, kNow + kDay);
    about.issuer = pki::name("mid");
    about.signer = mid_key;
    crlb::Crl c = lasting(kNow - 4 * kDay, kNow + kDay);
    c.signer = kStrangerKey;
    r.with(crl(about, kNow - 3 * kDay)).with(crl(c, kNow - 3 * kDay));
    EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD) << mid_ends;
    r.evidence[2].proven_at = 0;
    EXPECT_STATUS(r.leaf(),
        mid_ends < kNow ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
    r.evidence[2].proven_at = kNow - 3 * kDay;
    r.evidence[1].proven_at = 0;  /* the list about the signer, the same */
    EXPECT_STATUS(r.leaf(),
        mid_ends < kNow ? GCERT_OUTCOME_UNCHECKED : GCERT_OUTCOME_GOOD);
  }
}

/* The anchor and a locally trusted responder are the caller's trust: their
 * ends ask for no proof. */
TEST(RevPast, TheCallersTrustNeedsNoProof) {
  {
    Past r;
    r.path[2] = pki::raw_cert(pki::name("root"), pki::name("root"), kRootKey, kRootKey,
        {pki::ca_extension()}, 1, kNow - 100 * kDay, kNow - 2 * kDay);
    r.with(crl(ca_list(kNow - 3600)));
    const GCERT_RevocationResult * out = r.check();
    ASSERT_NE(out, nullptr);
    EXPECT_STATUS(out->outcomes[1], GCERT_OUTCOME_GOOD);
  }
  {
    const Bytes local = pki::raw_cert(pki::name("local"), pki::name("local"), kResponderKey,
        kResponderKey, {}, 9, kNow - 100 * kDay, kNow - 2 * kDay);
    Past r;
    r.local = local;
    r.with(ocsp(delegated(response(ca_cert(), leaf_cert(), kNow - 4 * kDay), local,
        kResponderKey)));
    EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
  }
}

/* A responder vouched for only by the latest of many lists. */
TEST(RevPast, TheLatestInstantsAreReadAt) {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/resp.crl")});
  crlb::Dp other;
  other.name = crlb::full({pki::gn_uri("http://ca.example/other.crl")});
  const Bytes responder = pki::raw_cert(pki::name("responder"), pki::name("ca"), kResponderKey,
      kCaKey, {ocspb::eku_extension({ocspb::kOidOcspSigning}), crlb::cdp_extension({dp})}, 4);
  Past r;
  r.max_checks = 1000;
  r.with(ocsp(delegated(response(ca_cert(), leaf_cert(), kAt + kDay), responder,
      kResponderKey)));
  const int count = 3 * static_cast<int>(GCERT_REVOCATION_INSTANTS_MAX);
  for (int i = 0; i < count; i++) {
    crlb::Crl c = lasting(kAt + 2 * kDay + i * 3600, kAt + 2 * kDay + i * 3600 + 1800);
    crlb::Idp idp;
    idp.name = i == count - 1 ? dp.name : other.name;
    c.extensions = {crlb::idp_ext(idp)};
    r.with(crl(c));
  }
  r.evidence[1] = ocsp([&] {
    ocspb::Response a = delegated(response(ca_cert(), leaf_cert(), kAt + kDay), responder,
        kResponderKey);
    a.singles[0].next_update = kNow;
    return a;
  }());
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

/* A hold that has been lifted is no stronger evidence of a revocation, and
 * leaves what may only revoke its say. */
TEST(RevPast, ALiftedHoldDoesNotSilenceAWeakRevocation) {
  const Bytes ca = past_file("ca.der");
  const Bytes leaf = past_file("leaf.der");
  const Bytes hold = past_file("hold-sha256.ocsp");
  const Bytes good = past_file("good-sha256.ocsp");
  const Bytes weak = past_file("revoked-1110-sha1.ocsp");
  GCERT_X509 x[2] = {x509(leaf), x509(ca)};
  const int64_t at = 1893456000;  /* 2030: after the responses were made */
  struct Row {
    std::vector<const Bytes *> evidence;
    GCERT_OutcomeStatus status;
  };
  for (const Row & row : {
           Row{{&hold}, GCERT_OUTCOME_REVOKED},
           Row{{&hold, &good}, GCERT_OUTCOME_GOOD},
           Row{{&weak, &good}, GCERT_OUTCOME_REVOKED},
           Row{{&hold, &good, &weak}, GCERT_OUTCOME_REVOKED},
       }) {
    std::vector<GCERT_RevocationEvidence> e;
    for (const Bytes * b : row.evidence) {
      e.push_back({GCERT_EVIDENCE_OCSP, b->data(), b->size(), 0});
    }
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = x;
    in.path_len = 2;
    in.at = at;
    in.evidence = e.data();
    in.evidence_count = e.size();
    GCERT_RevocationResult * out = nullptr;
    ASSERT_EQ(gcert_revocation_check_path(&in, at + 100, &out), GCERT_OK);
    EXPECT_STATUS(out->outcomes[0], row.status) << row.evidence.size();
    gcert_revocation_result_free(out);
  }
}

/* A hold dated 1970 is a responder's answer for a serial number never issued:
 * a list's silence, however timely, releases nothing. */
TEST(RevPast, ANeverIssuedAnswerIsNotReleased) {
  Past r;
  r.with(ocsp(revoked_answer(kAt - 3600, 0, 6)));
  r.with(crl(ca_list(kAt - 60)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* A response is read for what it states as of its own time: its responder's
 * certificate need not be in force at the instant. */
TEST(RevPast, AnEndedRespondersStatementStillRevokes) {
  const Bytes responder = responder_cert(kResponderKey, kAt - 2 * kDay, true);
  Past r;
  r.with(ocsp(delegated(revoked_answer(kAt - 3 * kDay, kAt - 4 * kDay), responder,
      kResponderKey)));
  r.with(crl(ca_list(kNow - 3600)));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* A CRL signer that any list about it has revoked signs nothing good, a list
 * past its freshness included. */
TEST(RevPast, AStaleListRevokesACrlSigner) {
  const Bytes signer = other_signer(pki::name("root"), kRootKey, kNow + 30 * kDay);
  Past r;
  r.evidence.clear();
  r.pool = {signer};
  crlb::Crl about = list("root", kRootKey, kAt - 5 * kDay);
  about.next_update = kAt + 35 * kDay;
  crlb::Crl c = lasting(kAt - 60, kNow);
  c.signer = kStrangerKey;
  r.with(crl(about)).with(crl(c));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
  /* On hold, which a list past its freshness states for no longer than that
   * in a check of the present. */
  crlb::Crl revoked = list("root", kRootKey, kAt - 3 * kDay, {crlb::entry(21, 6)});
  revoked.next_update = kAt - 2 * kDay;
  revoked.entries[0].revoked = kAt - 4 * kDay;
  r.with(crl(revoked));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_UNCHECKED);
}

/* A revocation a CRL signer states is read without proof of time, the lists
 * about that signer included. */
TEST(RevPast, AnotherSignersRevocationNeedsNoProof) {
  const Bytes ca = ca_cert(kNow - 2 * kDay);
  const Bytes signer = other_signer(pki::name("root"), kRootKey, kNow + 30 * kDay);
  Past r(leaf_cert(), ca);
  r.evidence.clear();
  r.pool = {signer};
  crlb::Crl about = list("root", kRootKey, kNow - 4 * kDay);
  crlb::Crl c = lasting(kNow - 4 * kDay, kNow - 3 * kDay, {entry(kAt - kDay, 1)});
  c.signer = kStrangerKey;
  r.with(crl(about)).with(crl(c));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
}

/* A delta, or a list past its freshness, that dates a revocation after the
 * instant states none at it. */
TEST(RevPast, ALaterRevocationOnADeltaLeavesTheAnswerGood) {
  Past r;
  r.with(crl(base(kNow - 3600, kNow + kDay)));
  r.with(crl(delta(kNow - 1800, kNow + kDay, {entry(kAt + kDay, 1)})));
  const GCERT_RevocationOutcome o = r.leaf();
  EXPECT_STATUS(o, GCERT_OUTCOME_GOOD);
  EXPECT_EQ(o.revoked_at, kAt + kDay);
  /* A delta without its list: the complete list beside it has no number. */
  Past s;
  s.with(crl(ca_list(kNow - 3600)));
  s.with(crl(delta(kNow - 2 * 3600, kNow + kDay, {entry(kAt + kDay, 1)})));
  EXPECT_STATUS(s.leaf(), GCERT_OUTCOME_GOOD);
}

/* What may only revoke, and only after the instant, takes no good answer
 * away. */
TEST(RevPast, AWeakLaterRevocationLeavesAGoodAnswer) {
  const Bytes ca = weak_file("ca.der");
  const Bytes cert = weak_file("good.der");
  GCERT_X509 x[2] = {x509(cert), x509(ca)};
  const Bytes strong = weak_file("empty-sha256.crl");
  const Bytes weak = weak_file("newer-sha1.crl");
  GCERT_RevocationEvidence e[2] = {
    {GCERT_EVIDENCE_CRL, strong.data(), strong.size(), 0},
    {GCERT_EVIDENCE_CRL, weak.data(), weak.size(), 0},
  };
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = x;
  in.path_len = 2;
  in.at = 1699740800;  /* a day before the date the weak list gives */
  in.evidence = e;
  for (size_t n = 1; n <= 2; n++) {
    in.evidence_count = n;
    GCERT_RevocationResult * out = nullptr;
    ASSERT_EQ(gcert_revocation_check_path(&in, 1700000000, &out), GCERT_OK);
    EXPECT_STATUS(out->outcomes[0], GCERT_OUTCOME_GOOD) << n;
    gcert_revocation_result_free(out);
  }
}

/* A present check reads a list whose expiredCertsOnCRL cannot be read as it
 * reads one with an extension it does not know. */
TEST(RevPast, AnUnreadableExpiredCertsOnCrlIsNotACorruptList) {
  const Bytes bad = Bytes{0x05, 0x00};
  for (const bool critical : {false, true}) {
    crlb::Crl c = ca_list(kNow - 3600);
    c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x3c}, critical, bad)};
    const Bytes der = crlb::build(c);
    GCERT_Crl parsed;
    ASSERT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, &parsed), GCERT_OK) << critical;
    EXPECT_EQ(parsed.expired_certs_set, 0);
    const Bytes leaf_der = leaf_cert();
    const GCERT_X509 leaf_x = x509(leaf_der);
    const Bytes ca_der = ca_cert();
    const GCERT_X509 ca_x = x509(ca_der);
    const GCERT_CrlCandidate cand = {&parsed, nullptr};
    GCERT_Revocation out;
    ASSERT_EQ(gcert_crl_check(&leaf_x, &ca_x, &cand, 1, nullptr, kNow, &out), GCERT_OK);
    EXPECT_EQ(out.status,
        critical ? GCERT_REVOCATION_UNUSABLE : GCERT_REVOCATION_GOOD);
  }
}

TEST(RevPast, AResponseThatContradictsItselfStillRevokes) {
  const int64_t since = kAt - 4 * kDay;
  struct {
    const char * name;
    ocspb::Response r;
  } cases[] = {
      {"revoked twice", twice(kNow - 3600, since, 1, kAt - 3 * kDay, 1)},
      {"revoked twice, the other way", twice(kNow - 3600, kAt - 3 * kDay, 1, since, 1)},
      {"revoked and good", twice(kNow - 3600, since, 1, 0, -1)},
      {"revoked before and after", twice(kNow - 3600, kAt + kDay, 1, since, 1)},
      {"held and revoked", twice(kNow - 3600, since - 60, 6, since, 1)},
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    Past r;
    r.with(crl(lasting(kAt - 5 * kDay, kAt + 35 * kDay)));
    r.with(ocsp(c.r));
    const GCERT_RevocationOutcome o = r.leaf();
    EXPECT_STATUS(o, GCERT_OUTCOME_REVOKED);
    EXPECT_EQ(o.revoked_at, since);
  }
  /* A hold beside a revocation that is none is not what is taken: nothing
   * lifts the other. */
  Past h;
  h.with(ocsp(twice(kAt - 2 * kDay, since - 60, 6, since, -1)));
  h.with(ocsp(response(ca_cert(), leaf_cert(), kAt - 60)));
  EXPECT_STATUS(h.leaf(), GCERT_OUTCOME_REVOKED);
  /* Nothing in effect by the instant: the response says nothing. */
  Past s;
  s.with(ocsp(twice(kNow - 3600, kAt + kDay, 1, 0, -1)));
  EXPECT_UNCHECKED(s.leaf(), GCERT_REVOCATION_CONFLICT);
}

TEST(RevPast, AnUnreadableDateOnAListKeepsItsRevocations) {
  Past r;
  r.with(crl(lasting(kAt - 5 * kDay, kAt + 35 * kDay)));
  r.with(crl(ca_list(kNow - 3600, {unreadable_since(kAt - 4 * kDay)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  /* After the instant, the date that was not read may have been before it. */
  Past s;
  s.with(crl(ca_list(kNow - 3600, {unreadable_since(kAt + kDay)})));
  EXPECT_UNCHECKED(s.leaf(), GCERT_REVOCATION_MALFORMED);
}

/* A negative use_deltas means deltas are not read, here as anywhere. */
TEST(RevPast, WhatOnlyADeltaStatesIsNotSeenWhenDeltasAreNotRead) {
  Past r;
  r.with(crl(base(kAt - 5 * kDay, kAt + 5 * kDay)));
  r.with(crl(delta(kAt - 3600, kAt + kDay, {entry(kAt - 4 * kDay, 1)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.policy.use_deltas = -1;
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

/* A hold stands unless something issued after everything that says the
 * certificate is held, and by the instant, calls it good: whichever of a list
 * and its delta expires first, and whether or not either is still in force. */
TEST(RevPast, AHoldIsSaidAsOfTheLaterOfAListAndItsDelta) {
  const int64_t held = kAt - 6 * kDay;
  struct Hold {
    std::string name;
    std::vector<Ev> ev;
    int64_t said;
  };
  std::vector<Hold> holds = {
      {"list", {crl(base(kAt - 5 * kDay, kAt + 20 * kDay, {entry(held, 6)}))}, kAt - 5 * kDay},
      {"response", {ocsp(revoked_answer(kAt - 5 * kDay, held, 6))}, kAt - 5 * kDay},
      {"on the delta",
          {crl(base(kAt - 5 * kDay, kAt + 20 * kDay)),
              crl(delta(kAt - 7200, kAt + 22 * 3600, {entry(held, 6)}))},
          kAt - 7200},
  };
  /* The list expiring before the delta, after it, and both over before the
   * instant. */
  const int64_t ends[][2] = {{kAt + 3600, kAt + 22 * 3600}, {kAt + kDay, kAt + 5 * kDay},
      {kAt + 20 * kDay, kAt + 5 * kDay}, {kAt - kDay, kAt - 3600}};
  for (const auto & e : ends) {
    holds.push_back({"list, then a delta: " + std::to_string((e[0] - kAt) / 3600) + " "
            + std::to_string((e[1] - kAt) / 3600),
        {crl(base(kAt - 5 * kDay, e[0], {entry(held, 6)})), crl(delta(kAt - 7200, e[1]))},
        kAt - 7200});
  }
  struct Release {
    Ev ev;
    int64_t issued;
  };
  ocspb::Response early = response(ca_cert(), leaf_cert(), kAt - 3 * kDay);
  early.singles[0].next_update = kAt + 30 * kDay;
  const std::vector<Release> releases = {
      {ocsp(early), kAt - 3 * kDay},
      {ocsp(response(ca_cert(), leaf_cert(), kAt - 60)), kAt - 60},
  };
  for (const Hold & h : holds) {
    for (unsigned mask = 0; mask < (1u << releases.size()); mask++) {
      std::vector<const Ev *> set;
      for (const Ev & e : h.ev) {
        set.push_back(&e);
      }
      bool released = false;
      for (size_t i = 0; i < releases.size(); i++) {
        if (mask & (1u << i)) {
          set.push_back(&releases[i].ev);
          released = released || releases[i].issued > h.said;
        }
      }
      for (const std::vector<size_t> & order : orderings(set.size())) {
        Past r;
        for (size_t i : order) {
          r.with(*set[i]);
        }
        const GCERT_RevocationOutcome o = r.leaf();
        SCOPED_TRACE(h.name + " releases " + std::to_string(mask));
        EXPECT_STATUS(o, released ? GCERT_OUTCOME_GOOD : GCERT_OUTCOME_REVOKED);
        /* Nor does any budget lift it. */
        for (uint32_t max = 1; !released && max <= 16; max++) {
          r.max_checks = max;
          EXPECT_NE(r.leaf().status, GCERT_OUTCOME_GOOD) << max;
        }
      }
    }
  }
  /* A delta nobody vouches for holds nothing. */
  crlb::Crl forged = delta(kAt - 7200, kAt + 22 * 3600);
  forged.signer = kStrangerKey;
  Past r;
  r.with(crl(base(kAt - 5 * kDay, kAt + 20 * kDay, {entry(held, 6)})));
  r.with(crl(forged));
  r.with(releases[0].ev);
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_GOOD);
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
