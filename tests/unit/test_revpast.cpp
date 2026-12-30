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

#include <fstream>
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

TEST(RevPast, AHoldIsLiftedByEvidenceIssuedSince) {
  Past r;
  r.with(crl(ca_list(kAt - 60, {entry(kAt - kDay, 6)})));
  EXPECT_STATUS(r.leaf(), GCERT_OUTCOME_REVOKED);
  r.with(crl(ca_list(kNow - 3600)));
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

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
