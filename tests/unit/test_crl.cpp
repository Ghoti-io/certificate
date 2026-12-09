/**
 * @file
 *
 * CRLs: one OpenSSL issued, checked against the CA that signed it; then the
 * parse, the entries and the index against lists built here
 * (tests/crl_build.h), and gcert_crl_check's RFC 5280 6.3.3 matrix: scope,
 * reasons, indirect lists, deltas, holds, the CRL issuer's path and its own
 * revocation, and what is reported.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "crl_build.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <vector>

namespace {

std::vector<unsigned char> load(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return std::vector<unsigned char>(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

const unsigned char kSerial[] = {
  0x1d, 0xf0, 0x17, 0x04, 0x5e, 0xa3, 0x08, 0x80, 0x5b, 0x21,
  0x9a, 0x09, 0x22, 0xc6, 0xe6, 0xb4, 0x83, 0xc3, 0x15, 0x50
};

} /* namespace */

TEST(Crl, LeafIsRevokedByItsCa) {
  auto crl_der = load("leaf.crl");
  auto ca_der = load("ca.der");
  GCERT_Crl crl;
  GCERT_X509 ca;
  unsigned char other[1] = {0x02};
  ASSERT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  EXPECT_EQ(gcert_crl_signed_by(&crl, &ca), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, kSerial, sizeof kSerial), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, other, 1), GCERT_ERR_MISMATCH);
}

/* --- Lists built here ------------------------------------------------------ */

namespace {

using pki::Bytes;
using pki::kDay;
using pki::kNow;

const pki::Key kRootKey = pki::key(10);
const pki::Key kCaKey = pki::key(2);
const pki::Key kLeafKey = pki::key(1);
const pki::Key kIcaKey = pki::key(20);
const pki::Key kSepKey = pki::key(30);
const pki::Key kStrangerKey = pki::key(40);

const Bytes kCaSki(4, 0xca);
const Bytes kSepSki(4, 0x5e);

/* root -> ca -> leaf, and beside ca two certificates that sign lists: ica, an
 * indirect CRL issuer, and sep, a second key of ca's own name. */
struct World {
  Bytes root = pki::raw_cert(pki::name("root"), pki::name("root"), kRootKey, kRootKey,
      {pki::ca_extension()}, 1);
  Bytes ca = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), crlb::ski_extension(kCaSki)}, 2);
  Bytes ica = pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 3);
  Bytes sep = pki::raw_cert(pki::name("ca"), pki::name("root"), kSepKey, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign), crlb::ski_extension(kSepSki)}, 4);
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey, {}, 5);
};

crlb::Crl ca_list() {
  crlb::Crl c;
  c.issuer = pki::name("ca");
  c.signer = kCaKey;
  return c;
}

crlb::Crl root_list() {
  crlb::Crl c;
  c.issuer = pki::name("root");
  c.signer = kRootKey;
  return c;
}

GCERT_X509 x509(const Bytes & der) {
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  return x;
}

/* One call of gcert_crl_check over lists built here. */
struct Check {
  std::vector<Bytes> lists;
  std::vector<Bytes> pool;
  Bytes anchor;
  bool index = false;
  GCERT_RevocationPolicy policy;
  GCERT_Result result = GCERT_OK;
  GCERT_Revocation out;

  Check() { gcert_revocation_policy_default(&policy); }

  GCERT_Revocation run(const Bytes & cert_der, const Bytes & issuer_der) {
    GCERT_X509 cert = x509(cert_der);
    GCERT_X509 issuer = x509(issuer_der);
    std::vector<GCERT_Crl> crls(lists.size());
    std::vector<GCERT_CrlCandidate> cands(lists.size());
    std::vector<const void *> pool_p;
    std::vector<size_t> pool_l;
    for (size_t i = 0; i < lists.size(); i++) {
      EXPECT_EQ(gcert_crl_parse(lists[i].data(), lists[i].size(), nullptr, &crls[i]), GCERT_OK)
          << "list " << i;
      cands[i].crl = &crls[i];
      cands[i].index = nullptr;
      if (index) {
        GCERT_CrlIndex * ix = nullptr;
        EXPECT_EQ(gcert_crl_index_build(&crls[i], nullptr, nullptr, &ix), GCERT_OK);
        cands[i].index = ix;
      }
    }
    for (const Bytes & b : pool) {
      pool_p.push_back(b.data());
      pool_l.push_back(b.size());
    }
    GCERT_CrlOptions opt;
    std::memset(&opt, 0, sizeof opt);
    opt.policy = &policy;
    opt.anchor = anchor.empty() ? nullptr : anchor.data();
    opt.anchor_len = anchor.size();
    opt.pool = pool_p.empty() ? nullptr : pool_p.data();
    opt.pool_lens = pool_l.empty() ? nullptr : pool_l.data();
    opt.pool_count = pool_p.size();
    result = gcert_crl_check(&cert, &issuer, cands.empty() ? nullptr : cands.data(),
        cands.size(), &opt, kNow, &out);
    for (GCERT_CrlCandidate & c : cands) {
      gcert_crl_index_free(const_cast<GCERT_CrlIndex *>(c.index));
    }
    return out;
  }
};

void expect_good(const GCERT_Revocation & r, const char * what) {
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD) << what << " reason " << r.reason;
}

void expect_revoked(const GCERT_Revocation & r, int reason_code, const char * what) {
  EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED) << what << " reason " << r.reason;
  EXPECT_EQ(r.reason_code, reason_code) << what;
}

void expect_unusable(const GCERT_Revocation & r, GCERT_RevocationReason why, const char * what) {
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE) << what;
  EXPECT_EQ(r.reason, why) << what;
}

GCERT_Result parse(const Bytes & der, GCERT_Crl * out) {
  return gcert_crl_parse(der.data(), der.size(), nullptr, out);
}

GCERT_Result index_of(const Bytes & der) {
  GCERT_Crl crl;
  EXPECT_EQ(parse(der, &crl), GCERT_OK);
  GCERT_CrlIndex * ix = nullptr;
  GCERT_Result r = gcert_crl_index_build(&crl, nullptr, nullptr, &ix);
  EXPECT_EQ(r == GCERT_OK, ix != nullptr);
  gcert_crl_index_free(ix);
  return r;
}

} /* namespace */

TEST(CrlParse, EveryCrlExtensionIsRead) {
  crlb::Crl c = ca_list();
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ca.example/shard1.crl")});
  idp.only_user = true;
  idp.some_reasons_set = true;
  idp.some_reasons = crlb::kKeyCompromise | crlb::kCaCompromise;
  crlb::Dp fresh;
  fresh.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  c.extensions = {crlb::aki_ext(kCaSki), crlb::number_ext(300), crlb::idp_ext(idp, false),
      crlb::freshest_ext({fresh}), crlb::aia_ext("http://ca.example/ca.der")};
  Bytes der = crlb::build(c);
  GCERT_Crl crl;
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(crl.aki_len, 4u);
  ASSERT_TRUE(crl.crl_number_set);
  EXPECT_EQ(Bytes(crl.crl_number, crl.crl_number + crl.crl_number_len), (Bytes{0x01, 0x2c}));
  ASSERT_TRUE(crl.idp_set);
  EXPECT_FALSE(crl.idp_critical);
  EXPECT_EQ(crl.idp.name_kind, static_cast<unsigned>(GCERT_DP_NAME_FULL));
  EXPECT_TRUE(crl.idp.only_user_certs);
  EXPECT_FALSE(crl.idp.only_ca_certs);
  EXPECT_TRUE(crl.idp.only_some_reasons_set);
  EXPECT_EQ(crl.idp.only_some_reasons, crlb::kKeyCompromise | crlb::kCaCompromise);
  EXPECT_FALSE(crl.idp.indirect_crl);
  EXPECT_FALSE(crl.delta);
  EXPECT_FALSE(crl.unusable_critical);
  size_t cursor = 0;
  GCERT_DistPoint dp;
  ASSERT_EQ(gcert_crl_freshest_next(&crl, &cursor, &dp), GCERT_OK);
  EXPECT_EQ(dp.name_kind, static_cast<unsigned>(GCERT_DP_NAME_FULL));
  EXPECT_EQ(gcert_crl_freshest_next(&crl, &cursor, &dp), GCERT_ERR_FORMAT);
  cursor = 0;
  GCERT_AccessDescription ad;
  ASSERT_EQ(gcert_crl_aia_next(&crl, &cursor, &ad), GCERT_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(ad.location), ad.location_len),
      "http://ca.example/ca.der");
  EXPECT_EQ(gcert_crl_aia_next(&crl, &cursor, &ad), GCERT_ERR_FORMAT);

  /* A delta, and an indirect list. */
  c.extensions = {crlb::number_ext(9), crlb::delta_ext(8)};
  der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_TRUE(crl.delta);
  EXPECT_TRUE(crl.delta_critical);
  EXPECT_EQ(Bytes(crl.base_crl_number, crl.base_crl_number + crl.base_crl_number_len),
      (Bytes{0x08}));
  crlb::Idp ind;
  ind.indirect = true;
  ind.only_ca = true;
  c.extensions = {crlb::idp_ext(ind)};
  der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_TRUE(crl.idp_critical);
  EXPECT_TRUE(crl.idp.indirect_crl);
  EXPECT_TRUE(crl.idp.only_ca_certs);
  EXPECT_EQ(crl.idp.name_kind, static_cast<unsigned>(GCERT_DP_NAME_NONE));
}

TEST(CrlParse, ExtensionRules) {
  crlb::Crl c = ca_list();
  GCERT_Crl crl;
  /* A critical extension nobody knows: parsed, and unusable. */
  c.extensions = {crlb::unknown_ext(true)};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_TRUE(crl.unusable_critical);
  c.extensions = {crlb::unknown_ext(false)};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_FALSE(crl.unusable_critical);
  /* The same extension twice, known or not. */
  c.extensions = {crlb::number_ext(1), crlb::number_ext(2)};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT);
  c.extensions = {crlb::unknown_ext(false), crlb::unknown_ext(false)};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT);
  /* A delta without a cRLNumber may not be used (5.2.4). */
  c.extensions = {crlb::delta_ext(1)};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_TRUE(crl.delta);
  EXPECT_TRUE(crl.unusable_critical);
  /* cRLNumber: at most 20 octets, never negative. */
  c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x14}, false,
      pki::tlv(0x02, Bytes(20, 0x11)))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x14}, false,
      pki::tlv(0x02, Bytes(21, 0x11)))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT);
  c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x14}, false, Bytes{0x02, 0x01, 0xff})};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT);
  /* issuingDistributionPoint's DER rules. */
  const Bytes idp_oid{0x55, 0x1d, 0x1c};
  c.extensions = {pki::extension(idp_oid, true, pki::tlv(0x30, Bytes{0x81, 0x01, 0x00}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a FALSE default written";
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, Bytes{0x81, 0x01, 0xff, 0x82, 0x01, 0xff}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "two onlyContains";
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, Bytes{0x81, 0x01, 0xff, 0x85, 0x01, 0xff}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "user and attribute";
  c.extensions = {pki::extension(idp_oid, true, pki::tlv(0x30, Bytes{}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "empty";
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, Bytes{0x84, 0x01, 0xff, 0x81, 0x01, 0xff}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "out of order";
}

TEST(CrlParse, TheSizeBoundIsItsOwn) {
  crlb::Crl c = ca_list();
  /* Past the 64 KiB a certificate may be: a list is not a certificate. */
  for (unsigned i = 0; i < 4000; i++) {
    c.entries.push_back(crlb::entry(1000 + i));
  }
  Bytes der = crlb::build(c);
  ASSERT_GT(der.size(), 65536u);
  GCERT_Crl crl;
  EXPECT_EQ(parse(der, &crl), GCERT_OK);
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_crl_bytes = static_cast<uint32_t>(der.size() - 1);
  EXPECT_EQ(gcert_crl_parse(der.data(), der.size(), &lim, &crl), GCERT_ERR_LIMIT);
  lim.max_crl_bytes = static_cast<uint32_t>(der.size());
  EXPECT_EQ(gcert_crl_parse(der.data(), der.size(), &lim, &crl), GCERT_OK);
  GCERT_CrlIndex * ix = nullptr;
  lim.max_crl_entries = 3999;
  EXPECT_EQ(gcert_crl_index_build(&crl, &lim, nullptr, &ix), GCERT_ERR_LIMIT);
  EXPECT_EQ(ix, nullptr);
  lim.max_crl_entries = 4000;
  EXPECT_EQ(gcert_crl_index_build(&crl, &lim, nullptr, &ix), GCERT_OK);
  gcert_crl_index_free(ix);
}

TEST(CrlEntries, TheEntryRules) {
  crlb::Crl c = ca_list();
  unsigned char five = 5;
  GCERT_Crl crl;
  /* Two entries for one serial. */
  c.entries = {crlb::entry(5), crlb::entry(6), crlb::entry(5)};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  /* A reasonCode out of range, or 7, which is unassigned. */
  for (int bad : {7, 11}) {
    c.entries = {crlb::entry(5, bad)};
    Bytes der = crlb::build(c);
    EXPECT_EQ(index_of(der), GCERT_ERR_CORRUPT) << bad;
    ASSERT_EQ(parse(der, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << bad;
  }
  /* The same extension twice in one entry. */
  crlb::Entry twice = crlb::entry(5, 1);
  twice.extra = {pki::extension(Bytes{0x55, 0x1d, 0x15}, false, Bytes{0x0a, 0x01, 0x01})};
  c.entries = {twice};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  /* At most GCERT_CRL_ENTRY_EXTENSIONS_MAX extensions in one entry. */
  crlb::Entry many = crlb::entry(5);
  for (unsigned i = 0; i < GCERT_CRL_ENTRY_EXTENSIONS_MAX; i++) {
    many.extra.push_back(crlb::unknown_ext(false, static_cast<unsigned char>(i + 1)));
  }
  c.entries = {many};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_OK);
  many.extra.push_back(crlb::unknown_ext(false, 0x7f));
  c.entries = {many};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  /* invalidityDate is a GeneralizedTime. */
  crlb::Entry utc = crlb::entry(5);
  utc.extra = {pki::extension(Bytes{0x55, 0x1d, 0x18}, false, pki::utc_time(kNow))};
  c.entries = {utc};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  /* A serial written with a needless leading zero. */
  crlb::Entry padded;
  padded.serial = Bytes{0x00, 0x05};
  c.entries = {padded};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  /* A negative serial is well formed and matches nothing. */
  crlb::Entry negative;
  negative.serial = Bytes{0xfb};
  c.entries = {negative};
  Bytes der = crlb::build(c);
  EXPECT_EQ(index_of(der), GCERT_OK);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  unsigned char fb = 0xfb;
  EXPECT_EQ(gcert_crl_contains(&crl, &fb, 1), GCERT_ERR_MISMATCH);
  /* A critical extension nobody knows, in any entry. */
  crlb::Entry odd = crlb::entry(9);
  odd.extra = {crlb::unknown_ext(true)};
  c.entries = {crlb::entry(5), odd};
  der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_UNSUPPORTED);
  /* An entry under another issuer is not this issuer's. */
  crlb::Entry other = crlb::entry(5);
  other.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
  c.entries = {other};
  der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_MISMATCH);
  EXPECT_EQ(index_of(der), GCERT_OK);
}

TEST(CrlCheck, RevokedWithItsReasonAndDates) {
  World w;
  Check k;
  crlb::Crl c = ca_list();
  crlb::Entry e = crlb::entry(5, 1);
  e.revoked = kNow - 2 * kDay;
  e.invalidity = kNow - 5 * kDay;
  c.entries = {crlb::entry(4), e, crlb::entry(6)};
  k.lists = {crlb::build(c)};
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  ASSERT_EQ(k.result, GCERT_OK);
  expect_revoked(r, 1, "keyCompromise");
  EXPECT_EQ(r.revoked_at, kNow - 2 * kDay);
  EXPECT_EQ(r.invalidity_date, kNow - 5 * kDay);
  EXPECT_EQ(r.this_update, c.this_update);
  EXPECT_EQ(r.next_update, c.next_update);
  EXPECT_EQ(r.expires, c.next_update + k.policy.clock_skew);
  k.index = true;
  r = k.run(w.leaf, w.ca);
  expect_revoked(r, 1, "keyCompromise, indexed");
  EXPECT_EQ(r.invalidity_date, kNow - 5 * kDay);

  /* No reason: reported as none, and no invalidityDate as 0. */
  c.entries = {crlb::entry(5)};
  k.lists = {crlb::build(c)};
  r = k.run(w.leaf, w.ca);
  expect_revoked(r, GCERT_REVOCATION_NO_REASON, "no reason");
  EXPECT_EQ(r.invalidity_date, 0);

  c.entries = {crlb::entry(4), crlb::entry(6)};
  k.lists = {crlb::build(c)};
  r = k.run(w.leaf, w.ca);
  expect_good(r, "not listed");
  EXPECT_EQ(r.revoked_at, 0);
  EXPECT_EQ(r.expires, c.next_update + k.policy.clock_skew);
}

TEST(CrlCheck, AHoldIsARevocation) {
  World w;
  Check k;
  crlb::Crl c = ca_list();
  c.entries = {crlb::entry(5, 6)};
  for (bool ix : {false, true}) {
    k.index = ix;
    k.lists = {crlb::build(c)};
    expect_revoked(k.run(w.leaf, w.ca), 6, "certificateHold");
  }
}

TEST(CrlCheck, ACriticalEntryExtensionMakesTheListUnusable) {
  World w;
  Check k;
  crlb::Crl c = ca_list();
  crlb::Entry odd = crlb::entry(9);
  odd.extra = {crlb::unknown_ext(true)};
  c.entries = {crlb::entry(4), odd};
  for (bool ix : {false, true}) {
    k.index = ix;
    k.lists = {crlb::build(c)};
    expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED,
        ix ? "critical entry extension, indexed" : "critical entry extension");
  }
  /* Not critical: skipped. */
  odd.extra = {crlb::unknown_ext(false)};
  c.entries = {crlb::entry(4), odd};
  k.lists = {crlb::build(c)};
  expect_good(k.run(w.leaf, w.ca), "non-critical entry extension");
  /* A critical CRL extension nobody knows. */
  c.entries.clear();
  c.extensions = {crlb::unknown_ext(true)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED, "critical CRL extension");
  /* certificateIssuer on a list that is not indirect. */
  crlb::Entry ci = crlb::entry(9);
  ci.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
  c.extensions.clear();
  c.entries = {ci};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED, "certificateIssuer, direct");
}

TEST(CrlCheck, OnlyContainsDecidesScope) {
  World w;
  Check k;
  crlb::Idp idp;
  idp.only_user = true;
  crlb::Crl c = root_list();
  c.extensions = {crlb::idp_ext(idp, false)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.ca, w.root), GCERT_REVOCATION_SCOPE, "user list, CA certificate");
  c = ca_list();
  c.extensions = {crlb::idp_ext(idp, false)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(w.leaf, w.ca), "user list, leaf");
  idp = crlb::Idp();
  idp.only_ca = true;
  c.extensions = {crlb::idp_ext(idp)};
  c.entries = {crlb::entry(9)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "CA list, leaf");
  c = root_list();
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(w.ca, w.root), "CA list, CA certificate");
  idp = crlb::Idp();
  idp.only_attr = true;
  c = ca_list();
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "attribute list");
}

TEST(CrlCheck, ANonCriticalIdpIsAShard) {
  World w;
  Check k;
  crlb::Dp mine;
  mine.name = crlb::full({pki::gn_uri("http://ca.example/shard2.crl")});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({mine})}, 5);
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ca.example/shard1.crl")});
  crlb::Crl c = ca_list();
  c.extensions = {crlb::idp_ext(idp, false)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SCOPE, "another shard");
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "a shard, no CDP");
  idp.name = crlb::full({pki::gn_dns("ignored.example"),
      pki::gn_uri("http://ca.example/shard2.crl")});
  c.extensions = {crlb::idp_ext(idp, false)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(leaf, w.ca), "its own shard");
  /* A relative name, expanded onto the list issuer's name on one side and
   * onto the certificate issuer's on the other. */
  crlb::Dp rel;
  rel.name = crlb::relative_cn("shard3");
  Bytes leaf3 = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({rel})}, 5);
  idp.name = crlb::relative_cn("shard3");
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(leaf3, w.ca), "relative names");
  idp.name = crlb::relative_cn("shard4");
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(leaf3, w.ca), GCERT_REVOCATION_SCOPE, "another relative name");
  /* The relative name as a full directoryName on the other side. */
  Bytes dn = pki::dn({{pki::utf8(Bytes{0x55, 0x04, 0x03}, "ca")},
      {pki::utf8(Bytes{0x55, 0x04, 0x03}, "shard3")}});
  idp.name = crlb::full({pki::gn_dir(dn)});
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(leaf3, w.ca), "relative against full");
}

TEST(CrlCheck, AListPartitionedByReasons) {
  World w;
  Check k;
  crlb::Crl a = ca_list();
  crlb::Idp ia;
  ia.some_reasons_set = true;
  ia.some_reasons = crlb::kKeyCompromise;
  a.extensions = {crlb::number_ext(1), crlb::idp_ext(ia)};
  k.lists = {crlb::build(a)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_REASONS, "keyCompromise only");
  crlb::Crl b = ca_list();
  crlb::Idp ib;
  ib.some_reasons_set = true;
  ib.some_reasons = crlb::kAllReasons & ~crlb::kKeyCompromise;
  b.extensions = {crlb::number_ext(2), crlb::idp_ext(ib)};
  k.lists = {crlb::build(a), crlb::build(b)};
  expect_good(k.run(w.leaf, w.ca), "both partitions");
  k.lists = {crlb::build(b), crlb::build(a)};
  expect_good(k.run(w.leaf, w.ca), "both partitions, other order");
  /* A revocation on either partition. */
  a.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(b), crlb::build(a)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "revoked on a partition");
  /* The certificate's own distribution point names its reasons. */
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/key.crl")});
  dp.reasons_set = true;
  dp.reasons = crlb::kKeyCompromise;
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 5);
  a.entries.clear();
  ia.name = dp.name;
  a.extensions = {crlb::number_ext(1), crlb::idp_ext(ia)};
  k.lists = {crlb::build(a)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_REASONS, "a DP for one reason");
  ia.some_reasons = crlb::kKeyCompromise | crlb::kCaCompromise;
  a.extensions = {crlb::number_ext(1), crlb::idp_ext(ia)};
  k.lists = {crlb::build(a)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_REASONS,
      "a DP for one reason, a list for two");
  /* Disjoint reasons: the list says nothing about this point. */
  ib.name = dp.name;
  b.extensions = {crlb::number_ext(2), crlb::idp_ext(ib)};
  k.lists = {crlb::build(b)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SCOPE, "disjoint reasons");
}

namespace {

/* ica's indirect list, naming ca's certificate @p serial when @p revoke. */
Bytes indirect_list(bool revoke, bool under_ca = true) {
  crlb::Crl c;
  c.issuer = pki::name("ica");
  c.signer = kIcaKey;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  if (revoke) {
    crlb::Entry own = crlb::entry(5);
    crlb::Entry e = crlb::entry(5, 1);
    if (under_ca) {
      e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
      c.entries = {e};
    } else {
      c.entries = {own};
    }
  }
  return crlb::build(c);
}

Bytes indirect_leaf() {
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  return pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 5);
}

} /* namespace */

TEST(CrlCheck, AnIndirectList) {
  World w;
  Check k;
  k.anchor = w.root;
  k.pool = {w.ca, w.ica};
  Bytes leaf = indirect_leaf();
  Bytes root_ok = crlb::build(root_list());
  k.lists = {indirect_list(true), root_ok};
  for (bool ix : {false, true}) {
    k.index = ix;
    expect_revoked(k.run(leaf, w.ca), 1, "under certificateIssuer ca");
  }
  k.index = false;
  k.lists = {indirect_list(false), root_ok};
  expect_good(k.run(leaf, w.ca), "not listed");
  /* An entry with no certificateIssuer is about ica's own certificates. */
  k.lists = {indirect_list(true, false), root_ok};
  expect_good(k.run(leaf, w.ca), "an entry of ica's own");
  /* And an entry under ca is not about ica's certificate of that serial. */
  crlb::Dp own;
  own.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  Bytes ica_leaf = pki::raw_cert(pki::name("other"), pki::name("ica"), kLeafKey, kIcaKey,
      {crlb::cdp_extension({own})}, 5);
  for (bool ix : {false, true}) {
    k.index = ix;
    k.lists = {indirect_list(true)};
    expect_good(k.run(ica_leaf, w.ica), "ica's certificate, entry under ca");
    k.lists = {indirect_list(true, false)};
    expect_revoked(k.run(ica_leaf, w.ica), GCERT_REVOCATION_NO_REASON, "ica's own entry");
  }
  k.index = false;
  /* The distribution point must name ica as its CRL issuer. */
  k.lists = {indirect_list(true), root_ok};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_WRONG_ISSUER, "no cRLIssuer");
  /* An indirect list's issuer must reach the same anchor. */
  k.pool = {w.ca};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SIGNER, "ica not in the pool");
  k.pool = {w.ca, w.ica};
  k.anchor = w.ca;
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SIGNER, "another anchor");
}

TEST(CrlCheck, TheIndirectIssuerOwnStatus) {
  World w;
  Check k;
  k.anchor = w.root;
  k.pool = {w.ca, w.ica};
  Bytes leaf = indirect_leaf();
  crlb::Crl rl = root_list();
  rl.entries = {crlb::entry(3, 1)};
  k.lists = {indirect_list(false), crlb::build(rl)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SIGNER, "ica revoked");
  /* The revoking entry on ica's list is not used either. */
  k.lists = {indirect_list(true), crlb::build(rl)};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SIGNER, "ica revoked, entry ignored");
  k.lists = {indirect_list(false)};
  GCERT_Revocation r = k.run(leaf, w.ca);
  expect_unusable(r, GCERT_REVOCATION_SIGNER_UNCHECKED, "no list for ica");
  ASSERT_NE(r.responder, nullptr);
  EXPECT_EQ(Bytes(r.responder, r.responder + r.responder_len), w.ica);
  /* A list that answers good for ica caps the expiry. */
  rl.entries.clear();
  rl.next_update = kNow + 3600;
  k.lists = {indirect_list(false), crlb::build(rl)};
  r = k.run(leaf, w.ca);
  expect_good(r, "ica good");
  EXPECT_EQ(r.expires, kNow + 3600 + k.policy.clock_skew);
}

TEST(CrlCheck, AListSignedByASeparateKey) {
  World w;
  Check k;
  k.anchor = w.root;
  crlb::Crl c = ca_list();
  c.signer = kSepKey;
  c.extensions = {crlb::aki_ext(kSepSki)};
  Bytes root_ok = crlb::build(root_list());
  k.lists = {crlb::build(c), root_ok};
  k.pool = {w.ca, w.sep};
  expect_good(k.run(w.leaf, w.ca), "sep in the pool");
  c.entries = {crlb::entry(5, 4)};
  k.lists = {crlb::build(c), root_ok};
  expect_revoked(k.run(w.leaf, w.ca), 4, "sep in the pool, revoked");
  k.pool = {w.ca};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep not in the pool");
  k.pool = {w.ca, w.sep};
  k.anchor.clear();
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "no anchor");
  /* sep with no path to the anchor. */
  k.anchor = w.root;
  Bytes stray = pki::raw_cert(pki::name("ca"), pki::name("root"), kSepKey, kStrangerKey,
      {crlb::ku_extension(crlb::kKuCrlSign), crlb::ski_extension(kSepSki)}, 4);
  k.pool = {w.ca, stray};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep's path does not verify");
  /* sep without cRLSign. */
  Bytes nosign = pki::raw_cert(pki::name("ca"), pki::name("root"), kSepKey, kRootKey,
      {crlb::ku_extension(crlb::kKuDigitalSignature), crlb::ski_extension(kSepSki)}, 4);
  k.pool = {w.ca, nosign};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep may not sign lists");
}

TEST(CrlCheck, Deltas) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "revoked by the delta");
  k.lists = {crlb::build(delta), crlb::build(base)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "revoked by the delta, other order");
  k.policy.use_deltas = -1;
  expect_good(k.run(w.leaf, w.ca), "deltas ignored by policy");
  k.policy.use_deltas = 1;
  /* A delta older than the complete list's base. */
  delta.extensions = {crlb::number_ext(4), crlb::delta_ext(3)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "a delta older than the list");
  /* A delta on a later base than this complete list. */
  base.entries = {crlb::entry(5, 6)};
  delta.extensions = {crlb::number_ext(7), crlb::delta_ext(6)};
  delta.entries = {crlb::entry(5, 8)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_revoked(k.run(w.leaf, w.ca), 6, "a delta on a later base");
  /* removeFromCRL un-revokes a hold. */
  delta.extensions = {crlb::number_ext(7), crlb::delta_ext(5)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "removeFromCRL");
  /* A delta without a cRLNumber is unusable. */
  base.entries.clear();
  delta.extensions = {crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "a delta without a cRLNumber");
  /* The delta's expiry binds when it is earlier. */
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries.clear();
  delta.next_update = kNow + 600;
  k.lists = {crlb::build(base), crlb::build(delta)};
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  expect_good(r, "a fresh delta");
  EXPECT_EQ(r.expires, kNow + 600 + k.policy.clock_skew);
  /* A stale delta is not applied. */
  delta.this_update = kNow - 2 * kDay;
  delta.next_update = kNow - kDay;
  delta.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "a stale delta");
  /* A delta alone is no complete list. */
  delta.this_update = kNow - 3600;
  delta.next_update = kNow + kDay;
  k.lists = {crlb::build(delta)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "a delta alone");
  /* A delta of another scope. */
  crlb::Idp idp;
  idp.only_user = true;
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5), crlb::idp_ext(idp)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "a delta of another scope");
}

TEST(CrlCheck, StaleAndUnsignedLists) {
  World w;
  Check k;
  crlb::Crl c = ca_list();
  c.this_update = kNow - 3 * kDay;
  c.next_update = kNow - 2 * kDay;
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_STALE, "stale");
  c = ca_list();
  c.signer = kStrangerKey;
  Bytes bad = crlb::build(c);
  k.lists = {bad};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_BAD_SIGNATURE, "bad signature");
  /* A good list beside a bad one decides, whatever the order. */
  k.lists = {bad, crlb::build(ca_list())};
  expect_good(k.run(w.leaf, w.ca), "bad then good");
  /* An index from another list is the caller's mistake. */
  GCERT_X509 cert = x509(w.leaf);
  GCERT_X509 ca = x509(w.ca);
  crlb::Crl one = ca_list();
  one.entries = {crlb::entry(1)};
  Bytes d1 = crlb::build(one);
  Bytes d2 = crlb::build(ca_list());
  GCERT_Crl l1;
  GCERT_Crl l2;
  ASSERT_EQ(parse(d1, &l1), GCERT_OK);
  ASSERT_EQ(parse(d2, &l2), GCERT_OK);
  GCERT_CrlIndex * ix = nullptr;
  ASSERT_EQ(gcert_crl_index_build(&l1, nullptr, nullptr, &ix), GCERT_OK);
  GCERT_CrlCandidate cand = {&l2, ix};
  GCERT_Revocation r;
  EXPECT_EQ(gcert_crl_check(&cert, &ca, &cand, 1, nullptr, kNow, &r), GCERT_ERR_INVALID);
  gcert_crl_index_free(ix);
  /* The wrong issuer certificate. */
  k.lists = {crlb::build(ca_list())};
  expect_unusable(k.run(w.leaf, w.root), GCERT_REVOCATION_WRONG_ISSUER, "wrong issuer");
}

TEST(CrlIndex, FiftyThousandEntries) {
  World w;
  crlb::Crl c = ca_list();
  const unsigned kCount = 50000;
  const unsigned kFirst = 10;
  /* Out of order, so the index has to sort: i * 7919 mod kCount visits every
   * residue once, kCount and 7919 being coprime. */
  for (unsigned i = 0; i < kCount; i++) {
    crlb::Entry e = crlb::entry(kFirst + (i * 7919u) % kCount, static_cast<int>(i % 6));
    c.entries.push_back(e);
  }
  Bytes der = crlb::build(c);
  ASSERT_GE(der.size(), 1u << 20);
  GCERT_Crl crl;
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  GCERT_CrlIndex * ix = nullptr;
  ASSERT_EQ(gcert_crl_index_build(&crl, nullptr, nullptr, &ix), GCERT_OK);
  GCERT_X509 ca = x509(w.ca);
  struct Probe {
    unsigned serial;
    bool listed;
  };
  const Probe probes[] = {{kFirst - 1, false}, {kFirst, true}, {kFirst + 1, true},
      {25000, true}, {kFirst + kCount - 2, true}, {kFirst + kCount - 1, true},
      {kFirst + kCount, false}, {1, false}, {65535, false}};
  for (const Probe & p : probes) {
    pki::Spec s;
    s.serial = p.serial;
    Bytes cert_der = pki::issue(s);
    GCERT_X509 cert = x509(cert_der);
    for (int indexed = 0; indexed < 2; indexed++) {
      GCERT_CrlCandidate cand = {&crl, indexed ? ix : nullptr};
      GCERT_Revocation r;
      ASSERT_EQ(gcert_crl_check(&cert, &ca, &cand, 1, nullptr, kNow, &r), GCERT_OK);
      EXPECT_EQ(r.status, p.listed ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_GOOD)
          << "serial " << p.serial << (indexed ? " indexed" : " linear");
    }
  }
  gcert_crl_index_free(ix);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
