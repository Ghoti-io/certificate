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

#include "../../src/revocation/revocation_int.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <tuple>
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
  /* When not empty, candidate i's index is built from list index_from[i]
   * (-1 for none), which may be another list's: the caller's mistake the
   * check must catch. */
  std::vector<int> index_from;
  const GCERT_RevHook * hook = nullptr;
  const GCERT_Limits * limits = nullptr;
  const GCERT_Allocator * alloc = nullptr;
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
    }
    for (size_t i = 0; i < lists.size(); i++) {
      int from = index_from.empty() ? (index ? static_cast<int>(i) : -1) : index_from[i];
      if (from >= 0) {
        GCERT_CrlIndex * ix = nullptr;
        EXPECT_EQ(gcert_crl_index_build(&crls[static_cast<size_t>(from)], nullptr, nullptr, &ix),
            GCERT_OK);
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
    opt.limits = limits;
    opt.alloc = alloc;
    opt.anchor = anchor.empty() ? nullptr : anchor.data();
    opt.anchor_len = anchor.size();
    opt.pool = pool_p.empty() ? nullptr : pool_p.data();
    opt.pool_lens = pool_l.empty() ? nullptr : pool_l.data();
    opt.pool_count = pool_p.size();
    result = gcert_crl_check_hook(&cert, &issuer, cands.empty() ? nullptr : cands.data(),
        cands.size(), &opt, kNow, hook, &out);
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
  /* An explicit critical FALSE is read as not critical, as the certificate
   * parser reads it. */
  const Bytes unknown_oid{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x01};
  c.extensions = {pki::tlv(0x30, pki::cat({pki::tlv(0x06, unknown_oid), Bytes{0x01, 0x01, 0x00},
      pki::tlv(0x04, Bytes{0x05, 0x00})}))};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_FALSE(crl.unusable_critical);
  c.extensions = {pki::tlv(0x30, pki::cat({pki::tlv(0x06, unknown_oid), Bytes{0x01, 0x01, 0x01},
      pki::tlv(0x04, Bytes{0x05, 0x00})}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a BOOLEAN neither 00 nor ff";
  /* authorityKeyIdentifier's other two fields. */
  const Bytes aki_oid{0x55, 0x1d, 0x23};
  const Bytes issuer_gn = pki::tlv(0xa1, pki::gn_dir(pki::name("root")));
  c.extensions = {pki::extension(aki_oid, false,
      pki::tlv(0x30, pki::cat({pki::tlv(0x80, kCaSki), issuer_gn, Bytes{0x82, 0x01, 0x05}})))};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_EQ(crl.aki_len, 4u);
  c.extensions = {pki::extension(aki_oid, false,
      pki::tlv(0x30, pki::tlv(0x81, pki::gn_dir(pki::name("root")))))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "authorityCertIssuer primitive";
  c.extensions = {pki::extension(aki_oid, false, pki::tlv(0x30, pki::tlv(0xa1, Bytes{0x05, 0x00})))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "authorityCertIssuer not names";
  c.extensions = {pki::extension(aki_oid, false, pki::tlv(0x30, Bytes{0x82, 0x00}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "an empty serial";
  c.extensions = {pki::extension(aki_oid, false,
      pki::tlv(0x30, pki::tlv(0xa2, Bytes{0x02, 0x01, 0x05})))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a constructed serial";
  /* crlExtensions in a v1 list (RFC 5280 5.1.2.1). */
  c.v1 = true;
  c.extensions = {crlb::number_ext(1)};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT);
  c.extensions.clear();
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_OK) << "a v1 list without extensions";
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
  /* Two entries for one serial: the build stands, and the certificate of
   * that serial is refused from the index as from the walk; another
   * certificate is answered. */
  {
    World w;
    Check k;
    c.entries = {crlb::entry(5), crlb::entry(6), crlb::entry(5)};
    Bytes mine = crlb::build(c);
    EXPECT_EQ(index_of(mine), GCERT_OK);
    c.entries = {crlb::entry(6), crlb::entry(4), crlb::entry(6)};
    Bytes other = crlb::build(c);
    for (bool ix : {false, true}) {
      k.index = ix;
      k.lists = {mine};
      expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED,
          ix ? "a duplicate, indexed" : "a duplicate");
      k.lists = {other};
      expect_good(k.run(w.leaf, w.ca), ix ? "another's duplicate, indexed" : "another's duplicate");
    }
    ASSERT_EQ(parse(other, &crl), GCERT_OK);
    unsigned char six = 6;
    EXPECT_EQ(gcert_crl_contains(&crl, &six, 1), GCERT_ERR_CORRUPT);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_MISMATCH);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 0), GCERT_ERR_INVALID) << "no serial";
  }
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
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_LIMIT) << "as too many CRL extensions is";
  /* Entry extensions in a v1 list (RFC 5280 5.1.2.1). */
  c.v1 = true;
  c.entries = {crlb::entry(5, 1)};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_ERR_CORRUPT);
  {
    Bytes der = crlb::build(c);
    ASSERT_EQ(parse(der, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT);
  }
  c.entries = {crlb::entry(5)};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_OK) << "a v1 list without extensions";
  c.v1 = false;
  /* invalidityDate is a GeneralizedTime. */
  crlb::Entry utc = crlb::entry(5);
  utc.extra = {pki::extension(Bytes{0x55, 0x1d, 0x18}, false, pki::utc_time(kNow))};
  c.entries = {utc};
  /* One that is not does not cost the list: the entry revokes. */
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_OK);
  {
    Bytes der = crlb::build(c);
    const unsigned char five = 5;
    ASSERT_EQ(parse(der, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_OK);
  }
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

/* --- Malformed lists, one field at a time ----------------------------------- */

namespace {

const Bytes kEdAlg = pki::tlv(0x30, pki::tlv(0x06, Bytes{0x2b, 0x65, 0x70}));

/* A CertificateList's three parts, the TBSCertList holding @p tbs_body and
 * signed by ca's key. The parse never checks the signature; signing keeps
 * every refusal below about the one field changed. */
struct Parts {
  Bytes tbs;
  Bytes alg = kEdAlg;
  Bytes sig;
};

Parts parts_of(const Bytes & tbs_body) {
  Parts p;
  p.tbs = pki::tlv(0x30, tbs_body);
  unsigned char s[64];
  EXPECT_EQ(gsec_ed25519_sign(kCaKey.seed, p.tbs.data(), p.tbs.size(), s), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), s, s + 64);
  p.sig = pki::tlv(0x03, bits);
  return p;
}

Bytes raw_list(const Bytes & tbs_body) {
  Parts p = parts_of(tbs_body);
  return pki::tlv(0x30, pki::cat({p.tbs, p.alg, p.sig}));
}

/* ca_list()'s TBSCertList fields, so that each case below is that list with
 * one field changed. */
const Bytes kV2{0x02, 0x01, 0x01};
Bytes this_update() { return pki::utc_time(kNow - 3600); }
Bytes next_update() { return pki::utc_time(kNow + kDay); }
Bytes head() { return pki::cat({kV2, kEdAlg, pki::name("ca"), this_update(), next_update()}); }

/* A v2 list whose revokedCertificates holds exactly @p entries, the
 * entries' TLVs as written. */
Bytes list_with_entries(const Bytes & entries) {
  return raw_list(pki::cat({head(), pki::tlv(0x30, entries)}));
}

/* A v2 list whose crlExtensions [0] holds exactly @p wrapped. */
Bytes list_with_wrapper(const Bytes & wrapper) {
  return raw_list(pki::cat({head(), wrapper}));
}

const Bytes kUnknownOid{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x01};

}  // namespace

/* As for a certificate: one unused bit over a signature that ends in a 0 bit
 * is well-formed DER, and is not a signature. */
TEST(CrlParse, ASignatureDeclaringUnusedBitsIsRefused) {
  Bytes der;
  for (unsigned serial = 1; serial < 64; serial++) {
    der = list_with_entries(pki::tlv(0x30,
        pki::cat({crlb::integer(serial), this_update()})));
    if ((der.back() & 1u) == 0) {
      break;
    }
  }
  ASSERT_EQ(der.back() & 1u, 0u);
  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, &crl), GCERT_OK);
  ASSERT_EQ(der[der.size() - 65u], 0u);
  der[der.size() - 65u] = 1;
  EXPECT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, &crl),
      GCERT_ERR_CORRUPT);
}

TEST(CrlParse, Arguments) {
  Bytes der = crlb::build(ca_list());
  GCERT_Crl crl;
  EXPECT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_parse(nullptr, 5, nullptr, &crl), GCERT_ERR_INVALID);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);

  /* signed_by needs a parsed list. */
  World w;
  GCERT_X509 ca = x509(w.ca);
  EXPECT_EQ(gcert_crl_signed_by(&crl, &ca), GCERT_OK);
  EXPECT_EQ(gcert_crl_signed_by(nullptr, &ca), GCERT_ERR_INVALID);
  GCERT_Crl zero;
  std::memset(&zero, 0, sizeof zero);
  EXPECT_EQ(gcert_crl_signed_by(&zero, &ca), GCERT_ERR_INVALID);

  /* A list without freshestCRL or authorityInfoAccess has nothing to walk,
   * which is not an error in the list. */
  size_t cursor = 0;
  GCERT_DistPoint dp;
  GCERT_AccessDescription ad;
  EXPECT_EQ(gcert_crl_freshest_next(&crl, &cursor, &dp), GCERT_ERR_FORMAT);
  EXPECT_EQ(gcert_crl_aia_next(&crl, &cursor, &ad), GCERT_ERR_FORMAT);
  EXPECT_EQ(gcert_crl_freshest_next(nullptr, &cursor, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_freshest_next(&crl, nullptr, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_freshest_next(&crl, &cursor, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_aia_next(nullptr, &cursor, &ad), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_aia_next(&crl, nullptr, &ad), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_aia_next(&crl, &cursor, nullptr), GCERT_ERR_INVALID);

  /* The index needs somewhere to go and a parsed list, and leaves nothing
   * behind when refused. */
  char sentinel = 0;
  GCERT_CrlIndex * ix = reinterpret_cast<GCERT_CrlIndex *>(&sentinel);
  EXPECT_EQ(gcert_crl_index_build(&crl, nullptr, nullptr, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_index_build(nullptr, nullptr, nullptr, &ix), GCERT_ERR_INVALID);
  EXPECT_EQ(ix, nullptr);
  ix = reinterpret_cast<GCERT_CrlIndex *>(&sentinel);
  EXPECT_EQ(gcert_crl_index_build(&zero, nullptr, nullptr, &ix), GCERT_ERR_INVALID);
  EXPECT_EQ(ix, nullptr);
}

TEST(CrlParse, TheCertificateListShape) {
  GCERT_Crl crl;
  /* The control: the fields written by hand read as crlb::build's do. */
  ASSERT_EQ(parse(raw_list(head()), &crl), GCERT_OK);
  EXPECT_TRUE(crl.next_set);
  Parts p = parts_of(head());
  ASSERT_EQ(parse(pki::tlv(0x30, pki::cat({p.tbs, p.alg, p.sig})), &crl), GCERT_OK);
  /* RFC 5280 5.1: SEQUENCE { tbsCertList, signatureAlgorithm,
   * signatureValue }, exactly. */
  EXPECT_EQ(parse(pki::tlv(0x30, pki::cat({Bytes{0x02, 0x01, 0x01}, p.alg, p.sig})), &crl),
      GCERT_ERR_CORRUPT) << "a tbsCertList that is not a SEQUENCE";
  EXPECT_EQ(parse(pki::tlv(0x30, pki::cat({p.tbs, p.alg})), &crl), GCERT_ERR_CORRUPT)
      << "no signatureValue";
  EXPECT_EQ(parse(pki::tlv(0x30, pki::cat({p.tbs, p.alg, p.sig, Bytes{0x05, 0x00}})), &crl),
      GCERT_ERR_CORRUPT) << "a fourth element";
  /* RFC 5280 5.1.2: the TBSCertList's fields. */
  EXPECT_EQ(parse(raw_list(Bytes{}), &crl), GCERT_ERR_CORRUPT) << "an empty TBSCertList";
  EXPECT_EQ(parse(raw_list(pki::cat({Bytes{0x02, 0x01, 0x02}, kEdAlg, pki::name("ca"),
      this_update(), next_update()})), &crl), GCERT_ERR_CORRUPT) << "version 3 (v2 is 1)";
  EXPECT_EQ(parse(raw_list(kV2), &crl), GCERT_ERR_CORRUPT) << "a version and nothing else";
  EXPECT_EQ(parse(raw_list(pki::cat({kV2, kEdAlg, Bytes{0x02, 0x01, 0x01}, this_update(),
      next_update()})), &crl), GCERT_ERR_CORRUPT) << "an issuer that is not a Name";
  EXPECT_EQ(parse(raw_list(pki::cat({kV2, kEdAlg, pki::name("ca")})), &crl), GCERT_ERR_CORRUPT)
      << "no thisUpdate";
  /* A field after thisUpdate, after nextUpdate, and after the entries that
   * is not a whole TLV: one lone SEQUENCE tag, inside the TBSCertList's
   * length. */
  const Bytes lone{0x30};
  const Bytes entries = pki::tlv(0x30, crlb::entry_der(crlb::entry(5)));
  EXPECT_EQ(parse(raw_list(pki::cat({kV2, kEdAlg, pki::name("ca"), this_update(), lone})), &crl),
      GCERT_ERR_CORRUPT) << "after thisUpdate";
  EXPECT_EQ(parse(raw_list(pki::cat({head(), lone})), &crl), GCERT_ERR_CORRUPT)
      << "after nextUpdate";
  ASSERT_EQ(parse(raw_list(pki::cat({head(), entries})), &crl), GCERT_OK);
  EXPECT_EQ(parse(raw_list(pki::cat({head(), entries, lone})), &crl), GCERT_ERR_CORRUPT)
      << "after revokedCertificates";
}

TEST(CrlParse, TheExtensionsField) {
  GCERT_Crl crl;
  const Bytes number = crlb::number_ext(1);
  /* The control: [0] EXPLICIT Extensions written by hand. */
  ASSERT_EQ(parse(list_with_wrapper(pki::tlv(0xa0, pki::tlv(0x30, number))), &crl), GCERT_OK);
  EXPECT_TRUE(crl.crl_number_set);
  /* RFC 5280 5.1.2.7: [0] EXPLICIT, so constructed, holding one SEQUENCE
   * SIZE (1..MAX). */
  EXPECT_EQ(parse(list_with_wrapper(pki::tlv(0x80, pki::tlv(0x30, number))), &crl),
      GCERT_ERR_CORRUPT) << "a primitive [0]";
  EXPECT_EQ(parse(list_with_wrapper(pki::tlv(0xa0, Bytes{0x02, 0x01, 0x01})), &crl),
      GCERT_ERR_CORRUPT) << "an INTEGER in the [0]";
  EXPECT_EQ(parse(list_with_wrapper(pki::tlv(0xa0, Bytes{0x30, 0x00})), &crl),
      GCERT_ERR_CORRUPT) << "no extensions";
  EXPECT_EQ(parse(list_with_wrapper(pki::tlv(0xa0, pki::tlv(0x30, pki::cat({number,
      Bytes{0x30}})))), &crl), GCERT_ERR_CORRUPT) << "a lone tag after the last extension";
  /* At most GCERT_X509_EXTENSIONS_MAX, as a certificate's; the count is
   * taken before any two are compared, so the bound is LIMIT even where
   * the extensions repeat. */
  crlb::Crl c = ca_list();
  for (unsigned i = 0; i < GCERT_X509_EXTENSIONS_MAX; i++) {
    unsigned arc = 128 + i;
    Bytes oid{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37,
        static_cast<unsigned char>(0x80 | (arc >> 7)), static_cast<unsigned char>(arc & 0x7f)};
    c.extensions.push_back(pki::extension(oid, false, Bytes{0x05, 0x00}));
  }
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  c.extensions.push_back(crlb::unknown_ext(false));
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_LIMIT);
  c.extensions.assign(GCERT_X509_EXTENSIONS_MAX + 1, crlb::unknown_ext(false));
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_LIMIT) << "repeated";
}

TEST(CrlParse, OneExtensionsShape) {
  /* RFC 5280 4.1: Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT
   * FALSE, extnValue OCTET STRING }. Each case is the control with one part
   * changed. */
  crlb::Crl c = ca_list();
  GCERT_Crl crl;
  const Bytes oid = pki::tlv(0x06, kUnknownOid);
  const Bytes value = pki::tlv(0x04, Bytes{0x05, 0x00});
  c.extensions = {pki::tlv(0x30, pki::cat({oid, Bytes{0x01, 0x01, 0xff}, value}))};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK);
  EXPECT_TRUE(crl.unusable_critical);
  c.extensions = {Bytes{0x02, 0x01, 0x01}};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "not a SEQUENCE";
  c.extensions = {pki::tlv(0x30, pki::cat({oid, Bytes{0x01, 0x01, 0xff}}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "critical, and no extnValue";
  c.extensions = {pki::tlv(0x30, pki::cat({oid, Bytes{0x02, 0x01, 0x01}}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "an extnValue that is an INTEGER";
  c.extensions = {pki::tlv(0x30, pki::cat({oid, value, Bytes{0x05, 0x00}}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a field after extnValue";

  /* The same in an entry's crlEntryExtensions: the list parses, since its
   * entries are read only when asked about, and the walk refuses it. */
  unsigned char five = 5;
  crlb::Entry e = crlb::entry(5);
  e.extra = {pki::tlv(0x30, pki::cat({oid, value}))};
  c.extensions.clear();
  c.entries = {e};
  Bytes der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_OK);
  e.extra = {Bytes{0x02, 0x01, 0x01}};
  c.entries = {e};
  der = crlb::build(c);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT);
}

TEST(CrlParse, KnownExtensionValues) {
  crlb::Crl c = ca_list();
  GCERT_Crl crl;
  /* authorityKeyIdentifier (RFC 5280 4.2.1.1): one SEQUENCE, its
   * keyIdentifier [0] IMPLICIT OCTET STRING, so primitive. */
  const Bytes aki_oid{0x55, 0x1d, 0x23};
  c.extensions = {pki::extension(aki_oid, false, Bytes{0x02, 0x01, 0x01})};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "an INTEGER";
  c.extensions = {pki::extension(aki_oid, false,
      pki::cat({pki::tlv(0x30, pki::tlv(0x80, kCaSki)), Bytes{0x00}}))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a byte after the SEQUENCE";
  c.extensions = {pki::extension(aki_oid, false,
      pki::tlv(0x30, pki::tlv(0xa0, pki::tlv(0x04, kCaSki))))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a constructed keyIdentifier";
  /* cRLNumber and BaseCRLNumber (5.2.3, 5.2.4): one non-negative INTEGER. */
  c.extensions = {pki::extension(Bytes{0x55, 0x1d, 0x14}, false, Bytes{0x02, 0x01, 0x80})};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a negative cRLNumber";
  c.extensions = {crlb::number_ext(2),
      pki::extension(Bytes{0x55, 0x1d, 0x1b}, true, Bytes{0x02, 0x01, 0x01, 0x00})};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a byte after BaseCRLNumber";
  /* issuingDistributionPoint (5.2.5): distributionPoint [0] holds fullName
   * [0] or nameRelativeToCRLIssuer [1], nothing else; onlySomeReasons [3]
   * IMPLICIT BIT STRING, so primitive. */
  const Bytes idp_oid{0x55, 0x1d, 0x1c};
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, pki::tlv(0xa0, pki::tlv(0xa2, pki::gn_uri("http://ca.example/a.crl")))))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a [2] choice";
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, pki::tlv(0xa3, pki::tlv(0x03, crlb::reason_bits(crlb::kKeyCompromise)))))};
  EXPECT_EQ(parse(crlb::build(c), &crl), GCERT_ERR_CORRUPT) << "a constructed onlySomeReasons";
  c.extensions = {pki::extension(idp_oid, true,
      pki::tlv(0x30, pki::tlv(0x83, crlb::reason_bits(crlb::kKeyCompromise))))};
  ASSERT_EQ(parse(crlb::build(c), &crl), GCERT_OK) << "the control";
  EXPECT_EQ(crl.idp.only_some_reasons, crlb::kKeyCompromise);
}

TEST(CrlEntries, TheEntryShape) {
  GCERT_Crl crl;
  unsigned char five = 5;
  /* The control: one entry for serial 5, written by hand. */
  const Bytes serial{0x02, 0x01, 0x05};
  const Bytes when = pki::utc_time(kNow - kDay);
  const Bytes reason = pki::extension(Bytes{0x55, 0x1d, 0x15}, false, Bytes{0x0a, 0x01, 0x01});
  Bytes der = list_with_entries(pki::tlv(0x30, pki::cat({serial, when, pki::tlv(0x30, reason)})));
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_OK);
  EXPECT_EQ(index_of(der), GCERT_OK);
  /* RFC 5280 5.1.2.6: each entry a SEQUENCE { userCertificate
   * CertificateSerialNumber, revocationDate, crlEntryExtensions OPTIONAL }. */
  der = list_with_entries(serial);
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << "an entry that is an INTEGER";
  der = list_with_entries(pki::tlv(0x30, pki::cat({pki::tlv(0x04, Bytes{0x05}), when})));
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << "an OCTET STRING serial";
  EXPECT_EQ(index_of(der), GCERT_ERR_CORRUPT);
  der = list_with_entries(pki::tlv(0x30, pki::cat({serial, when, Bytes{0x02, 0x01, 0x01}})));
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << "an INTEGER for extensions";
  der = list_with_entries(pki::tlv(0x30, pki::cat({serial, when, Bytes{0x30, 0x00}})));
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << "no extensions";
  der = list_with_entries(pki::tlv(0x30, pki::cat({serial, when,
      pki::tlv(0x30, pki::cat({reason, Bytes{0x30}}))})));
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT) << "a lone tag after them";
  /* certificateIssuer (5.3.3): GeneralNames, one SEQUENCE of them. */
  const Bytes ci_oid{0x55, 0x1d, 0x1d};
  for (const Bytes & bad : {Bytes{0x02, 0x01, 0x01}, pki::tlv(0x30, Bytes{0x05, 0x00})}) {
    crlb::Entry e = crlb::entry(5);
    e.extra = {pki::extension(ci_oid, true, bad)};
    crlb::Crl c = ca_list();
    c.entries = {e};
    der = crlb::build(c);
    ASSERT_EQ(parse(der, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_contains(&crl, &five, 1), GCERT_ERR_CORRUPT);
    EXPECT_EQ(index_of(der), GCERT_ERR_CORRUPT);
  }
}

TEST(CrlEntries, ASerialAskedWithLeadingZeros) {
  /* gcert_crl_contains takes the serial's octets as the caller has them; a
   * leading zero octet, as an INTEGER's contents carry before a high bit or
   * as a fixed-width field pads, is not part of the number. */
  crlb::Crl c = ca_list();
  c.entries = {crlb::entry(5), crlb::entry(0x81)};
  Bytes der = crlb::build(c);
  GCERT_Crl crl;
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  const unsigned char five[] = {0x00, 0x05};
  const unsigned char five_wide[] = {0x00, 0x00, 0x00, 0x05};
  const unsigned char six[] = {0x00, 0x06};
  const unsigned char high[] = {0x00, 0x81};
  EXPECT_EQ(gcert_crl_contains(&crl, five, sizeof five), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, five_wide, sizeof five_wide), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, high, sizeof high), GCERT_OK);
  EXPECT_EQ(gcert_crl_contains(&crl, six, sizeof six), GCERT_ERR_MISMATCH);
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

TEST(CrlCheck, ADuplicateUnderTheListIssuerAndACertificateIssuer) {
  /* ica's own serial 5, and again under a certificateIssuer naming ica: two
   * entries for one certificate, from the index as from the walk. */
  World w;
  Check k;
  crlb::Crl c;
  c.issuer = pki::name("ica");
  c.signer = kIcaKey;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  crlb::Entry again = crlb::entry(5, 1);
  again.cert_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  c.entries = {crlb::entry(5), again};
  EXPECT_EQ(index_of(crlb::build(c)), GCERT_OK);
  crlb::Dp own;
  own.name = idp.name;
  Bytes ica_leaf = pki::raw_cert(pki::name("other"), pki::name("ica"), kLeafKey, kIcaKey,
      {crlb::cdp_extension({own})}, 5);
  k.lists = {crlb::build(c)};
  for (bool ix : {false, true}) {
    k.index = ix;
    expect_unusable(k.run(ica_leaf, w.ica), GCERT_REVOCATION_MALFORMED,
        ix ? "indexed" : "walked");
  }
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
  /* A stale delta is not applied, except that a permanent revocation it
   * states still stands (AStaleDeltaThatRevokes). */
  delta.this_update = kNow - 2 * kDay;
  delta.next_update = kNow - kDay;
  delta.entries = {crlb::entry(5, 6)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "a stale delta");
  /* A delta alone is no complete list; ADeltaAloneRevokesForAPermanentReason
   * has what it does say. */
  delta.this_update = kNow - 3600;
  delta.next_update = kNow + kDay;
  k.lists = {crlb::build(delta)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "a delta alone");
  /* A delta of another scope is not applied to this list. */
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

namespace {

/* Every field of two results. */
void expect_same(const GCERT_Revocation & a, const GCERT_Revocation & b, const char * what) {
  EXPECT_EQ(a.status, b.status) << what;
  EXPECT_EQ(a.reason, b.reason) << what;
  EXPECT_EQ(a.revoked_at, b.revoked_at) << what;
  EXPECT_EQ(a.invalidity_date, b.invalidity_date) << what;
  EXPECT_EQ(a.reason_code, b.reason_code) << what;
  EXPECT_EQ(a.this_update, b.this_update) << what;
  EXPECT_EQ(a.next_update, b.next_update) << what;
  EXPECT_EQ(a.expires, b.expires) << what;
  EXPECT_EQ(a.signer, b.signer) << what;
  EXPECT_EQ(a.responder_len, b.responder_len) << what;
  if (a.responder != nullptr && b.responder != nullptr &&
      a.responder_len == b.responder_len) {
    EXPECT_EQ(Bytes(a.responder, a.responder + a.responder_len),
        Bytes(b.responder, b.responder + b.responder_len)) << what;
  } else {
    EXPECT_EQ(a.responder == nullptr, b.responder == nullptr) << what;
  }
}

/* The result's responder copied out, since it points into a pool the
 * Check owns only for the call. */
struct Seen {
  GCERT_Revocation r;
  Bytes responder;
};

Seen seen(Check & k, const Bytes & cert, const Bytes & issuer) {
  Seen s;
  s.r = k.run(cert, issuer);
  if (s.r.responder != nullptr) {
    s.responder.assign(s.r.responder, s.r.responder + s.r.responder_len);
  }
  return s;
}

} /* namespace */

TEST(CrlCheck, BadDeltasAreSkipped) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  base.entries = {crlb::entry(5, 6)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 8)};
  /* The control: a good delta lifts the hold. */
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "removeFromCRL");
  /* Signed by another key. */
  crlb::Crl other_key = delta;
  other_key.signer = kStrangerKey;
  k.lists = {crlb::build(base), crlb::build(other_key)};
  expect_revoked(k.run(w.leaf, w.ca), 6, "a delta signed by another key");
  /* Another authorityKeyIdentifier. */
  crlb::Crl other_aki = delta;
  other_aki.extensions = {crlb::number_ext(6), crlb::delta_ext(5), crlb::aki_ext(kSepSki)};
  k.lists = {crlb::build(base), crlb::build(other_aki)};
  expect_revoked(k.run(w.leaf, w.ca), 6, "a delta with another AKI");
  /* A critical entry extension nobody knows. */
  crlb::Crl odd = delta;
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  odd.entries = {crlb::entry(5, 8), strange};
  k.lists = {crlb::build(base), crlb::build(odd)};
  expect_revoked(k.run(w.leaf, w.ca), 6, "a delta with a critical entry extension");
}

TEST(CrlCheck, TwoDeltas) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  crlb::Crl d6 = ca_list();
  d6.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  d6.entries = {crlb::entry(5, 1)};
  crlb::Crl d7 = ca_list();
  d7.extensions = {crlb::number_ext(7), crlb::delta_ext(5)};
  d7.entries = {crlb::entry(5, 8)};
  /* The greater number decides, in either order. */
  k.lists = {crlb::build(base), crlb::build(d6), crlb::build(d7)};
  expect_good(k.run(w.leaf, w.ca), "#7 lifts #6's revocation");
  k.lists = {crlb::build(d7), crlb::build(d6), crlb::build(base)};
  expect_good(k.run(w.leaf, w.ca), "#7 lifts #6's revocation, other order");
  /* Two deltas of one number: the same answer in either order. */
  crlb::Crl d6b = ca_list();
  d6b.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  d6b.entries = {crlb::entry(4, 1)};
  k.lists = {crlb::build(base), crlb::build(d6), crlb::build(d6b)};
  Seen a = seen(k, w.leaf, w.ca);
  k.lists = {crlb::build(d6b), crlb::build(d6), crlb::build(base)};
  Seen b = seen(k, w.leaf, w.ca);
  expect_same(a.r, b.r, "two deltas of one number");
}

TEST(CrlCheck, TheEarliestRevocationDecides) {
  World w;
  Check k;
  /* Without cRLNumbers, so neither is the other's newer list and both
   * count (a greater number under the same key would leave only it). */
  crlb::Crl one = ca_list();
  crlb::Entry early = crlb::entry(5, 3);
  early.revoked = kNow - 5 * kDay;
  one.entries = {early};
  crlb::Crl two = ca_list();
  two.next_update = kNow + 2 * kDay;
  crlb::Entry late = crlb::entry(5, 1);
  late.revoked = kNow - 2 * kDay;
  two.entries = {late};
  for (int order = 0; order < 2; order++) {
    k.lists = order == 0 ? std::vector<Bytes>{crlb::build(one), crlb::build(two)}
                         : std::vector<Bytes>{crlb::build(two), crlb::build(one)};
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    expect_revoked(r, 3, order == 0 ? "earliest first" : "earliest last");
    EXPECT_EQ(r.revoked_at, kNow - 5 * kDay);
    EXPECT_EQ(r.next_update, one.next_update);
  }
  /* The same date: the lesser reason, and every field the same either way. */
  late.revoked = early.revoked;
  two.entries = {late};
  k.lists = {crlb::build(one), crlb::build(two)};
  Seen a = seen(k, w.leaf, w.ca);
  k.lists = {crlb::build(two), crlb::build(one)};
  Seen b = seen(k, w.leaf, w.ca);
  expect_revoked(a.r, 1, "one date, two reasons");
  expect_same(a.r, b.r, "one date, two reasons");
}

TEST(CrlCheck, TwoUncheckedSignersInEitherOrder) {
  /* Two lists for one distribution point, each signed by its own key of
   * ica's name, neither signer's status known. */
  World w;
  Check k;
  k.anchor = w.root;
  const pki::Key ica2_key = pki::key(21);
  Bytes ica2 = pki::raw_cert(pki::name("ica"), pki::name("root"), ica2_key, kRootKey,
      {crlb::ku_extension(crlb::kKuCrlSign)}, 6);
  k.pool = {w.ca, w.ica, ica2};
  crlb::Crl l2;
  l2.issuer = pki::name("ica");
  l2.signer = ica2_key;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  l2.extensions = {crlb::idp_ext(idp)};
  Bytes a_list = indirect_list(false);
  Bytes b_list = crlb::build(l2);
  k.lists = {a_list, b_list};
  Seen a = seen(k, indirect_leaf(), w.ca);
  k.lists = {b_list, a_list};
  Seen b = seen(k, indirect_leaf(), w.ca);
  expect_unusable(a.r, GCERT_REVOCATION_SIGNER_UNCHECKED, "two unchecked signers");
  expect_same(a.r, b.r, "two unchecked signers");
  EXPECT_EQ(a.responder, b.responder);
  EXPECT_EQ(a.responder, std::min(w.ica, ica2)) << "the lesser certificate";
}

TEST(CrlCheck, ACrlSignerNeverVouchesForItself) {
  /* PKITS 4.4.19's shape: ca's second key, named ca and certified by ca,
   * signs the leaf's list; its own status must come from another list. */
  World w;
  Check k;
  k.anchor = w.root;
  Bytes sep = pki::raw_cert(pki::name("ca"), pki::name("ca"), kSepKey, kCaKey,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuKeyCertSign),
          crlb::ski_extension(kSepSki)}, 4);
  k.pool = {w.ca, sep};
  crlb::Crl by_sep = ca_list();
  by_sep.signer = kSepKey;
  by_sep.extensions = {crlb::aki_ext(kSepSki)};
  /* ca's own list, for CA certificates only, so that it is not the leaf's. */
  crlb::Crl by_ca = ca_list();
  crlb::Idp only_ca;
  only_ca.only_ca = true;
  by_ca.extensions = {crlb::aki_ext(kCaSki), crlb::idp_ext(only_ca)};
  Bytes root_ok = crlb::build(root_list());
  k.lists = {crlb::build(by_sep), root_ok};
  Seen r = seen(k, w.leaf, w.ca);
  expect_unusable(r.r, GCERT_REVOCATION_SIGNER_UNCHECKED, "only sep's own list");
  EXPECT_EQ(r.responder, sep);
  for (int order = 0; order < 2; order++) {
    k.lists = order == 0 ? std::vector<Bytes>{crlb::build(by_sep), crlb::build(by_ca), root_ok}
                         : std::vector<Bytes>{root_ok, crlb::build(by_ca), crlb::build(by_sep)};
    expect_good(k.run(w.leaf, w.ca), "ca's list vouches for sep");
  }
  by_ca.entries = {crlb::entry(4, 1)};
  k.lists = {crlb::build(by_sep), crlb::build(by_ca), root_ok};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep revoked on ca's list");
}

/* cRLSign lets a certificate sign lists whatever its basicConstraints says, and
 * a keyUsage without it never does. Without a keyUsage, one that says it is no
 * CA may not: the issuer itself, its separate key, and an indirect CRL's issuer. */
TEST(CrlCheck, WhoMaySignLists) {
  World w;
  const std::vector<Bytes> basic[] = {{}, {pki::not_ca_extension()}, {pki::ca_extension()}};
  struct {
    const char * what;
    std::vector<Bytes> usage;
    bool may[3];                   /* no basicConstraints, not a CA, a CA */
  } const cases[] = {
      {"cRLSign", {crlb::ku_extension(crlb::kKuCrlSign)}, {true, true, true}},
      {"cRLSign and digitalSignature", {crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature)},
          {true, true, true}},
      {"digitalSignature", {crlb::ku_extension(crlb::kKuDigitalSignature)}, {false, false, false}},
      {"keyCertSign", {crlb::ku_extension(crlb::kKuKeyCertSign)}, {false, false, false}},
      {"no keyUsage", {}, {true, false, true}}};
  for (const auto & one : cases) {
    for (int b = 0; b < 3; b++) {
      std::vector<Bytes> ext = basic[b];
      ext.insert(ext.end(), one.usage.begin(), one.usage.end());
      const std::string what = std::string(one.what) + (b == 0 ? "" : b == 1 ? ", not a CA" : ", a CA");
      for (bool revokes : {false, true}) {
        SCOPED_TRACE(what + (revokes ? " revokes" : ""));
        Check k;
        k.anchor = w.root;
        const Bytes root_ok = crlb::build(root_list());
        auto expect = [&](const GCERT_Revocation & r, GCERT_RevocationReason why, const char * who) {
          if (!one.may[b]) {
            expect_unusable(r, why, who);
          } else if (revokes) {
            expect_revoked(r, 1, who);
          } else {
            expect_good(r, who);
          }
        };
        crlb::Crl list = ca_list();
        if (revokes) {
          list.entries = {crlb::entry(5, 1)};
        }
        k.lists = {crlb::build(list), root_ok};
        expect(k.run(w.leaf, pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey, ext, 2)),
            GCERT_REVOCATION_CANNOT_SIGN, "the issuer");
        list.signer = kSepKey;
        k.lists = {crlb::build(list), root_ok};
        k.pool = {pki::raw_cert(pki::name("ca"), pki::name("root"), kSepKey, kRootKey, ext, 4)};
        expect(k.run(w.leaf, w.ca), GCERT_REVOCATION_BAD_SIGNATURE, "its separate key");
        k.lists = {indirect_list(revokes), root_ok};
        k.pool = {pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey, ext, 3)};
        expect(k.run(indirect_leaf(), w.ca), GCERT_REVOCATION_SIGNER, "an indirect CRL's issuer");
      }
    }
  }
}

TEST(CrlCheck, AStaleListAndAFreshDelta) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.this_update = kNow - 3 * kDay;
  base.next_update = kNow - 2 * kDay;
  base.extensions = {crlb::number_ext(5)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.next_update = kNow + 600;
  crlb::Dp fresh;
  fresh.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  Bytes pointing = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::freshest_ext({fresh})}, 5);
  k.lists = {crlb::build(base), crlb::build(delta)};
  /* Nothing points at deltas: the stale list stays stale. */
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_STALE, "no freshestCRL");
  /* The certificate points at them: the delta updates the list. */
  GCERT_Revocation r = k.run(pointing, w.ca);
  expect_good(r, "freshestCRL on the certificate");
  EXPECT_EQ(r.this_update, delta.this_update);
  EXPECT_EQ(r.next_update, delta.next_update);
  EXPECT_EQ(r.expires, kNow + 600 + k.policy.clock_skew);
  /* The list points at them. */
  crlb::Crl base_pointing = base;
  base_pointing.extensions = {crlb::number_ext(5), crlb::freshest_ext({fresh})};
  k.lists = {crlb::build(delta), crlb::build(base_pointing)};
  expect_good(k.run(w.leaf, w.ca), "freshestCRL on the list");
  /* What the stale list says still counts, and the delta's times bind. */
  base_pointing.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(base_pointing), crlb::build(delta)};
  r = k.run(w.leaf, w.ca);
  expect_revoked(r, 1, "revoked on the rescued list");
  EXPECT_EQ(r.expires, kNow + 600 + k.policy.clock_skew);
  EXPECT_EQ(r.stale, 0) << "a fresh delta makes the list current";
  /* Deltas off by policy: the list is stale, and what is left of it is a
   * permanent revocation. */
  k.policy.use_deltas = -1;
  r = k.run(w.leaf, w.ca);
  expect_revoked(r, 1, "revoked on the stale list");
  EXPECT_EQ(r.stale, 1);
  EXPECT_EQ(r.expires, base.next_update + k.policy.clock_skew);
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_unusable(k.run(pointing, w.ca), GCERT_REVOCATION_STALE, "use-deltas off");
  k.policy.use_deltas = 0;
  /* A stale delta rescues nothing. */
  delta.this_update = kNow - 3 * kDay;
  delta.next_update = kNow - 2 * kDay;
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_unusable(k.run(pointing, w.ca), GCERT_REVOCATION_STALE, "a stale delta");
}

namespace {

/* @p c as it is two days after it expired. */
crlb::Crl stale_list(crlb::Crl c) {
  c.this_update = kNow - 3 * kDay;
  c.next_update = kNow - 2 * kDay;
  return c;
}

/* A revocation read from a delta with no complete list beside it. */
void expect_delta_revoked(const GCERT_Revocation & r, int reason_code, int stale,
    const char * what) {
  expect_revoked(r, reason_code, what);
  EXPECT_EQ(r.delta_only, 1) << what;
  EXPECT_EQ(r.stale, stale) << what;
}

/* A revocation read from a stale list, whose times it has. */
void expect_stale_revoked(const GCERT_Revocation & r, int reason_code, const char * what) {
  expect_revoked(r, reason_code, what);
  EXPECT_EQ(r.stale, 1) << what;
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NONE) << what;
  EXPECT_EQ(r.revoked_at, kNow - kDay) << what;
  EXPECT_EQ(r.this_update, kNow - 3 * kDay) << what;
  EXPECT_EQ(r.next_update, kNow - 2 * kDay) << what;
  EXPECT_EQ(r.expires, kNow - 2 * kDay + GCERT_REVOCATION_SKEW_DEFAULT) << what;
}

} /* namespace */

TEST(CrlCheck, AStaleListRevokesForAPermanentReason) {
  World w;
  Check k;
  crlb::Crl c = stale_list(ca_list());
  /* Every reason RFC 5280 5.3.1 defines, and none, which is unspecified. */
  for (int reason : {-1, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10}) {
    const std::string what = "reason " + std::to_string(reason);
    c.entries = {crlb::entry(4, 1), crlb::entry(5, reason), crlb::entry(6, 6)};
    k.lists = {crlb::build(c)};
    for (bool ix : {false, true}) {
      k.index = ix;
      GCERT_Revocation r = k.run(w.leaf, w.ca);
      if (reason == 6 || reason == 8) {
        expect_unusable(r, GCERT_REVOCATION_STALE, what.c_str());
        EXPECT_EQ(r.stale, 0) << what;
      } else {
        expect_stale_revoked(r, reason, what.c_str());
      }
    }
    /* The same list in force: not marked stale. */
    crlb::Crl fresh = ca_list();
    fresh.entries = c.entries;
    k.index = false;
    k.lists = {crlb::build(fresh)};
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    EXPECT_EQ(r.status, reason == 8 ? GCERT_REVOCATION_GOOD : GCERT_REVOCATION_REVOKED) << what;
    EXPECT_EQ(r.stale, 0) << what;
  }
  /* A list without nextUpdate, past the policy's age. */
  c = ca_list();
  c.this_update = kNow - 3 * kDay;
  c.next_update = 0;
  c.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(c)};
  k.policy.max_age = kDay;
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  expect_revoked(r, 1, "past max_age");
  EXPECT_EQ(r.stale, 1);
  EXPECT_EQ(r.expires, kNow - 2 * kDay);
  c.entries = {crlb::entry(5, 6)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_STALE, "a hold past max_age");
}

TEST(CrlCheck, AStaleListPassesEveryOtherCheck) {
  World w;
  Check k;
  crlb::Crl c = stale_list(ca_list());
  c.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(c)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "the control");
  /* Not yet valid is not stale. */
  crlb::Crl x = c;
  x.this_update = kNow + kDay;
  x.next_update = kNow + 2 * kDay;
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_NOT_YET_VALID, "not yet valid");
  x.next_update = kNow - kDay;
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_NOT_YET_VALID, "neither yet nor still");
  /* Signed by another key. */
  x = c;
  x.signer = kStrangerKey;
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_BAD_SIGNATURE, "a forgery");
  /* Another issuer's. */
  x = c;
  x.issuer = pki::name("root");
  x.signer = kRootKey;
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_WRONG_ISSUER, "another issuer");
  /* Out of scope: CA certificates only. */
  x = c;
  crlb::Idp only_ca;
  only_ca.only_ca = true;
  x.extensions = {crlb::idp_ext(only_ca)};
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "CA certificates only");
  /* A critical extension not understood, on the list and on an entry. */
  x = c;
  x.extensions = {crlb::unknown_ext(true)};
  k.lists = {crlb::build(x)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED, "critical on the list");
  x = c;
  x.entries[0].extra = {crlb::unknown_ext(true)};
  k.lists = {crlb::build(x)};
  EXPECT_EQ(k.run(w.leaf, w.ca).status, GCERT_REVOCATION_UNUSABLE) << "critical on an entry";
  /* An issuer that may not sign lists. */
  Bytes no_sign = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuKeyCertSign)}, 2);
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, no_sign), GCERT_REVOCATION_CANNOT_SIGN, "no cRLSign");
  /* A separate signer: with a path, without one, itself revoked. */
  x = c;
  x.signer = kSepKey;
  x.extensions = {crlb::aki_ext(kSepSki)};
  crlb::Crl rl = root_list();
  k.anchor = w.root;
  k.pool = {w.ca, w.sep};
  k.lists = {crlb::build(x), crlb::build(rl)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "sep in the pool");
  rl.entries = {crlb::entry(4, 1)};
  k.lists = {crlb::build(x), crlb::build(rl)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep revoked");
  k.lists = {crlb::build(x), crlb::build(stale_list(rl))};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep revoked on a stale list");
  k.pool = {w.ca};
  k.lists = {crlb::build(x), crlb::build(root_list())};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "sep not in the pool");
}

TEST(CrlCheck, AStaleListIsNeverGoodNorCovers) {
  World w;
  Check k;
  /* It names other certificates only. */
  crlb::Crl c = stale_list(ca_list());
  c.entries = {crlb::entry(4, 1), crlb::entry(6)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_STALE, "does not name the leaf");
  /* Two partitions of the reasons, one of them stale: the certificate is not
   * covered, whatever the stale one lists for others. */
  const unsigned key = crlb::kKeyCompromise | crlb::kCaCompromise;
  crlb::Idp ia;
  ia.some_reasons_set = true;
  ia.some_reasons = key;
  crlb::Idp ib = ia;
  ib.some_reasons = crlb::kAllReasons & ~key;
  crlb::Crl a = ca_list();
  a.extensions = {crlb::number_ext(1), crlb::idp_ext(ia)};
  crlb::Crl b = ca_list();
  b.extensions = {crlb::number_ext(2), crlb::idp_ext(ib)};
  b.entries = {crlb::entry(4, 4)};
  k.lists = {crlb::build(a), crlb::build(b)};
  expect_good(k.run(w.leaf, w.ca), "the control: both in force");
  b = stale_list(b);
  k.lists = {crlb::build(a), crlb::build(b)};
  EXPECT_EQ(k.run(w.leaf, w.ca).status, GCERT_REVOCATION_UNUSABLE);
  b.entries = {crlb::entry(5, 4)};
  k.lists = {crlb::build(a), crlb::build(b)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 4, "revoked on the stale partition");
}

TEST(CrlCheck, AStaleListBesideAFreshOne) {
  World w;
  Check k;
  crlb::Crl old = stale_list(ca_list());
  old.extensions = {crlb::number_ext(5)};
  old.entries = {crlb::entry(5, 1)};
  crlb::Crl now = ca_list();
  now.extensions = {crlb::number_ext(6)};
  auto both = [&](const char * what) {
    k.lists = {crlb::build(old), crlb::build(now)};
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    k.lists = {crlb::build(now), crlb::build(old)};
    GCERT_Revocation s = k.run(w.leaf, w.ca);
    EXPECT_EQ(r.status, s.status) << what;
    EXPECT_EQ(r.stale, s.stale) << what;
    EXPECT_EQ(r.reason_code, s.reason_code) << what;
    EXPECT_EQ(r.expires, s.expires) << what;
    return r;
  };
  /* The current list of the same scope is the one that counts. */
  expect_good(both("newer"), "a newer list without the entry");
  /* With a number on one only, or under another scope, neither is the current
   * list of the other's series, and the expired one still revokes, whichever
   * was issued later. */
  const crlb::Crl numbered = now;
  crlb::Idp user;
  user.only_user = true;
  for (const std::vector<Bytes> & extensions :
      {std::vector<Bytes>{}, std::vector<Bytes>{crlb::number_ext(6), crlb::idp_ext(user)},
          std::vector<Bytes>{crlb::number_ext(4)}}) {
    now = numbered;
    now.extensions = extensions;
    expect_stale_revoked(both("later"), 1, "beside a later list of another series");
    now.this_update = old.this_update;
    expect_stale_revoked(both("same time"), 1, "beside a list issued at the same time");
    now.this_update = old.this_update - kDay;
    expect_stale_revoked(both("earlier"), 1, "beside a list issued before");
  }
  now = numbered;
  now.extensions = {crlb::number_ext(6), crlb::idp_ext(user)};
  /* Revoked on both: the fresh one is reported, also when it is later. */
  now.entries = {crlb::entry(5, 4)};
  now.entries[0].revoked = kNow - 3600;
  GCERT_Revocation r = both("both");
  expect_revoked(r, 4, "revoked on both");
  EXPECT_EQ(r.stale, 0);
  /* A hold on the list in force, a permanent revocation on the expired one:
   * what is in force is reported. */
  now.entries[0].reason = 6;
  r = both("hold");
  expect_revoked(r, 6, "a hold in force");
  EXPECT_EQ(r.stale, 0);
  EXPECT_EQ(r.permanent, 0);
}

TEST(CrlCheck, AFreshDeltaToAStaleList) {
  World w;
  Check k;
  crlb::Crl base = stale_list(ca_list());
  base.extensions = {crlb::number_ext(5)};
  base.entries = {crlb::entry(5, 1)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  /* No freshestCRL points at deltas, so the delta does not update the list,
   * which stays stale: what each says of the certificate counts apart. */
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "a delta that says nothing");
  delta.entries = {crlb::entry(5, 8)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "removeFromCRL lifts only a hold");
  delta.entries = {crlb::entry(5, 6)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "a hold does not undo it");
  delta.entries = {crlb::entry(5, 4)};
  base.entries.clear();
  k.lists = {crlb::build(base), crlb::build(delta)};
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  expect_revoked(r, 4, "revoked on the fresh delta");
  EXPECT_EQ(r.stale, 0);
  EXPECT_EQ(r.next_update, delta.next_update);
  delta.entries = {crlb::entry(5, 6)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_STALE, "a hold on the delta");
}

TEST(CrlCheck, AStaleDeltaThatRevokes) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  base.this_update = kNow - 5 * kDay;  /* before the delta */
  crlb::Crl delta = stale_list(ca_list());
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 1)};
  auto run = [&] {
    k.lists = {crlb::build(base), crlb::build(delta)};
    return k.run(w.leaf, w.ca);
  };
  /* Over a complete list in force, and over a stale one. */
  expect_stale_revoked(run(), 1, "over a fresh list");
  base = stale_list(base);
  expect_stale_revoked(run(), 1, "over a stale list");
  /* A hold on it, or a removal, says nothing any more. */
  delta.entries = {crlb::entry(5, 6)};
  expect_unusable(run(), GCERT_REVOCATION_STALE, "a hold");
  base.entries = {crlb::entry(5, 1)};
  delta.entries = {crlb::entry(5, 8)};
  expect_stale_revoked(run(), 1, "a stale removeFromCRL lifts nothing");
  base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  delta.entries = {crlb::entry(5, 1)};
  expect_stale_revoked(run(), 1, "over a list with a lesser number, issued after it");
  base.this_update = kNow - 5 * kDay;
  /* Deltas off by policy, an older delta, one of another scope, a forged one:
   * not read. */
  k.policy.use_deltas = -1;
  expect_good(run(), "use-deltas off");
  k.policy.use_deltas = 0;
  delta.extensions = {crlb::number_ext(5), crlb::delta_ext(4)};
  expect_good(run(), "not newer than the list");
  crlb::Idp user;
  user.only_user = true;
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5), crlb::idp_ext(user)};
  expect_delta_revoked(run(), 1, 1, "another scope: not beside this list, and still revoked");
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.signer = kStrangerKey;
  expect_good(run(), "a forged delta");
  delta.signer = kCaKey;
  /* Beside a fresh delta: the later of the two counts. */
  crlb::Crl later = ca_list();
  later.extensions = {crlb::number_ext(7), crlb::delta_ext(5)};
  k.lists = {crlb::build(base), crlb::build(delta), crlb::build(later)};
  expect_good(k.run(w.leaf, w.ca), "a fresh delta that is newer");
  delta.extensions = {crlb::number_ext(8), crlb::delta_ext(5)};
  later.this_update = kNow - 4 * kDay;
  k.lists = {crlb::build(base), crlb::build(later), crlb::build(delta)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "a fresh delta that is older");
  /* Alone it revokes as well, and says so. */
  k.lists = {crlb::build(delta)};
  expect_delta_revoked(k.run(w.leaf, w.ca), 1, 1, "a stale delta alone");
}

/* RFC 5280 6.3.3 (i), (j): the certificate is looked for on the delta first,
 * so what the missing complete list says could not change an entry there. */
TEST(CrlCheck, ADeltaAloneRevokesForAPermanentReason) {
  World w;
  Check k;
  for (int stale = 0; stale < 2; stale++) {
    crlb::Crl d = stale ? stale_list(ca_list()) : ca_list();
    d.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
    for (int reason : {-1, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10}) {
      const std::string what = "reason " + std::to_string(reason) + (stale ? " stale" : "");
      d.entries = {crlb::entry(4, 1), crlb::entry(5, reason), crlb::entry(6, 6)};
      k.lists = {crlb::build(d)};
      for (bool ix : {false, true}) {
        k.index = ix;
        GCERT_Revocation r = k.run(w.leaf, w.ca);
        if (reason == 6 || reason == 8) {
          expect_unusable(r, GCERT_REVOCATION_SCOPE, what.c_str());
          EXPECT_EQ(r.delta_only, 0) << what;
        } else {
          expect_delta_revoked(r, reason, stale, what.c_str());
          EXPECT_EQ(r.revoked_at, kNow - kDay) << what;
          EXPECT_EQ(r.this_update, d.this_update) << what;
          EXPECT_EQ(r.next_update, d.next_update) << what;
          EXPECT_EQ(r.expires, d.next_update + GCERT_REVOCATION_SKEW_DEFAULT) << what;
        }
      }
      k.index = false;
    }
    /* It names others only: never good. */
    d.entries = {crlb::entry(4, 1)};
    k.lists = {crlb::build(d)};
    expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "not named");
  }
}

TEST(CrlCheck, ADeltaAlonePassesEveryOtherCheck) {
  World w;
  Check k;
  crlb::Crl d = ca_list();
  d.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  d.entries = {crlb::entry(5, 1)};
  auto run = [&](const crlb::Crl & c) {
    k.lists = {crlb::build(c)};
    return k.run(w.leaf, w.ca);
  };
  expect_delta_revoked(run(d), 1, 0, "the control");
  crlb::Crl c = d;
  c.signer = kStrangerKey;
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "forged");
  c = d;
  c.issuer = pki::name("stranger");
  expect_unusable(run(c), GCERT_REVOCATION_WRONG_ISSUER, "another issuer");
  c = d;
  c.this_update = kNow + 2 * kDay;
  c.next_update = kNow + 3 * kDay;
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "not yet valid");
  c = d;
  c.extensions = {crlb::delta_ext(5)};
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "no cRLNumber");
  c = d;
  c.extensions.push_back(crlb::unknown_ext(true));
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "a critical extension");
  c = d;
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  c.entries.push_back(strange);
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "a critical entry extension");
  crlb::Idp idp;
  idp.only_ca = true;
  c = d;
  c.extensions.push_back(crlb::idp_ext(idp));
  expect_unusable(run(c), GCERT_REVOCATION_SCOPE, "CA certificates only");
  k.policy.use_deltas = -1;
  expect_unusable(run(d), GCERT_REVOCATION_SCOPE, "use-deltas off");
  k.policy.use_deltas = 0;
  /* A CRL issuer with a key of its own: its status counts here too. */
  d.signer = kSepKey;
  d.extensions.push_back(crlb::aki_ext(kSepSki));
  k.anchor = w.root;
  k.pool = {w.ca, w.sep};
  GCERT_Revocation r = run(d);
  expect_unusable(r, GCERT_REVOCATION_SIGNER_UNCHECKED, "the signer's status is not known");
  EXPECT_NE(r.responder, nullptr);
  k.lists = {crlb::build(d), crlb::build(root_list())};
  expect_delta_revoked(k.run(w.leaf, w.ca), 1, 0, "the signer is good");
  crlb::Crl root = root_list();
  root.entries = {crlb::entry(4, 1)};
  k.lists = {crlb::build(d), crlb::build(root)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "the signer is revoked");
}

TEST(CrlCheck, ADeltaAloneAndTheIssuersLaterWord) {
  World w;
  Check k;
  crlb::Crl d = ca_list();
  d.extensions = {crlb::number_ext(7), crlb::delta_ext(6)};
  d.entries = {crlb::entry(5, 1)};
  crlb::Crl list = ca_list();
  auto number = [](crlb::Crl & c, uint64_t n) { c.extensions = {crlb::number_ext(n)}; };
  auto delta = [](crlb::Crl & c, uint64_t n, uint64_t base) {
    c.extensions = {crlb::number_ext(n), crlb::delta_ext(base)};
  };
  auto with = [&](std::vector<crlb::Crl> others, const char * what) {
    std::vector<Bytes> v = {crlb::build(d)};
    for (const crlb::Crl & c : others) {
      v.push_back(crlb::build(c));
    }
    k.lists = v;
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    std::reverse(v.begin(), v.end());
    k.lists = v;
    GCERT_Revocation s = k.run(w.leaf, w.ca);
    EXPECT_EQ(r.status, s.status) << what;
    EXPECT_EQ(r.stale, s.stale) << what;
    EXPECT_EQ(r.delta_only, s.delta_only) << what;
    EXPECT_EQ(r.reason_code, s.reason_code) << what;
    EXPECT_EQ(r.expires, s.expires) << what;
    return r;
  };
  for (int stale = 0; stale < 2; stale++) {
    if (stale) {
      d = stale_list(d);
      list.this_update = kNow - 4 * kDay;  /* in force, and issued before it */
    }
    /* A list in force too old for the delta's base cannot be combined with
     * it, and does not outweigh it. */
    number(list, 5);
    expect_delta_revoked(with({list}, "older"), 1, stale, "beside a list older than its base");
    /* One the delta updates: read beside it. */
    number(list, 6);
    GCERT_Revocation r = with({list}, "its base");
    expect_revoked(r, 1, "beside its base");
    EXPECT_EQ(r.delta_only, 0);
    EXPECT_EQ(r.stale, stale);
    /* One as new, and one newer: the current list decides. */
    for (uint64_t n : {7u, 8u}) {
      number(list, n);
      expect_good(with({list}, "newer"), "beside a list as new");
      /* Not one that could not decide, nor one of another scope. */
      expect_delta_revoked(with({stale_list(list)}, "stale"), 1, stale, "beside a stale list");
      crlb::Crl forged = list;
      forged.signer = kStrangerKey;
      expect_delta_revoked(with({forged}, "forged"), 1, stale, "beside a forged list");
      crlb::Idp user;
      user.only_user = true;
      crlb::Crl other = list;
      other.extensions.push_back(crlb::idp_ext(user));
      expect_delta_revoked(with({other}, "scope"), 1, stale, "beside a list of another scope");
    }
    /* An older list that a newer delta brings past this one. */
    number(list, 5);
    crlb::Crl next = ca_list();
    delta(next, 9, 5);
    expect_good(with({list, next}, "brought up"), "beside a list and a newer delta");
    /* A newer delta alone answers nothing, by its silence or by a removal:
     * with no complete list there is no current list. */
    expect_delta_revoked(with({next}, "silent"), 1, stale, "silent since the same base");
    delta(next, 9, 7);
    expect_delta_revoked(with({next}, "later base"), 1, stale, "silent since a later base");
    next.entries = {crlb::entry(5, 8)};
    expect_delta_revoked(with({next}, "removed"), 1, stale, "removeFromCRL");
    expect_delta_revoked(with({stale_list(next)}, "stale removal"), 1, stale,
        "a stale removeFromCRL");
    delta(next, 7, 6);
    expect_delta_revoked(with({next}, "same number"), 1, stale, "a delta no newer");
    delta(next, 9, 6);
    next.entries = {crlb::entry(5, 6)};
    expect_delta_revoked(with({next}, "hold"), 1, stale, "a hold does not undo it");
    next.entries = {crlb::entry(5, 4)};
    next.entries[0].revoked = kNow - 3600;
    r = with({next}, "both");
    expect_delta_revoked(r, stale ? 4 : 1, 0, "the fresh one, then the earlier, is reported");
  }
  /* A list the newer delta brings past this one, though that delta alone
   * answers nothing. */
  d = ca_list();
  delta(d, 7, 5);
  d.entries = {crlb::entry(5, 1)};
  number(list, 6);
  crlb::Crl later = ca_list();
  delta(later, 9, 6);
  expect_delta_revoked(with({later}, "apart"), 1, 0, "a newer delta with a later base");
  expect_good(with({list, later}, "together"), "that delta and the list it updates");
  /* A complete list that says the same is what is reported. */
  d = ca_list();
  delta(d, 7, 6);
  d.entries = {crlb::entry(5, 1)};
  number(list, 5);
  list.entries = {crlb::entry(5, 4)};
  list.entries[0].revoked = kNow - 3600;
  GCERT_Revocation r = with({list}, "both");
  expect_revoked(r, 4, "a complete list goes first");
  EXPECT_EQ(r.delta_only, 0);
}

/* Without cRLNumbers thisUpdate says which of two lists is the later. */
TEST(CrlCheck, WithoutNumbersTheLaterThisUpdateIsCurrent) {
  World w;
  Check k;
  crlb::Crl named = stale_list(ca_list());
  named.entries = {crlb::entry(5, 1)};
  crlb::Crl clean = ca_list();
  auto both = [&] {
    k.lists = {crlb::build(named), crlb::build(clean)};
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    k.lists = {crlb::build(clean), crlb::build(named)};
    GCERT_Revocation s = k.run(w.leaf, w.ca);
    EXPECT_EQ(r.status, s.status);
    EXPECT_EQ(r.stale, s.stale);
    return r;
  };
  expect_good(both(), "a stale list's entry, gone from a later list");
  /* The other direction: the list in force was issued first, and is long
   * lived. What the stale one says came after. */
  clean.this_update = named.this_update - kDay;
  expect_stale_revoked(both(), 1, "a stale list issued after the one in force");
  clean.this_update = named.this_update;
  expect_stale_revoked(both(), 1, "issued at one time");
  clean.this_update = named.this_update + 1;
  expect_good(both(), "one second later");
  /* Not by a list that could not decide, that another key signed, or that is
   * of another scope. */
  clean.this_update = kNow - 3600;
  crlb::Crl keep = clean;
  clean.signer = kStrangerKey;
  expect_stale_revoked(both(), 1, "forged");
  clean = keep;
  clean.this_update = kNow - 2 * kDay;
  clean.next_update = kNow - kDay;
  expect_stale_revoked(both(), 1, "stale too");
  clean = keep;
  clean.this_update = kNow + 2 * kDay;
  clean.next_update = kNow + 3 * kDay;
  expect_stale_revoked(both(), 1, "not yet valid");
  clean = keep;
  crlb::Idp user;
  user.only_user = true;
  clean.this_update = named.this_update;
  clean.extensions = {crlb::idp_ext(user)};
  expect_stale_revoked(both(), 1, "another scope");
  /* A number on one of them only orders nothing. */
  clean.extensions = {crlb::number_ext(9)};
  expect_stale_revoked(both(), 1, "a number on the later");
  clean.extensions.clear();
  named.extensions = {crlb::number_ext(9)};
  expect_stale_revoked(both(), 1, "a number on the earlier");
  /* Two lists in force: a hold the later one lifted, and one it made. */
  named = ca_list();
  named.this_update = kNow - 7200;
  named.entries = {crlb::entry(5, 6)};
  clean = keep;
  expect_good(both(), "a hold lifted");
  named.this_update = kNow - 1800;
  expect_revoked(both(), 6, "a hold made");
}

TEST(CrlCheck, TheIssuerFailureIsTheReason) {
  /* The issuer may not sign lists; a certificate of its name and key in the
   * pool verifies the list but has no path. The issuer's failure says more. */
  World w;
  Check k;
  k.anchor = w.root;
  Bytes ca_nosign = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuKeyCertSign), crlb::ski_extension(kCaSki)},
      2);
  Bytes stray = pki::raw_cert(pki::name("ca"), pki::name("root"), kCaKey, kStrangerKey,
      {pki::ca_extension(), crlb::ku_extension(crlb::kKuCrlSign)}, 9);
  k.pool = {stray};
  k.lists = {crlb::build(ca_list())};
  expect_unusable(k.run(w.leaf, ca_nosign), GCERT_REVOCATION_CANNOT_SIGN,
      "the issuer may not sign, and the stand-in has no path");
}

TEST(CrlCheck, ABoundPassedStaysWithItsList) {
  World w;
  Check k;
  k.anchor = w.root;
  /* sep2, of ca's name, under ica: a path of two signatures. */
  Bytes sep2 = pki::raw_cert(pki::name("ca"), pki::name("ica"), kSepKey, kIcaKey,
      {crlb::ku_extension(crlb::kKuCrlSign), crlb::ski_extension(kSepSki)}, 8);
  Bytes ica_ca = pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey,
      {pki::ca_extension()}, 3);
  k.pool = {w.ca, ica_ca, sep2};
  crlb::Crl by_sep = ca_list();
  by_sep.signer = kSepKey;
  by_sep.extensions = {crlb::aki_ext(kSepSki)};
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_chain_attempts = 1;
  k.limits = &lim;
  k.lists = {crlb::build(by_sep), crlb::build(ca_list())};
  expect_good(k.run(w.leaf, w.ca), "sep2's path passed the bound; ca's list decides");
  EXPECT_EQ(k.result, GCERT_OK);
  k.lists = {crlb::build(by_sep)};
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SIGNER, "only sep2's list");
  EXPECT_EQ(k.result, GCERT_OK);
  /* A pool past GCERT_Limits::max_chain_pool is refused, as documented. */
  lim.max_chain_attempts = 0;
  lim.max_chain_pool = 2;
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED, "a pool past the bound");
  EXPECT_EQ(k.result, GCERT_ERR_LIMIT);
  lim.max_chain_pool = 3;
  k.lists = {crlb::build(ca_list())};
  expect_good(k.run(w.leaf, w.ca), "a pool at the bound");
}

TEST(CrlCheck, AnAgeLimitAtTheTopOfTheRange) {
  /* A list without nextUpdate is fresh for max_age after its thisUpdate, and
   * that sum is its expiry. A caller's max_age of INT64_MAX saturates there
   * rather than wrapping into the past. */
  World w;
  Check k;
  crlb::Crl c = ca_list();
  c.next_update = 0;
  k.lists = {crlb::build(c)};
  k.policy.max_age = INT64_MAX;
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  expect_good(r, "max_age INT64_MAX");
  EXPECT_EQ(r.this_update, c.this_update);
  EXPECT_EQ(r.next_update, 0);
  EXPECT_EQ(r.expires, INT64_MAX);
}

TEST(CrlCheck, OfTwoSignerFailuresTheOneWithTimesIsReported) {
  /* Two lists from ica fail at the CRL issuer: one signed by a key no pool
   * certificate holds (no signer, so no times), one signed by ica, whose own
   * certificate root's list revokes. The failure read as far as its times
   * is the one reported, in either order. */
  World w;
  Check k;
  k.anchor = w.root;
  k.pool = {w.ca, w.ica};
  crlb::Crl unsigned_list;
  unsigned_list.issuer = pki::name("ica");
  unsigned_list.signer = kStrangerKey;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_uri("http://ica.example/crl")});
  idp.indirect = true;
  unsigned_list.extensions = {crlb::idp_ext(idp)};
  crlb::Crl revoked_signer = unsigned_list;
  revoked_signer.signer = kIcaKey;
  revoked_signer.this_update = kNow - 7200;
  revoked_signer.next_update = kNow + 2 * kDay;
  crlb::Crl rl = root_list();
  rl.entries = {crlb::entry(3, 1)};
  const Bytes x = crlb::build(unsigned_list);
  const Bytes y = crlb::build(revoked_signer);
  const Bytes root_revokes_ica = crlb::build(rl);
  for (int order = 0; order < 2; order++) {
    k.lists = order == 0 ? std::vector<Bytes>{x, y, root_revokes_ica}
                         : std::vector<Bytes>{y, x, root_revokes_ica};
    GCERT_Revocation r = k.run(indirect_leaf(), w.ca);
    expect_unusable(r, GCERT_REVOCATION_SIGNER, order == 0 ? "no signer first" : "no signer last");
    EXPECT_EQ(r.this_update, revoked_signer.this_update) << order;
    EXPECT_EQ(r.next_update, revoked_signer.next_update) << order;
    EXPECT_EQ(r.expires, revoked_signer.next_update + k.policy.clock_skew) << order;
  }
}

TEST(CrlCheck, ARelativeNameMadeFullPastOneHundredTwentySevenBytes) {
  /* A nameRelativeToCRLIssuer is appended to the issuer's name (RFC 5280
   * 4.2.1.13). Past 127 bytes of content, the DER lengths of the new Name
   * and of the new RDN's SET take the long form; written wrong, the two sides
   * would not match and the list would be out of scope. */
  World w;
  Check k;
  const std::string long_cn(130, 'n');
  const Bytes long_name = pki::name(long_cn);
  Bytes long_ca = pki::raw_cert(long_name, pki::name("root"), kCaKey, kRootKey,
      {pki::ca_extension()}, 2);
  crlb::Dp rel;
  rel.name = crlb::relative_cn("shard3");
  Bytes leaf = pki::raw_cert(pki::name("leaf"), long_name, kLeafKey, kCaKey,
      {crlb::cdp_extension({rel})}, 5);
  crlb::Crl c = ca_list();
  c.issuer = long_name;
  crlb::Idp idp;
  idp.name = crlb::relative_cn("shard3");
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(leaf, long_ca), "a long issuer name");
  idp.name = crlb::relative_cn("shard4");
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(leaf, long_ca), GCERT_REVOCATION_SCOPE,
      "a long issuer name, another shard");
  /* The relative name itself that long. */
  rel.name = crlb::relative_cn(std::string(130, 'r'));
  Bytes long_rel = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({rel})}, 5);
  c = ca_list();
  idp.name = rel.name;
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(long_rel, w.ca), "a long relative name");
  idp.name = crlb::relative_cn(std::string(129, 'r') + "s");
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_unusable(k.run(long_rel, w.ca), GCERT_REVOCATION_SCOPE, "another long relative name");
}

TEST(CrlCheck, ACrlIssuerWithNoDirectoryName) {
  /* cRLIssuer names the CRL issuer (RFC 5280 4.2.1.13): one that holds only
   * a URI names no list issuer, so no list is from it. A relative name then
   * has nothing to be appended to, and names nothing. */
  World w;
  Check k;
  k.lists = {crlb::build(ca_list())};
  crlb::Dp rel;
  rel.name = crlb::relative_cn("shard3");
  rel.crl_issuer = crlb::names({pki::gn_uri("http://ca.example/issuer")});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({rel})}, 5);
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_WRONG_ISSUER, "relative name");
  crlb::Dp full = rel;
  full.name = crlb::full({pki::gn_uri("http://ca.example/crl")});
  leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({full})}, 5);
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_WRONG_ISSUER, "full name");
  /* The control: no cRLIssuer, and ca's list is the point's. */
  expect_good(k.run(w.leaf, w.ca), "no cRLIssuer");
}

TEST(CrlCheck, TheAnchorSignsAnIndirectList) {
  /* root, the anchor, is in the pool and signs an indirect list for ca's
   * certificates. Its path is itself, and its own status is not asked
   * (RFC 5280 6.3.3 (f) ends at a trust anchor). */
  World w;
  Check k;
  k.anchor = w.root;
  k.pool = {w.root, w.ca};
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://root.example/crl")});
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("root"))});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 5);
  crlb::Crl c = root_list();
  crlb::Idp idp;
  idp.name = dp.name;
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c)};
  expect_good(k.run(leaf, w.ca), "signed by the anchor");
  crlb::Entry e = crlb::entry(5, 1);
  e.cert_issuer = crlb::names({pki::gn_dir(pki::name("ca"))});
  c.entries = {e};
  k.lists = {crlb::build(c)};
  expect_revoked(k.run(leaf, w.ca), 1, "revoked by the anchor");
  /* An anchor that does not parse gives the pool certificate no path. */
  k.anchor = Bytes{0x30, 0x03, 0x02, 0x01, 0x00};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SIGNER, "an anchor that does not parse");
}

namespace {

/* Counts every signature verification, and records the lists that decided. */
struct Counted {
  size_t crl_sigs = 0;
  std::vector<int64_t> used;   /* thisUpdate of each list that decided */
};

GCERT_RevHook counted_hook(Counted * c) {
  GCERT_RevHook h;
  std::memset(&h, 0, sizeof h);
  h.ctx = c;
  h.crl_sig = [](void * ctx, const GCERT_Crl * crl, const GCERT_X509 * signer) -> GCERT_Result {
    static_cast<Counted *>(ctx)->crl_sigs++;
    return gcert_crl_signed_by(crl, signer);
  };
  h.ocsp_sig = [](void *, const GCERT_Ocsp * ocsp, const GCERT_X509 * signer) -> GCERT_Result {
    return gcert_ocsp_signed_by(ocsp, signer);
  };
  h.cert_sig = [](void *, const GCERT_X509 * cert, const GCERT_X509 * signer) -> GCERT_Result {
    return gcert_x509_signed_by(cert, signer);
  };
  h.crl_used = [](void * ctx, const GCERT_Crl * crl, const GCERT_X509 *, GCERT_Vouched) {
    static_cast<Counted *>(ctx)->used.push_back(crl->this_update);
  };
  return h;
}

}  // namespace

TEST(CrlCheck, TwoDistributionPointsAndOneList) {
  /* One list without an issuingDistributionPoint is in scope for both of the
   * certificate's points; its signer is found once and its signature
   * verified once. */
  World w;
  Check k;
  crlb::Dp a;
  a.name = crlb::full({pki::gn_uri("http://ca.example/a.crl")});
  crlb::Dp b;
  b.name = crlb::full({pki::gn_uri("http://ca.example/b.crl")});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({a, b})}, 5);
  Counted seen;
  GCERT_RevHook hook = counted_hook(&seen);
  k.hook = &hook;
  k.lists = {crlb::build(ca_list())};
  expect_good(k.run(leaf, w.ca), "two points, one list");
  EXPECT_EQ(seen.crl_sigs, 1u);
  EXPECT_EQ(seen.used.size(), 2u) << "it decides for each point";
  crlb::Crl c = ca_list();
  c.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(c)};
  expect_revoked(k.run(leaf, w.ca), 1, "two points, one list that revokes");
}

TEST(CrlCheck, AStaleNewerListRescuedByADeltaSupersedes) {
  /* #1 is fresh; #2 is stale, carries freshestCRL, and a fresh delta #3 on
   * base #2 updates it (RFC 5280 6.3.3 (a)(1)(i)). #2 with #3 is then the
   * current list, and #1 is passed over: it never decides. */
  World w;
  Check k;
  Counted seen;
  GCERT_RevHook hook = counted_hook(&seen);
  k.hook = &hook;
  crlb::Crl one = ca_list();
  one.extensions = {crlb::number_ext(1)};
  crlb::Dp fresh;
  fresh.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  crlb::Crl two = ca_list();
  two.this_update = kNow - 3 * kDay;
  two.next_update = kNow - 2 * kDay;
  two.extensions = {crlb::number_ext(2), crlb::freshest_ext({fresh})};
  crlb::Crl delta = ca_list();
  delta.this_update = kNow - 1800;
  delta.next_update = kNow + 600;
  delta.extensions = {crlb::number_ext(3), crlb::delta_ext(2)};
  /* The control: without the delta, #2 cannot decide and #1 does. */
  k.lists = {crlb::build(one), crlb::build(two)};
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  expect_good(r, "#1 alone decides");
  EXPECT_EQ(r.this_update, one.this_update);
  for (int order = 0; order < 2; order++) {
    seen.used.clear();
    k.lists = order == 0
        ? std::vector<Bytes>{crlb::build(one), crlb::build(two), crlb::build(delta)}
        : std::vector<Bytes>{crlb::build(delta), crlb::build(two), crlb::build(one)};
    r = k.run(w.leaf, w.ca);
    expect_good(r, "#2 with #3");
    EXPECT_EQ(r.this_update, delta.this_update) << order;
    EXPECT_EQ(r.next_update, delta.next_update) << order;
    EXPECT_EQ(r.expires, delta.next_update + k.policy.clock_skew) << order;
    EXPECT_EQ(std::count(seen.used.begin(), seen.used.end(), one.this_update), 0) << order;
    EXPECT_EQ(std::count(seen.used.begin(), seen.used.end(), delta.this_update), 1) << order;
  }
  delta.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(one), crlb::build(two), crlb::build(delta)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "revoked by #3");
}

TEST(CrlCheck, AnIndexFromAnotherListEndsTheCheck) {
  /* A candidate's index must have been built from its own list
   * (GCERT_CrlCandidate). Given one built from another, the lookup refuses
   * it, and the check ends with GCERT_ERR_INVALID and MALFORMED, wherever
   * that candidate is read: as a delta (step 8, and step 5 for a stale
   * list), as the list that supersedes another, or as the list deciding a
   * CRL issuer's own status (step 7). Each control gives every candidate its
   * own index. */
  World w;
  Check k;
  auto expect_invalid = [&](const char * what) {
    GCERT_Revocation r = k.run(w.leaf, w.ca);
    EXPECT_EQ(k.result, GCERT_ERR_INVALID) << what;
    expect_unusable(r, GCERT_REVOCATION_MALFORMED, what);
  };
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(1)};
  base.entries = {crlb::entry(4)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(2), crlb::delta_ext(1)};
  delta.entries = {crlb::entry(6)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  k.index_from = {0, 1};
  expect_good(k.run(w.leaf, w.ca), "a delta, its own index");
  EXPECT_EQ(k.result, GCERT_OK);
  k.index_from = {-1, 0};
  expect_invalid("a delta, the complete list's index");
  /* The same for a stale list the delta would rescue. */
  crlb::Dp fresh;
  fresh.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  crlb::Crl stale = base;
  stale.this_update = kNow - 3 * kDay;
  stale.next_update = kNow - 2 * kDay;
  stale.extensions = {crlb::number_ext(1), crlb::freshest_ext({fresh})};
  k.lists = {crlb::build(stale), crlb::build(delta)};
  k.index_from = {0, 1};
  expect_good(k.run(w.leaf, w.ca), "a stale list and a delta, their own indexes");
  EXPECT_EQ(k.result, GCERT_OK);
  k.index_from = {-1, 0};
  expect_invalid("a stale list, the delta with its index");
  /* Two complete lists: #2 supersedes #1, and its index is #1's. */
  crlb::Crl newer = ca_list();
  newer.extensions = {crlb::number_ext(2)};
  newer.entries = {crlb::entry(6)};
  k.lists = {crlb::build(base), crlb::build(newer)};
  k.index_from = {0, 1};
  expect_good(k.run(w.leaf, w.ca), "two lists, their own indexes");
  EXPECT_EQ(k.result, GCERT_OK);
  k.index_from = {-1, 0};
  expect_invalid("the superseding list with #1's index");
  /* The list that decides ica's own status, with ica's list's index. */
  k.anchor = w.root;
  k.pool = {w.ca, w.ica};
  crlb::Crl rl = root_list();
  rl.entries = {crlb::entry(77)};
  k.lists = {indirect_list(false), crlb::build(rl)};
  k.index_from = {0, 1};
  expect_good(k.run(indirect_leaf(), w.ca), "ica's status, its own index");
  EXPECT_EQ(k.result, GCERT_OK);
  k.index_from = {-1, 0};
  GCERT_Revocation r = k.run(indirect_leaf(), w.ca);
  EXPECT_EQ(k.result, GCERT_ERR_INVALID);
  expect_unusable(r, GCERT_REVOCATION_MALFORMED, "ica's status, ica's list's index");
}

TEST(CrlCheck, ACrlIssuerAndNoPointName) {
  /* A distribution point may name only its cRLIssuer (RFC 5280 4.2.1.13).
   * An indirect list whose issuingDistributionPoint carries a name is then
   * in scope when that name is one of the cRLIssuer's (6.3.3 (b)(2)(i)). */
  World w;
  Check k;
  k.anchor = w.root;
  k.pool = {w.ca, w.ica};
  crlb::Dp dp;
  dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("ica"))});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 5);
  crlb::Crl c;
  c.issuer = pki::name("ica");
  c.signer = kIcaKey;
  crlb::Idp idp;
  idp.name = crlb::full({pki::gn_dir(pki::name("ica"))});
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  const Bytes root_ok = crlb::build(root_list());
  k.lists = {crlb::build(c), root_ok};
  expect_good(k.run(leaf, w.ca), "the IDP names the cRLIssuer");
  idp.name = crlb::full({pki::gn_dir(pki::name("other"))});
  c.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(c), root_ok};
  expect_unusable(k.run(leaf, w.ca), GCERT_REVOCATION_SCOPE, "the IDP names another");
}

TEST(CrlCheck, AZeroPoolBoundIsTheDefault) {
  /* GCERT_Limits::max_chain_pool of 0 is the default bound, as everywhere
   * a limit is 0. */
  World w;
  Check k;
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  const uint32_t bound = lim.max_chain_pool;
  lim.max_chain_pool = 0;
  k.limits = &lim;
  k.lists = {crlb::build(ca_list())};
  k.pool.assign(bound, w.ca);
  expect_good(k.run(w.leaf, w.ca), "a pool at the default bound");
  EXPECT_EQ(k.result, GCERT_OK);
  k.pool.push_back(w.ca);
  expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_MALFORMED, "a pool past it");
  EXPECT_EQ(k.result, GCERT_ERR_LIMIT);
}

namespace {

/* An allocator that fails its Nth call, and counts what is live. */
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

/* Run @p k with every allocation failing in turn: each must be
 * GCERT_ERR_OOM with nothing leaked, and a revocation found before the
 * failure must still be reported. */
void every_allocation_may_fail(Check & k, const Bytes & cert, const Bytes & issuer,
    GCERT_RevocationStatus want, const char * what) {
  Counter probe;
  GCERT_Allocator pa = counting(&probe);
  k.alloc = &pa;
  GCERT_Revocation r = k.run(cert, issuer);
  ASSERT_EQ(k.result, GCERT_OK) << what;
  ASSERT_EQ(r.status, want) << what;
  EXPECT_EQ(probe.live, 0u) << what;
  ASSERT_GT(probe.calls, 0u) << what << ": nothing allocated, nothing tested";
  for (size_t n = 1; n <= probe.calls; n++) {
    Counter f;
    f.fail_at = n;
    GCERT_Allocator a = counting(&f);
    k.alloc = &a;
    r = k.run(cert, issuer);
    EXPECT_EQ(k.result, GCERT_ERR_OOM) << what << ": failing allocation " << n;
    EXPECT_NE(r.status, GCERT_REVOCATION_GOOD) << what << ": failing allocation " << n;
    EXPECT_EQ(f.live, 0u) << what << ": leak after failing allocation " << n;
  }
  k.alloc = nullptr;
}

}  // namespace

TEST(CrlCheck, EveryAllocationMayFail) {
  World w;
  {
    /* The pool, the trust store, the path builds and the CRL issuer's own
     * status. */
    Check k;
    k.anchor = w.root;
    k.pool = {w.ca, w.ica};
    k.lists = {indirect_list(true), crlb::build(root_list())};
    every_allocation_may_fail(k, indirect_leaf(), w.ca, GCERT_REVOCATION_REVOKED, "indirect");
  }
  {
    /* A relative name expanded on both sides. */
    Check k;
    crlb::Dp rel;
    rel.name = crlb::relative_cn("shard3");
    Bytes leaf3 = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
        {crlb::cdp_extension({rel})}, 5);
    crlb::Idp idp;
    idp.name = crlb::relative_cn("shard3");
    crlb::Crl c = ca_list();
    c.extensions = {crlb::idp_ext(idp)};
    k.lists = {crlb::build(c)};
    every_allocation_may_fail(k, leaf3, w.ca, GCERT_REVOCATION_GOOD, "relative names");
  }
}

TEST(CrlCheck, AnErrorNeverHidesARevocation) {
  World w;
  Check k;
  /* The first list revokes; the second needs a name expanded, and that
   * allocation fails. */
  crlb::Crl revoking = ca_list();
  revoking.entries = {crlb::entry(5, 1)};
  crlb::Idp idp;
  idp.name = crlb::relative_cn("shard3");
  crlb::Crl relative = ca_list();
  relative.extensions = {crlb::idp_ext(idp)};
  k.lists = {crlb::build(revoking), crlb::build(relative)};
  Counter probe;
  GCERT_Allocator pa = counting(&probe);
  k.alloc = &pa;
  expect_revoked(k.run(w.leaf, w.ca), 1, "no failure");
  ASSERT_EQ(probe.calls, 7u) << "the working memory, and last the name";
  Counter f;
  f.fail_at = 7;
  GCERT_Allocator a = counting(&f);
  k.alloc = &a;
  GCERT_Revocation r = k.run(w.leaf, w.ca);
  EXPECT_EQ(k.result, GCERT_ERR_OOM);
  expect_revoked(r, 1, "out of memory after the revocation was found");
  EXPECT_EQ(f.live, 0u);
}

TEST(CrlIndex, EveryAllocationMayFail) {
  crlb::Crl c = ca_list();
  for (unsigned i = 0; i < 300; i++) {
    crlb::Entry e = crlb::entry(1000 + (i * 7u) % 300);
    if (i == 150) {
      e.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
    }
    c.entries.push_back(e);
  }
  crlb::Idp idp;
  idp.indirect = true;
  c.extensions = {crlb::idp_ext(idp)};
  Bytes der = crlb::build(c);
  GCERT_Crl crl;
  ASSERT_EQ(parse(der, &crl), GCERT_OK);
  Counter probe;
  GCERT_Allocator pa = counting(&probe);
  GCERT_CrlIndex * ix = nullptr;
  ASSERT_EQ(gcert_crl_index_build(&crl, nullptr, &pa, &ix), GCERT_OK);
  gcert_crl_index_free(ix);
  EXPECT_EQ(probe.live, 0u);
  ASSERT_GT(probe.calls, 3u) << "the realloc growth is exercised";
  for (size_t n = 1; n <= probe.calls; n++) {
    Counter f;
    f.fail_at = n;
    GCERT_Allocator a = counting(&f);
    ix = nullptr;
    EXPECT_EQ(gcert_crl_index_build(&crl, nullptr, &a, &ix), GCERT_ERR_OOM) << n;
    EXPECT_EQ(ix, nullptr) << n;
    EXPECT_EQ(f.live, 0u) << "leak after failing allocation " << n;
  }
}

/* --- Populations for the OpenSSL oracle ---------------------------------- */

namespace {

void write_file(const std::string & path, const Bytes & b) {
  std::ofstream out(path, std::ios::binary);
  out.write(reinterpret_cast<const char *>(b.data()), static_cast<std::streamsize>(b.size()));
  ASSERT_TRUE(out.good()) << path;
}

}  // namespace

/* With GCERT_CRL_ORACLE_DIR set, write the lists and certificates the
 * oracle hands to `openssl verify -crl_check_all -use_deltas -extended_crl`
 * and to `revoke path`: deltas (removeFromCRL among them), indirect lists,
 * partitions by reason and a large list. `cases.txt` has one case a line:
 * name, then the files of the path (from the anchor's child down),
 * the lists, and the pool, each a comma-separated list, then the answer
 * RFC 5280 6.3 gives, all tab-separated. The anchor is root.der and the
 * instant pki::kNow. Without the variable there is nothing to write. */
TEST(CrlOracle, WriteThePopulations) {
  const char * dir_env = std::getenv("GCERT_CRL_ORACLE_DIR");
  if (dir_env == nullptr) {
    GTEST_SKIP() << "GCERT_CRL_ORACLE_DIR is not set";
  }
  const std::string dir(dir_env);
  World w;
  std::string manifest;
  auto file = [&dir](const std::string & name, const Bytes & b) {
    write_file(dir + "/" + name, b);
    return name;
  };
  auto join = [](const std::vector<std::string> & v) {
    std::string out;
    for (const std::string & x : v) {
      out += (out.empty() ? "" : ",") + x;
    }
    return out;
  };
  auto add = [&](const std::string & name, const std::vector<std::string> & path,
                 const std::vector<std::string> & lists, const std::vector<std::string> & pool,
                 const std::string & want) {
    manifest += name + "\t" + join(path) + "\t" + join(lists) + "\t" + join(pool) + "\t" + want +
        "\n";
  };
  file("root.der", w.root);
  const std::string ca = file("ca.der", w.ca);
  const std::string leaf = file("leaf.der", w.leaf);
  const std::string root_crl = file("root-list.der", crlb::build(root_list()));

  /* Deltas. The complete list points at them with freshestCRL, which
   * OpenSSL needs before it reads one. */
  crlb::Dp fresh;
  fresh.name = crlb::full({pki::gn_uri("http://ca.example/delta.crl")});
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5), crlb::freshest_ext({fresh})};
  crlb::Crl held = base;
  held.entries = {crlb::entry(5, 6)};
  crlb::Crl plain_base = ca_list();
  plain_base.extensions = {crlb::number_ext(5)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  crlb::Crl revoking = delta;
  revoking.entries = {crlb::entry(5, 1)};
  crlb::Crl removing = delta;
  removing.entries = {crlb::entry(5, 8)};
  const std::string base_f = file("base.der", crlb::build(base));
  const std::string held_f = file("base-hold.der", crlb::build(held));
  const std::string plain_f = file("base-no-freshest.der", crlb::build(plain_base));
  const std::string empty_d = file("delta-empty.der", crlb::build(delta));
  const std::string revoking_d = file("delta-revoking.der", crlb::build(revoking));
  const std::string removing_d = file("delta-remove.der", crlb::build(removing));
  add("delta revokes", {ca, leaf}, {root_crl, base_f, revoking_d}, {}, "revoked 1");
  add("delta lifts a hold", {ca, leaf}, {root_crl, held_f, removing_d}, {}, "good");
  add("hold, empty delta", {ca, leaf}, {root_crl, held_f, empty_d}, {}, "revoked 6");
  add("hold, no delta", {ca, leaf}, {root_crl, held_f}, {}, "revoked 6");
  add("delta, no freshestCRL", {ca, leaf}, {root_crl, plain_f, revoking_d}, {}, "revoked 1");
  add("delta alone", {ca, leaf}, {root_crl, revoking_d}, {}, "revoked 1 delta");
  add("delta alone, empty", {ca, leaf}, {root_crl, empty_d}, {}, "unusable");
  add("delta alone, removes", {ca, leaf}, {root_crl, removing_d}, {}, "unusable");
  /* A stale complete list, kept by a fresh delta (6.3.3 (a)(1)(i)). */
  crlb::Crl stale = base;
  stale.this_update = pki::kNow - 3 * pki::kDay;
  stale.next_update = pki::kNow - 2 * pki::kDay;
  const std::string stale_f = file("base-stale.der", crlb::build(stale));
  crlb::Crl stale_delta = delta;
  stale_delta.this_update = stale.this_update;
  stale_delta.next_update = stale.next_update;
  const std::string stale_d = file("delta-stale.der", crlb::build(stale_delta));
  add("stale list, fresh delta", {ca, leaf}, {root_crl, stale_f, empty_d}, {}, "good");
  add("stale list, revoking delta", {ca, leaf}, {root_crl, stale_f, revoking_d}, {}, "revoked 1");
  add("stale list, stale delta", {ca, leaf}, {root_crl, stale_f, stale_d}, {}, "unusable");
  /* An expired list that names the leaf, and one that names another. */
  for (const auto & [what, serial, reason, want] :
      {std::make_tuple("keyCompromise", 5, 1, "revoked 1 stale"),
          std::make_tuple("no reason", 5, -1, "revoked -1 stale"),
          std::make_tuple("hold", 5, 6, "unusable"),
          std::make_tuple("another certificate", 7, 1, "unusable")}) {
    crlb::Crl old = stale;
    old.extensions = {crlb::number_ext(5)};
    old.entries = {crlb::entry(static_cast<uint64_t>(serial), reason)};
    add(std::string("stale list, ") + what, {ca, leaf},
        {root_crl, file("stale-" + std::to_string(serial) + "-" + std::to_string(reason) + ".der",
                       crlb::build(old))},
        {}, want);
  }

  /* Two complete lists without cRLNumbers: thisUpdate orders them. One names
   * the leaf and the other does not. */
  for (const auto & [what, named_from, named_to, clean_from, want] :
      {std::make_tuple("both in force, entry gone", -2, 1, -1, "good"),
          std::make_tuple("both in force, entry new", -1, 1, -2, "revoked 1"),
          std::make_tuple("one expired, entry gone", -5, -4, -1, "good"),
          std::make_tuple("one expired, entry new", -3, -2, -5, "revoked 1 stale")}) {
    crlb::Crl named = ca_list();
    named.this_update = pki::kNow + named_from * pki::kDay;
    named.next_update = pki::kNow + named_to * pki::kDay;
    named.entries = {crlb::entry(5, 1)};
    crlb::Crl clean = ca_list();
    clean.this_update = pki::kNow + clean_from * pki::kDay;
    std::string tag(what);
    /* cases.txt separates files with commas. */
    std::replace_if(tag.begin(), tag.end(), [](char ch) { return ch == ' ' || ch == ','; }, '-');
    add(std::string("no numbers, ") + what, {ca, leaf},
        {root_crl, file(tag + "-named.der", crlb::build(named)),
            file(tag + "-clean.der", crlb::build(clean))},
        {}, want);
  }

  /* Indirect lists: ica's list speaks for ca's leaf. */
  const std::string ica = file("ica.der", w.ica);
  const std::string ind_leaf = file("indirect-leaf.der", indirect_leaf());
  const std::string ind_rev = file("indirect-revoking.der", indirect_list(true));
  const std::string ind_clean = file("indirect-clean.der", indirect_list(false));
  add("indirect, revoked", {ca, ind_leaf}, {root_crl, ind_rev}, {ica}, "revoked 1");
  add("indirect, good", {ca, ind_leaf}, {root_crl, ind_clean}, {ica}, "good");
  add("indirect, no signer", {ca, ind_leaf}, {root_crl, ind_clean}, {}, "unusable");

  /* CRL signers that are no CA by their basicConstraints, with cRLSign, with
   * another keyUsage and with none; and one that is, for comparison: ca's
   * separate key (serial 4), and the indirect CRL's issuer (serial 3). */
  for (const auto & [what, basic, usage, may] :
      {std::make_tuple("cRLSign, no CA", pki::not_ca_extension(), crlb::kKuCrlSign, true),
          std::make_tuple("cRLSign, a CA", pki::ca_extension(), crlb::kKuCrlSign, true),
          std::make_tuple("digitalSignature, no CA", pki::not_ca_extension(), crlb::kKuDigitalSignature, false),
          std::make_tuple("no keyUsage, no CA", pki::not_ca_extension(), 0u, false)}) {
    std::string tag(what);
    std::replace_if(tag.begin(), tag.end(), [](char ch) { return ch == ' ' || ch == ','; }, '-');
    std::vector<Bytes> ext{basic};
    if (usage != 0) {
      ext.push_back(crlb::ku_extension(usage));
    }
    /* The key identifiers tell OpenSSL which of the two keys named ca to try. */
    std::vector<Bytes> sep_ext = ext;
    sep_ext.push_back(crlb::ski_extension(kSepSki));
    const std::string sep_f = file("signer-sep-" + tag + ".der",
        pki::raw_cert(pki::name("ca"), pki::name("root"), kSepKey, kRootKey, sep_ext, 4));
    const std::string ica_f = file("signer-ica-" + tag + ".der",
        pki::raw_cert(pki::name("ica"), pki::name("root"), kIcaKey, kRootKey, ext, 3));
    for (bool revokes : {false, true}) {
      crlb::Crl by_sep = ca_list();
      by_sep.signer = kSepKey;
      by_sep.extensions = {crlb::aki_ext(kSepSki)};
      if (revokes) {
        by_sep.entries = {crlb::entry(5, 1)};
      }
      const std::string end = revokes ? ", revoked" : ", good";
      const std::string want = !may ? "unusable" : revokes ? "revoked 1" : "good";
      const std::string list = file(std::string("by-sep-") + (revokes ? "revoking" : "clean") + ".der",
          crlb::build(by_sep));
      add("signer " + std::string(what) + ", direct" + end, {ca, leaf}, {root_crl, list}, {sep_f}, want);
      add("signer " + std::string(what) + ", indirect" + end, {ca, ind_leaf},
          {root_crl, revokes ? ind_rev : ind_clean}, {ica_f}, want);
    }
  }
  /* A leaf with cRLSign whose own distribution point names it as the CRL
   * issuer, and its list, on which it is not. */
  crlb::Dp self_dp;
  self_dp.name = crlb::full({pki::gn_uri("http://leaf.example/crl")});
  self_dp.crl_issuer = crlb::names({pki::gn_dir(pki::name("leaf"))});
  const std::string self_leaf = file("signer-self.der",
      pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
          {pki::not_ca_extension(), crlb::ku_extension(crlb::kKuCrlSign | crlb::kKuDigitalSignature),
              crlb::cdp_extension({self_dp})}, 5));
  crlb::Crl by_self;
  by_self.issuer = pki::name("leaf");
  by_self.signer = kLeafKey;
  crlb::Idp self_idp;
  self_idp.name = self_dp.name;
  self_idp.indirect = true;
  by_self.extensions = {crlb::idp_ext(self_idp)};
  add("a leaf's own list", {ca, self_leaf}, {root_crl, file("by-self.der", crlb::build(by_self))}, {},
      "unusable");

  /* Partitions by reason. */
  crlb::Crl part_a = ca_list();
  crlb::Idp ia;
  ia.some_reasons_set = true;
  ia.some_reasons = crlb::kKeyCompromise;
  part_a.extensions = {crlb::number_ext(1), crlb::idp_ext(ia)};
  crlb::Crl part_b = ca_list();
  crlb::Idp ib;
  ib.some_reasons_set = true;
  ib.some_reasons = crlb::kAllReasons & ~crlb::kKeyCompromise;
  part_b.extensions = {crlb::number_ext(2), crlb::idp_ext(ib)};
  const std::string pa = file("part-key.der", crlb::build(part_a));
  const std::string pb = file("part-rest.der", crlb::build(part_b));
  part_a.entries = {crlb::entry(5, 1)};
  const std::string pa_rev = file("part-key-revoking.der", crlb::build(part_a));
  add("partitions, good", {ca, leaf}, {root_crl, pa, pb}, {}, "good");
  add("partitions, revoked", {ca, leaf}, {root_crl, pb, pa_rev}, {}, "revoked 1");
  add("one partition", {ca, leaf}, {root_crl, pa}, {}, "unusable");

  /* A large list. */
  crlb::Crl large = ca_list();
  for (unsigned i = 0; i < 20000; i++) {
    large.entries.push_back(crlb::entry(1000 + i, static_cast<int>(i % 6)));
  }
  const std::string large_f = file("large.der", crlb::build(large));
  large.entries.insert(large.entries.begin() + 10000, crlb::entry(5, 3));
  const std::string large_rev = file("large-revoking.der", crlb::build(large));
  add("large, good", {ca, leaf}, {root_crl, large_f}, {}, "good");
  add("large, revoked", {ca, leaf}, {root_crl, large_rev}, {}, "revoked 3");

  std::ofstream(dir + "/cases.txt") << manifest;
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

/* --- What may answer a revocation, rule by rule ----------------------------- */

/* A lone delta that revokes, and a newer one that would answer it if it were
 * the issuer's, of the same scope and readable. */
TEST(CrlCheck, ANewerDeltaAloneNeverAnswersADelta) {
  World w;
  Check k;
  for (int stale = 0; stale < 2; stale++) {
    crlb::Crl d = stale ? stale_list(ca_list()) : ca_list();
    d.extensions = {crlb::number_ext(7), crlb::delta_ext(6)};
    d.entries = {crlb::entry(5, 1)};
    crlb::Crl next = ca_list();
    next.extensions = {crlb::number_ext(9), crlb::delta_ext(6)};
    for (int removes = 0; removes < 2; removes++) {
      if (removes) {
        next.entries = {crlb::entry(5, 8)};
      }
      SCOPED_TRACE(::testing::Message() << (stale ? "stale" : "fresh")
                                        << (removes ? " removes" : " silent"));
      auto with = [&](const crlb::Crl & n) {
        k.lists = {crlb::build(d), crlb::build(n)};
        GCERT_Revocation r = k.run(w.leaf, w.ca);
        k.lists = {crlb::build(n), crlb::build(d)};
        EXPECT_EQ(k.run(w.leaf, w.ca).status, r.status);
        return r;
      };
      expect_delta_revoked(with(next), 1, stale, "a newer delta");
      crlb::Crl whole = ca_list();
      whole.extensions = {crlb::number_ext(9)};
      expect_good(with(whole), "the control: the current list");
      crlb::Crl forged = next;
      forged.signer = kStrangerKey;
      expect_delta_revoked(with(forged), 1, stale, "a forged newer delta");
      crlb::Crl scoped = next;
      crlb::Idp user;
      user.only_user = true;
      scoped.extensions.push_back(crlb::idp_ext(user));
      expect_delta_revoked(with(scoped), 1, stale, "a newer delta of another scope");
      crlb::Crl odd = next;
      odd.extensions.push_back(crlb::unknown_ext(true));
      expect_delta_revoked(with(odd), 1, stale, "a newer delta with a critical extension");
    }
  }
}

/* removeFromCRL lifts nothing when the delta that carries it is one this check
 * cannot read whole. */
TEST(CrlCheck, ADeltaWithACriticalExtensionLiftsNothing) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  base.entries = {crlb::entry(5, 1)};
  crlb::Crl delta = ca_list();
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 8)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "the control: lifted");
  delta.extensions.push_back(crlb::unknown_ext(true));
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "not lifted");
  /* Nor beside a delta that can be read, which says nothing of the leaf and
   * is the older of the two. */
  crlb::Crl plain = ca_list();
  plain.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.extensions = {crlb::number_ext(7), crlb::delta_ext(5), crlb::unknown_ext(true)};
  k.lists = {crlb::build(base), crlb::build(plain), crlb::build(delta)};
  expect_revoked(k.run(w.leaf, w.ca), 1, "not lifted beside a readable delta");
  delta.extensions.pop_back();
  k.lists = {crlb::build(base), crlb::build(plain), crlb::build(delta)};
  expect_good(k.run(w.leaf, w.ca), "the control: the newer lifts it");
}

/* A stale delta whose entries cannot all be read states nothing. */
TEST(CrlCheck, AStaleDeltaWithAnUnusableEntryIsNoEvidence) {
  World w;
  Check k;
  crlb::Crl base = ca_list();
  base.extensions = {crlb::number_ext(5)};
  base.this_update = kNow - 5 * kDay;
  crlb::Crl delta = stale_list(ca_list());
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  delta.entries = {crlb::entry(5, 1)};
  k.lists = {crlb::build(base), crlb::build(delta)};
  expect_stale_revoked(k.run(w.leaf, w.ca), 1, "the control");
  crlb::Entry strange = crlb::entry(9);
  strange.extra = {crlb::unknown_ext(true)};
  crlb::Entry other = crlb::entry(9);
  other.cert_issuer = crlb::names({pki::gn_dir(pki::name("other"))});
  for (const crlb::Entry & e : {strange, other}) {
    delta.entries = {crlb::entry(5, 1), e};
    k.lists = {crlb::build(base), crlb::build(delta)};
    expect_good(k.run(w.leaf, w.ca), "beside a list in force");
    k.lists = {crlb::build(delta)};
    expect_unusable(k.run(w.leaf, w.ca), GCERT_REVOCATION_SCOPE, "alone");
  }
}

/* The delta of a partition the certificate is not in says nothing about it. */
TEST(CrlCheck, AnotherPartitionsDeltaDoesNotRevoke) {
  World w;
  Check k;
  crlb::Dp dp;
  dp.name = crlb::full({pki::gn_uri("http://ca.example/a.crl")});
  Bytes leaf = pki::raw_cert(pki::name("leaf"), pki::name("ca"), kLeafKey, kCaKey,
      {crlb::cdp_extension({dp})}, 5);
  for (int stale = 0; stale < 2; stale++) {
    for (const char * point : {"http://ca.example/a.crl", "http://ca.example/b.crl"}) {
      crlb::Crl d = stale ? stale_list(ca_list()) : ca_list();
      crlb::Idp idp;
      idp.name = crlb::full({pki::gn_uri(point)});
      d.extensions = {crlb::number_ext(7), crlb::delta_ext(6), crlb::idp_ext(idp)};
      d.entries = {crlb::entry(5, 1)};
      k.lists = {crlb::build(d)};
      GCERT_Revocation r = k.run(leaf, w.ca);
      if (std::string(point) == "http://ca.example/a.crl") {
        expect_delta_revoked(r, 1, stale, "the control: its own partition");
      } else {
        expect_unusable(r, GCERT_REVOCATION_SCOPE, "another partition");
      }
    }
  }
}

/* RFC 5280 5.2.5: a list with onlySomeReasons lists certificates revoked for
 * those reasons, so an entry there without a reasonCode has one of them; when
 * certificateHold is among them it may be that one. */
TEST(CrlCheck, APartitionThatIncludesHoldMakesAnAbsentReasonAHold) {
  World w;
  Check k;
  struct Case {
    unsigned reasons;
    bool hold;
  };
  for (const Case & c : {Case{crlb::kHold, true},
           Case{crlb::kHold | crlb::kKeyCompromise, true},
           Case{crlb::kAllReasons, true}, Case{crlb::kKeyCompromise, false},
           Case{crlb::kAllReasons & ~crlb::kHold, false}}) {
    for (int reason : {-1, 0, 1, 6}) {
      for (int form = 0; form < 3; form++) {
        SCOPED_TRACE(::testing::Message() << c.reasons << " reason " << reason << " form " << form);
        const bool permanent = reason == 1 || (reason != 6 && !c.hold);
        crlb::Crl l = form == 1 ? ca_list() : stale_list(ca_list());
        crlb::Idp idp;
        idp.some_reasons_set = true;
        idp.some_reasons = c.reasons;
        l.extensions = {crlb::number_ext(7), crlb::idp_ext(idp)};
        if (form != 0) {
          l.extensions.push_back(crlb::delta_ext(6));
        }
        l.entries = {crlb::entry(5, reason)};
        k.lists = {crlb::build(l)};
        for (bool ix : {false, true}) {
          k.index = ix;
          EXPECT_EQ(k.run(w.leaf, w.ca).status,
              permanent ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_UNUSABLE);
        }
        k.index = false;
        /* In force, on a complete list, every one of them revokes. */
        crlb::Crl now = ca_list();
        now.extensions = {crlb::number_ext(7), crlb::idp_ext(idp)};
        now.entries = l.entries;
        k.lists = {crlb::build(now)};
        GCERT_Revocation r = k.run(w.leaf, w.ca);
        expect_revoked(r, reason, "in force");
        EXPECT_EQ(r.permanent, permanent ? 1 : 0);
      }
    }
  }
}
