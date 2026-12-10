/**
 * @file
 *
 * The extensions revocation reads (x509.h): authorityInfoAccess,
 * cRLDistributionPoints, freshestCRL, the TLS feature extension and
 * id-pkix-ocsp-nocheck, their iterators and gcert_general_names_next
 * (identity.h); RFC 7633 4.2.2's constraint in gcert_x509_path; and
 * gcert_x509_issue's caller-supplied extensions.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "pki.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

/* Whether this process runs under Valgrind, which is twenty to fifty times
 * slower and offers no compile-time macro to scale a budget by. A clock
 * budget is not asserted there (the work it times still runs, which is what
 * Valgrind is for); a budget large enough to hold under it would assert
 * nothing elsewhere. Valgrind puts its own preload library in LD_PRELOAD,
 * the one signal available without its header. */
bool under_valgrind() {
  const char * preload = std::getenv("LD_PRELOAD");
  return preload != nullptr && std::strstr(preload, "vgpreload") != nullptr;
}

using pki::Bytes;
using pki::cat;
using pki::tlv;

const Bytes kOidAia{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01};
const Bytes kOidCdp{0x55, 0x1d, 0x1f};
const Bytes kOidFreshest{0x55, 0x1d, 0x2e};
const Bytes kOidTlsFeature{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18};
const Bytes kOidNocheck{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05};
const Bytes kAdOcsp{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01};
const Bytes kAdCaIssuers{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02};
/* 1.2.3.4, an accessMethod with no constant. */
const Bytes kOther{0x2a, 0x03, 0x04};

Bytes fixture(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::string str(const unsigned char * p, size_t n) {
  return std::string(reinterpret_cast<const char *>(p), n);
}

/* --- Encodings ----------------------------------------------------------- */

Bytes access(const Bytes & method, const Bytes & location) {
  return tlv(0x30, cat({tlv(0x06, method), location}));
}

Bytes aia_value(std::initializer_list<Bytes> entries) {
  return tlv(0x30, cat(entries));
}

/* DistributionPoint with a fullName. */
Bytes dp_full(std::initializer_list<Bytes> names) {
  return tlv(0x30, tlv(0xa0, tlv(0xa0, cat(names))));
}

Bytes seq(std::initializer_list<Bytes> parts) {
  return tlv(0x30, cat(parts));
}

Bytes features(std::initializer_list<unsigned> values) {
  Bytes body;
  for (unsigned v : values) {
    Bytes one;
    if (v < 0x80) {
      one = tlv(0x02, Bytes{static_cast<unsigned char>(v)});
    } else if (v < 0x8000) {
      one = tlv(0x02, Bytes{static_cast<unsigned char>(v >> 8), static_cast<unsigned char>(v)});
    } else {
      one = tlv(0x02, Bytes{0x00, static_cast<unsigned char>(v >> 8),
          static_cast<unsigned char>(v)});
    }
    body.insert(body.end(), one.begin(), one.end());
  }
  return tlv(0x30, body);
}

Bytes ext(const Bytes & oid, const Bytes & value, bool critical = false) {
  return pki::extension(oid, critical, value);
}

/* A leaf carrying exactly these extensions, made without gcert_x509_issue so
 * a malformed one can be put in. */
Bytes raw(std::initializer_list<Bytes> extensions) {
  return pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1), pki::key(2),
      std::vector<Bytes>(extensions));
}

GCERT_Result parse(const Bytes & der, GCERT_X509 * c) {
  return gcert_x509_parse(der.data(), der.size(), c);
}

/* --- Walks --------------------------------------------------------------- */

std::vector<GCERT_AccessDescription> aias(const GCERT_X509 & c, GCERT_Result * last) {
  std::vector<GCERT_AccessDescription> out;
  size_t cursor = 0;
  for (;;) {
    GCERT_AccessDescription ad;
    GCERT_Result r = gcert_x509_aia_next(&c, &cursor, &ad);
    if (r != GCERT_OK) {
      *last = r;
      return out;
    }
    out.push_back(ad);
    if (out.size() > 64) {
      ADD_FAILURE() << "the walk did not end";
      return out;
    }
  }
}

std::vector<GCERT_DistPoint> dps(const GCERT_X509 & c, unsigned which, GCERT_Result * last) {
  std::vector<GCERT_DistPoint> out;
  size_t cursor = 0;
  for (;;) {
    GCERT_DistPoint dp;
    GCERT_Result r = gcert_x509_crl_dp_next(&c, which, &cursor, &dp);
    if (r != GCERT_OK) {
      *last = r;
      return out;
    }
    out.push_back(dp);
    if (out.size() > 64) {
      ADD_FAILURE() << "the walk did not end";
      return out;
    }
  }
}

std::vector<unsigned> feats(const GCERT_X509 & c, GCERT_Result * last) {
  std::vector<unsigned> out;
  size_t cursor = 0;
  for (;;) {
    uint16_t f = 0;
    GCERT_Result r = gcert_x509_tls_feature_next(&c, &cursor, &f);
    if (r != GCERT_OK) {
      *last = r;
      return out;
    }
    out.push_back(f);
    if (out.size() > 64) {
      ADD_FAILURE() << "the walk did not end";
      return out;
    }
  }
}

struct Name {
  unsigned choice;
  std::string value;
};

std::vector<Name> names(const unsigned char * p, size_t n, GCERT_Result * last) {
  std::vector<Name> out;
  size_t cursor = 0;
  for (;;) {
    unsigned choice = 99;
    const unsigned char * v = nullptr;
    size_t len = 0;
    GCERT_Result r = gcert_general_names_next(p, n, &cursor, &choice, &v, &len);
    if (r != GCERT_OK) {
      *last = r;
      return out;
    }
    out.push_back({choice, str(v, len)});
    if (out.size() > 64) {
      ADD_FAILURE() << "the walk did not end";
      return out;
    }
  }
}

/* A view with one extension's value filled in, as a caller that built one
 * itself would hold it. */
GCERT_X509 blank() {
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  return c;
}

}  /* namespace */

/* --- OpenSSL's own encoding ---------------------------------------------- */

TEST(Extensions, WhatOpenSslWroteIsWhatTheWalksReport) {
  /* make-fixtures.sh section 6c; `openssl x509 -text` shows OCSP and CA
   * Issuers URIs, two full-name distribution points, a freshest CRL,
   * status_request and OCSP No Check, none of them critical. */
  Bytes der = fixture("rev-ext.der");
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);

  GCERT_Result last = GCERT_OK;
  std::vector<GCERT_AccessDescription> a = aias(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(a.size(), 2u);
  EXPECT_EQ(a[0].method, GCERT_AIA_OCSP);
  EXPECT_EQ(Bytes(a[0].method_oid, a[0].method_oid + a[0].method_oid_len), kAdOcsp);
  EXPECT_EQ(a[0].location_choice, GCERT_SAN_URI);
  EXPECT_EQ(str(a[0].location, a[0].location_len), "http://ocsp.example.com/");
  EXPECT_EQ(a[1].method, GCERT_AIA_CA_ISSUERS);
  EXPECT_EQ(Bytes(a[1].method_oid, a[1].method_oid + a[1].method_oid_len), kAdCaIssuers);
  EXPECT_EQ(a[1].location_choice, GCERT_SAN_URI);
  EXPECT_EQ(str(a[1].location, a[1].location_len), "http://ca.example.com/ca.der");
  EXPECT_EQ(c.aia_critical, 0);

  std::vector<GCERT_DistPoint> d = dps(c, GCERT_X509_CDP, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(d.size(), 2u);
  const char * want[] = {"http://crl.example.com/a.crl", "http://crl.example.com/b.crl"};
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(d[i].name_kind, GCERT_DP_NAME_FULL);
    EXPECT_EQ(d[i].reasons_set, 0);
    EXPECT_EQ(d[i].reasons, 0u);
    EXPECT_EQ(d[i].crl_issuer, nullptr);
    std::vector<Name> n = names(d[i].name, d[i].name_len, &last);
    EXPECT_EQ(last, GCERT_ERR_FORMAT);
    ASSERT_EQ(n.size(), 1u);
    EXPECT_EQ(n[0].choice, GCERT_SAN_URI);
    EXPECT_EQ(n[0].value, want[i]);
  }
  EXPECT_EQ(c.crl_dp_critical, 0);

  d = dps(c, GCERT_X509_FRESHEST_CRL, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(d.size(), 1u);
  ASSERT_EQ(d[0].name_kind, GCERT_DP_NAME_FULL);
  std::vector<Name> n = names(d[0].name, d[0].name_len, &last);
  ASSERT_EQ(n.size(), 1u);
  EXPECT_EQ(n[0].value, "http://crl.example.com/delta.crl");

  EXPECT_EQ(c.tls_feature_set, 1);
  EXPECT_EQ(c.tls_feature_critical, 0);
  EXPECT_EQ(feats(c, &last), std::vector<unsigned>{5});
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  EXPECT_EQ(c.ocsp_nocheck, 1);
  EXPECT_EQ(c.ocsp_nocheck_critical, 0);

  /* Every view points into the certificate. */
  const std::vector<std::pair<const unsigned char *, size_t>> views = {
      {c.aia, c.aia_len}, {c.crl_dp, c.crl_dp_len},
      {c.freshest_crl, c.freshest_crl_len}, {c.tls_feature, c.tls_feature_len}};
  for (const auto & [p, len] : views) {
    ASSERT_NE(p, nullptr);
    EXPECT_GE(p, der.data());
    EXPECT_LE(p + len, der.data() + der.size());
  }
}

TEST(Extensions, AnOrdinaryCertificateHasNone) {
  Bytes der = fixture("p256-leaf.der");
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  EXPECT_EQ(c.aia, nullptr);
  EXPECT_EQ(c.crl_dp, nullptr);
  EXPECT_EQ(c.freshest_crl, nullptr);
  EXPECT_EQ(c.tls_feature_set, 0);
  EXPECT_EQ(c.tls_feature, nullptr);
  EXPECT_EQ(c.ocsp_nocheck, 0);
  GCERT_Result last = GCERT_OK;
  EXPECT_TRUE(aias(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  EXPECT_TRUE(dps(c, GCERT_X509_CDP, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  EXPECT_TRUE(dps(c, GCERT_X509_FRESHEST_CRL, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  EXPECT_TRUE(feats(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
}

/* --- authorityInfoAccess ------------------------------------------------- */

TEST(Extensions, AnAccessMethodWithNoConstantIsReportedWithItsOid) {
  pki::Spec s;
  s.extensions = ext(kOidAia, aia_value({access(kOther, pki::gn_uri("http://x.example/"))}));
  Bytes der = pki::issue(s);
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  GCERT_Result last = GCERT_OK;
  std::vector<GCERT_AccessDescription> a = aias(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(a.size(), 1u);
  EXPECT_EQ(a[0].method, GCERT_AIA_OTHER);
  EXPECT_EQ(Bytes(a[0].method_oid, a[0].method_oid + a[0].method_oid_len), kOther);
  EXPECT_EQ(a[0].location_choice, 6u);
  EXPECT_EQ(str(a[0].location, a[0].location_len), "http://x.example/");
}

TEST(Extensions, ALocationOfAnotherFormIsReportedAsItIs) {
  /* A directoryName location, and a URL in a scheme nothing here fetches:
   * reported, not interpreted. */
  Bytes dir = pki::gn_dir(pki::name("responder"));
  pki::Spec s;
  s.extensions = ext(kOidAia, aia_value({access(kAdCaIssuers, dir),
      access(kAdOcsp, pki::gn_uri("ldap://x.example/cn=ca"))}));
  GCERT_X509 c;
  Bytes der = pki::issue(s);
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  GCERT_Result last = GCERT_OK;
  std::vector<GCERT_AccessDescription> a = aias(c, &last);
  ASSERT_EQ(a.size(), 2u);
  EXPECT_EQ(a[0].location_choice, GCERT_SAN_DIRECTORY);
  EXPECT_EQ(Bytes(a[0].location, a[0].location + a[0].location_len), pki::name("responder"));
  EXPECT_EQ(a[1].method, GCERT_AIA_OCSP);
  EXPECT_EQ(str(a[1].location, a[1].location_len), "ldap://x.example/cn=ca");
}

/* --- Distribution points ------------------------------------------------- */

TEST(Extensions, ARelativeNameReasonsAndACrlIssuer) {
  Bytes rdn_body = tlv(0x30, cat({tlv(0x06, pki::kOidCN), tlv(0x0c, Bytes{'c', 'r', 'l'})}));
  Bytes rdn = tlv(0xa1, rdn_body);
  Bytes issuer_name = pki::name("indirect");
  /* keyCompromise (1) and cACompromise (2): 0110 0000, five unused bits. */
  Bytes reasons{0x81, 0x02, 0x05, 0x60};
  Bytes dp = seq({tlv(0xa0, rdn), reasons, tlv(0xa2, pki::gn_dir(issuer_name))});
  /* aACompromise, bit 8, is in the second octet. */
  Bytes dp2 = seq({tlv(0xa0, tlv(0xa0, pki::gn_uri("http://c.example/aa.crl"))),
      Bytes{0x81, 0x03, 0x07, 0x00, 0x80}});
  /* A cRLIssuer alone names the list's issuer and nothing else; legal. */
  Bytes dp3 = seq({tlv(0xa2, pki::gn_dns("crl.example"))});
  pki::Spec s;
  s.extensions = ext(kOidCdp, seq({dp, dp2, dp3}));
  Bytes der = pki::issue(s);
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  GCERT_Result last = GCERT_OK;
  std::vector<GCERT_DistPoint> d = dps(c, GCERT_X509_CDP, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(d.size(), 3u);

  /* The planted control's test: a relative name is not a full name. */
  EXPECT_EQ(d[0].name_kind, GCERT_DP_NAME_RELATIVE);
  EXPECT_EQ(Bytes(d[0].name, d[0].name + d[0].name_len), rdn);
  EXPECT_EQ(d[0].reasons_set, 1);
  EXPECT_EQ(d[0].reasons, GCERT_DP_REASON_KEY_COMPROMISE | GCERT_DP_REASON_CA_COMPROMISE);
  ASSERT_NE(d[0].crl_issuer, nullptr);
  std::vector<Name> n = names(d[0].crl_issuer, d[0].crl_issuer_len, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(n.size(), 1u);
  EXPECT_EQ(n[0].choice, GCERT_SAN_DIRECTORY);
  EXPECT_EQ(Bytes(n[0].value.begin(), n[0].value.end()), issuer_name);

  EXPECT_EQ(d[1].name_kind, GCERT_DP_NAME_FULL);
  EXPECT_EQ(d[1].reasons_set, 1);
  EXPECT_EQ(d[1].reasons, GCERT_DP_REASON_AA_COMPROMISE);
  EXPECT_EQ(d[1].crl_issuer, nullptr);

  EXPECT_EQ(d[2].name_kind, GCERT_DP_NAME_NONE);
  EXPECT_EQ(d[2].name, nullptr);
  EXPECT_EQ(d[2].name_len, 0u);
  EXPECT_EQ(d[2].reasons_set, 0);
  n = names(d[2].crl_issuer, d[2].crl_issuer_len, &last);
  ASSERT_EQ(n.size(), 1u);
  EXPECT_EQ(n[0].choice, GCERT_SAN_DNS);
  EXPECT_EQ(n[0].value, "crl.example");
}

TEST(Extensions, EveryReasonBitLandsWhereTheRfcNumbersIt) {
  struct Case {
    Bytes bits;
    unsigned want;
  };
  const Case cases[] = {
    {{0x81, 0x02, 0x07, 0x80}, GCERT_DP_REASON_UNUSED},
    {{0x81, 0x02, 0x00, 0x01}, GCERT_DP_REASON_PRIVILEGE_WITHDRAWN},
    {{0x81, 0x02, 0x01, 0x02}, GCERT_DP_REASON_CERTIFICATE_HOLD},
    {{0x81, 0x02, 0x02, 0x04}, GCERT_DP_REASON_CESSATION_OF_OPERATION},
    {{0x81, 0x02, 0x02, 0x0c}, GCERT_DP_REASON_SUPERSEDED | GCERT_DP_REASON_CESSATION_OF_OPERATION},
    {{0x81, 0x02, 0x04, 0x10}, GCERT_DP_REASON_AFFILIATION_CHANGED},
    {{0x81, 0x03, 0x07, 0xff, 0x80}, 0x1ffu},
    /* The empty list, the one octet X.690 11.2.2 leaves it: no reasons. */
    {{0x81, 0x01, 0x00}, 0u},
  };
  for (const Case & k : cases) {
    Bytes der = raw({ext(kOidCdp,
        seq({seq({tlv(0xa0, tlv(0xa0, pki::gn_uri("http://c/"))), k.bits})}))});
    GCERT_X509 c;
    ASSERT_EQ(parse(der, &c), GCERT_OK);
    GCERT_Result last = GCERT_OK;
    std::vector<GCERT_DistPoint> d = dps(c, GCERT_X509_CDP, &last);
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].reasons_set, 1);
    EXPECT_EQ(d[0].reasons, k.want);
  }
}

TEST(Extensions, ADistributionPointMustNameAListOrItsIssuer) {
  const Bytes full = tlv(0xa0, tlv(0xa0, pki::gn_uri("http://c.example/x.crl")));
  struct Case {
    const char * what;
    Bytes dp;
  };
  const Case cases[] = {
    /* RFC 5280 4.2.1.13: "MUST" hold a distributionPoint or a cRLIssuer.
     * The planted control's test is the reasons-only one. */
    {"empty", seq({})},
    {"reasons only", seq({Bytes{0x81, 0x02, 0x05, 0x60}})},
    {"fields out of order", seq({Bytes{0x81, 0x02, 0x05, 0x60}, full})},
    {"a field twice", seq({full, full})},
    {"a [3] field", seq({full, tlv(0xa3, pki::gn_dns("x"))})},
    {"a universal field", seq({full, Bytes{0x05, 0x00}})},
    {"primitive distributionPoint", seq({tlv(0x80, pki::gn_uri("http://c/"))})},
    {"distributionPoint [2]", seq({tlv(0xa0, tlv(0xa2, pki::gn_uri("http://c/")))})},
    {"two names in the CHOICE", seq({tlv(0xa0, cat({tlv(0xa0, pki::gn_uri("http://c/")),
        tlv(0xa0, pki::gn_uri("http://d/"))}))})},
    {"empty fullName", seq({tlv(0xa0, tlv(0xa0, Bytes{}))})},
    {"empty cRLIssuer", seq({full, tlv(0xa2, Bytes{})})},
    {"primitive cRLIssuer", seq({full, tlv(0x82, pki::gn_dns("x"))})},
    {"constructed reasons", seq({full, tlv(0xa1, Bytes{0x03, 0x02, 0x05, 0x60})})},
    {"reasons of three octets", seq({full, Bytes{0x81, 0x04, 0x00, 0x60, 0x00, 0x01}})},
    {"reasons bit 9", seq({full, Bytes{0x81, 0x03, 0x06, 0x00, 0x40}})},
    /* X.690 11.2.2: a named bit list ends on a 1 bit. */
    {"reasons ending in a zero octet", seq({full, Bytes{0x81, 0x02, 0x00, 0x00}})},
    {"reasons with a trailing zero octet", seq({full, Bytes{0x81, 0x03, 0x00, 0x60, 0x00}})},
    {"reasons with trailing zero bits", seq({full, Bytes{0x81, 0x02, 0x00, 0x60}})},
    {"reasons with an empty list's unused count", seq({full, Bytes{0x81, 0x01, 0x07}})},
    {"reasons with a set unused bit", seq({full, Bytes{0x81, 0x02, 0x05, 0x61}})},
    {"empty relative name", seq({tlv(0xa0, tlv(0xa1, Bytes{}))})},
    {"primitive relative name", seq({tlv(0xa0, tlv(0x81, Bytes{0x01}))})},
    {"relative name not in SET OF order", seq({tlv(0xa0, tlv(0xa1, cat({
        tlv(0x30, cat({tlv(0x06, pki::kOidO), tlv(0x0c, Bytes{'b'})})),
        tlv(0x30, cat({tlv(0x06, pki::kOidCN), tlv(0x0c, Bytes{'a'})}))})))})},
    {"relative name with a bad attribute", seq({tlv(0xa0, tlv(0xa1,
        tlv(0x30, tlv(0x06, pki::kOidCN))))})},
  };
  for (const Case & k : cases) {
    for (const Bytes & oid : {kOidCdp, kOidFreshest}) {
      /* A good point first, so a walk that checked only as far as the cursor
       * would report it before reaching the defect. */
      Bytes value = seq({seq({full}), k.dp});
      GCERT_X509 c;
      EXPECT_EQ(parse(raw({ext(oid, value)}), &c), GCERT_ERR_CORRUPT) << k.what;
      c = blank();
      const unsigned which = oid == kOidCdp ? GCERT_X509_CDP : GCERT_X509_FRESHEST_CRL;
      if (which == GCERT_X509_CDP) {
        c.crl_dp = value.data();
        c.crl_dp_len = value.size();
      } else {
        c.freshest_crl = value.data();
        c.freshest_crl_len = value.size();
      }
      GCERT_Result last = GCERT_OK;
      EXPECT_TRUE(dps(c, which, &last).empty()) << k.what;
      EXPECT_EQ(last, GCERT_ERR_CORRUPT) << k.what;
    }
  }
  /* And the extension itself: SIZE (1..MAX), one SEQUENCE. */
  GCERT_X509 c;
  EXPECT_EQ(parse(raw({ext(kOidCdp, seq({}))}), &c), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse(raw({ext(kOidFreshest, tlv(0x31, seq({full})))}), &c), GCERT_ERR_CORRUPT);
}

/* --- GeneralName --------------------------------------------------------- */

TEST(Extensions, AGeneralNameIsHeldToItsChoice) {
  struct Case {
    const char * what;
    Bytes gn;
  };
  const Case cases[] = {
    {"choice 9", tlv(0x89, Bytes{'x'})},
    {"universal class", tlv(0x16, Bytes{'x'})},
    {"constructed URI", tlv(0xa6, tlv(0x16, Bytes{'x'}))},
    {"constructed dNSName", tlv(0xa2, tlv(0x16, Bytes{'x'}))},
    {"constructed iPAddress", tlv(0xa7, Bytes{0x04, 0x00})},
    {"primitive directoryName", tlv(0x84, pki::name("x"))},
    {"primitive otherName", tlv(0x80, Bytes{0x06, 0x01, 0x01})},
    {"URI byte 0x80", tlv(0x86, Bytes{'h', 0x80})},
    {"rfc822Name byte 0xff", tlv(0x81, Bytes{'a', '@', 0xff})},
    {"dNSName byte 0xc3", tlv(0x82, Bytes{0xc3, 0xa9})},
    {"registeredID 0x80 leading", tlv(0x88, Bytes{0x80, 0x01})},
    {"registeredID ending mid-arc", tlv(0x88, Bytes{0x2b, 0x86})},
    {"empty registeredID", tlv(0x88, Bytes{})},
    {"constructed registeredID", tlv(0xa8, tlv(0x06, Bytes{0x2b}))},
    /* directoryName is one Name, a SEQUENCE, and nothing after it. */
    {"directoryName with trailing bytes", tlv(0xa4, cat({pki::name("x"), Bytes{0x05, 0x00}}))},
    {"directoryName holding a SET", tlv(0xa4, tlv(0x31, Bytes{}))},
    {"empty directoryName", tlv(0xa4, Bytes{})},
    {"directoryName holding two Names", tlv(0xa4, cat({pki::name("x"), pki::name("y")}))},
    /* iPAddress is four octets or sixteen. */
    {"iPAddress of 0 octets", tlv(0x87, Bytes{})},
    {"iPAddress of 5 octets", tlv(0x87, Bytes{192, 0, 2, 1, 0})},
    {"iPAddress of 8 octets", tlv(0x87, Bytes{192, 0, 2, 1, 255, 255, 255, 0})},
    /* The IA5String choices are not empty. */
    {"empty rfc822Name", tlv(0x81, Bytes{})},
    {"empty dNSName", tlv(0x82, Bytes{})},
    {"empty URI", tlv(0x86, Bytes{})},
  };
  for (const Case & k : cases) {
    GCERT_X509 c;
    /* In an AIA location, in a fullName and in a cRLIssuer. */
    EXPECT_EQ(parse(raw({ext(kOidAia, aia_value({access(kAdOcsp, k.gn)}))}), &c),
        GCERT_ERR_CORRUPT) << k.what;
    EXPECT_EQ(parse(raw({ext(kOidCdp, seq({dp_full({pki::gn_uri("http://c/"), k.gn})}))}), &c),
        GCERT_ERR_CORRUPT) << k.what;
    EXPECT_EQ(parse(raw({ext(kOidFreshest, seq({seq({tlv(0xa2, k.gn)})}))}), &c),
        GCERT_ERR_CORRUPT) << k.what;
    /* And the generic walk refuses it the same way, before any entry. */
    Bytes body = cat({pki::gn_uri("http://c/"), k.gn});
    GCERT_Result last = GCERT_OK;
    EXPECT_TRUE(names(body.data(), body.size(), &last).empty()) << k.what;
    EXPECT_EQ(last, GCERT_ERR_CORRUPT) << k.what;
  }
  /* Every well-formed choice passes, the forms SAN's walk does not
   * interpret included. */
  Bytes all = cat({pki::gn_other(Bytes{0x2a, 0x03}, tlv(0x0c, Bytes{'o'})),
      pki::gn_email("a@b.example"), pki::gn_dns("b.example"), tlv(0xa3, Bytes{0x30, 0x00}),
      pki::gn_dir(pki::name("d")), tlv(0xa5, Bytes{0x30, 0x00}),
      pki::gn_uri("http://b.example/"), pki::gn_ip(Bytes{192, 0, 2, 1}),
      pki::gn_rid(Bytes{0x2a, 0x03, 0x04})});
  /* An empty Name is still one SEQUENCE, and a sixteen-octet address is
   * IPv6. */
  Bytes edges = cat({tlv(0xa4, Bytes{0x30, 0x00}), pki::gn_ip(Bytes(16, 0x20))});
  GCERT_Result edge_last = GCERT_OK;
  EXPECT_EQ(names(edges.data(), edges.size(), &edge_last).size(), 2u);
  EXPECT_EQ(edge_last, GCERT_ERR_FORMAT);
  GCERT_Result last = GCERT_OK;
  std::vector<Name> n = names(all.data(), all.size(), &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(n.size(), 9u);
  for (unsigned i = 0; i < 9; i++) {
    EXPECT_EQ(n[i].choice, i);
  }
  GCERT_X509 c;
  EXPECT_EQ(parse(raw({ext(kOidCdp, seq({seq({tlv(0xa0, tlv(0xa0, all))})}))}), &c), GCERT_OK);
}

TEST(Extensions, AnEmptyGeneralNamesIsMalformed) {
  unsigned char one = 0;
  size_t cursor = 0;
  unsigned choice = 7;
  const unsigned char * v = &one;
  size_t len = 3;
  EXPECT_EQ(gcert_general_names_next(&one, 0, &cursor, &choice, &v, &len), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 0u);
  EXPECT_EQ(choice, 7u);
  EXPECT_EQ(v, &one);
  EXPECT_EQ(len, 3u);
  GCERT_X509 c;
  EXPECT_EQ(parse(raw({ext(kOidCdp, seq({seq({tlv(0xa2, Bytes{})})}))}), &c),
      GCERT_ERR_CORRUPT);
}

/* --- The TLS feature extension ------------------------------------------- */

TEST(Extensions, TlsFeaturesAreListedLiterally) {
  struct Case {
    Bytes value;
    std::vector<unsigned> want;
  };
  const Case cases[] = {
    {features({5}), {5}},
    {features({}), {}},
    {features({5, 5, 17}), {5, 5, 17}},
    {features({17, 0, 65535, 128}), {17, 0, 65535, 128}},
  };
  for (const Case & k : cases) {
    pki::Spec s;
    s.extensions = ext(kOidTlsFeature, k.value);
    Bytes der = pki::issue(s);
    GCERT_X509 c;
    ASSERT_EQ(parse(der, &c), GCERT_OK);
    EXPECT_EQ(c.tls_feature_set, 1);
    GCERT_Result last = GCERT_OK;
    EXPECT_EQ(feats(c, &last), k.want);
    EXPECT_EQ(last, GCERT_ERR_FORMAT);
  }
}

TEST(Extensions, ATlsFeatureOutsideAnExtensionNumberIsMalformed) {
  struct Case {
    const char * what;
    Bytes value;
  };
  const Case cases[] = {
    {"-1", tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x02, 0x01, 0xff}}))},
    {"65536", tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x02, 0x03, 0x01, 0x00, 0x00}}))},
    {"non-minimal 5", tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x02, 0x02, 0x00, 0x05}}))},
    {"empty INTEGER", tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x02, 0x00}}))},
    {"an ENUMERATED", tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x0a, 0x01, 0x05}}))},
    {"a SET", tlv(0x31, tlv(0x02, Bytes{0x05}))},
    {"trailing byte", cat({features({5}), Bytes{0x00}})},
  };
  for (const Case & k : cases) {
    GCERT_X509 c;
    EXPECT_EQ(parse(raw({ext(kOidTlsFeature, k.value)}), &c), GCERT_ERR_CORRUPT) << k.what;
    c = blank();
    c.tls_feature_set = 1;
    c.tls_feature = k.value.data();
    c.tls_feature_len = k.value.size();
    GCERT_Result last = GCERT_OK;
    EXPECT_TRUE(feats(c, &last).empty()) << k.what;
    EXPECT_EQ(last, GCERT_ERR_CORRUPT) << k.what;
  }
}

TEST(Extensions, CriticalityIsRecordedAndNeverRefuses) {
  /* RFC 7633 4 calls a critical TLS feature "not recommended", not
   * forbidden, and the library understands it. The planted control (a
   * critical one refused as unsupported) fails here. */
  Bytes der = raw({ext(kOidTlsFeature, features({5}), true)});
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  EXPECT_EQ(c.tls_feature_set, 1);
  EXPECT_EQ(c.tls_feature_critical, 1);
  GCERT_Result last = GCERT_OK;
  EXPECT_EQ(feats(c, &last), std::vector<unsigned>{5});

  der = raw({ext(kOidAia, aia_value({access(kAdOcsp, pki::gn_uri("http://o/"))}), true),
      ext(kOidCdp, seq({dp_full({pki::gn_uri("http://c/")})}), true),
      ext(kOidFreshest, seq({dp_full({pki::gn_uri("http://d/")})}), true),
      ext(kOidNocheck, Bytes{0x05, 0x00}, true)});
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  EXPECT_EQ(c.aia_critical, 1);
  EXPECT_EQ(c.crl_dp_critical, 1);
  EXPECT_EQ(c.freshest_crl_critical, 1);
  EXPECT_EQ(c.ocsp_nocheck, 1);
  EXPECT_EQ(c.ocsp_nocheck_critical, 1);
  EXPECT_EQ(c.tls_feature_set, 0);
  EXPECT_EQ(c.tls_feature_critical, 0);
}

/* --- id-pkix-ocsp-nocheck ------------------------------------------------ */

TEST(Extensions, NocheckIsANullAndNothingElse) {
  GCERT_X509 c;
  ASSERT_EQ(parse(raw({ext(kOidNocheck, Bytes{0x05, 0x00})}), &c), GCERT_OK);
  EXPECT_EQ(c.ocsp_nocheck, 1);
  EXPECT_EQ(c.ocsp_nocheck_critical, 0);
  /* The planted control (a non-NULL value accepted) fails here. */
  const Bytes bad[] = {
    {0x05, 0x01, 0x00},
    {0x04, 0x00},
    {0x05, 0x00, 0x00},
    {},
    {0x30, 0x00},
  };
  for (const Bytes & v : bad) {
    EXPECT_EQ(parse(raw({ext(kOidNocheck, v)}), &c), GCERT_ERR_CORRUPT) << v.size();
  }
}

/* --- Duplicates ---------------------------------------------------------- */

TEST(Extensions, ASecondCopyOfAnyOfTheFiveIsMalformed) {
  const Bytes once[] = {
    ext(kOidAia, aia_value({access(kAdOcsp, pki::gn_uri("http://o/"))})),
    ext(kOidCdp, seq({dp_full({pki::gn_uri("http://c/")})})),
    ext(kOidFreshest, seq({dp_full({pki::gn_uri("http://d/")})})),
    ext(kOidTlsFeature, features({5})),
    ext(kOidNocheck, Bytes{0x05, 0x00}),
  };
  for (const Bytes & e : once) {
    GCERT_X509 c;
    EXPECT_EQ(parse(raw({e}), &c), GCERT_OK);
    EXPECT_EQ(parse(raw({e, e}), &c), GCERT_ERR_CORRUPT);
  }
  /* All five once each is fine. */
  GCERT_X509 c;
  EXPECT_EQ(parse(raw({once[0], once[1], once[2], once[3], once[4]}), &c), GCERT_OK);
}

/* @p n distinct minimal extensions, 11 bytes each:
 * 30 09 06 03 2a 8x yy 04 02 05 00, OIDs 1.2.(128 x + yy). */
std::vector<Bytes> minimal_extensions(size_t n) {
  std::vector<Bytes> out;
  for (size_t i = 0; i < n; i++) {
    out.push_back(ext(Bytes{0x2a, static_cast<unsigned char>(0x81 + i / 128),
        static_cast<unsigned char>(i % 128)}, Bytes{0x05, 0x00}));
  }
  return out;
}

TEST(Extensions, AtMostTheCapOfExtensions) {
  GCERT_X509 c;
  std::vector<Bytes> e = minimal_extensions(GCERT_X509_EXTENSIONS_MAX + 1u);
  ASSERT_EQ(e[0].size(), 11u);
  std::vector<Bytes> at_cap(e.begin(), e.end() - 1);
  const Bytes cap = pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1),
      pki::key(2), at_cap);
  EXPECT_EQ(parse(cap, &c), GCERT_OK);
  EXPECT_EQ(parse(pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1),
      pki::key(2), e), &c), GCERT_ERR_LIMIT);
  /* The count is decided before any comparison: a repeat over the cap is
   * the limit, and under it the repeat. */
  e.back() = e.front();
  EXPECT_EQ(parse(pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1),
      pki::key(2), e), &c), GCERT_ERR_LIMIT);
  at_cap.back() = at_cap.front();
  EXPECT_EQ(parse(pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1),
      pki::key(2), at_cap), &c), GCERT_ERR_CORRUPT);
}

TEST(Extensions, TheRepeatCheckIsBoundedByTheCap) {
  /* At the cap the pairwise check is 32,640 comparisons, well under a
   * millisecond a parse; the budget is far from that, and a quadratic
   * check past the cap fails AtMostTheCapOfExtensions first. */
  const Bytes der = pki::raw_cert(pki::name("leaf"), pki::name("ca"), pki::key(1),
      pki::key(2), minimal_extensions(GCERT_X509_EXTENSIONS_MAX));
  GCERT_X509 c;
  auto start = std::chrono::steady_clock::now();
  for (int i = 0; i < 100; i++) {
    ASSERT_EQ(parse(der, &c), GCERT_OK);
  }
  double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  if (!under_valgrind()) {
    EXPECT_LT(seconds, 2.0);
  }
}

TEST(Extensions, ASecondCopyOfAnUnknownExtensionIsMalformed) {
  /* RFC 5280 4.2: "MUST NOT include more than one instance of a particular
   * extension", known or not, critical or not. */
  const Bytes unknown = ext(Bytes{0x2a, 0x03, 0x04}, Bytes{0x05, 0x00});
  const Bytes other = ext(Bytes{0x2a, 0x03, 0x05}, Bytes{0x05, 0x00});
  const Bytes nocheck = ext(kOidNocheck, Bytes{0x05, 0x00});
  GCERT_X509 c;
  EXPECT_EQ(parse(raw({unknown}), &c), GCERT_OK);
  EXPECT_EQ(parse(raw({unknown, other}), &c), GCERT_OK);
  EXPECT_EQ(parse(raw({unknown, unknown}), &c), GCERT_ERR_CORRUPT);
  /* Apart, and with a different value: it is the extnID that repeats. */
  EXPECT_EQ(parse(raw({unknown, nocheck, ext(Bytes{0x2a, 0x03, 0x04}, Bytes{0x04, 0x00})}), &c),
      GCERT_ERR_CORRUPT);
  /* An OID that is a prefix of another is a different OID. */
  EXPECT_EQ(parse(raw({ext(Bytes{0x2a, 0x03}, Bytes{0x05, 0x00}), unknown}), &c), GCERT_OK);
}

/* --- The iterators' contract --------------------------------------------- */

TEST(Extensions, AMalformedValueYieldsNoEntriesAtAll) {
  /* The planted control (an iterator returning the entries before a
   * defect) fails here: each value has a good first entry. */
  Bytes aia = aia_value({access(kAdOcsp, pki::gn_uri("http://o/")),
      access(kAdOcsp, tlv(0x89, Bytes{'x'}))});
  GCERT_X509 c = blank();
  c.aia = aia.data();
  c.aia_len = aia.size();
  GCERT_Result last = GCERT_OK;
  EXPECT_TRUE(aias(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);

  Bytes cdp = seq({dp_full({pki::gn_uri("http://c/")}), seq({Bytes{0x81, 0x02, 0x05, 0x60}})});
  c = blank();
  c.freshest_crl = cdp.data();
  c.freshest_crl_len = cdp.size();
  EXPECT_TRUE(dps(c, GCERT_X509_FRESHEST_CRL, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);

  Bytes tf = tlv(0x30, cat({tlv(0x02, Bytes{0x05}), Bytes{0x02, 0x01, 0xff}}));
  c = blank();
  c.tls_feature_set = 1;
  c.tls_feature = tf.data();
  c.tls_feature_len = tf.size();
  EXPECT_TRUE(feats(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);

  /* And the same bytes are what the parser refuses. */
  EXPECT_EQ(parse(raw({ext(kOidAia, aia)}), &c), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse(raw({ext(kOidFreshest, cdp)}), &c), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse(raw({ext(kOidTlsFeature, tf)}), &c), GCERT_ERR_CORRUPT);
}

TEST(Extensions, AnAccessDescriptionIsTwoFieldsExactly) {
  const Bytes uri = pki::gn_uri("http://o/");
  const Bytes cases[] = {
    aia_value({}),
    aia_value({tlv(0x30, tlv(0x06, kAdOcsp))}),
    aia_value({tlv(0x30, cat({tlv(0x06, kAdOcsp), uri, uri}))}),
    aia_value({tlv(0x30, cat({tlv(0x04, kAdOcsp), uri}))}),
    aia_value({tlv(0x30, cat({tlv(0x06, Bytes{0x80, 0x01}), uri}))}),
    aia_value({tlv(0x31, cat({tlv(0x06, kAdOcsp), uri}))}),
    tlv(0x31, access(kAdOcsp, uri)),
  };
  for (const Bytes & v : cases) {
    GCERT_X509 c;
    EXPECT_EQ(parse(raw({ext(kOidAia, v)}), &c), GCERT_ERR_CORRUPT);
  }
}

TEST(Extensions, ACursorThatIsNotAPositionIsRefused) {
  Bytes aia = aia_value({access(kAdOcsp, pki::gn_uri("http://o/"))});
  Bytes cdp = seq({dp_full({pki::gn_uri("http://c/")})});
  Bytes tf = features({5, 17});
  Bytes gns = cat({pki::gn_uri("http://c/"), pki::gn_dns("d")});
  GCERT_X509 c = blank();
  c.aia = aia.data();
  c.aia_len = aia.size();
  c.crl_dp = cdp.data();
  c.crl_dp_len = cdp.size();
  c.tls_feature_set = 1;
  c.tls_feature = tf.data();
  c.tls_feature_len = tf.size();

  GCERT_AccessDescription ad;
  std::memset(&ad, 0x5a, sizeof ad);
  GCERT_AccessDescription ad_was = ad;
  size_t cursor = aia.size();
  EXPECT_EQ(gcert_x509_aia_next(&c, &cursor, &ad), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, aia.size());
  EXPECT_EQ(std::memcmp(&ad, &ad_was, sizeof ad), 0);

  GCERT_DistPoint dp;
  std::memset(&dp, 0x5a, sizeof dp);
  GCERT_DistPoint dp_was = dp;
  cursor = cdp.size();
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_CDP, &cursor, &dp), GCERT_ERR_CORRUPT);
  /* Inside an entry: what is read there is not a DistributionPoint. */
  cursor = 2;
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_CDP, &cursor, &dp), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 2u);
  EXPECT_EQ(std::memcmp(&dp, &dp_was, sizeof dp), 0);

  uint16_t f = 77;
  cursor = tf.size();
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, &cursor, &f), GCERT_ERR_CORRUPT);
  cursor = 1;
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, &cursor, &f), GCERT_ERR_CORRUPT);
  EXPECT_EQ(f, 77u);

  unsigned choice = 99;
  const unsigned char * v = nullptr;
  size_t len = 0;
  cursor = gns.size() + 1;
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), &cursor, &choice, &v, &len),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, gns.size() + 1);
  EXPECT_EQ(choice, 99u);
  EXPECT_EQ(v, nullptr);
  /* The end is the end, for each walk. */
  cursor = gns.size();
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), &cursor, &choice, &v, &len),
      GCERT_ERR_FORMAT);
}

TEST(Extensions, AViewThatDisagreesWithItselfIsCorrupt) {
  Bytes tf = features({5});
  GCERT_X509 c = blank();
  size_t cursor = 0;
  uint16_t f = 0;
  /* tls_feature_set with no value: an empty walk would read as "lists
   * nothing" beside tls_feature_set. */
  c.tls_feature_set = 1;
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, &cursor, &f), GCERT_ERR_CORRUPT);
  /* And a value where tls_feature_set says there is none. */
  c = blank();
  c.tls_feature = tf.data();
  c.tls_feature_len = tf.size();
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, &cursor, &f), GCERT_ERR_CORRUPT);
  /* A length with no value. */
  c = blank();
  c.aia_len = 4;
  GCERT_AccessDescription ad;
  EXPECT_EQ(gcert_x509_aia_next(&c, &cursor, &ad), GCERT_ERR_CORRUPT);
  c = blank();
  c.freshest_crl_len = 4;
  GCERT_DistPoint dp;
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_FRESHEST_CRL, &cursor, &dp),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_CDP, &cursor, &dp), GCERT_ERR_FORMAT);
  EXPECT_EQ(cursor, 0u);
}

TEST(Extensions, Arguments) {
  Bytes aia = aia_value({access(kAdOcsp, pki::gn_uri("http://o/"))});
  Bytes gns = pki::gn_uri("http://c/");
  GCERT_X509 c = blank();
  c.aia = aia.data();
  c.aia_len = aia.size();
  size_t cursor = 0;
  GCERT_AccessDescription ad;
  GCERT_DistPoint dp;
  uint16_t f;
  unsigned choice;
  const unsigned char * v;
  size_t len;
  EXPECT_EQ(gcert_x509_aia_next(nullptr, &cursor, &ad), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_aia_next(&c, nullptr, &ad), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_aia_next(&c, &cursor, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_crl_dp_next(nullptr, GCERT_X509_CDP, &cursor, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_CDP, nullptr, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, GCERT_X509_CDP, &cursor, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, 0, &cursor, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_crl_dp_next(&c, 3, &cursor, &dp), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_tls_feature_next(nullptr, &cursor, &f), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, nullptr, &f), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_tls_feature_next(&c, &cursor, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_general_names_next(nullptr, 0, &cursor, &choice, &v, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), nullptr, &choice, &v, &len),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), &cursor, nullptr, &v, &len),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), &cursor, &choice, nullptr, &len),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_general_names_next(gns.data(), gns.size(), &cursor, &choice, &v, nullptr),
      GCERT_ERR_INVALID);
  EXPECT_EQ(cursor, 0u);
}

TEST(Extensions, AWholeWalkIsLinear) {
  /* The longest walks a certificate under GCERT_X509_DER_MAX can ask for:
   * three-byte features, and three-byte dNSNames. Checking the value whole
   * on every call would make each quadratic, seconds rather than
   * milliseconds; the budget is far from both. */
  const size_t k = (GCERT_X509_DER_MAX - 1004u) / 3u;
  Bytes body;
  body.reserve(k * 3);
  for (size_t i = 0; i < k; i++) {
    body.push_back(0x02);
    body.push_back(0x01);
    body.push_back(static_cast<unsigned char>(i % 127));
  }
  Bytes value = tlv(0x30, body);
  GCERT_X509 c = blank();
  c.tls_feature_set = 1;
  c.tls_feature = value.data();
  c.tls_feature_len = value.size();
  size_t cursor = 0;
  size_t count = 0;
  uint16_t f;
  auto start = std::chrono::steady_clock::now();
  GCERT_Result r;
  while ((r = gcert_x509_tls_feature_next(&c, &cursor, &f)) == GCERT_OK) {
    count++;
  }
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  EXPECT_EQ(count, k);
  for (size_t i = 0; i < k; i++) {
    body[i * 3] = 0x82;
    body[i * 3 + 2] = 'a';
  }
  cursor = 0;
  count = 0;
  unsigned choice;
  const unsigned char * v;
  size_t len;
  while ((r = gcert_general_names_next(body.data(), body.size(), &cursor, &choice, &v,
      &len)) == GCERT_OK) {
    count++;
  }
  double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  EXPECT_EQ(count, k);
  EXPECT_LT(seconds, 2.0);
}

/* --- RFC 7633 4.2.2 in path validation ----------------------------------- */

namespace {

const pki::Key kRoot = pki::key(10);
const pki::Key kMid = pki::key(11);
const pki::Key kLeaf = pki::key(12);

/* @p tf is nullptr for no extension. */
Bytes cert(const std::string & subject, const std::string & issuer, const pki::Key & k,
    const pki::Key & signer, bool ca, const Bytes * tf) {
  pki::Spec s;
  s.subject = subject;
  s.issuer = issuer;
  s.subject_key = k;
  s.signer = signer;
  s.ca = ca;
  if (tf != nullptr) {
    s.extensions = ext(kOidTlsFeature, *tf);
  }
  return pki::issue(s);
}

GCERT_Result path(const Bytes & leaf, const std::vector<Bytes> & mids, const Bytes & anchor) {
  std::vector<const void *> p;
  std::vector<size_t> n;
  for (const Bytes & m : mids) {
    p.push_back(m.data());
    n.push_back(m.size());
  }
  return gcert_x509_path(leaf.data(), leaf.size(), p.data(), n.data(), mids.size(),
      anchor.data(), anchor.size(), pki::kNow, 0);
}

}  /* namespace */

TEST(MustStaple, AnIssuersFeaturesBindWhatItIssues) {
  /* The planted control (a CA's list not enforced on its subject) fails
   * here. */
  const Bytes f5 = features({5});
  const Bytes f5_17 = features({5, 17});
  const Bytes none_listed = features({});
  const Bytes anchor = cert("root", "root", kRoot, kRoot, true, nullptr);
  const Bytes mid = cert("mid", "root", kMid, kRoot, true, &f5);
  struct Case {
    const char * what;
    const Bytes * leaf_tf;
    GCERT_Result want;
  };
  const Case cases[] = {
    {"leaf {5}", &f5, GCERT_OK},
    {"leaf {5,17}", &f5_17, GCERT_OK},
    {"leaf {}", &none_listed, GCERT_ERR_MISMATCH},
    {"leaf without the extension", nullptr, GCERT_ERR_MISMATCH},
  };
  for (const Case & k : cases) {
    Bytes leaf = cert("leaf", "mid", kLeaf, kMid, false, k.leaf_tf);
    EXPECT_EQ(path(leaf, {mid}, anchor), k.want) << k.what;
  }
  /* Order and duplicates do not matter: {17, 5, 5} covers {5, 17}. */
  const Bytes f17_5_5 = features({17, 5, 5});
  const Bytes mid2 = cert("mid", "root", kMid, kRoot, true, &f5_17);
  EXPECT_EQ(path(cert("leaf", "mid", kLeaf, kMid, false, &f17_5_5), {mid2}, anchor), GCERT_OK);
  EXPECT_EQ(path(cert("leaf", "mid", kLeaf, kMid, false, &f5), {mid2}, anchor),
      GCERT_ERR_MISMATCH);
  /* The leaf's own list constrains nothing above it. */
  EXPECT_EQ(path(cert("leaf", "root", kLeaf, kRoot, false, &f5), {}, anchor), GCERT_OK);
}

TEST(MustStaple, TheAnchorConstrainsAsNameConstraintsDo) {
  const Bytes f5 = features({5});
  const Bytes anchor = cert("root", "root", kRoot, kRoot, true, &f5);
  EXPECT_EQ(path(cert("leaf", "root", kLeaf, kRoot, false, &f5), {}, anchor), GCERT_OK);
  EXPECT_EQ(path(cert("leaf", "root", kLeaf, kRoot, false, nullptr), {}, anchor),
      GCERT_ERR_MISMATCH);
  /* An intermediate that drops the feature breaks the path at its own link,
   * even when the leaf lists it. */
  const Bytes bare_mid = cert("mid", "root", kMid, kRoot, true, nullptr);
  EXPECT_EQ(path(cert("leaf", "mid", kLeaf, kMid, false, &f5), {bare_mid}, anchor),
      GCERT_ERR_MISMATCH);
  const Bytes good_mid = cert("mid", "root", kMid, kRoot, true, &f5);
  EXPECT_EQ(path(cert("leaf", "mid", kLeaf, kMid, false, &f5), {good_mid}, anchor), GCERT_OK);
}

TEST(MustStaple, ASelfIssuedIntermediateIsNotExempt) {
  /* RFC 7633 4.2.2 names no exception for a self-issued certificate, as
   * RFC 5280 does for name constraints: a re-keyed CA under an anchor that
   * lists a feature must list it too. */
  const Bytes f5 = features({5});
  const Bytes anchor = cert("root", "root", kRoot, kRoot, true, &f5);
  const Bytes leaf = cert("leaf", "root", kLeaf, kMid, false, &f5);
  const Bytes rekeyed = cert("root", "root", kMid, kRoot, true, nullptr);
  EXPECT_EQ(path(leaf, {rekeyed}, anchor), GCERT_ERR_MISMATCH);
  const Bytes rekeyed_listing = cert("root", "root", kMid, kRoot, true, &f5);
  EXPECT_EQ(path(leaf, {rekeyed_listing}, anchor), GCERT_OK);
}

TEST(MustStaple, AnIssuerThatListsNothingConstrainsNothing) {
  const Bytes none_listed = features({});
  const Bytes anchor = cert("root", "root", kRoot, kRoot, true, nullptr);
  const Bytes mid = cert("mid", "root", kMid, kRoot, true, &none_listed);
  EXPECT_EQ(path(cert("leaf", "mid", kLeaf, kMid, false, nullptr), {mid}, anchor), GCERT_OK);
  const Bytes empty_anchor = cert("root", "root", kRoot, kRoot, true, &none_listed);
  EXPECT_EQ(path(cert("leaf", "root", kLeaf, kRoot, false, nullptr), {}, empty_anchor),
      GCERT_OK);
}

/* --- gcert_x509_issue's own extensions ----------------------------------- */

TEST(IssueExtensions, WellFormedExtrasAreAppendedVerbatim) {
  Bytes extras = cat({ext(kOidTlsFeature, features({5})), ext(kOidNocheck, Bytes{0x05, 0x00})});
  pki::Spec s;
  s.dns = "leaf.example";
  s.extensions = extras;
  Bytes der = pki::issue(s);
  GCERT_X509 c;
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  EXPECT_EQ(c.dns_san, 1);
  EXPECT_EQ(c.tls_feature_set, 1);
  EXPECT_EQ(c.ocsp_nocheck, 1);
  /* Verbatim, after the ones the fields wrote. */
  auto at = std::search(der.begin(), der.end(), extras.begin(), extras.end());
  ASSERT_NE(at, der.end());
  /* With nothing else to write, the extras alone make the [3]. */
  pki::Spec bare;
  bare.extensions = ext(kOidNocheck, Bytes{0x05, 0x00});
  der = pki::issue(bare);
  ASSERT_EQ(parse(der, &c), GCERT_OK);
  EXPECT_EQ(c.ocsp_nocheck, 1);
}

TEST(IssueExtensions, ExtrasThatDoNotParseAreRefusedAndTheOutputWiped) {
  const Bytes name = pki::name("x");
  const unsigned char serial = 1;
  const pki::Key k = pki::key(3);
  struct Case {
    const char * what;
    Bytes extras;
  };
  const Case cases[] = {
    {"a malformed extension's value", ext(kOidNocheck, Bytes{0x05, 0x01, 0x00})},
    {"a reasons-only distribution point", ext(kOidCdp, seq({seq({Bytes{0x81, 0x02, 0x05, 0x60}})}))},
    {"a second subjectAltName", pki::san_extension({pki::gn_dns("b.example")})},
    {"not an Extension at all", Bytes{0x05}},
    {"an unknown critical extension", ext(Bytes{0x2a, 0x03, 0x04}, Bytes{0x05, 0x00}, true)},
    {"an unknown extension twice", cat({ext(Bytes{0x2a, 0x03, 0x04}, Bytes{0x05, 0x00}),
        ext(Bytes{0x2a, 0x03, 0x04}, Bytes{0x05, 0x00})})},
  };
  for (const Case & kase : cases) {
    GCERT_X509_Tbs tbs;
    std::memset(&tbs, 0, sizeof tbs);
    tbs.issuer = name.data();
    tbs.issuer_len = name.size();
    tbs.subject = name.data();
    tbs.subject_len = name.size();
    tbs.not_before = pki::kNow - pki::kDay;
    tbs.not_after = pki::kNow + pki::kDay;
    tbs.serial = &serial;
    tbs.serial_len = 1;
    tbs.subject_key = GCERT_X509_ED25519;
    tbs.point = k.pub;
    tbs.point_len = 32;
    tbs.dns = "a.example";
    tbs.dns_len = 9;
    tbs.extensions = kase.extras.data();
    tbs.extensions_len = kase.extras.size();
    GCERT_X509_Signer signer;
    std::memset(&signer, 0, sizeof signer);
    signer.key = GCERT_X509_ED25519;
    signer.d = k.seed;
    signer.d_len = 32;
    Bytes out(2048, 0xa5);
    size_t n = 99;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n), GCERT_ERR_INVALID)
        << kase.what;
    EXPECT_EQ(n, 99u) << kase.what;
    EXPECT_EQ(out, Bytes(out.size(), 0)) << kase.what;
    /* A length with no pointer is refused before anything is built. */
    tbs.extensions = nullptr;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n), GCERT_ERR_INVALID);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
