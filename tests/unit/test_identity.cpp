/**
 * @file
 *
 * Reading identities out of a certificate (identity.h): every entry of a
 * subjectAltName in order, and the attributes of a name by kind and index.
 * Also the purposes extendedKeyUsage names, as OIDs (gcert_x509_eku_next in
 * x509.h), which is what a TLS client matches a server's oid_filters with.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "pki.h"

#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

using pki::Bytes;

Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

/* AttributeTypeAndValue with the given OID content and string tag. */
Bytes atv(const Bytes & oid, unsigned char tag, const std::string & text) {
  Bytes t(text.begin(), text.end());
  return pki::tlv(0x30, cat({pki::tlv(0x06, oid), pki::tlv(tag, t)}));
}

Bytes rdn(std::initializer_list<Bytes> atvs) {
  return pki::tlv(0x31, cat(atvs));
}

const Bytes kCn = {0x55, 0x04, 0x03};
const Bytes kC = {0x55, 0x04, 0x06};
const Bytes kO = {0x55, 0x04, 0x0a};
const Bytes kOu = {0x55, 0x04, 0x0b};
const Bytes kEmail = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01};

std::string attr(const Bytes & name, GCERT_NameAttr a, size_t i, GCERT_Result * r = nullptr) {
  const unsigned char * v = nullptr;
  size_t n = 0;
  GCERT_Result res = gcert_x509_name_attr(name.data(), name.size(), a, i, &v, &n);
  if (r != nullptr) {
    *r = res;
  }
  return res == GCERT_OK ? std::string(reinterpret_cast<const char *>(v), n) : std::string();
}

struct Entry {
  unsigned choice;
  std::string value;
};

std::vector<Entry> sans(const GCERT_X509 & c, GCERT_Result * last = nullptr) {
  std::vector<Entry> out;
  size_t cursor = 0;
  for (;;) {
    unsigned choice = 99;
    const unsigned char * v = nullptr;
    size_t n = 0;
    GCERT_Result r = gcert_x509_san_next(&c, &cursor, &choice, &v, &n);
    if (r != GCERT_OK) {
      if (last != nullptr) {
        *last = r;
      }
      return out;
    }
    out.push_back({choice, std::string(reinterpret_cast<const char *>(v), n)});
  }
}


Bytes fixture(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* Every purpose's OID content, in the order the walk gives them. */
std::vector<Bytes> ekus(const GCERT_X509 & c, GCERT_Result * last = nullptr) {
  std::vector<Bytes> out;
  size_t cursor = 0;
  for (;;) {
    const unsigned char * v = nullptr;
    size_t n = 0;
    GCERT_Result r = gcert_x509_eku_next(&c, &cursor, &v, &n);
    if (r != GCERT_OK) {
      if (last != nullptr) {
        *last = r;
      }
      return out;
    }
    out.emplace_back(v, v + n);
    if (out.size() > 64) {
      ADD_FAILURE() << "the walk did not end";
      return out;
    }
  }
}

const Bytes kKpServer = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
const Bytes kKpClient = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02};
const Bytes kKpAny = {0x55, 0x1d, 0x25, 0x00};
/* 1.3.6.1.4.1.311.10.3.4, Microsoft's EFS purpose: the one make-fixtures.sh
 * puts in eku-unknown.der, and a purpose with no GCERT_X509_EKU_* bit. */
const Bytes kKpEfs = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x04};

/* A view with only the extendedKeyUsage value filled in, the way a caller
 * that built one itself would hold it. */
GCERT_X509 eku_view(const Bytes & value) {
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  c.eku_value = value.data();
  c.eku_value_len = value.size();
  c.eku_set = 1;
  return c;
}

} /* namespace */

TEST(Identity, NameAttributesByKindAndIndex) {
  Bytes name = pki::tlv(0x30, cat({
      rdn({atv(kC, 19, "US")}),
      rdn({atv(kO, 12, "Example Corp")}),
      rdn({atv(kOu, 12, "Eng")}),
      rdn({atv(kOu, 12, "Ops")}),
      rdn({atv(kCn, 12, "alice"), atv(kEmail, 22, "alice@example.com")}),
  }));
  EXPECT_EQ(attr(name, GCERT_ATTR_COUNTRY, 0), "US");
  EXPECT_EQ(attr(name, GCERT_ATTR_ORGANIZATION, 0), "Example Corp");
  EXPECT_EQ(attr(name, GCERT_ATTR_ORG_UNIT, 0), "Eng");
  EXPECT_EQ(attr(name, GCERT_ATTR_ORG_UNIT, 1), "Ops");
  EXPECT_EQ(attr(name, GCERT_ATTR_COMMON_NAME, 0), "alice");
  /* A multi-valued RDN's second attribute is found too. */
  EXPECT_EQ(attr(name, GCERT_ATTR_EMAIL, 0), "alice@example.com");

  GCERT_Result r;
  attr(name, GCERT_ATTR_ORG_UNIT, 2, &r);
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  attr(name, GCERT_ATTR_LOCALITY, 0, &r);
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  attr(name, GCERT_ATTR_COMMON_NAME, 1, &r);
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
}

TEST(Identity, OnlyEncodingsItCanVouchFor) {
  /* A BMPString common name is not returned as bytes that mean something else. */
  Bytes bmp = pki::tlv(0x30, rdn({atv(kCn, 30, std::string("\0a\0b", 4))}));
  GCERT_Result r;
  attr(bmp, GCERT_ATTR_COMMON_NAME, 0, &r);
  EXPECT_EQ(r, GCERT_ERR_UNSUPPORTED);
  Bytes teletex = pki::tlv(0x30, rdn({atv(kCn, 20, "ab")}));
  attr(teletex, GCERT_ATTR_COMMON_NAME, 0, &r);
  EXPECT_EQ(r, GCERT_ERR_UNSUPPORTED);
  /* The one it can't read does not hide the next one that it can. */
  Bytes mixed = pki::tlv(0x30, cat({rdn({atv(kCn, 30, std::string("\0a", 2))}),
      rdn({atv(kCn, 12, "ok")})}));
  attr(mixed, GCERT_ATTR_COMMON_NAME, 0, &r);
  EXPECT_EQ(r, GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(attr(mixed, GCERT_ATTR_COMMON_NAME, 1), "ok");
  /* An empty name has no attributes. */
  Bytes empty = {0x30, 0x00};
  attr(empty, GCERT_ATTR_COMMON_NAME, 0, &r);
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
}

TEST(Identity, MalformedNamesAndArguments) {
  Bytes good = pki::name("alice");
  const unsigned char * v;
  size_t n;
  Bytes truncated(good.begin(), good.end() - 1);
  EXPECT_EQ(gcert_x509_name_attr(truncated.data(), truncated.size(), GCERT_ATTR_COMMON_NAME, 0,
      &v, &n), GCERT_ERR_CORRUPT);
  Bytes trailing = good;
  trailing.push_back(0);
  EXPECT_EQ(gcert_x509_name_attr(trailing.data(), trailing.size(), GCERT_ATTR_COMMON_NAME, 0,
      &v, &n), GCERT_ERR_CORRUPT);
  Bytes not_a_seq = {0x31, 0x00};
  EXPECT_EQ(gcert_x509_name_attr(not_a_seq.data(), not_a_seq.size(), GCERT_ATTR_COMMON_NAME, 0,
      &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_x509_name_attr(good.data(), good.size(), static_cast<GCERT_NameAttr>(0), 0,
      &v, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_name_attr(good.data(), good.size(), static_cast<GCERT_NameAttr>(99), 0,
      &v, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_name_attr(nullptr, 0, GCERT_ATTR_COMMON_NAME, 0, &v, &n),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_name_attr(good.data(), good.size(), GCERT_ATTR_COMMON_NAME, 0, nullptr,
      &n), GCERT_ERR_INVALID);
}

TEST(Identity, EverySanEntryInOrder) {
  pki::Spec s;
  s.dns = "www.example.com";
  s.uri = "spiffe://example.org/web";
  s.email = "alice@example.com";
  s.ip = Bytes{192, 0, 2, 1};
  Bytes der = pki::issue(s);
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  GCERT_Result last = GCERT_OK;
  std::vector<Entry> e = sans(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(e.size(), 4u);
  EXPECT_EQ(e[0].choice, GCERT_SAN_EMAIL);
  EXPECT_EQ(e[0].value, "alice@example.com");
  EXPECT_EQ(e[1].choice, GCERT_SAN_DNS);
  EXPECT_EQ(e[1].value, "www.example.com");
  EXPECT_EQ(e[2].choice, GCERT_SAN_URI);
  EXPECT_EQ(e[2].value, "spiffe://example.org/web");
  EXPECT_EQ(e[3].choice, GCERT_SAN_IP);
  EXPECT_EQ(e[3].value, std::string("\xc0\x00\x02\x01", 4));
}

TEST(Identity, EntriesOfKindsItDoesNotInterpretAreStillReported) {
  /* otherName [0], directoryName [4] (explicitly tagged, so constructed), and
   * registeredID [8], by hand. */
  Bytes other = pki::tlv(0xa0, Bytes{0x06, 0x01, 0x2a, 0xa0, 0x03, 0x0c, 0x01, 0x78});
  Bytes dirname = pki::tlv(0xa4, pki::name("bob"));
  Bytes regid = pki::tlv(0x88, Bytes{0x2b, 0x06, 0x01});
  Bytes dns = pki::tlv(0x82, Bytes{'a', '.', 'b'});
  Bytes san = pki::tlv(0x30, cat({other, dirname, regid, dns}));
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  c.san = san.data();
  c.san_len = san.size();
  GCERT_Result last = GCERT_OK;
  std::vector<Entry> e = sans(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(e.size(), 4u);
  EXPECT_EQ(e[0].choice, GCERT_SAN_OTHER);
  EXPECT_EQ(e[1].choice, GCERT_SAN_DIRECTORY);
  EXPECT_EQ(e[2].choice, GCERT_SAN_REGISTERED_ID);
  EXPECT_EQ(e[3].choice, GCERT_SAN_DNS);
  EXPECT_EQ(e[3].value, "a.b");
  /* The directoryName's content is a Name, which name_attr reads. */
  Bytes inner(reinterpret_cast<const unsigned char *>(e[1].value.data()),
      reinterpret_cast<const unsigned char *>(e[1].value.data()) + e[1].value.size());
  EXPECT_EQ(attr(inner, GCERT_ATTR_COMMON_NAME, 0), "bob");
}

TEST(Identity, NoSanMeansNoEntries) {
  Bytes der = pki::signed_by("leaf", pki::key(1), "ca", pki::key(2), false);
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  GCERT_Result last = GCERT_OK;
  EXPECT_TRUE(sans(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
}

TEST(Identity, AMalformedSanIsAnErrorNotAShorterList) {
  Bytes dns = pki::tlv(0x82, Bytes{'a', '.', 'b'});
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  /* A universal-tagged element where a GeneralName must be. */
  Bytes bad = pki::tlv(0x30, cat({dns, Bytes{0x04, 0x01, 0x00}}));
  c.san = bad.data();
  c.san_len = bad.size();
  GCERT_Result last = GCERT_OK;
  std::vector<Entry> e = sans(c, &last);
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);
  /* The walk checks the whole extension when it starts, so the entry before
   * the bad one is not reported either: a malformed list has no entries. */
  EXPECT_EQ(e.size(), 0u);
  /* A choice number above registeredID. */
  Bytes high = pki::tlv(0x30, pki::tlv(0x89, Bytes{1}));
  c.san = high.data();
  c.san_len = high.size();
  sans(c, &last);
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);
  /* Trailing bytes after the sequence. */
  Bytes trailing = pki::tlv(0x30, dns);
  trailing.push_back(0);
  c.san = trailing.data();
  c.san_len = trailing.size();
  sans(c, &last);
  EXPECT_EQ(last, GCERT_ERR_CORRUPT);
  size_t cursor = 0;
  unsigned choice;
  const unsigned char * v;
  size_t n;
  EXPECT_EQ(gcert_x509_san_next(nullptr, &cursor, &choice, &v, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_san_next(&c, nullptr, &choice, &v, &n), GCERT_ERR_INVALID);
}

TEST(Identity, ASanCursorThatIsNotAPositionIsRefused) {
  Bytes value = pki::tlv(0x30, cat({pki::tlv(0x82, Bytes{'a', '.', 'b'}),
      pki::tlv(0x82, Bytes{'c', '.', 'd'})}));
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  c.san = value.data();
  c.san_len = value.size();
  unsigned choice = 99;
  const unsigned char * v = nullptr;
  size_t n = 0;
  /* Past the end of the extension. */
  size_t cursor = value.size() + 1;
  EXPECT_EQ(gcert_x509_san_next(&c, &cursor, &choice, &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, value.size() + 1);
  EXPECT_EQ(v, nullptr);
  EXPECT_EQ(choice, 99u);
  /* Inside an entry: what is read there is not a GeneralName. */
  cursor = 3;
  EXPECT_EQ(gcert_x509_san_next(&c, &cursor, &choice, &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 3u);
  /* A walk reports both entries and then the end, which leaves the cursor. */
  cursor = 0;
  ASSERT_EQ(gcert_x509_san_next(&c, &cursor, &choice, &v, &n), GCERT_OK);
  ASSERT_EQ(gcert_x509_san_next(&c, &cursor, &choice, &v, &n), GCERT_OK);
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(v), n), "c.d");
  size_t at_end = cursor;
  EXPECT_EQ(gcert_x509_san_next(&c, &cursor, &choice, &v, &n), GCERT_ERR_FORMAT);
  EXPECT_EQ(cursor, at_end);
}

TEST(Identity, AWholeSanWalkIsLinear) {
  /* The largest walk a certificate under GCERT_X509_DER_MAX can ask for:
   * two-byte entries (an empty dNSName) filling the space. Checking the
   * extension whole on every call made this quadratic; the budget is far
   * from both, as for the extendedKeyUsage walk. */
  const size_t k = (GCERT_X509_DER_MAX - 1004u) / 2u;
  Bytes body;
  body.reserve(k * 2);
  for (size_t i = 0; i < k; i++) {
    body.push_back(0x82);
    body.push_back(0x00);
  }
  Bytes value = pki::tlv(0x30, body);
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  c.san = value.data();
  c.san_len = value.size();
  size_t cursor = 0;
  size_t count = 0;
  unsigned choice;
  const unsigned char * v = nullptr;
  size_t n = 0;
  auto start = std::chrono::steady_clock::now();
  GCERT_Result r;
  while ((r = gcert_x509_san_next(&c, &cursor, &choice, &v, &n)) == GCERT_OK) {
    count++;
  }
  double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  EXPECT_EQ(count, k);
  EXPECT_LT(seconds, 2.0);
}

/* --- extendedKeyUsage purposes as OIDs ---------------------------------- */

TEST(EkuOids, KnownPurposesFromAnOpenSslCertificate) {
  /* make-fixtures.sh: extendedKeyUsage=critical,serverAuth,clientAuth. */
  Bytes der = fixture("eku-both.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  ASSERT_NE(c.eku_value, nullptr);
  GCERT_Result last = GCERT_OK;
  std::vector<Bytes> e = ekus(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(e.size(), 2u);
  EXPECT_EQ(e[0], kKpServer);
  EXPECT_EQ(e[1], kKpClient);
  /* The value points into the certificate, at the extension's SEQUENCE. */
  EXPECT_GE(c.eku_value, der.data());
  EXPECT_LE(c.eku_value + c.eku_value_len, der.data() + der.size());
  EXPECT_EQ(c.eku_value[0], 0x30);
}

TEST(EkuOids, APurposeWithNoBitIsReported) {
  /* The case this exists for: eku_unknown said only that one was there. */
  Bytes der = fixture("eku-unknown.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  ASSERT_EQ(c.eku_unknown, 1);
  GCERT_Result last = GCERT_OK;
  std::vector<Bytes> e = ekus(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(e.size(), 1u);
  EXPECT_EQ(e[0], kKpEfs);
}

TEST(EkuOids, EveryPurposeLiterallyInEncodedOrder) {
  /* anyExtendedKeyUsage is reported as itself, an unknown purpose between
   * two known ones keeps its place, and a duplicate is reported twice. */
  Bytes value = pki::tlv(0x30, cat({pki::tlv(0x06, kKpAny), pki::tlv(0x06, kKpEfs),
      pki::tlv(0x06, kKpServer), pki::tlv(0x06, kKpServer)}));
  GCERT_X509 c = eku_view(value);
  GCERT_Result last = GCERT_OK;
  std::vector<Bytes> e = ekus(c, &last);
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  ASSERT_EQ(e.size(), 4u);
  EXPECT_EQ(e[0], kKpAny);
  EXPECT_EQ(e[1], kKpEfs);
  EXPECT_EQ(e[2], kKpServer);
  EXPECT_EQ(e[3], kKpServer);
  /* Past the end stays at the end, and nothing the caller holds moves. */
  size_t cursor = 0;
  const unsigned char * v = nullptr;
  size_t n = 0;
  while (gcert_x509_eku_next(&c, &cursor, &v, &n) == GCERT_OK) {
  }
  size_t end = cursor;
  const unsigned char * held = v;
  size_t held_n = n;
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, &n), GCERT_ERR_FORMAT);
  EXPECT_EQ(cursor, end);
  EXPECT_EQ(v, held);
  EXPECT_EQ(n, held_n);
  EXPECT_EQ(Bytes(v, v + n), kKpServer);
}

TEST(EkuOids, ACursorThatIsNotAPositionIsRefused) {
  Bytes value = pki::tlv(0x30, cat({pki::tlv(0x06, kKpClient), pki::tlv(0x06, kKpServer)}));
  GCERT_X509 c = eku_view(value);
  /* Past the end of the extension. */
  size_t cursor = value.size();
  const unsigned char * v = nullptr;
  size_t n = 0;
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, value.size());
  EXPECT_EQ(v, nullptr);
  /* Inside a purpose: what is read there is not an OID. */
  cursor = 1;
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 1u);
}

TEST(EkuOids, AViewThatDisagreesWithItselfIsCorrupt) {
  Bytes value = pki::tlv(0x30, pki::tlv(0x06, kKpClient));
  size_t cursor = 0;
  const unsigned char * v = nullptr;
  size_t n = 0;
  /* eku_set says there is an extension and there is no value: an empty walk
   * would read as "permits nothing" beside eku_set. */
  GCERT_X509 c = eku_view(value);
  c.eku_value = nullptr;
  c.eku_value_len = 0;
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, &n), GCERT_ERR_CORRUPT);
  /* And a value where eku_set says there is none. */
  c = eku_view(value);
  c.eku_set = 0;
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, &n), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 0u);
}

TEST(EkuOids, AWholeWalkIsLinear) {
  /* The largest walk a certificate under GCERT_X509_DER_MAX can ask for:
   * three-byte purposes filling the space. Checking the extension whole on
   * every call made this quadratic, 7.8 seconds at -O2 on an x86-64 host;
   * linear, it is milliseconds. The budget is far from both, so a
   * slow machine or a sanitizer build does not trip it and the quadratic
   * walk does. */
  const size_t k = (GCERT_X509_DER_MAX - 1004u) / 3u;
  Bytes body;
  body.reserve(k * 3);
  for (size_t i = 0; i < k; i++) {
    body.push_back(0x06);
    body.push_back(0x01);
    body.push_back(static_cast<unsigned char>(i % 127 + 1));
  }
  Bytes value = pki::tlv(0x30, body);
  GCERT_X509 c = eku_view(value);
  size_t cursor = 0;
  size_t count = 0;
  const unsigned char * v = nullptr;
  size_t n = 0;
  auto start = std::chrono::steady_clock::now();
  GCERT_Result r;
  while ((r = gcert_x509_eku_next(&c, &cursor, &v, &n)) == GCERT_OK) {
    count++;
  }
  double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  EXPECT_EQ(r, GCERT_ERR_FORMAT);
  EXPECT_EQ(count, k);
  EXPECT_LT(seconds, 2.0);
}

TEST(EkuOids, NoExtensionMeansNoEntriesAndEveryPurpose) {
  Bytes der = fixture("p256-leaf.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  EXPECT_EQ(c.eku_set, 0);
  EXPECT_EQ(c.eku_value, nullptr);
  EXPECT_EQ(c.eku_value_len, 0u);
  GCERT_Result last = GCERT_OK;
  EXPECT_TRUE(ekus(c, &last).empty());
  EXPECT_EQ(last, GCERT_ERR_FORMAT);
  /* An empty walk is not "permits nothing", which the header says. */
  EXPECT_EQ(gcert_x509_purpose(&c, GCERT_X509_EKU_CLIENT_AUTH), GCERT_OK);
}

TEST(EkuOids, AMalformedValueYieldsNoPurposesAtAll) {
  Bytes good = pki::tlv(0x06, kKpClient);
  struct Case {
    const char * what;
    Bytes value;
  };
  Bytes trailing = pki::tlv(0x30, good);
  trailing.push_back(0x00);
  const Case cases[] = {
    /* SIZE (1..MAX): the parser refuses an empty list, and so does this. */
    {"empty sequence", Bytes{0x30, 0x00}},
    /* A good purpose first, so a walk that checked only as far as the
     * cursor would hand it back before finding the defect. */
    {"non-OID after a good one", pki::tlv(0x30, cat({good, Bytes{0x04, 0x01, 0x00}}))},
    {"trailing byte", trailing},
    {"SET, not SEQUENCE", pki::tlv(0x31, good)},
    {"OID with a 0x80 leading octet", pki::tlv(0x30, cat({good, Bytes{0x06, 0x02, 0x80, 0x01}}))},
    {"OID ending mid-arc", pki::tlv(0x30, cat({good, Bytes{0x06, 0x02, 0x2b, 0x86}}))},
    {"empty OID", pki::tlv(0x30, cat({good, Bytes{0x06, 0x00}}))},
    {"truncated", Bytes{0x30, 0x0a, 0x06, 0x08, 0x2b}},
  };
  for (const Case & k : cases) {
    GCERT_X509 c = eku_view(k.value);
    GCERT_Result last = GCERT_OK;
    std::vector<Bytes> e = ekus(c, &last);
    EXPECT_EQ(last, GCERT_ERR_CORRUPT) << k.what;
    EXPECT_TRUE(e.empty()) << k.what;
  }
}

TEST(EkuOids, AMalformedExtensionFailsTheParseWithTheSameVerdict) {
  /* The parser and the walk share one validator, so a value the walk calls
   * corrupt is one the parser refused. Splice a bad EKU value into a real
   * certificate's place and check the parser says CORRUPT too. */
  Bytes der = fixture("eku-both.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  ASSERT_NE(c.eku_value, nullptr);
  size_t at = static_cast<size_t>(c.eku_value - der.data());
  /* SEQUENCE { OID serverAuth, OID clientAuth } becomes SEQUENCE { OID,
   * OCTET STRING } of the same length: the second element's tag changes. */
  ASSERT_EQ(c.eku_value_len, 2u + 10u + 10u);
  Bytes bad = der;
  ASSERT_EQ(bad[at + 12], 0x06);
  bad[at + 12] = 0x04;
  EXPECT_EQ(gcert_x509_parse(bad.data(), bad.size(), &c), GCERT_ERR_CORRUPT);
}

TEST(EkuOids, Arguments) {
  Bytes value = pki::tlv(0x30, pki::tlv(0x06, kKpClient));
  GCERT_X509 c = eku_view(value);
  size_t cursor = 0;
  const unsigned char * v;
  size_t n;
  EXPECT_EQ(gcert_x509_eku_next(nullptr, &cursor, &v, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_eku_next(&c, nullptr, &v, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, nullptr, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_eku_next(&c, &cursor, &v, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(cursor, 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
