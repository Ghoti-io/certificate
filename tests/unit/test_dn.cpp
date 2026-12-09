/**
 * @file
 *
 * Comparing distinguished names as RFC 5280 section 7.1 says, over RFC
 * 4518's string preparation (gcert_x509_name_equal in x509.h), and every
 * place the library compares names with it: path validation, the trust
 * store's issuer search, path building, and the revocation checks.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "pki.h"

#include "../src/names/dn_int.h"

#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

namespace {

using pki::Atv;
using pki::Bytes;
using pki::dn;
using pki::kOidC;
using pki::kOidCN;
using pki::kOidO;
using pki::kOidOU;
using pki::printable;
using pki::utf8;

GCERT_Result eq(const Bytes & a, const Bytes & b) {
  return gcert_x509_name_equal(a.data(), a.size(), b.data(), b.size());
}

/* One attribute, both ways round, for symmetric expectations. */
void expect_pair(const Atv & a, const Atv & b, GCERT_Result want) {
  Bytes na = dn({{a}});
  Bytes nb = dn({{b}});
  EXPECT_EQ(eq(na, nb), want);
  EXPECT_EQ(eq(nb, na), want);
}

Atv bmp(const Bytes & oid, const std::u16string & s) {
  Bytes v;
  for (char16_t c : s) {
    v.push_back(static_cast<unsigned char>(c >> 8));
    v.push_back(static_cast<unsigned char>(c));
  }
  return Atv{oid, 0x1e, v};
}

Atv universal(const Bytes & oid, const std::u32string & s) {
  Bytes v;
  for (char32_t c : s) {
    v.push_back(static_cast<unsigned char>(c >> 24));
    v.push_back(static_cast<unsigned char>(c >> 16));
    v.push_back(static_cast<unsigned char>(c >> 8));
    v.push_back(static_cast<unsigned char>(c));
  }
  return Atv{oid, 0x1c, v};
}

Atv raw(const Bytes & oid, unsigned char tag, const Bytes & v) {
  return Atv{oid, tag, v};
}

}  // namespace

/* --- the comparison itself -------------------------------------------- */

TEST(NameEqual, IdenticalNamesAreEqual) {
  Bytes a = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Example")}, {utf8(kOidCN, "x")}});
  EXPECT_EQ(eq(a, a), GCERT_OK);
  Bytes empty = dn({});
  EXPECT_EQ(eq(empty, empty), GCERT_OK);
  EXPECT_EQ(eq(empty, a), GCERT_ERR_MISMATCH);
}

TEST(NameEqual, CaseIsIgnored) {
  expect_pair(utf8(kOidCN, "Example CA"), utf8(kOidCN, "EXAMPLE ca"), GCERT_OK);
  expect_pair(utf8(kOidCN, "Example CA"), utf8(kOidCN, "Example CB"), GCERT_ERR_MISMATCH);
}

TEST(NameEqual, InsignificantSpace) {
  expect_pair(utf8(kOidCN, "Foo  Bar"), utf8(kOidCN, " foo bar  "), GCERT_OK);
  expect_pair(utf8(kOidCN, "Foo\tBar"), utf8(kOidCN, "foo bar"), GCERT_OK);
  /* Inner space is significant as one space, not as none. */
  expect_pair(utf8(kOidCN, "FooBar"), utf8(kOidCN, "Foo Bar"), GCERT_ERR_MISMATCH);
  /* All spaces and empty are one value (both "  " in RFC 4518 2.6.1). */
  expect_pair(utf8(kOidCN, "   "), utf8(kOidCN, ""), GCERT_OK);
}

TEST(NameEqual, StringTypesCompareByContent) {
  expect_pair(printable(kOidO, "Example"), utf8(kOidO, "example"), GCERT_OK);
  expect_pair(bmp(kOidO, u"Example"), utf8(kOidO, "EXAMPLE"), GCERT_OK);
  expect_pair(universal(kOidO, U"Example"), printable(kOidO, "example"), GCERT_OK);
  expect_pair(raw(kOidO, 0x16, Bytes{'a', 'b'}), utf8(kOidO, "AB"), GCERT_OK);   /* IA5 */
  expect_pair(raw(kOidO, 0x14, Bytes{'a', 'b'}), utf8(kOidO, "AB"), GCERT_OK);   /* Teletex */
  /* Non-ASCII through the Unicode path, across encodings. */
  expect_pair(bmp(kOidO, u"École"), utf8(kOidO, "\xc3\xa9" "COLE"), GCERT_OK);
  expect_pair(universal(kOidO, U"école"), utf8(kOidO, "\xc3\x89" "cole"), GCERT_OK);
}

TEST(NameEqual, CompatibilityAndCanonicalEquivalents) {
  /* NFKC: the fi ligature, fullwidth letters, a decomposed e-acute. */
  expect_pair(utf8(kOidCN, "\xef\xac\x81le"), utf8(kOidCN, "FILE"), GCERT_OK);
  expect_pair(utf8(kOidCN, "\xef\xbc\xa6\xef\xbc\xaf\xef\xbc\xaf"), utf8(kOidCN, "foo"), GCERT_OK);
  expect_pair(utf8(kOidCN, "caf\xc3\xa9"), utf8(kOidCN, "cafe\xcc\x81"), GCERT_OK);
  /* Full case folding: sharp s is ss. */
  expect_pair(utf8(kOidCN, "Stra\xc3\x9f" "e"), utf8(kOidCN, "STRASSE"), GCERT_OK);
  /* Greek final sigma folds with sigma. */
  expect_pair(utf8(kOidCN, "\xce\xa3\xce\xbf\xcf\x86\xce\xaf\xce\xb1"),
      utf8(kOidCN, "\xcf\x83\xce\xbf\xcf\x86\xce\xaf\xce\xb1"), GCERT_OK);
  /* Different letters stay different. */
  expect_pair(utf8(kOidCN, "caf\xc3\xa9"), utf8(kOidCN, "cafe"), GCERT_ERR_MISMATCH);
}

TEST(NameEqual, MappedCodePoints) {
  /* Soft hyphen and zero width space to nothing; no-break space, ideographic
   * space and NEL to SPACE (RFC 4518 2.2). */
  expect_pair(utf8(kOidCN, "Fo\xc2\xado"), utf8(kOidCN, "foo"), GCERT_OK);
  expect_pair(utf8(kOidCN, "Fo\xe2\x80\x8bo"), utf8(kOidCN, "foo"), GCERT_OK);
  expect_pair(utf8(kOidCN, "Foo\xc2\xa0" "Bar"), utf8(kOidCN, "foo bar"), GCERT_OK);
  expect_pair(utf8(kOidCN, "Foo\xe3\x80\x80" "Bar"), utf8(kOidCN, "foo bar"), GCERT_OK);
  expect_pair(utf8(kOidCN, "Foo\xc2\x85" "Bar"), utf8(kOidCN, "foo bar"), GCERT_OK);
  /* An ASCII control is mapped to nothing on both paths. */
  expect_pair(utf8(kOidCN, std::string("Fo\x01o")), utf8(kOidCN, "foo"), GCERT_OK);
}

TEST(NameEqual, ASpaceBeforeACombiningMarkIsSignificant) {
  expect_pair(utf8(kOidCN, "a \xcc\x81" "b"), utf8(kOidCN, "a\xcc\x81" "b"), GCERT_ERR_MISMATCH);
  expect_pair(utf8(kOidCN, "a \xcc\x81" "b"), utf8(kOidCN, "A \xcc\x81" "B"), GCERT_OK);
}

TEST(NameEqual, ProhibitedCodePointsAreNeverEqual) {
  /* Private use, a noncharacter, U+FFFD, an unassigned code point. */
  const char * bad[] = {"x\xee\x80\x80", "x\xef\xb7\x90", "x\xef\xbf\xbd", "x\xf3\xb0\x80\x80"};
  for (const char * b : bad) {
    SCOPED_TRACE(b);
    expect_pair(utf8(kOidCN, b), utf8(kOidCN, "X"), GCERT_ERR_UNSUPPORTED);
    /* Identical encodings are the same name without preparation. */
    expect_pair(utf8(kOidCN, b), utf8(kOidCN, b), GCERT_OK);
  }
  expect_pair(universal(kOidCN, U"x\U000E0041"), utf8(kOidCN, "X"), GCERT_OK);  /* tag: mapped away */
}

TEST(NameEqual, BadEncodingsAreRefusedNotGuessed) {
  struct Case {
    const char * why;
    Atv atv;
  } cases[] = {
    {"PrintableString outside X.680", raw(kOidO, 0x13, Bytes{'a', '@', 'b'})},
    {"IA5String above 0x7F", raw(kOidO, 0x16, Bytes{'a', 0xe9})},
    {"TeletexString above 0x7F", raw(kOidO, 0x14, Bytes{'a', 0xe9})},
    {"BMPString of odd length", raw(kOidO, 0x1e, Bytes{0x00, 'a', 0x00})},
    {"BMPString surrogate", raw(kOidO, 0x1e, Bytes{0xd8, 0x00, 0xdc, 0x00})},
    {"UniversalString above U+10FFFF", raw(kOidO, 0x1c, Bytes{0x00, 0x11, 0x00, 0x00})},
    {"UniversalString of a length not a multiple of 4", raw(kOidO, 0x1c, Bytes{0, 0, 0})},
    {"ill-formed UTF-8", raw(kOidO, 0x0c, Bytes{'a', 0xc0, 0xaf})},
    {"UTF-8 surrogate", raw(kOidO, 0x0c, Bytes{0xed, 0xa0, 0x80})},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.why);
    expect_pair(c.atv, utf8(kOidO, "ab"), GCERT_ERR_UNSUPPORTED);
    expect_pair(c.atv, c.atv, GCERT_OK);
  }
}

TEST(NameEqual, OtherValueTypesCompareByEncoding) {
  /* An OCTET STRING is not prepared: a different case is a different value. */
  expect_pair(raw(kOidCN, 0x04, Bytes{'A'}), raw(kOidCN, 0x04, Bytes{'a'}), GCERT_ERR_MISMATCH);
  expect_pair(raw(kOidCN, 0x04, Bytes{'a'}), utf8(kOidCN, "a"), GCERT_ERR_MISMATCH);
  expect_pair(raw(kOidCN, 0x04, Bytes{'a'}), raw(kOidCN, 0x04, Bytes{'a'}), GCERT_OK);
}

TEST(NameEqual, StructureTypesAndOrder) {
  /* Another attribute type with the same value. */
  expect_pair(utf8(kOidCN, "x"), utf8(kOidO, "x"), GCERT_ERR_MISMATCH);
  /* RDNs in another order are another name. */
  Bytes a = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "A")}});
  Bytes b = dn({{utf8(kOidO, "A")}, {utf8(kOidC, "US")}});
  EXPECT_EQ(eq(a, b), GCERT_ERR_MISMATCH);
  /* One RDN more. */
  Bytes c = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "A")}, {utf8(kOidCN, "x")}});
  EXPECT_EQ(eq(a, c), GCERT_ERR_MISMATCH);
  EXPECT_EQ(eq(c, a), GCERT_ERR_MISMATCH);
}

TEST(NameEqual, MultiValuedRdnsMatchAsSets) {
  Bytes a = dn({{utf8(kOidCN, "a"), utf8(kOidO, "b")}});
  Bytes b = dn({{printable(kOidO, "B"), utf8(kOidCN, "A")}});
  EXPECT_EQ(eq(a, b), GCERT_OK);
  EXPECT_EQ(eq(b, a), GCERT_OK);
  /* DER puts the attributes of each in another order (a PrintableString
   * sorts after a UTF8String), so matching them in place would fail. */
  Bytes c = dn({{printable(kOidCN, "a"), utf8(kOidCN, "b")}});
  Bytes d = dn({{utf8(kOidCN, "A"), printable(kOidCN, "B")}});
  EXPECT_EQ(eq(c, d), GCERT_OK);
  EXPECT_EQ(eq(d, c), GCERT_OK);
  /* One to one: {a, A} is not {a, b}, whichever way round. (Two identical
   * encodings in one SET are refused by the parser; two encodings of one
   * value are not.) */
  Bytes aa = dn({{utf8(kOidCN, "a"), printable(kOidCN, "A")}});
  Bytes ab = dn({{utf8(kOidCN, "a"), utf8(kOidCN, "b")}});
  EXPECT_EQ(eq(aa, ab), GCERT_ERR_MISMATCH);
  EXPECT_EQ(eq(ab, aa), GCERT_ERR_MISMATCH);
  /* As many attributes, or not the same RDN. */
  Bytes one = dn({{utf8(kOidCN, "a")}});
  EXPECT_EQ(eq(one, aa), GCERT_ERR_MISMATCH);
}

TEST(NameEqual, ADefiniteDifferenceOutweighsWhatCannotBeDecided) {
  /* The first RDN cannot be decided (private use); the second differs. */
  Bytes a = dn({{utf8(kOidO, "x\xee\x80\x80")}, {utf8(kOidCN, "one")}});
  Bytes b = dn({{utf8(kOidO, "y")}, {utf8(kOidCN, "two")}});
  EXPECT_EQ(eq(a, b), GCERT_ERR_MISMATCH);
  /* Only the undecidable RDN differs: undecided, which is not equal. */
  Bytes c = dn({{utf8(kOidO, "y")}, {utf8(kOidCN, "one")}});
  EXPECT_EQ(eq(a, c), GCERT_ERR_UNSUPPORTED);
  /* In a multi-valued RDN, a match found elsewhere is not spoiled by a pair
   * that could not be decided. */
  Bytes d = dn({{utf8(kOidCN, "a"), utf8(kOidO, "x\xee\x80\x80")}});
  Bytes e = dn({{utf8(kOidO, "x\xee\x80\x80"), utf8(kOidCN, "A")}});
  EXPECT_EQ(eq(d, e), GCERT_OK);
  /* An attribute on either side that certainly matches nothing decides it,
   * whichever side is asked first: here f's CN pairs with nothing in g,
   * while each of g's attributes has a possible partner in f. (Pairing
   * from one side only answered GCERT_ERR_UNSUPPORTED one way round and
   * GCERT_ERR_MISMATCH the other.) */
  Bytes f = dn({{utf8(kOidCN, "y"), utf8(kOidO, "x")}});
  Bytes g = dn({{printable(kOidO, std::string(1, '\x05')), printable(kOidO, "X")}});
  EXPECT_EQ(eq(f, g), GCERT_ERR_MISMATCH);
  EXPECT_EQ(eq(g, f), GCERT_ERR_MISMATCH);
  /* Which undecided result is reported does not depend on the order either:
   * a value over the length bound against one that cannot be prepared. */
  Bytes long_value = dn({{utf8(kOidCN, std::string(300, 'z') + "\xc3\xa9")}});
  Bytes private_use = dn({{utf8(kOidCN, "z\xee\x80\x80\xc3\xa9")}});
  EXPECT_EQ(eq(long_value, private_use), eq(private_use, long_value));
  EXPECT_EQ(eq(long_value, private_use), GCERT_ERR_UNSUPPORTED);
  /* A matching that exists only through an undecided pair is undecided,
   * even when a different, impossible pairing is tried first. */
  Bytes h = dn({{utf8(kOidO, "p"), utf8(kOidO, "q\xee\x80\x80")}});
  Bytes k = dn({{utf8(kOidO, "q"), utf8(kOidO, "P")}});
  EXPECT_EQ(eq(h, k), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(eq(k, h), GCERT_ERR_UNSUPPORTED);
  /* A limit and an unsupported value meeting in one RDN, through different
   * pairs, and in two different RDNs: unsupported, both ways round. */
  const std::string over = std::string(300, 'z') + "\xc3\xa9";
  Bytes m = dn({{utf8(kOidO, over), utf8(kOidCN, "q\xee\x80\x80")}});
  Bytes n = dn({{utf8(kOidO, over + "z"), utf8(kOidCN, "q")}});
  EXPECT_EQ(eq(m, n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(eq(n, m), GCERT_ERR_UNSUPPORTED);
  Bytes r = dn({{utf8(kOidO, over)}, {utf8(kOidCN, "q\xee\x80\x80")}});
  Bytes t = dn({{utf8(kOidO, over + "z")}, {utf8(kOidCN, "q")}});
  EXPECT_EQ(eq(r, t), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(eq(t, r), GCERT_ERR_UNSUPPORTED);
}

TEST(NameEqual, MalformedNamesAreCorrupt) {
  Bytes good = dn({{utf8(kOidCN, "x")}});
  Bytes empty_set = pki::tlv(0x30, pki::tlv(0x31, Bytes{}));
  Bytes trailing = good;
  trailing.push_back(0);
  Bytes not_a_seq = pki::tlv(0x31, Bytes{});
  Bytes extra = pki::tlv(0x30, pki::tlv(0x31, pki::tlv(0x30, pki::cat({pki::tlv(0x06, kOidCN),
      pki::tlv(0x0c, Bytes{'x'}), pki::tlv(0x0c, Bytes{'y'})}))));
  Bytes no_oid = pki::tlv(0x30, pki::tlv(0x31, pki::tlv(0x30, pki::cat({pki::tlv(0x0c, Bytes{'a'}),
      pki::tlv(0x0c, Bytes{'x'})}))));
  for (const Bytes * bad : {&empty_set, &trailing, &not_a_seq, &extra, &no_oid}) {
    EXPECT_EQ(eq(*bad, good), GCERT_ERR_CORRUPT);
    EXPECT_EQ(eq(good, *bad), GCERT_ERR_CORRUPT);
    /* Byte-identical is not a way past the shape check. */
    EXPECT_EQ(eq(*bad, *bad), GCERT_ERR_CORRUPT);
  }
  EXPECT_EQ(gcert_x509_name_equal(nullptr, 0, good.data(), good.size()), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_name_equal(good.data(), good.size(), nullptr, 0), GCERT_ERR_INVALID);
}

TEST(NameEqual, BoundsAreLimitsNotEquality) {
  /* An RDN with more attributes than the bound, not byte-identical. */
  std::vector<Atv> big_a;
  std::vector<Atv> big_b;
  for (unsigned i = 0; i <= GCERT_X509_NAME_RDN_ATTRS_MAX; i++) {
    big_a.push_back(utf8(kOidOU, "u" + std::to_string(i)));
    big_b.push_back(utf8(kOidOU, "U" + std::to_string(i)));
  }
  EXPECT_EQ(eq(dn({big_a}), dn({big_b})), GCERT_ERR_LIMIT);
  EXPECT_EQ(eq(dn({big_a}), dn({big_a})), GCERT_OK);
  /* At the bound, it is compared. */
  big_a.pop_back();
  big_b.pop_back();
  EXPECT_EQ(eq(dn({big_a}), dn({big_b})), GCERT_OK);
  /* A non-ASCII value longer than the bound. */
  std::string long_e;
  for (unsigned i = 0; i <= GCERT_X509_NAME_VALUE_MAX; i++) {
    long_e += "\xc3\xa9";
  }
  std::string long_E;
  for (unsigned i = 0; i <= GCERT_X509_NAME_VALUE_MAX; i++) {
    long_E += "\xc3\x89";
  }
  expect_pair(utf8(kOidCN, long_e), utf8(kOidCN, long_E), GCERT_ERR_LIMIT);
  expect_pair(utf8(kOidCN, long_e), utf8(kOidCN, long_e), GCERT_OK);
  /* An ASCII value is compared as it is read, with no bound. */
  std::string long_a(4000, 'a');
  std::string long_A(4000, 'A');
  expect_pair(utf8(kOidCN, long_a), printable(kOidCN, long_A), GCERT_OK);
}

/* The streaming ASCII comparison and the Unicode pipeline must give the same
 * answer on every ASCII value. Random strings over letters, digits, spaces
 * and the C0 controls, compared pairwise both ways. */
TEST(NameEqual, AsciiPathAgreesWithThePipeline) {
  std::mt19937 rng(20261206);
  const std::string alphabet = std::string("aAbB  \t\r\n\x01\x7f" "019Zz") + std::string(1, '\0');
  size_t equal = 0;
  for (int n = 0; n < 4000; n++) {
    std::string s[2];
    for (std::string & t : s) {
      size_t len = rng() % 8;
      for (size_t i = 0; i < len; i++) {
        t += alphabet[rng() % alphabet.size()];
      }
    }
    Bytes va = pki::tlv(0x0c, Bytes(s[0].begin(), s[0].end()));
    Bytes vb = pki::tlv(0x16, Bytes(s[1].begin(), s[1].end()));
    GCERT_Der a;
    GCERT_Der b;
    ASSERT_EQ(gcert_der_tlv(va.data(), va.size(), &a), GCERT_OK);
    ASSERT_EQ(gcert_der_tlv(vb.data(), vb.size(), &b), GCERT_OK);
    GCERT_Result fast = gcert_dn_values(&a, &b, 0);
    GCERT_Result full = gcert_dn_values(&a, &b, 1);
    ASSERT_EQ(fast, full) << "\"" << s[0] << "\" vs \"" << s[1] << "\"";
    equal += fast == GCERT_OK;
  }
  /* The population must hold equal pairs as well as unequal ones, or the
   * agreement says nothing about the equal case. */
  EXPECT_GT(equal, 100u);
  EXPECT_LT(equal, 3900u);
}

/* Preparing a prepared value changes nothing: NFKC, folding and NFKC again
 * reach a fixed point. */
TEST(NameEqual, PreparationIsIdempotent) {
  const char * samples[] = {"Stra\xc3\x9f" "e", "\xef\xac\x81le", "\xe1\xba\x9e", "\xc4\xb0stanbul",
      "\xe2\x84\xab", "\xe3\x8d\xbf", "\xce\x90", "\xe1\xbe\x88", "  A  b  ", "\xef\xb7\xba"};
  for (const char * s : samples) {
    SCOPED_TRACE(s);
    Bytes v = pki::tlv(0x0c, Bytes(s, s + std::strlen(s)));
    GCERT_Der d;
    ASSERT_EQ(gcert_der_tlv(v.data(), v.size(), &d), GCERT_OK);
    uint32_t out[GCERT_X509_NAME_VALUE_MAX];
    uint32_t tmp[GCERT_X509_NAME_VALUE_MAX];
    size_t n = 0;
    ASSERT_EQ(gcert_dn_prepare(&d, out, tmp, GCERT_X509_NAME_VALUE_MAX, &n), GCERT_OK);
    /* Back to UTF-32 as a UniversalString, and again. */
    Bytes u;
    for (size_t i = 0; i < n; i++) {
      u.push_back(static_cast<unsigned char>(out[i] >> 24));
      u.push_back(static_cast<unsigned char>(out[i] >> 16));
      u.push_back(static_cast<unsigned char>(out[i] >> 8));
      u.push_back(static_cast<unsigned char>(out[i]));
    }
    Bytes v2 = pki::tlv(0x1c, u);
    GCERT_Der d2;
    ASSERT_EQ(gcert_der_tlv(v2.data(), v2.size(), &d2), GCERT_OK);
    uint32_t out2[GCERT_X509_NAME_VALUE_MAX];
    size_t n2 = 0;
    ASSERT_EQ(gcert_dn_prepare(&d2, out2, tmp, GCERT_X509_NAME_VALUE_MAX, &n2), GCERT_OK);
    ASSERT_EQ(n2, n);
    for (size_t i = 0; i < n; i++) {
      EXPECT_EQ(out2[i], out[i]);
    }
  }
}

/* --- where the library compares names ---------------------------------- */

namespace {

const pki::Key kRootKey = pki::key(0x51);
const pki::Key kMidKey = pki::key(0x52);
const pki::Key kLeafKey = pki::key(0x53);

/* The root's name, and the same name as a CA that re-encoded it might
 * write it in the issuer field: PrintableString, other case, more spaces. */
const Bytes kRootName = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Example Trust")},
    {utf8(kOidCN, "Root CA")}});
const Bytes kRootRecoded = dn({{printable(kOidC, "us")}, {printable(kOidO, "EXAMPLE  trust")},
    {printable(kOidCN, " root ca ")}});
const Bytes kRootOther = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Example Trust")},
    {utf8(kOidCN, "Root CB")}});

Bytes root_cert() {
  return pki::raw_cert(kRootName, kRootName, kRootKey, kRootKey, {pki::ca_extension()});
}

Bytes leaf_under(const Bytes & issuer_name) {
  return pki::raw_cert(dn({{utf8(kOidCN, "leaf")}}), issuer_name, kLeafKey, kRootKey, {});
}

}  // namespace

TEST(NameUse, PathChainsAcrossAReEncodedIssuer) {
  Bytes root = root_cert();
  Bytes good = leaf_under(kRootRecoded);
  Bytes other = leaf_under(kRootOther);
  EXPECT_EQ(gcert_x509_path(good.data(), good.size(), nullptr, nullptr, 0, root.data(),
      root.size(), pki::kNow, 0), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(other.data(), other.size(), nullptr, nullptr, 0, root.data(),
      root.size(), pki::kNow, 0), GCERT_ERR_MISMATCH);
}

TEST(NameUse, TrustStoreAndPathBuildingFindAReEncodedIssuer) {
  Bytes root = root_cert();
  /* An intermediate whose issuer field is the re-encoded root name, and a
   * leaf under it whose issuer is the intermediate's name re-cased. */
  Bytes mid_name = dn({{utf8(kOidO, "Example Trust")}, {utf8(kOidCN, "Issuing CA")}});
  Bytes mid_recased = dn({{utf8(kOidO, "example trust")}, {utf8(kOidCN, "ISSUING CA")}});
  Bytes mid = pki::raw_cert(mid_name, kRootRecoded, kMidKey, kRootKey, {pki::ca_extension()});
  Bytes leaf = pki::raw_cert(dn({{utf8(kOidCN, "leaf")}}), mid_recased, kLeafKey, kMidKey, {});

  GCERT_TrustStore * store = nullptr;
  ASSERT_EQ(gcert_trust_new(nullptr, nullptr, &store), GCERT_OK);
  ASSERT_EQ(gcert_trust_add_der(store, root.data(), root.size()), GCERT_OK);
  GCERT_X509 m;
  ASSERT_EQ(gcert_x509_parse(mid.data(), mid.size(), &m), GCERT_OK);
  size_t idx[2];
  size_t count = 0;
  EXPECT_EQ(gcert_trust_find_issuers(store, &m, idx, 2, &count), GCERT_OK);
  EXPECT_EQ(count, 1u);

  const void * pool[] = {mid.data()};
  size_t lens[] = {mid.size()};
  GCERT_Chain chain;
  EXPECT_EQ(gcert_chain_build(store, leaf.data(), leaf.size(), pool, lens, 1, pki::kNow, 0,
      nullptr, &chain), GCERT_OK);
  EXPECT_EQ(chain.mid_count, 1u);

  /* A name that is not the same is not found. */
  Bytes stray = pki::raw_cert(mid_name, kRootOther, kMidKey, kRootKey, {pki::ca_extension()});
  GCERT_X509 s;
  ASSERT_EQ(gcert_x509_parse(stray.data(), stray.size(), &s), GCERT_OK);
  EXPECT_EQ(gcert_trust_find_issuers(store, &s, idx, 2, &count), GCERT_OK);
  EXPECT_EQ(count, 0u);
  gcert_trust_free(store);
}

TEST(NameUse, SelfIssuedIsDecidedByTheComparison) {
  /* A self-issued intermediate does not use up pathLenConstraint (RFC 5280
   * 6.1.4 (l)). One whose issuer is its own subject re-encoded is still
   * self-issued: under a root with pathLen 0 it is allowed. */
  Bytes plen0 = pki::tlv(0x30, pki::cat({Bytes{0x01, 0x01, 0xff}, pki::tlv(0x02, Bytes{0x00})}));
  Bytes root = pki::raw_cert(kRootName, kRootName, kRootKey, kRootKey,
      {pki::extension(Bytes{0x55, 0x1d, 0x13}, true, plen0)});
  Bytes rollover = pki::raw_cert(kRootName, kRootRecoded, kMidKey, kRootKey,
      {pki::ca_extension()});
  Bytes leaf = pki::raw_cert(dn({{utf8(kOidCN, "leaf")}}), kRootName, kLeafKey, kMidKey, {});
  const void * mids[] = {rollover.data()};
  size_t lens[] = {rollover.size()};
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), mids, lens, 1, root.data(), root.size(),
      pki::kNow, 0), GCERT_OK);
  /* Control: an intermediate that is not self-issued is refused there. */
  Bytes mid_name = dn({{utf8(kOidCN, "Issuing CA")}});
  Bytes mid = pki::raw_cert(mid_name, kRootRecoded, kMidKey, kRootKey, {pki::ca_extension()});
  Bytes leaf2 = pki::raw_cert(dn({{utf8(kOidCN, "leaf")}}), mid_name, kLeafKey, kMidKey, {});
  const void * mids2[] = {mid.data()};
  size_t lens2[] = {mid.size()};
  EXPECT_EQ(gcert_x509_path(leaf2.data(), leaf2.size(), mids2, lens2, 1, root.data(),
      root.size(), pki::kNow, 0), GCERT_ERR_MISMATCH);
}

/* --- revocation, over the fixtures, with the names re-encoded in the views */

namespace {

Bytes load(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/* The same Name with every string value's ASCII letters swapped in case and
 * UTF8String retagged as PrintableString where it can be: the name a CA
 * might write that is the same name and not the same bytes. */
Bytes recode(const Bytes & name) {
  Bytes out = name;
  GCERT_Der seq;
  EXPECT_EQ(gcert_der_tlv(out.data(), out.size(), &seq), GCERT_OK);
  const unsigned char * p = seq.value;
  size_t left = seq.value_len;
  while (left != 0) {
    GCERT_Der rdn;
    EXPECT_EQ(gcert_der_tlv(p, left, &rdn), GCERT_OK);
    const unsigned char * ip = rdn.value;
    size_t ileft = rdn.value_len;
    while (ileft != 0) {
      GCERT_Der atv;
      GCERT_Der type;
      GCERT_Der value;
      EXPECT_EQ(gcert_der_tlv(ip, ileft, &atv), GCERT_OK);
      EXPECT_EQ(gcert_der_tlv(atv.value, atv.value_len, &type), GCERT_OK);
      EXPECT_EQ(gcert_der_tlv(atv.value + type.total_len, atv.value_len - type.total_len,
          &value), GCERT_OK);
      unsigned char * v = const_cast<unsigned char *>(value.value);
      bool printable_ok = true;
      for (size_t i = 0; i < value.value_len; i++) {
        unsigned char c = v[i];
        if (c >= 'a' && c <= 'z') {
          v[i] = static_cast<unsigned char>(c - 32);
        } else if (c >= 'A' && c <= 'Z') {
          v[i] = static_cast<unsigned char>(c + 32);
        } else if (!(c == ' ' || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
          printable_ok = false;
        }
      }
      if (value.number == 12 && printable_ok) {
        *(v - (value.total_len - value.value_len)) = 0x13;
      }
      ip += atv.total_len;
      ileft -= atv.total_len;
    }
    p += rdn.total_len;
    left -= rdn.total_len;
  }
  return out;
}

}  // namespace

TEST(NameUse, RecodeChangesTheBytesAndNotTheName) {
  Bytes ca = load("rev-ca.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(ca.data(), ca.size(), &c), GCERT_OK);
  Bytes subject(c.subject, c.subject + c.subject_len);
  Bytes other = recode(subject);
  EXPECT_NE(other, subject);
  EXPECT_EQ(eq(other, subject), GCERT_OK);
}

namespace {

GCERT_Result check_one(const GCERT_Crl * crl, const GCERT_X509 * ca, const GCERT_X509 * cert,
    int64_t now, GCERT_Revocation * out) {
  GCERT_CrlCandidate one = {crl, nullptr};
  return gcert_crl_check(cert, ca, &one, 1, nullptr, now, out);
}

}  // namespace

TEST(NameUse, CrlIssuerIsMatchedByName) {
  Bytes ca_der = load("rev-ca.der");
  Bytes good_der = load("rev-good.der");
  Bytes crl_der = load("rev-ca.crl");
  GCERT_X509 ca;
  GCERT_X509 good;
  GCERT_Crl crl;
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(good_der.data(), good_der.size(), &good), GCERT_OK);
  ASSERT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_OK);
  int64_t now = crl.this_update + 60;
  GCERT_Revocation out;
  ASSERT_EQ(check_one(&crl, &ca, &good, now, &out), GCERT_OK);
  ASSERT_EQ(out.status, GCERT_REVOCATION_GOOD);
  /* The list's issuer and the certificate's issuer field re-encoded: the
   * signature covers the list's own bytes, so only the matching moves. */
  Bytes recoded = recode(Bytes(ca.subject, ca.subject + ca.subject_len));
  GCERT_Crl crl2 = crl;
  crl2.issuer = recoded.data();
  crl2.issuer_len = recoded.size();
  ASSERT_EQ(check_one(&crl2, &ca, &good, now, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  GCERT_X509 good2 = good;
  good2.issuer = recoded.data();
  good2.issuer_len = recoded.size();
  ASSERT_EQ(check_one(&crl, &ca, &good2, now, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  /* Another name is still another issuer. */
  Bytes other = dn({{utf8(kOidCN, "someone else")}});
  crl2.issuer = other.data();
  crl2.issuer_len = other.size();
  ASSERT_EQ(check_one(&crl2, &ca, &good, now, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_WRONG_ISSUER);
}

TEST(NameUse, OcspFindsTheAnswerUnderEitherEncodingOfTheIssuer) {
  Bytes ca_der = load("rev-ca.der");
  Bytes good_der = load("rev-good.der");
  Bytes resp_der = load("rev-ocsp-good.der");
  GCERT_X509 ca;
  GCERT_X509 good;
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(good_der.data(), good_der.size(), &good), GCERT_OK);
  ASSERT_EQ(gcert_ocsp_parse(resp_der.data(), resp_der.size(), &ocsp), GCERT_OK);
  int64_t now = ocsp.produced_at + 60;
  GCERT_Revocation out;
  ASSERT_EQ(gcert_ocsp_check(&ocsp, &ca, &good, now, nullptr, &out), GCERT_OK);
  ASSERT_EQ(out.status, GCERT_REVOCATION_GOOD);
  /* The responder hashed the name as it is encoded in both certificates.
   * Re-encode it in the issuer's view: the certificate's issuer field still
   * hashes to the CertID. */
  Bytes recoded = recode(Bytes(ca.subject, ca.subject + ca.subject_len));
  GCERT_X509 ca2 = ca;
  ca2.subject = recoded.data();
  ca2.subject_len = recoded.size();
  ASSERT_EQ(gcert_ocsp_check(&ocsp, &ca2, &good, now, nullptr, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  /* And in the certificate's view: the issuer's subject still does. */
  GCERT_X509 good2 = good;
  good2.issuer = recoded.data();
  good2.issuer_len = recoded.size();
  ASSERT_EQ(gcert_ocsp_check(&ocsp, &ca, &good2, now, nullptr, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  /* Both re-encoded: neither hashes to the CertID, so there is no answer. */
  ASSERT_EQ(gcert_ocsp_check(&ocsp, &ca2, &good2, now, nullptr, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_UNKNOWN_CERT);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
