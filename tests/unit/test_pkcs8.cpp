/**
 * @file
 *
 * Unencrypted PKCS#8, and the rejection of a password-encrypted key.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <algorithm>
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

std::vector<unsigned char> slurp(const std::string & path) {
  std::ifstream in(path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return std::vector<unsigned char>(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

std::string text(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name);
  EXPECT_TRUE(in.good()) << name;
  return std::string(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

} /* namespace */

TEST(Pkcs8, MatchesTheCertificate) {
  struct {
    const char * key;
    const char * cert;
    uint32_t kind;
    size_t scalar;
  } rows[] = {
    {"p256-leaf.pkcs8", "p256-leaf.der", GCERT_PKCS8_P256, 32},
    {"p384-leaf.pkcs8", "p384-leaf.der", GCERT_PKCS8_P384, 48},
    {"p521-leaf.pkcs8", "p521-leaf.der", GCERT_PKCS8_P521, 66},
    {"ed-leaf.pkcs8", "ed-leaf.der", GCERT_PKCS8_ED25519, 32},
    {"rsa-leaf.pkcs8", "rsa-leaf.der", GCERT_PKCS8_RSA, 0},
  };
  for (const auto & row : rows) {
    auto key = load(row.key);
    auto cert = load(row.cert);
    GCERT_Pkcs8 parsed;
    GCERT_X509 view;
    ASSERT_EQ(gcert_pkcs8_parse(key.data(), key.size(), &parsed), GCERT_OK)
        << row.key;
    EXPECT_EQ(parsed.kind, row.kind) << row.key;
    ASSERT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
    if (row.kind == GCERT_PKCS8_RSA) {
      EXPECT_EQ(parsed.n_len, view.n_len);
      EXPECT_EQ(std::memcmp(parsed.n, view.n, parsed.n_len), 0);
      EXPECT_EQ(parsed.e_len, view.e_len);
      EXPECT_EQ(std::memcmp(parsed.e, view.e, parsed.e_len), 0);
      EXPECT_GT(parsed.d_len, 0u);
    } else {
      unsigned char pub[132];
      EXPECT_EQ(parsed.scalar_len, row.scalar) << row.key;
      if (row.kind == GCERT_PKCS8_P256) {
        ASSERT_EQ(gsec_ecdsa_p256_public(parsed.scalar, pub), GSEC_OK);
      } else if (row.kind == GCERT_PKCS8_P384) {
        ASSERT_EQ(gsec_ecdsa_p384_public(parsed.scalar, pub), GSEC_OK);
      } else if (row.kind == GCERT_PKCS8_P521) {
        ASSERT_EQ(gsec_ecdsa_p521_public(parsed.scalar, pub), GSEC_OK);
      } else {
        ASSERT_EQ(gsec_ed25519_public(parsed.scalar, pub), GSEC_OK);
      }
      EXPECT_EQ(std::memcmp(pub, view.point, view.point_len), 0) << row.key;
    }
  }
}

namespace {

using Bytes = std::vector<unsigned char>;

Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  if (body.size() < 128) {
    out.push_back(static_cast<unsigned char>(body.size()));
  } else if (body.size() < 256) {
    out.push_back(0x81);
    out.push_back(static_cast<unsigned char>(body.size()));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<unsigned char>(body.size() >> 8));
    out.push_back(static_cast<unsigned char>(body.size()));
  }
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

Bytes join(const std::vector<Bytes> & parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

struct TestCurve {
  const char * name;
  uint32_t kind;
  size_t width;
  Bytes oid;
  GSEC_Result (*public_of)(const void *, void *);
};

const TestCurve kCurves[] = {
    {"P-256", GCERT_PKCS8_P256, 32, {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}, gsec_ecdsa_p256_public},
    {"P-384", GCERT_PKCS8_P384, 48, {0x2b, 0x81, 0x04, 0x00, 0x22}, gsec_ecdsa_p384_public},
    {"P-521", GCERT_PKCS8_P521, 66, {0x2b, 0x81, 0x04, 0x00, 0x23}, gsec_ecdsa_p521_public},
};

Bytes scalar_of(const TestCurve & c, unsigned char value) {
  Bytes s(c.width, 0);
  s.back() = value;
  return s;
}

/* The public key of the scalar, as x then y. */
Bytes xy_of(const TestCurve & c, unsigned char value) {
  Bytes xy(2 * c.width);
  EXPECT_EQ(c.public_of(scalar_of(c, value).data(), xy.data()), GSEC_OK);
  return xy;
}

Bytes uncompressed(const Bytes & xy) {
  Bytes p{4};
  p.insert(p.end(), xy.begin(), xy.end());
  return p;
}

Bytes compressed(const Bytes & xy) {
  Bytes p{static_cast<unsigned char>(2 | (xy.back() & 1))};
  p.insert(p.end(), xy.begin(), xy.begin() + static_cast<std::ptrdiff_t>(xy.size() / 2));
  return p;
}

Bytes params(const Bytes & oid) { return tlv(0xa0, tlv(0x06, oid)); }

Bytes public_key(const Bytes & point) {
  Bytes bits{0};
  bits.insert(bits.end(), point.begin(), point.end());
  return tlv(0xa1, tlv(0x03, bits));
}

Bytes ec_private_key(const Bytes & scalar, const std::vector<Bytes> & tail) {
  std::vector<Bytes> parts{tlv(0x02, {1}), tlv(0x04, scalar)};
  parts.insert(parts.end(), tail.begin(), tail.end());
  return tlv(0x30, join(parts));
}

Bytes pkcs8_of(const TestCurve & c, const Bytes & ec) {
  const Bytes id_ec = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
  return tlv(0x30, join({tlv(0x02, {0}),
      tlv(0x30, join({tlv(0x06, id_ec), tlv(0x06, c.oid)})), tlv(0x04, ec)}));
}

/* What loading the key gives, as PKCS#8 and as a SEC1 "EC PRIVATE KEY". */
GCERT_Result load_pkcs8(const Bytes & der) {
  GCERT_Key * k = nullptr;
  GCERT_Result r = gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &k);
  EXPECT_EQ(k != nullptr, r == GCERT_OK);
  gcert_key_free(k);
  return r;
}

GCERT_Result load_sec1(const Bytes & der) {
  size_t n = 0;
  std::vector<char> pem(1024);
  EXPECT_EQ(gcert_pem_encode("EC PRIVATE KEY", der.data(), der.size(), pem.data(),
      pem.size(), &n), GCERT_OK);
  GCERT_Key * k = nullptr;
  GCERT_Result r = gcert_key_from_pem(nullptr, pem.data(), n, nullptr, 0, nullptr, &k);
  EXPECT_EQ(k != nullptr, r == GCERT_OK);
  gcert_key_free(k);
  return r;
}

} /* namespace */

/* RFC 5915: the curve an ECPrivateKey names inside a PKCS#8 structure is the
 * one the AlgorithmIdentifier names, or the file is not believed. */
TEST(Pkcs8Ec, TheInnerCurveMustBeTheOuterOne) {
  const Bytes secp256k1 = {0x2b, 0x81, 0x04, 0x00, 0x0a};
  for (const TestCurve & outer : kCurves) {
    SCOPED_TRACE(outer.name);
    const Bytes s = scalar_of(outer, 1);
    EXPECT_EQ(load_pkcs8(pkcs8_of(outer, ec_private_key(s, {}))), GCERT_OK);
    for (const TestCurve & inner : kCurves) {
      SCOPED_TRACE(inner.name);
      const Bytes der = pkcs8_of(outer, ec_private_key(s, {params(inner.oid)}));
      const GCERT_Result want = inner.kind == outer.kind ? GCERT_OK : GCERT_ERR_CORRUPT;
      GCERT_Pkcs8 view;
      EXPECT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), want);
      EXPECT_EQ(load_pkcs8(der), want);
    }
    EXPECT_EQ(load_pkcs8(pkcs8_of(outer, ec_private_key(s, {params(secp256k1)}))), GCERT_ERR_CORRUPT);
    /* parameters that are no namedCurve at all (implicitCurve) */
    EXPECT_EQ(load_pkcs8(pkcs8_of(outer, ec_private_key(s, {tlv(0xa0, {0x05, 0x00})}))),
        GCERT_ERR_CORRUPT);
  }
}

TEST(Pkcs8Ec, APublicKeyMustBeTheScalars) {
  for (const TestCurve & c : kCurves) {
    SCOPED_TRACE(c.name);
    const Bytes s = scalar_of(c, 1);
    const Bytes mine = xy_of(c, 1);
    const Bytes other = xy_of(c, 2);
    Bytes flipped = compressed(mine);
    flipped[0] ^= 1; /* the same x, the other y */
    Bytes hybrid = uncompressed(mine);
    hybrid[0] = static_cast<unsigned char>(6 | (mine.back() & 1));
    Bytes cut = uncompressed(mine);
    cut.pop_back();
    const struct {
      const char * what;
      Bytes point;
      GCERT_Result want;
    } rows[] = {
        {"uncompressed", uncompressed(mine), GCERT_OK},
        {"compressed", compressed(mine), GCERT_OK},
        {"another key's", uncompressed(other), GCERT_ERR_CORRUPT},
        {"another key's, compressed", compressed(other), GCERT_ERR_CORRUPT},
        {"the wrong parity", flipped, GCERT_ERR_CORRUPT},
        {"hybrid", hybrid, GCERT_ERR_UNSUPPORTED},
        {"short", cut, GCERT_ERR_CORRUPT},
    };
    for (const auto & row : rows) {
      SCOPED_TRACE(row.what);
      const Bytes ec = ec_private_key(s, {params(c.oid), public_key(row.point)});
      EXPECT_EQ(load_pkcs8(pkcs8_of(c, ec)), row.want);
      EXPECT_EQ(load_sec1(ec), row.want);
      EXPECT_EQ(load_pkcs8(pkcs8_of(c, ec_private_key(s, {public_key(row.point)}))), row.want);
    }
  }
}

TEST(Pkcs8Ec, NothingElseFollowsTheScalar) {
  for (const TestCurve & c : kCurves) {
    SCOPED_TRACE(c.name);
    const Bytes s = scalar_of(c, 1);
    const Bytes p = params(c.oid);
    const Bytes k = public_key(uncompressed(xy_of(c, 1)));
    const std::vector<std::vector<Bytes>> bad = {
        {k, p},                               /* out of order */
        {p, p},                               /* twice */
        {k, k},
        {tlv(0xa2, {0x05, 0x00})},            /* no such field */
        {{0x05, 0x00}},                       /* untagged */
        {tlv(0xa0, join({tlv(0x06, c.oid), {0x05, 0x00}}))},
        {tlv(0xa1, {0x04, 0x01, 0x00})},      /* not a BIT STRING */
        {p, k, {0x05, 0x00}},
        {tlv(0xa1, tlv(0x03, {}))},           /* no unused-bits octet */
    };
    for (size_t i = 0; i < bad.size(); i++) {
      SCOPED_TRACE(i);
      EXPECT_EQ(load_pkcs8(pkcs8_of(c, ec_private_key(s, bad[i]))), GCERT_ERR_CORRUPT);
      EXPECT_EQ(load_sec1(ec_private_key(s, bad[i])), GCERT_ERR_CORRUPT);
    }
    /* The right point in a BIT STRING that claims unused bits. */
    Bytes bits{1};
    const Bytes point = uncompressed(xy_of(c, 1));
    bits.insert(bits.end(), point.begin(), point.end());
    const Bytes unused = ec_private_key(s, {tlv(0xa1, tlv(0x03, bits))});
    EXPECT_EQ(load_pkcs8(pkcs8_of(c, unused)), GCERT_ERR_CORRUPT);
    EXPECT_EQ(load_sec1(unused), GCERT_ERR_CORRUPT);
  }
}

namespace {

/* RFC 5958's publicKey: [1], an implicitly tagged BIT STRING. */
Bytes outer_public(const Bytes & key) {
  Bytes bits{0};
  bits.insert(bits.end(), key.begin(), key.end());
  return tlv(0x81, bits);
}

/* The PrivateKeyInfo @p der as @p version, with @p tail after privateKey. */
Bytes with_tail(const Bytes & der, unsigned char version, const Bytes & tail) {
  GCERT_Der seq;
  EXPECT_EQ(gcert_der_tlv(der.data(), der.size(), &seq), GCERT_OK);
  /* What is inside, after the version's three octets. */
  Bytes body(seq.value + 3, seq.value + seq.value_len);
  return tlv(0x30, join({tlv(0x02, {version}), body, tail}));
}

Bytes der_unsigned(const unsigned char * p, size_t n) {
  while (n > 1 && p[0] == 0) {
    p++;
    n--;
  }
  Bytes v(p, p + n);
  if ((v[0] & 0x80) != 0) {
    v.insert(v.begin(), 0);
  }
  return tlv(0x02, v);
}

/* The publicKey a PKCS#8 structure would carry for the certificate's key. */
Bytes public_of_cert(const char * name, uint32_t kind) {
  Bytes cert = load(name);
  GCERT_X509 view;
  EXPECT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
  if (kind == GCERT_PKCS8_RSA) {
    return tlv(0x30, join({der_unsigned(view.n, view.n_len), der_unsigned(view.e, view.e_len)}));
  }
  Bytes point(view.point, view.point + view.point_len);
  return kind == GCERT_PKCS8_ED25519 ? point : uncompressed(point);
}

} /* namespace */

/* RFC 5958 section 2: attributes, then in a version 2 structure the public
 * key, which must be the private key's; nothing else. ML-DSA and SLH-DSA are
 * held to the same in their own tests. */
TEST(Pkcs8Tail, ThePublicKeyMustBeThePrivateKeys) {
  const struct {
    const char * key;
    const char * cert;
    uint32_t kind;
  } rows[] = {
    {"rsa-leaf.pkcs8", "rsa-leaf.der", GCERT_PKCS8_RSA},
    {"p256-leaf.pkcs8", "p256-leaf.der", GCERT_PKCS8_P256},
    {"p384-leaf.pkcs8", "p384-leaf.der", GCERT_PKCS8_P384},
    {"p521-leaf.pkcs8", "p521-leaf.der", GCERT_PKCS8_P521},
    {"ed-leaf.pkcs8", "ed-leaf.der", GCERT_PKCS8_ED25519},
  };
  const Bytes attributes = tlv(0xa0, {});
  const Bytes junk = {0x05, 0x00};
  for (const auto & row : rows) {
    SCOPED_TRACE(row.key);
    const Bytes der = load(row.key);
    const Bytes pub = public_of_cert(row.cert, row.kind);
    const Bytes field = outer_public(pub);
    EXPECT_EQ(load_pkcs8(der), GCERT_OK);
    EXPECT_EQ(load_pkcs8(with_tail(der, 0, attributes)), GCERT_OK);
    EXPECT_EQ(load_pkcs8(with_tail(der, 1, {})), GCERT_OK);
    for (const Bytes & tail : {field, join({attributes, field})}) {
      const Bytes good = with_tail(der, 1, tail);
      GCERT_Pkcs8 view;
      ASSERT_EQ(gcert_pkcs8_parse(good.data(), good.size(), &view), GCERT_OK);
      ASSERT_NE(view.pub, nullptr);
      /* An EC file with its point inside as well keeps that one. */
      EXPECT_EQ(Bytes(view.pub, view.pub + view.pub_len), pub);
      EXPECT_EQ(load_pkcs8(good), GCERT_OK);
    }

    Bytes middle = pub;
    middle[middle.size() / 2] ^= 1;
    Bytes last = pub;
    last.back() ^= 1;
    Bytes cut = pub;
    cut.pop_back();
    Bytes longer = pub;
    longer.push_back(0);
    Bytes unused = field;
    unused[unused.size() - pub.size() - 1] = 1;
    Bytes bits{0};
    bits.insert(bits.end(), pub.begin(), pub.end());
    const struct {
      const char * what;
      unsigned char version;
      Bytes tail;
    } bad[] = {
      {"a byte of it changed", 1, outer_public(middle)},
      {"its last byte changed", 1, outer_public(last)},
      {"short", 1, outer_public(cut)},
      {"long", 1, outer_public(longer)},
      {"empty", 1, outer_public({})},
      {"no octets at all", 1, tlv(0x81, {})},
      {"unused bits", 1, unused},
      {"in a version 1 structure", 0, field},
      {"explicitly tagged in a version 1 structure", 0, tlv(0xa1, tlv(0x03, bits))},
      {"twice", 1, join({field, field})},
      {"before the attributes", 1, join({field, attributes})},
      {"attributes twice", 0, join({attributes, attributes})},
      {"untagged", 0, junk},
      {"no such field", 1, tlv(0x82, {0x00})},
      {"something after it", 1, join({field, junk})},
      {"cut off", 1, Bytes(field.begin(), field.end() - 1)},
    };
    for (const auto & b : bad) {
      SCOPED_TRACE(b.what);
      EXPECT_EQ(load_pkcs8(with_tail(der, b.version, b.tail)), GCERT_ERR_CORRUPT);
    }
    /* The explicit tag RFC 5958 does not have is Ed25519's alone. */
    EXPECT_EQ(load_pkcs8(with_tail(der, 1, tlv(0xa1, tlv(0x03, bits)))),
        row.kind == GCERT_PKCS8_ED25519 ? GCERT_OK : GCERT_ERR_CORRUPT);
  }
}

/* ring 0.16 writes an Ed25519 key as version 2 with [1] { BIT STRING }. It is
 * read, and held to the same comparison as the implicit form. */
TEST(Pkcs8Tail, AnEd25519PublicKeyMayBeTaggedExplicitly) {
  const Bytes der = load("ed-leaf.pkcs8");
  const Bytes pub = public_of_cert("ed-leaf.der", GCERT_PKCS8_ED25519);
  auto wrapped = [](unsigned char unused, const Bytes & key) {
    Bytes bits{unused};
    bits.insert(bits.end(), key.begin(), key.end());
    return tlv(0xa1, tlv(0x03, bits));
  };
  const Bytes field = wrapped(0, pub);
  /* The bytes ring writes: A1 23 03 21 00 and the 32 octets. */
  EXPECT_EQ(Bytes(field.begin(), field.begin() + 5), (Bytes{0xa1, 0x23, 0x03, 0x21, 0x00}));
  for (const Bytes & tail : {field, join({tlv(0xa0, {}), field})}) {
    const Bytes good = with_tail(der, 1, tail);
    GCERT_Pkcs8 view;
    ASSERT_EQ(gcert_pkcs8_parse(good.data(), good.size(), &view), GCERT_OK);
    EXPECT_EQ(Bytes(view.pub, view.pub + view.pub_len), pub);
    EXPECT_EQ(load_pkcs8(good), GCERT_OK);
  }
  Bytes wrong = pub;
  wrong.back() ^= 1;
  EXPECT_EQ(load_pkcs8(with_tail(der, 1, wrapped(0, wrong))), GCERT_ERR_CORRUPT);
  Bytes cut = pub;
  cut.pop_back();
  Bytes longer = pub;
  longer.push_back(0);
  Bytes bits{0};
  bits.insert(bits.end(), pub.begin(), pub.end());
  const Bytes implicit = outer_public(pub);
  const Bytes bad[] = {
      wrapped(0, cut), wrapped(0, longer), wrapped(1, pub),
      tlv(0xa1, {}), tlv(0xa1, tlv(0x03, {})),
      tlv(0xa1, tlv(0x04, bits)),                       /* not a BIT STRING */
      tlv(0xa1, implicit),                              /* not universal */
      tlv(0xa1, join({tlv(0x03, bits), {0x05, 0x00}})), /* two values */
      join({field, field}), join({field, implicit}), join({implicit, field}),
      join({field, tlv(0xa0, {})}),
  };
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    SCOPED_TRACE(i);
    const Bytes file = with_tail(der, 1, bad[i]);
    GCERT_Pkcs8 view;
    EXPECT_EQ(gcert_pkcs8_parse(file.data(), file.size(), &view), GCERT_ERR_CORRUPT);
    EXPECT_EQ(load_pkcs8(file), GCERT_ERR_CORRUPT);
  }
}

/* The parser judges the form of an Ed25519 publicKey on its own, without the
 * private key's arithmetic. */
TEST(Pkcs8Tail, TheParserRefusesAnEd25519PublicKeyOfTheWrongLength) {
  const Bytes der = load("ed-leaf.pkcs8");
  for (size_t n : {1u, 31u, 33u, 64u}) {
    SCOPED_TRACE(n);
    const Bytes bad = with_tail(der, 1, outer_public(Bytes(n, 7)));
    GCERT_Pkcs8 view;
    EXPECT_EQ(gcert_pkcs8_parse(bad.data(), bad.size(), &view), GCERT_ERR_CORRUPT);
    EXPECT_EQ(view.scalar, nullptr);
  }
}

/* RFC 8410 section 7 puts the seed in an OCTET STRING inside privateKey, and
 * OpenSSL reads no other form. */
TEST(Pkcs8, AnEd25519SeedWithNothingAroundItIsRefused) {
  const Bytes id = tlv(0x30, tlv(0x06, {0x2b, 0x65, 0x70}));
  auto file = [&](const Bytes & private_key) {
    return tlv(0x30, join({tlv(0x02, {0}), id, tlv(0x04, private_key)}));
  };
  const Bytes seed(32, 7);
  EXPECT_EQ(load_pkcs8(file(tlv(0x04, seed))), GCERT_OK);
  EXPECT_EQ(load_pkcs8(file(seed)), GCERT_ERR_CORRUPT);
  EXPECT_EQ(load_pkcs8(file(join({tlv(0x04, seed), {0x05, 0x00}}))), GCERT_ERR_CORRUPT);
}

/* Attributes are not read, and must still be a DER SET OF Attribute. */
TEST(Pkcs8Tail, AttributesMustBeDer) {
  const Bytes der = load("p256-leaf.pkcs8");
  const Bytes oid = tlv(0x06, {0x55, 0x1d, 0x0f});
  const Bytes bit = tlv(0x03, {0x07, 0x80});
  auto attribute = [&](const Bytes & value) { return tlv(0x30, join({oid, tlv(0x31, value)})); };
  auto nested = [](size_t depth) {
    Bytes v = {0x05, 0x00};
    for (size_t i = 0; i < depth; i++) {
      v = tlv(0x30, v);
    }
    return v;
  };
  auto load_with = [&](const Bytes & content) {
    return load_pkcs8(with_tail(der, 0, tlv(0xa0, content)));
  };
  const Bytes usage = attribute(bit);
  const Bytes name = tlv(0x30, join({tlv(0x06, {0x2a, 0x03}), tlv(0x31, tlv(0x0c, {'a'}))}));
  /* DER orders a SET OF by its elements' encodings. */
  const Bytes first = usage < name ? usage : name;
  const Bytes second = usage < name ? name : usage;
  EXPECT_EQ(load_with({}), GCERT_OK);
  EXPECT_EQ(load_with(usage), GCERT_OK);
  EXPECT_EQ(load_with(join({first, second})), GCERT_OK);
  EXPECT_EQ(load_with(attribute(nested(15))), GCERT_OK);
  EXPECT_EQ(load_with(attribute(nested(17))), GCERT_ERR_LIMIT);
  const Bytes bad[] = {
      {0x05},                                         /* cut off */
      {0x05, 0x00},                                   /* not an Attribute */
      tlv(0x31, {}),
      tlv(0x30, {}),                                  /* no type */
      tlv(0x30, oid),                                 /* no values */
      tlv(0x30, join({oid, tlv(0x31, {})})),          /* an empty set of them */
      tlv(0x30, join({oid, tlv(0x30, bit)})),         /* not a SET */
      tlv(0x30, join({bit, tlv(0x31, bit)})),         /* the type not an OID */
      tlv(0x30, join({tlv(0x06, {0x80, 0x01}), tlv(0x31, bit)})),
      tlv(0x30, join({oid, tlv(0x31, bit), {0x05, 0x00}})),
      join({second, first}),                          /* out of order */
      join({usage, usage}),
      attribute({0x04, 0x81, 0x01, 0x00}),            /* a long length for a short one */
      attribute({0x30, 0x80, 0x00, 0x00}),            /* an indefinite length */
      attribute(tlv(0x24, tlv(0x04, {1}))),           /* a constructed string */
      attribute({0x10, 0x00}),                        /* a primitive SEQUENCE */
      attribute({0x00, 0x00}),
      attribute({0x02, 0x02, 0x00, 0x01}),            /* a padded INTEGER */
      attribute({0x01, 0x01, 0x02}),                  /* a BOOLEAN of 2 */
      attribute(tlv(0x03, {0x08})),
      attribute(tlv(0x06, {0x81})),
      attribute(tlv(0x30, {0x04, 0x02, 0x00})),       /* cut off inside */
      attribute(tlv(0xa0, {0x02, 0x00})),             /* inside a context tag */
      attribute(join({tlv(0x04, {2}), tlv(0x04, {1})})),
  };
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    SCOPED_TRACE(i);
    EXPECT_EQ(load_with(bad[i]), GCERT_ERR_CORRUPT);
  }
}

/* What OpenSSL writes into the key of a PKCS#12 archive made with -keysig:
 * the key usage, as an attribute of the PrivateKeyInfo. */
TEST(Pkcs8Tail, TheAttributeOpenSslWritesLoads) {
  for (const char * name : {"rsa", "p256", "ed25519"}) {
    SCOPED_TRACE(name);
    const std::string dir = gsectest::data_dir() + "/keys/" + name;
    const Bytes p12 = slurp(dir + ".keysig.p12");
    const Bytes cert = slurp(dir + ".cert.der");
    Bytes scratch(p12.size());
    GCERT_Pkcs12 bag;
    ASSERT_EQ(gcert_pkcs12_open(p12.data(), p12.size(), "hunter2", 7, scratch.data(),
        scratch.size(), &bag, nullptr), GCERT_OK);
    ASSERT_NE(bag.key, nullptr);
    const Bytes key(bag.key, bag.key + bag.key_len);
    const Bytes usage = tlv(0x06, {0x55, 0x1d, 0x0f});
    EXPECT_NE(std::search(key.begin(), key.end(), usage.begin(), usage.end()), key.end())
        << "the fixture has no attribute";
    GCERT_X509 view;
    ASSERT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
    GCERT_Key * k = nullptr;
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, key.data(), key.size(), &k), GCERT_OK);
    EXPECT_EQ(gcert_key_matches(k, &view), GCERT_OK);
    gcert_key_free(k);
  }
}

/* The parser alone compares an RSA publicKey, having both halves in hand. */
TEST(Pkcs8Tail, TheParserComparesAnRsaPublicKey) {
  const Bytes der = load("rsa-leaf.pkcs8");
  Bytes cert = load("rsa-leaf.der");
  GCERT_X509 view;
  ASSERT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
  const Bytes n = der_unsigned(view.n, view.n_len);
  const Bytes e = der_unsigned(view.e, view.e_len);
  const Bytes three = tlv(0x02, {3});
  for (const Bytes & pub : {tlv(0x30, join({n, three})), tlv(0x30, join({e, n})),
           tlv(0x30, join({n, e, e})), tlv(0x30, n), join({n, e}),
           join({tlv(0x30, join({n, e})), {0x05, 0x00}})}) {
    const Bytes bad = with_tail(der, 1, outer_public(pub));
    GCERT_Pkcs8 parsed;
    EXPECT_EQ(gcert_pkcs8_parse(bad.data(), bad.size(), &parsed), GCERT_ERR_CORRUPT);
    EXPECT_EQ(parsed.n, nullptr);
  }
}

/* An elliptic-curve file may give its point twice, inside the ECPrivateKey and
 * after it: each must be the scalar's, in whichever form it is written. */
TEST(Pkcs8Tail, BothEllipticPointsMustBeTheScalars) {
  for (const TestCurve & c : kCurves) {
    SCOPED_TRACE(c.name);
    const Bytes s = scalar_of(c, 1);
    const Bytes mine = xy_of(c, 1);
    const Bytes other = xy_of(c, 2);
    Bytes flipped = compressed(mine);
    flipped[0] ^= 1;
    Bytes bad_y = uncompressed(mine);
    bad_y[bad_y.size() - 2] ^= 1; /* the right x and parity, the wrong y */
    Bytes hybrid = uncompressed(mine);
    hybrid[0] = static_cast<unsigned char>(6 | (mine.back() & 1));
    const Bytes none;
    const Bytes good[] = {uncompressed(mine), compressed(mine)};
    const Bytes wrong[] = {uncompressed(other), compressed(other), flipped, bad_y};
    auto load_with = [&](const Bytes & inside, const Bytes & outside) {
      std::vector<Bytes> tail;
      if (!inside.empty()) {
        tail.push_back(public_key(inside));
      }
      return load_pkcs8(with_tail(pkcs8_of(c, ec_private_key(s, tail)), 1,
          outer_public(outside)));
    };
    for (const Bytes & outside : good) {
      EXPECT_EQ(load_with(none, outside), GCERT_OK);
      for (const Bytes & inside : good) {
        EXPECT_EQ(load_with(inside, outside), GCERT_OK);
      }
      for (const Bytes & inside : wrong) {
        EXPECT_EQ(load_with(inside, outside), GCERT_ERR_CORRUPT);
      }
    }
    for (const Bytes & outside : wrong) {
      EXPECT_EQ(load_with(none, outside), GCERT_ERR_CORRUPT);
      for (const Bytes & inside : good) {
        EXPECT_EQ(load_with(inside, outside), GCERT_ERR_CORRUPT);
      }
    }
    EXPECT_EQ(load_with(none, hybrid), GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(load_with(uncompressed(mine), hybrid), GCERT_ERR_UNSUPPORTED);
  }
}

/* X25519, X448 and Ed448 keys are not read, whatever follows them. */
TEST(Pkcs8Tail, OtherEdwardsAndMontgomeryKeysStayUnsupported) {
  for (unsigned char id : {0x6e, 0x6f, 0x71}) {
    const size_t n = id == 0x6e ? 32 : (id == 0x6f ? 56 : 57);
    const Bytes der = tlv(0x30, join({tlv(0x02, {0}), tlv(0x30, tlv(0x06, {0x2b, 0x65, id})),
        tlv(0x04, tlv(0x04, Bytes(n, 7)))}));
    EXPECT_EQ(load_pkcs8(der), GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(load_pkcs8(with_tail(der, 1, outer_public(Bytes(n, 9)))), GCERT_ERR_UNSUPPORTED);
  }
}

/* The other forms OpenSSL 3.5 writes a P-curve key in, made from the fixtures
 * by tools/make-key-fixtures.sh. */
TEST(Pkcs8Ec, TheFormsOpenSslWrites) {
  const struct {
    const char * form;
    GCERT_Result want;
  } forms[] = {
    {"compressed.legacy", GCERT_OK},
    {"compressed.pk8", GCERT_OK},
    {"nopub.legacy", GCERT_OK},
    {"hybrid.legacy", GCERT_ERR_UNSUPPORTED},
    {"explicit.legacy", GCERT_ERR_UNSUPPORTED},
    {"explicit.pk8", GCERT_ERR_UNSUPPORTED},
  };
  /* What "openssl ecparam -genkey" puts before the key: the named curve. */
  const char * curves[] = {"p256", "p384", "p521"};
  for (size_t i = 0; i < 3; i++) {
    const std::string dir = gsectest::data_dir() + "/keys/" + curves[i];
    const Bytes cert = slurp(dir + ".cert.der");
    GCERT_X509 view;
    ASSERT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
    for (const auto & f : forms) {
      SCOPED_TRACE(dir + " " + f.form);
      const Bytes pem = slurp(dir + "." + f.form + ".pem");
      size_t n = 0;
      std::vector<char> parameters(256);
      const Bytes named = tlv(0x06, kCurves[i].oid);
      ASSERT_EQ(gcert_pem_encode("EC PARAMETERS", named.data(), named.size(),
          parameters.data(), parameters.size(), &n), GCERT_OK);
      Bytes preceded(parameters.begin(), parameters.begin() + static_cast<std::ptrdiff_t>(n));
      preceded.insert(preceded.end(), pem.begin(), pem.end());
      for (const Bytes * file : {&pem, static_cast<const Bytes *>(&preceded)}) {
        GCERT_Key * k = nullptr;
        EXPECT_EQ(gcert_key_from_pem(nullptr, file->data(), file->size(), nullptr, 0, nullptr, &k),
            f.want);
        if (f.want == GCERT_OK) {
          EXPECT_EQ(gcert_key_matches(k, &view), GCERT_OK);
        }
        gcert_key_free(k);
      }
    }
  }
}

TEST(Pkcs8, EncryptedIsUnsupported) {
  std::string pem = text("enc.pem");
  unsigned char der[512];
  size_t n = 0;
  GCERT_Pkcs8 parsed;
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, sizeof der, &n,
      nullptr, 0), GCERT_OK);
  EXPECT_EQ(gcert_pkcs8_parse(der, n, &parsed), GCERT_ERR_UNSUPPORTED);
}

TEST(Pem, CertificateRoundTrip) {
  auto der = load("p256-leaf.der");
  std::string pem = text("p256-leaf.pem");
  unsigned char back[1024];
  size_t n = 0;
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), back, sizeof back, &n,
      nullptr, 0), GCERT_OK);
  ASSERT_EQ(n, der.size());
  EXPECT_EQ(std::memcmp(back, der.data(), n), 0);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
