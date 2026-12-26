/**
 * @file
 *
 * Unencrypted PKCS#8, and the rejection of a password-encrypted key.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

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
  } else {
    out.push_back(0x81);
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
    };
    for (size_t i = 0; i < bad.size(); i++) {
      SCOPED_TRACE(i);
      EXPECT_EQ(load_pkcs8(pkcs8_of(c, ec_private_key(s, bad[i]))), GCERT_ERR_CORRUPT);
      EXPECT_EQ(load_sec1(ec_private_key(s, bad[i])), GCERT_ERR_CORRUPT);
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
