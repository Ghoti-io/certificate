/**
 * @file
 *
 * X.509 parse, path validation, and hostname matching against OpenSSL chains.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "pki.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> load(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return std::vector<unsigned char>(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

const int64_t kInside = 1600000000;

} /* namespace */

TEST(X509, P256LeafSignedByItsCa) {
  auto ca = load("p256-ca.der");
  auto leaf = load("p256-leaf.der");
  GCERT_X509 parsed;
  ASSERT_EQ(gcert_x509_parse(leaf.data(), leaf.size(), &parsed), GCERT_OK);
  EXPECT_EQ(parsed.key, GCERT_X509_P256);
  EXPECT_EQ(parsed.point_len, 64u);
  EXPECT_EQ(parsed.dns_san, 1);
  EXPECT_LT(parsed.not_before, kInside);
  EXPECT_GT(parsed.not_after, kInside);
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), kInside, 0), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), parsed.not_before - 1, 0), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), parsed.not_after + 1, 0), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "www.example.com", 15), GCERT_OK);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "WWW.EXAMPLE.COM", 15), GCERT_OK);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "other.example.com", 17),
      GCERT_ERR_MISMATCH);
}

TEST(X509, FlippedSignatureFails) {
  auto ca = load("p256-ca.der");
  auto leaf = load("p256-leaf.der");
  leaf.back() ^= 0x01;
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), kInside, 0), GCERT_ERR_MISMATCH);
}

TEST(X509, IntermediateMustBeACa) {
  auto ca = load("p256-ca.der");
  auto mid = load("p256-mid.der");
  auto leaf = load("p256-mid-leaf.der");
  auto noca = load("p256-noca.der");
  auto nleaf = load("p256-noca-leaf.der");
  const void * mids[] = {mid.data()};
  size_t lens[] = {mid.size()};
  EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), mids, lens, 1,
      ca.data(), ca.size(), kInside, 0), GCERT_OK);
  mids[0] = noca.data();
  lens[0] = noca.size();
  EXPECT_EQ(gcert_x509_path(nleaf.data(), nleaf.size(), mids, lens, 1,
      ca.data(), ca.size(), kInside, 0), GCERT_ERR_MISMATCH);
}

TEST(X509, ExplicitCaFalseAnchorIsRejected) {
  auto bad = load("ca-false.der");
  EXPECT_EQ(gcert_x509_path(bad.data(), bad.size(), nullptr, nullptr, 0,
      bad.data(), bad.size(), kInside, 0), GCERT_ERR_MISMATCH);
}

TEST(X509, NameConstraintAndWildcard) {
  auto ca = load("nc-ca.der");
  auto ok = load("nc-ok.der");
  auto bad = load("nc-bad.der");
  auto wild_ca = load("p256-ca.der");
  auto wild = load("wild.der");
  GCERT_X509 parsed;
  EXPECT_EQ(gcert_x509_path(ok.data(), ok.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), kInside, 0), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(bad.data(), bad.size(), nullptr, nullptr, 0,
      ca.data(), ca.size(), kInside, 0), GCERT_ERR_MISMATCH);
  ASSERT_EQ(gcert_x509_parse(wild.data(), wild.size(), &parsed), GCERT_OK);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "www.example.com", 15), GCERT_OK);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "example.com", 11), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "a.b.example.com", 15),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_path(wild.data(), wild.size(), nullptr, nullptr, 0,
      wild_ca.data(), wild_ca.size(), kInside, 0), GCERT_OK);
}

TEST(X509, RsaEd25519P384AndP521) {
  struct {
    const char * ca;
    const char * leaf;
    uint32_t key;
    size_t point;
  } rows[] = {
    {"rsa-ca.der", "rsa-leaf.der", GCERT_X509_RSA, 0},
    {"ed-ca.der", "ed-leaf.der", GCERT_X509_ED25519, 32},
    {"p384-ca.der", "p384-leaf.der", GCERT_X509_P384, 96},
    {"p521-ca.der", "p521-leaf.der", GCERT_X509_P521, 132},
  };
  for (const auto & row : rows) {
    auto ca = load(row.ca);
    auto leaf = load(row.leaf);
    GCERT_X509 parsed;
    ASSERT_EQ(gcert_x509_parse(leaf.data(), leaf.size(), &parsed), GCERT_OK)
        << row.leaf;
    EXPECT_EQ(parsed.key, row.key) << row.leaf;
    if (row.point != 0) {
      EXPECT_EQ(parsed.point_len, row.point) << row.leaf;
    }
    /* The instant comes from the leaf: tools/make-fixtures.sh dates a pair
     * from the day it runs. */
    EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
        ca.data(), ca.size(), parsed.not_before + 60, 0), GCERT_OK) << row.leaf;
  }
}

TEST(X509, SerialSpkiAndKeyBitsAreExposed) {
  /* leaf.der's serial is the one leaf.crl lists (see test_crl.cpp). */
  static const unsigned char serial[] = {
    0x1d, 0xf0, 0x17, 0x04, 0x5e, 0xa3, 0x08, 0x80, 0x5b, 0x21,
    0x9a, 0x09, 0x22, 0xc6, 0xe6, 0xb4, 0x83, 0xc3, 0x15, 0x50
  };
  auto der = load("leaf.der");
  GCERT_X509 c;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  ASSERT_EQ(c.serial_len, sizeof serial);
  EXPECT_EQ(std::memcmp(c.serial, serial, sizeof serial), 0);
  /* The SPKI is a SEQUENCE inside the certificate, and ends with the key bits. */
  ASSERT_NE(c.spki, nullptr);
  EXPECT_GE(c.spki, der.data());
  EXPECT_LE(c.spki + c.spki_len, der.data() + der.size());
  EXPECT_EQ(c.spki[0], 0x30);
  ASSERT_NE(c.key_bits, nullptr);
  EXPECT_EQ(c.key_bits + c.key_bits_len, c.spki + c.spki_len);
  /* RSAPublicKey is a SEQUENCE; a curve key's bits begin with 0x04. */
  EXPECT_EQ(c.key_bits[0], c.key == GCERT_X509_RSA ? 0x30 : 0x04);
  auto rsa = load("sha1-ca.der");
  GCERT_X509 r;
  ASSERT_EQ(gcert_x509_parse(rsa.data(), rsa.size(), &r), GCERT_OK);
  ASSERT_EQ(r.key, GCERT_X509_RSA);
  EXPECT_EQ(r.key_bits[0], 0x30);
  /* For a curve key the bits are the point, with its 0x04 prefix; for Ed25519, the key. */
  auto ed = load("ed-leaf.der");
  GCERT_X509 e;
  ASSERT_EQ(gcert_x509_parse(ed.data(), ed.size(), &e), GCERT_OK);
  ASSERT_EQ(e.key_bits_len, 32u);
  EXPECT_EQ(std::memcmp(e.key_bits, e.point, 32), 0);
  auto ec = load("p256-leaf.der");
  GCERT_X509 p;
  ASSERT_EQ(gcert_x509_parse(ec.data(), ec.size(), &p), GCERT_OK);
  ASSERT_EQ(p.key_bits_len, 65u);
  EXPECT_EQ(p.key_bits[0], 0x04);
  EXPECT_EQ(std::memcmp(p.key_bits + 1, p.point, 64), 0);
}

TEST(X509, EveryCurveSignsWithAnyOfTheHashes) {
  struct {
    const char * name;
    uint32_t key;
    uint32_t hash;
  } rows[] = {
    {"ec-p256-sha384", GCERT_X509_P256, GSEC_RSA_SHA384},
    {"ec-p256-sha512", GCERT_X509_P256, GSEC_RSA_SHA512},
    {"ec-p384-sha256", GCERT_X509_P384, GSEC_RSA_SHA256},
    {"ec-p384-sha512", GCERT_X509_P384, GSEC_RSA_SHA512},
    {"ec-p521-sha256", GCERT_X509_P521, GSEC_RSA_SHA256},
    {"ec-p521-sha384", GCERT_X509_P521, GSEC_RSA_SHA384},
    {"ec-p521-sha512", GCERT_X509_P521, GSEC_RSA_SHA512},
  };
  auto own256 = load("ca.der");
  auto own384 = load("p384-ca.der");
  auto own521 = load("p521-ca.der");
  for (const auto & row : rows) {
    SCOPED_TRACE(row.name);
    auto ca = load((std::string(row.name) + "-ca.der").c_str());
    auto leaf = load((std::string(row.name) + "-leaf.der").c_str());
    GCERT_X509 issuer;
    GCERT_X509 parsed;
    ASSERT_EQ(gcert_x509_parse(ca.data(), ca.size(), &issuer), GCERT_OK);
    ASSERT_EQ(gcert_x509_parse(leaf.data(), leaf.size(), &parsed), GCERT_OK);
    EXPECT_EQ(issuer.key, row.key);
    EXPECT_EQ(parsed.sig_key, GCERT_X509_ECDSA);
    EXPECT_EQ(parsed.sig_hash, row.hash);
    EXPECT_EQ(gcert_x509_signed_by(&parsed, &issuer), GCERT_OK);
    EXPECT_EQ(gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0,
        ca.data(), ca.size(), parsed.not_before + 60, 0), GCERT_OK);
    /* The hash is part of what is signed, and so is every byte. */
    GCERT_X509 other = parsed;
    other.sig_hash = row.hash == GSEC_RSA_SHA256 ? GSEC_RSA_SHA384 :
        GSEC_RSA_SHA256;
    EXPECT_EQ(gcert_x509_signed_by(&other, &issuer), GCERT_ERR_MISMATCH);
    other.sig_hash = GSEC_RSA_SHA1;
    EXPECT_EQ(gcert_x509_signed_by(&other, &issuer), GCERT_ERR_UNSUPPORTED);
    leaf[leaf.size() - 1] ^= 1u;
    ASSERT_EQ(gcert_x509_parse(leaf.data(), leaf.size(), &parsed), GCERT_OK);
    EXPECT_EQ(gcert_x509_signed_by(&parsed, &issuer), GCERT_ERR_MISMATCH);
    /* Another issuer, on each curve. A wider r or s is not below a narrower
     * curve's order, and that is a mismatch and not a short read. */
    for (const auto & der : {own256, own384, own521}) {
      ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &issuer), GCERT_OK);
      EXPECT_EQ(gcert_x509_signed_by(&parsed, &issuer), GCERT_ERR_MISMATCH);
    }
  }
}

TEST(X509, ARootWhoseHashIsNotItsCurvesVerifies) {
  /* The SSL.com ECC root, which is public: a P-384 key whose own signature is
   * ecdsa-with-SHA256 (SHA-256 fingerprint 3417bb06 cc6007da 1b961c92 0b8ab4ce
   * 3fad820e 4aa30b9a cbc4a74e bdcebc65). ECDSA does not tie the curve to the
   * digest. 3 of the 150 roots in Debian's bundle are like this, and they were
   * unsupported while a digest implied a curve. */
  auto der = load("ssl-com-ecc-root-p384-sha256.der");
  GCERT_X509 parsed;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed), GCERT_OK);
  EXPECT_EQ(parsed.key, GCERT_X509_P384);
  EXPECT_EQ(parsed.sig_hash, GSEC_RSA_SHA256);
  EXPECT_EQ(gcert_x509_signed_by(&parsed, &parsed), GCERT_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/* A signature is whole octets. Each certificate here has a signature whose
 * last bit is 0, so declaring one unused bit leaves a well-formed DER BIT
 * STRING of the same bytes, which would verify if it were read. */
TEST(X509, ASignatureDeclaringUnusedBitsIsRefused) {
  pki::Spec spec;
  std::vector<unsigned char> der;
  for (spec.serial = 1; spec.serial < 64; spec.serial++) {
    der = pki::issue(spec);
    if ((der.back() & 1u) == 0) {
      break;
    }
  }
  ASSERT_EQ(der.back() & 1u, 0u);
  GCERT_X509 parsed;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed), GCERT_OK);
  /* The unused-bits octet comes before the 64 of an Ed25519 signature. */
  ASSERT_EQ(der[der.size() - 65u], 0u);
  der[der.size() - 65u] = 1;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed), GCERT_ERR_CORRUPT);
}

/* A public key is whole octets too. The key's last bit is cleared first, so
 * that one unused bit is well-formed DER over it; parsing does not check the
 * signature that the edit breaks. */
TEST(X509, ASubjectPublicKeyDeclaringUnusedBitsIsRefused) {
  std::vector<unsigned char> der = pki::issue(pki::Spec{});
  /* An Ed25519 SubjectPublicKeyInfo, up to and with the unused-bits octet. */
  const unsigned char head[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b,
      0x65, 0x70, 0x03, 0x21, 0x00};
  auto at = std::search(der.begin(), der.end(), std::begin(head),
      std::end(head));
  ASSERT_NE(at, der.end());
  unsigned char * key = &*at + sizeof head;
  key[31] &= 0xfeu;
  GCERT_X509 parsed;
  ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed), GCERT_OK);
  key[-1] = 1;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed),
      GCERT_ERR_CORRUPT);
}

/* An Ed25519 signature is 64 bytes. A certificate whose signatureValue is any
 * other length does not verify: longer was read as far as the 64 and accepted,
 * shorter was read past its end. Each copy is exactly sized, so that the
 * sanitizer build sees an over-read. */
TEST(X509, AnEd25519SignatureOfAnotherLengthDoesNotVerify) {
  auto ca = load("ed-ca.der");
  auto leaf = load("ed-leaf.der");
  GCERT_X509 parsed;
  GCERT_X509 issuer;
  ASSERT_EQ(gcert_x509_parse(ca.data(), ca.size(), &issuer), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(leaf.data(), leaf.size(), &parsed), GCERT_OK);
  ASSERT_EQ(parsed.sig_len, 64u);
  ASSERT_EQ(gcert_x509_signed_by(&parsed, &issuer), GCERT_OK);
  for (size_t length : {size_t{0}, size_t{1}, size_t{63}, size_t{65}}) {
    std::vector<unsigned char> sig(length);
    for (size_t i = 0; i < length; i++) {
      sig[i] = i < 64 ? parsed.sig[i] : 0;
    }
    GCERT_X509 other = parsed;
    other.sig = length != 0 ? sig.data() : parsed.sig;
    other.sig_len = length;
    EXPECT_EQ(gcert_x509_signed_by(&other, &issuer), GCERT_ERR_MISMATCH) << length;
  }
}
