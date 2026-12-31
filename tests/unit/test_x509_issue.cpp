/**
 * @file
 *
 * A certificate this library builds and then validates itself.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdint>
#include <cstring>

namespace {

const unsigned char kName[] = {
  0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03,
  0x0c, 0x02, 0x63, 0x61
};

/* The 512-bit key from tests/data/vectors/rsa_private.vec. */
/* 2048 bits, because gcert_x509_path refuses an RSA key in a chain below
 * GCERT_X509_RSA_MIN_BITS. The 512-bit key this test used to sign with is
 * still what the RSA primitive tests and the self-test use: there the
 * point is the arithmetic, not a trust decision. */
const unsigned char kRsaN[] = {
  0xd4, 0x9e, 0x91, 0xde, 0x3c, 0x48, 0x5e, 0x02, 0xca, 0x9b, 0x60, 0x29,
  0x5d, 0xa4, 0x53, 0xd0, 0x80, 0xa8, 0x8c, 0xb0, 0xfe, 0x57, 0x47, 0x09,
  0x9c, 0x27, 0x4a, 0x30, 0x27, 0x65, 0xaf, 0x57, 0x99, 0x21, 0x8b, 0xf4,
  0xc4, 0x5c, 0x39, 0xf5, 0x7b, 0x3b, 0x01, 0x2c, 0x8f, 0x98, 0x00, 0x74,
  0x78, 0x7c, 0x7e, 0x26, 0x96, 0x00, 0x39, 0xc0, 0xb5, 0x8c, 0x65, 0x4e,
  0x29, 0xac, 0xbe, 0xbf, 0x64, 0x71, 0x2d, 0x6a, 0x3b, 0xc1, 0x2e, 0xf3,
  0x57, 0xe4, 0x0c, 0x84, 0x54, 0xd8, 0x17, 0xb6, 0x15, 0x16, 0x3c, 0xe1,
  0x1b, 0xf1, 0x2a, 0x05, 0xb6, 0xae, 0xc2, 0x7e, 0x18, 0x61, 0xb1, 0xfb,
  0x1b, 0xf6, 0x55, 0xae, 0x07, 0xea, 0x63, 0x3e, 0x64, 0xb6, 0xe2, 0xac,
  0x33, 0x6a, 0xe8, 0x8b, 0x4d, 0x59, 0x4d, 0xdb, 0x26, 0x9f, 0x39, 0x20,
  0x6e, 0xb1, 0x9f, 0x21, 0xf2, 0xdc, 0xd4, 0x0d, 0xb9, 0x88, 0x00, 0x28,
  0x0d, 0x68, 0x06, 0xf4, 0x7e, 0x59, 0x13, 0x14, 0x1e, 0x7a, 0x30, 0xed,
  0x63, 0x3e, 0xa2, 0x1e, 0x0a, 0x83, 0xb6, 0xab, 0xb7, 0x10, 0x1a, 0x5a,
  0x52, 0xc3, 0x48, 0x49, 0xa8, 0xcb, 0x9c, 0x19, 0xdc, 0x89, 0x7a, 0x41,
  0xdc, 0x49, 0x31, 0x60, 0x90, 0x41, 0xd7, 0x34, 0xaf, 0x26, 0xc1, 0x66,
  0x23, 0x05, 0x90, 0xef, 0x5a, 0xb5, 0xa7, 0xbb, 0xc0, 0x65, 0x8b, 0x85,
  0x0b, 0x91, 0x3c, 0xdf, 0x76, 0x00, 0xba, 0xa1, 0xd1, 0x54, 0x0b, 0xb9,
  0x5f, 0x4d, 0x70, 0x7b, 0xb7, 0x8e, 0x0c, 0x2d, 0x8c, 0x49, 0x14, 0xe0,
  0x29, 0x69, 0x4c, 0xd2, 0xc9, 0x3a, 0x40, 0xf9, 0x1c, 0x2b, 0xd5, 0xf6,
  0x83, 0x7d, 0x06, 0x56, 0xa7, 0xe5, 0xe2, 0x46, 0x1d, 0x74, 0x31, 0x20,
  0x31, 0x77, 0x6d, 0x40, 0x17, 0xad, 0xa5, 0xc5, 0x61, 0xd5, 0x61, 0x5f,
  0x8c, 0xd5, 0xe1, 0x47
};
const unsigned char kRsaE[] = {0x01, 0x00, 0x01};
const unsigned char kRsaD[] = {
  0x55, 0x4b, 0xee, 0x01, 0xe5, 0x56, 0x34, 0xdc, 0xd2, 0xd2, 0x25, 0x70,
  0x42, 0xe0, 0x5f, 0x3d, 0x78, 0xb7, 0xe5, 0x85, 0x45, 0xeb, 0xd6, 0x94,
  0x4c, 0xe0, 0x58, 0x3b, 0x5c, 0x3a, 0xc7, 0x6e, 0x91, 0x80, 0xab, 0x48,
  0x7d, 0x13, 0xf0, 0xae, 0x82, 0x0a, 0xe8, 0x4c, 0x2b, 0xa9, 0x13, 0x99,
  0xa6, 0x12, 0x6f, 0x7b, 0x64, 0x56, 0xdf, 0xd4, 0x67, 0x20, 0xd5, 0x2d,
  0x57, 0xbb, 0xb4, 0xe4, 0x4c, 0x53, 0xb9, 0x1f, 0xf2, 0xab, 0xeb, 0xfd,
  0x74, 0xa7, 0x88, 0xbb, 0xf7, 0xdb, 0x9f, 0x1b, 0x8d, 0x77, 0x17, 0xe2,
  0x49, 0x16, 0xe5, 0x40, 0x58, 0x8a, 0xe0, 0x7c, 0xbc, 0xa4, 0x48, 0xc6,
  0x0f, 0xf0, 0x31, 0x6c, 0x39, 0x41, 0xb7, 0x21, 0xbb, 0x3e, 0xc1, 0x4d,
  0xca, 0xec, 0xdb, 0x30, 0xb3, 0x4d, 0x9d, 0xd5, 0xca, 0xb7, 0x3a, 0xb0,
  0x3f, 0xa8, 0x23, 0x4a, 0x77, 0xc7, 0x4e, 0x8c, 0x1d, 0xbc, 0xd5, 0x59,
  0x01, 0x39, 0x27, 0x7b, 0x73, 0xba, 0x72, 0x52, 0xf3, 0x0b, 0xea, 0xf9,
  0x31, 0x74, 0xc9, 0xfc, 0xa7, 0x5e, 0xbd, 0x2e, 0xe9, 0x4b, 0xe3, 0x72,
  0x08, 0x1f, 0x6b, 0x3b, 0x05, 0x16, 0x9c, 0x90, 0x68, 0xba, 0x88, 0xb6,
  0x7a, 0x87, 0x1b, 0x41, 0x01, 0xf4, 0x21, 0x58, 0xba, 0xc1, 0x62, 0xf6,
  0xc2, 0xdc, 0x53, 0xbc, 0x6f, 0xf3, 0x51, 0x4e, 0x83, 0x82, 0xad, 0x8c,
  0x21, 0x0c, 0x8a, 0x32, 0x07, 0x37, 0xd0, 0x07, 0x71, 0x0f, 0x70, 0xb4,
  0x90, 0x11, 0x94, 0xc8, 0xb4, 0xcc, 0x1b, 0xee, 0x6f, 0x62, 0xfe, 0xfd,
  0xde, 0xf2, 0xd2, 0x74, 0x7d, 0x8a, 0xa7, 0x6f, 0x61, 0x93, 0xd2, 0x0a,
  0x9b, 0xbe, 0x76, 0x53, 0xb2, 0x0c, 0x95, 0x1f, 0x2f, 0x5f, 0xbd, 0xc1,
  0xd9, 0x27, 0xea, 0xa5, 0x5e, 0x92, 0xed, 0x8d, 0xe5, 0xcf, 0x1a, 0x27,
  0xab, 0x2e, 0x17, 0x2d
};

const int64_t kNotBefore = 1577836800;
const int64_t kNotAfter = 1893456000;
const int64_t kInside = 1600000000;

void expect_zeros(const unsigned char * p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    EXPECT_EQ(p[i], 0);
  }
}

void expect_self_signed(uint32_t key, const unsigned char * point,
    size_t point_len, const GCERT_X509_Signer * signer) {
  unsigned char serial[1] = {0x01};
  unsigned char der[4096];
  size_t n = 0;
  GCERT_X509_Tbs tbs;
  GCERT_X509 parsed;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = kName;
  tbs.issuer_len = sizeof kName;
  tbs.subject = kName;
  tbs.subject_len = sizeof kName;
  tbs.not_before = kNotBefore;
  tbs.not_after = kNotAfter;
  tbs.serial = serial;
  tbs.serial_len = 1;
  tbs.subject_key = key;
  tbs.point = point;
  tbs.point_len = point_len;
  tbs.n = signer->n;
  tbs.n_len = signer->n_len;
  tbs.e = signer->e;
  tbs.e_len = signer->e_len;
  tbs.ca = 1;
  tbs.dns = "ca.example";
  tbs.dns_len = 10;
  ASSERT_EQ(gcert_x509_issue(&tbs, signer, der, sizeof der, &n), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(der, n, &parsed), GCERT_OK);
  EXPECT_EQ(parsed.key, key);
  EXPECT_EQ(parsed.ca, 1);
  EXPECT_EQ(parsed.dns_san, 1);
  EXPECT_EQ(parsed.not_before, kNotBefore);
  EXPECT_EQ(parsed.not_after, kNotAfter);
  EXPECT_EQ(gcert_x509_signed_by(&parsed, &parsed), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(der, n, nullptr, nullptr, 0, der, n, kInside, 0),
      GCERT_OK);
  EXPECT_EQ(gcert_x509_hostname(&parsed, "ca.example", 10), GCERT_OK);
}

} /* namespace */

TEST(X509Issue, SelfSignedP256Validates) {
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char point[GSEC_ECDSA_P256_PUBLIC_LEN];
  GCERT_X509_Signer signer;
  std::memset(scalar, 0, sizeof scalar);
  scalar[sizeof scalar - 1] = 1;
  ASSERT_EQ(gsec_ecdsa_p256_public(scalar, point), GSEC_OK);
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_P256;
  signer.d = scalar;
  signer.d_len = sizeof scalar;
  expect_self_signed(GCERT_X509_P256, point, sizeof point, &signer);
}

TEST(X509Issue, SelfSignedP384Validates) {
  unsigned char scalar[GSEC_ECDSA_P384_LEN];
  unsigned char point[GSEC_ECDSA_P384_PUBLIC_LEN];
  GCERT_X509_Signer signer;
  std::memset(scalar, 0, sizeof scalar);
  scalar[sizeof scalar - 1] = 1;
  ASSERT_EQ(gsec_ecdsa_p384_public(scalar, point), GSEC_OK);
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_P384;
  signer.d = scalar;
  signer.d_len = sizeof scalar;
  expect_self_signed(GCERT_X509_P384, point, sizeof point, &signer);
}

TEST(X509Issue, SelfSignedP521Validates) {
  unsigned char scalar[GSEC_ECDSA_P521_LEN];
  unsigned char point[GSEC_ECDSA_P521_PUBLIC_LEN];
  GCERT_X509_Signer signer;
  std::memset(scalar, 0, sizeof scalar);
  scalar[sizeof scalar - 1] = 1;
  ASSERT_EQ(gsec_ecdsa_p521_public(scalar, point), GSEC_OK);
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_P521;
  signer.d = scalar;
  signer.d_len = sizeof scalar;
  expect_self_signed(GCERT_X509_P521, point, sizeof point, &signer);
}

TEST(X509Issue, SelfSignedEd25519Validates) {
  unsigned char seed[GSEC_ED25519_LEN];
  unsigned char point[GSEC_ED25519_LEN];
  GCERT_X509_Signer signer;
  std::memset(seed, 0, sizeof seed);
  seed[sizeof seed - 1] = 1;
  ASSERT_EQ(gsec_ed25519_public(seed, point), GSEC_OK);
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_ED25519;
  signer.d = seed;
  signer.d_len = sizeof seed;
  expect_self_signed(GCERT_X509_ED25519, point, sizeof point, &signer);
}

TEST(X509Issue, SelfSignedRsaValidates) {
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_RSA;
  signer.hash = GSEC_RSA_SHA256;
  signer.n = kRsaN;
  signer.n_len = sizeof kRsaN;
  signer.e = kRsaE;
  signer.e_len = sizeof kRsaE;
  signer.d = kRsaD;
  signer.d_len = sizeof kRsaD;
  expect_self_signed(GCERT_X509_RSA, nullptr, 0, &signer);
}

TEST(X509Issue, FailureWipesTheBuffer) {
  unsigned char buf[64];
  size_t n = 99;
  GCERT_X509_Tbs tbs;
  GCERT_X509_Signer signer;
  unsigned char scalar[GSEC_ECDSA_P256_LEN];
  unsigned char point[GSEC_ECDSA_P256_PUBLIC_LEN];

  EXPECT_EQ(gcert_x509_issue(nullptr, nullptr, nullptr, sizeof buf, &n),
      GCERT_ERR_INVALID);
  EXPECT_EQ(n, 99u);

  std::memset(buf, 0xa5, sizeof buf);
  EXPECT_EQ(gcert_x509_issue(nullptr, nullptr, buf, sizeof buf, nullptr),
      GCERT_ERR_INVALID);
  expect_zeros(buf, sizeof buf);
  EXPECT_EQ(n, 99u);

  std::memset(buf, 0xa5, sizeof buf);
  std::memset(&tbs, 0, sizeof tbs);
  std::memset(&signer, 0, sizeof signer);
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, buf, sizeof buf, &n),
      GCERT_ERR_INVALID);
  expect_zeros(buf, sizeof buf);
  EXPECT_EQ(n, 99u);

  std::memset(scalar, 0, sizeof scalar);
  scalar[sizeof scalar - 1] = 1;
  ASSERT_EQ(gsec_ecdsa_p256_public(scalar, point), GSEC_OK);
  std::memset(&tbs, 0, sizeof tbs);
  std::memset(&signer, 0, sizeof signer);
  tbs.issuer = kName;
  tbs.issuer_len = sizeof kName;
  tbs.subject = kName;
  tbs.subject_len = sizeof kName;
  tbs.not_before = kNotBefore;
  tbs.not_after = kNotAfter;
  tbs.serial = scalar;
  tbs.serial_len = 1;
  tbs.subject_key = GCERT_X509_P256;
  tbs.point = point;
  tbs.point_len = sizeof point;
  signer.key = GCERT_X509_P256;
  signer.d = scalar;
  signer.d_len = sizeof scalar;
  std::memset(buf, 0xa5, sizeof buf);
  n = 99;
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, buf, sizeof buf, &n),
      GCERT_ERR_LIMIT);
  expect_zeros(buf, sizeof buf);
  EXPECT_EQ(n, 99u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/* ---- RSASSA-PSS ------------------------------------------------------- */

namespace {

GCERT_PssParams params(uint32_t hash, uint32_t mgf_hash, size_t salt_len) {
  GCERT_PssParams p;
  p.hash = hash;
  p.mgf_hash = mgf_hash;
  p.salt_len = salt_len;
  return p;
}

/* A self-signed CA over the test RSA key, not yet issued. */
struct Pss {
  unsigned char serial[1] = {0x01};
  unsigned char der[4096];
  size_t n = 0;
  GCERT_X509_Tbs tbs;
  GCERT_X509_Signer signer;
  GCERT_X509 parsed;

  Pss(uint32_t subject, uint32_t signing) {
    std::memset(&tbs, 0, sizeof tbs);
    std::memset(&signer, 0, sizeof signer);
    tbs.issuer = kName;
    tbs.issuer_len = sizeof kName;
    tbs.subject = kName;
    tbs.subject_len = sizeof kName;
    tbs.not_before = kNotBefore;
    tbs.not_after = kNotAfter;
    tbs.serial = serial;
    tbs.serial_len = 1;
    tbs.subject_key = subject;
    tbs.n = kRsaN;
    tbs.n_len = sizeof kRsaN;
    tbs.e = kRsaE;
    tbs.e_len = sizeof kRsaE;
    tbs.ca = 1;
    signer.key = signing;
    signer.hash = GSEC_RSA_SHA256;
    signer.n = kRsaN;
    signer.n_len = sizeof kRsaN;
    signer.e = kRsaE;
    signer.e_len = sizeof kRsaE;
    signer.d = kRsaD;
    signer.d_len = sizeof kRsaD;
  }
  GCERT_Result issue() {
    n = 0;
    GCERT_Result r = gcert_x509_issue(&tbs, &signer, der, sizeof der, &n);
    if (r != GCERT_OK) {
      expect_zeros(der, sizeof der);
      return r;
    }
    return gcert_x509_parse(der, n, &parsed);
  }
  GCERT_Result path() {
    return gcert_x509_path(der, n, nullptr, nullptr, 0, der, n, kInside, 0);
  }
};

void expect_signature(const Pss & c, uint32_t hash, uint32_t mgf, size_t salt) {
  EXPECT_EQ(c.parsed.sig_key, GCERT_X509_RSA_PSS);
  EXPECT_EQ(c.parsed.sig_pss.hash, hash);
  EXPECT_EQ(c.parsed.sig_pss.mgf_hash, mgf);
  EXPECT_EQ(c.parsed.sig_pss.salt_len, salt);
  EXPECT_EQ(gcert_x509_signed_by(&c.parsed, &c.parsed), GCERT_OK);
}

bool holds(const Pss & c, const unsigned char * what, size_t len) {
  for (size_t i = 0; i + len <= c.n; i++) {
    if (std::memcmp(c.der + i, what, len) == 0) {
      return true;
    }
  }
  return false;
}

} /* namespace */

TEST(X509IssuePss, AnUnlimitedKeyIsCertifiedWithoutParameters) {
  Pss c(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
  ASSERT_EQ(c.issue(), GCERT_OK);
  EXPECT_EQ(c.parsed.key, GCERT_X509_RSA_PSS);
  EXPECT_EQ(c.parsed.key_pss.hash, 0u);
  expect_signature(c, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32);
  EXPECT_EQ(c.path(), GCERT_OK);
  /* SEQUENCE { id-RSASSA-PSS }, nothing after it: not even a NULL. */
  const unsigned char bare[] = {0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48,
      0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a};
  EXPECT_TRUE(holds(c, bare, sizeof bare));
}

TEST(X509IssuePss, ALimitedKeyStatesItsLimitAndSignsWithinIt) {
  const struct {
    uint32_t hash, mgf;
    size_t salt, want;
  } rows[] = {
    {GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32, 32},
    {GSEC_RSA_SHA384, GSEC_RSA_SHA384, 64, 64},
    /* A shorter limit than the digest: the digest's length is used. */
    {GSEC_RSA_SHA512, GSEC_RSA_SHA256, 20, 64},
    {GSEC_RSA_SHA3_256, GSEC_RSA_SHA3_256, 0, 32},
  };
  for (const auto & row : rows) {
    SCOPED_TRACE(row.hash);
    Pss c(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
    c.tbs.subject_pss = params(row.hash, row.mgf, row.salt);
    c.signer.key_pss = c.tbs.subject_pss;
    c.signer.hash = 0;
    ASSERT_EQ(c.issue(), GCERT_OK);
    EXPECT_EQ(c.parsed.key_pss.hash, row.hash);
    EXPECT_EQ(c.parsed.key_pss.mgf_hash, row.mgf);
    EXPECT_EQ(c.parsed.key_pss.salt_len, row.salt);
    expect_signature(c, row.hash, row.mgf, row.want);
    EXPECT_EQ(c.path(), GCERT_OK);
  }
}

TEST(X509IssuePss, AnRsaKeySignsPssWhenAsked) {
  Pss c(GCERT_X509_RSA, GCERT_X509_RSA);
  c.signer.hash = 0;
  c.signer.sig_pss = params(GSEC_RSA_SHA384, GSEC_RSA_SHA256, 0);
  ASSERT_EQ(c.issue(), GCERT_OK);
  EXPECT_EQ(c.parsed.key, GCERT_X509_RSA);
  expect_signature(c, GSEC_RSA_SHA384, GSEC_RSA_SHA256, 0);
  EXPECT_EQ(c.path(), GCERT_OK);
}

TEST(X509IssuePss, WhatTheSigningKeysLimitForbidsIsNotSigned) {
  const GCERT_PssParams limit = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 40);
  const GCERT_PssParams within = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 41);
  const GCERT_PssParams outside[] = {
    params(GSEC_RSA_SHA384, GSEC_RSA_SHA256, 48),
    params(GSEC_RSA_SHA256, GSEC_RSA_SHA384, 40),
    params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 39),
  };
  /* The subject is another kind of claim: only the signing limit is tried. */
  Pss good(GCERT_X509_RSA, GCERT_X509_RSA_PSS);
  good.signer.key_pss = limit;
  good.signer.sig_pss = within;
  ASSERT_EQ(good.issue(), GCERT_OK);
  expect_signature(good, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 41);
  for (const auto & p : outside) {
    Pss c(GCERT_X509_RSA, GCERT_X509_RSA_PSS);
    c.signer.key_pss = limit;
    c.signer.sig_pss = p;
    c.signer.hash = 0;
    EXPECT_EQ(c.issue(), GCERT_ERR_INVALID);
  }
  Pss other(GCERT_X509_RSA, GCERT_X509_RSA_PSS);
  other.signer.key_pss = limit;
  other.signer.hash = GSEC_RSA_SHA384;
  EXPECT_EQ(other.issue(), GCERT_ERR_INVALID);
}

TEST(X509IssuePss, ASaltMustFitTheModulus) {
  /* 2048 bits: emLen 256, so SHA-256 leaves at most 222. */
  Pss c(GCERT_X509_RSA, GCERT_X509_RSA);
  c.signer.sig_pss = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 222);
  ASSERT_EQ(c.issue(), GCERT_OK);
  expect_signature(c, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 222);
  c.signer.sig_pss.salt_len = 223;
  EXPECT_EQ(c.issue(), GCERT_ERR_INVALID);

  Pss subject(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
  subject.tbs.subject_pss = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 222);
  subject.signer.key_pss = subject.tbs.subject_pss;
  EXPECT_EQ(subject.issue(), GCERT_OK);
  subject.tbs.subject_pss.salt_len = 223;
  subject.signer.key_pss.salt_len = 0;
  EXPECT_EQ(subject.issue(), GCERT_ERR_INVALID);
}

TEST(X509IssuePss, WeakDigestsSignNothing) {
  const GCERT_PssParams weak[] = {
    params(GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20),
    params(GSEC_RSA_SHA256, GSEC_RSA_SHA1, 32),
    params(GSEC_RSA_MD5, GSEC_RSA_MD5, 16),
    params(GSEC_RSA_SHA256, 0, 32),
  };
  for (const auto & p : weak) {
    Pss c(GCERT_X509_RSA, GCERT_X509_RSA);
    c.signer.hash = 0;
    c.signer.sig_pss = p;
    EXPECT_EQ(c.issue(), GCERT_ERR_INVALID);
  }
}

/* RFC 4055 allows a key limited to SHA-1; the path check would refuse all it
 * signed, so none is issued. */
TEST(X509IssuePss, NoKeyIsLimitedToAWeakDigest) {
  const GCERT_PssParams weak[] = {
    params(GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20),
    params(GSEC_RSA_SHA1, GSEC_RSA_SHA256, 20),
    params(GSEC_RSA_SHA256, GSEC_RSA_SHA1, 32),
    params(GSEC_RSA_MD5, GSEC_RSA_MD5, 16),
  };
  unsigned char scalar[GSEC_ECDSA_P256_LEN] = {0};
  scalar[sizeof scalar - 1] = 1;
  for (const auto & p : weak) {
    Pss c(GCERT_X509_RSA_PSS, GCERT_X509_P256);
    std::memset(&c.signer, 0, sizeof c.signer);
    c.signer.key = GCERT_X509_P256;
    c.signer.d = scalar;
    c.signer.d_len = sizeof scalar;
    c.tbs.subject_pss = p;
    EXPECT_EQ(c.issue(), GCERT_ERR_INVALID) << p.hash << " " << p.mgf_hash;
    /* The control: the same request with SHA-256 throughout is issued. */
    c.tbs.subject_pss = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32);
    EXPECT_EQ(c.issue(), GCERT_OK);
  }
}

TEST(X509IssuePss, ParametersGoOnlyWhereTheyMeanSomething) {
  const GCERT_PssParams p = params(GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32);
  Pss subject(GCERT_X509_RSA, GCERT_X509_RSA);
  subject.tbs.subject_pss = p;
  EXPECT_EQ(subject.issue(), GCERT_ERR_INVALID);
  Pss partial(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
  partial.tbs.subject_pss = params(0, 0, 32);
  EXPECT_EQ(partial.issue(), GCERT_ERR_INVALID);
  Pss limit(GCERT_X509_RSA, GCERT_X509_RSA);
  limit.signer.key_pss = p;
  EXPECT_EQ(limit.issue(), GCERT_ERR_INVALID);
  Pss half(GCERT_X509_RSA, GCERT_X509_RSA);
  half.signer.sig_pss = params(0, 0, 32);
  EXPECT_EQ(half.issue(), GCERT_ERR_INVALID);
  Pss disagree(GCERT_X509_RSA, GCERT_X509_RSA);
  disagree.signer.hash = GSEC_RSA_SHA384;
  disagree.signer.sig_pss = p;
  EXPECT_EQ(disagree.issue(), GCERT_ERR_INVALID);
}

TEST(X509IssuePss, AKeysOwnCertificateKeepsItsLimit) {
  /* PKCS#1 v1.5 over itself, from a key the certificate says does PSS only. */
  Pss v15(GCERT_X509_RSA_PSS, GCERT_X509_RSA);
  EXPECT_EQ(v15.issue(), GCERT_ERR_INVALID);
  /* The limit left off the signer is still seen. */
  Pss forgot(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
  forgot.tbs.subject_pss = params(GSEC_RSA_SHA384, GSEC_RSA_SHA384, 48);
  EXPECT_EQ(forgot.issue(), GCERT_ERR_INVALID);
}

TEST(X509IssuePss, KeyUsageMustNameSigning) {
  /* keyUsage, critical: keyEncipherment alone, and digitalSignature alone. */
  const unsigned char encipher[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
      0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x05, 0x20};
  const unsigned char sign[] = {0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
      0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80};
  Pss c(GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS);
  c.tbs.ca = 0;
  c.tbs.extensions = sign;
  c.tbs.extensions_len = sizeof sign;
  EXPECT_EQ(c.issue(), GCERT_OK);
  c.tbs.extensions = encipher;
  c.tbs.extensions_len = sizeof encipher;
  EXPECT_EQ(c.issue(), GCERT_ERR_INVALID);
}
