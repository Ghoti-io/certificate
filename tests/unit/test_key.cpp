/**
 * @file
 *
 * Loading private keys and signing and verifying by scheme (key.h), against
 * keys and signatures OpenSSL wrote (tools/make-key-fixtures.sh).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "work_ratio.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/keys/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

struct Case {
  const char * name;
  uint32_t kind;
  struct S {
    GCERT_SigScheme scheme;
    const char * file;
  } schemes[4];
};

const Case kCases[] = {
  {"rsa", GCERT_X509_RSA, {
    {GCERT_SIG_RSA_PKCS1_SHA256, "rsa.pkcs1-sha256.sig"},
    {GCERT_SIG_RSA_PKCS1_SHA384, "rsa.pkcs1-sha384.sig"},
    {GCERT_SIG_RSA_PKCS1_SHA512, "rsa.pkcs1-sha512.sig"},
    {GCERT_SIG_RSA_PSS_SHA256, "rsa.pss-sha256.sig"}}},
  {"p256", GCERT_X509_P256, {{GCERT_SIG_ECDSA_P256_SHA256, "p256.ecdsa-sha256.sig"}}},
  {"p384", GCERT_X509_P384, {{GCERT_SIG_ECDSA_P384_SHA384, "p384.ecdsa-sha384.sig"}}},
  {"ed25519", GCERT_X509_ED25519, {{GCERT_SIG_ED25519, "ed25519.ed25519.sig"}}},
  {"p521", GCERT_X509_P521, {{GCERT_SIG_ECDSA_P521_SHA512, "p521.ecdsa-sha512.sig"}}},
};

struct Loaded {
  GCERT_Key * key = nullptr;
  Bytes cert_der;
  GCERT_X509 cert;
  ~Loaded() { gcert_key_free(key); }
};

void load_case(const Case & c, const std::string & pem_name, Loaded * l) {
  Bytes pem = load(pem_name);
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0, nullptr,
      &l->key), GCERT_OK) << pem_name;
  l->cert_der = load(std::string(c.name) + ".cert.der");
  ASSERT_EQ(gcert_x509_parse(l->cert_der.data(), l->cert_der.size(), &l->cert), GCERT_OK);
}

} /* namespace */

TEST(Key, LoadsEveryKindAndMatchesItsCertificate) {
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    EXPECT_EQ(gcert_key_kind(l.key), c.kind) << c.name;
    EXPECT_EQ(gcert_key_matches(l.key, &l.cert), GCERT_OK) << c.name;
  }
  EXPECT_EQ(gcert_key_kind(nullptr), 0u);
  gcert_key_free(nullptr);
}

namespace {

/* A big-endian magnitude without its leading zero bytes. */
Bytes magnitude(const unsigned char * p, size_t n) {
  while (n > 1 && *p == 0) {
    p++;
    n--;
  }
  return Bytes(p, p + n);
}

/* A certificate for @p pub, issued by a fixed Ed25519 key. */
Bytes issue_for(const GCERT_KeyPublic & pub) {
  static const unsigned char name[] = {0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03,
      0x55, 0x04, 0x03, 0x0c, 0x01, 0x6b};
  static const unsigned char serial[] = {0x01};
  unsigned char seed[32];
  std::memset(seed, 0x5a, sizeof seed);
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = name;
  tbs.issuer_len = sizeof name;
  tbs.subject = name;
  tbs.subject_len = sizeof name;
  tbs.not_before = 1700000000;
  tbs.not_after = 1700000000 + 86400;
  tbs.serial = serial;
  tbs.serial_len = sizeof serial;
  tbs.subject_key = pub.kind;
  tbs.n = pub.n;
  tbs.n_len = pub.n_len;
  tbs.e = pub.e;
  tbs.e_len = pub.e_len;
  tbs.point = pub.point;
  tbs.point_len = pub.point_len;
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_ED25519;
  signer.d = seed;
  signer.d_len = sizeof seed;
  Bytes out(2048);
  size_t n = 0;
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

} /* namespace */

TEST(Key, ThePublicHalfIsTheCertificatesKey) {
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(l.key, &pub), GCERT_OK) << c.name;
    EXPECT_EQ(pub.kind, c.kind) << c.name;
    if (c.kind == GCERT_X509_RSA) {
      ASSERT_NE(pub.n, nullptr);
      ASSERT_NE(pub.e, nullptr);
      EXPECT_EQ(Bytes(pub.n, pub.n + pub.n_len), magnitude(l.cert.n, l.cert.n_len));
      EXPECT_EQ(Bytes(pub.e, pub.e + pub.e_len), magnitude(l.cert.e, l.cert.e_len));
      EXPECT_NE(pub.n[0], 0u);
      EXPECT_EQ(pub.point, nullptr);
      EXPECT_EQ(pub.point_len, 0u);
    } else {
      ASSERT_NE(pub.point, nullptr) << c.name;
      EXPECT_EQ(Bytes(pub.point, pub.point + pub.point_len),
          Bytes(l.cert.point, l.cert.point + l.cert.point_len)) << c.name;
      EXPECT_EQ(pub.n, nullptr);
      EXPECT_EQ(pub.n_len, 0u);
      EXPECT_EQ(pub.e, nullptr);
      EXPECT_EQ(pub.e_len, 0u);
    }
  }
}

TEST(Key, ACertificateIssuedFromThePublicHalfVerifiesTheKeysSignatures) {
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(l.key, &pub), GCERT_OK) << c.name;
    Bytes der = issue_for(pub);
    GCERT_X509 cert;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK) << c.name;
    EXPECT_EQ(gcert_key_matches(l.key, &cert), GCERT_OK) << c.name;
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign(l.key, c.schemes[0].scheme, "msg", 3, sig, sizeof sig, &n),
        GCERT_OK) << c.name;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, c.schemes[0].scheme, "msg", 3, sig, n),
        GCERT_OK) << c.name;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, c.schemes[0].scheme, "msG", 3, sig, n),
        GCERT_ERR_MISMATCH) << c.name;
  }
}

TEST(Key, ThePublicHalfOfNoKeyIsRefused) {
  GCERT_KeyPublic pub;
  std::memset(&pub, 0xa5, sizeof pub);
  EXPECT_EQ(gcert_key_public(nullptr, &pub), GCERT_ERR_INVALID);
  EXPECT_EQ(pub.kind, 0u);
  EXPECT_EQ(pub.n, nullptr);
  EXPECT_EQ(pub.n_len, 0u);
  EXPECT_EQ(pub.e, nullptr);
  EXPECT_EQ(pub.e_len, 0u);
  EXPECT_EQ(pub.point, nullptr);
  EXPECT_EQ(pub.point_len, 0u);
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[3], "ed25519.pk8.pem", &l));
  EXPECT_EQ(gcert_key_public(l.key, nullptr), GCERT_ERR_INVALID);
}

TEST(Key, ALegacyFileIsTheSameKey) {
  for (const char * name : {"rsa", "p256", "p384", "p521"}) {
    const Case * c = nullptr;
    for (const Case & k : kCases) {
      if (std::strcmp(k.name, name) == 0) {
        c = &k;
      }
    }
    ASSERT_NE(c, nullptr);
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(*c, std::string(name) + ".legacy.pem", &l));
    EXPECT_EQ(gcert_key_matches(l.key, &l.cert), GCERT_OK) << name;
  }
}

TEST(Key, ACombinedFileYieldsTheKeyAfterTheCertificate) {
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "combined.pem", &l));
  EXPECT_EQ(gcert_key_matches(l.key, &l.cert), GCERT_OK);
  /* A file with only a certificate has no key. */
  Bytes cert_only;
  {
    Bytes pem = load("combined.pem");
    std::string text(pem.begin(), pem.end());
    text = text.substr(0, text.find("-----BEGIN PRIVATE KEY"));
    GCERT_Key * k = nullptr;
    EXPECT_EQ(gcert_key_from_pem(nullptr, text.data(), text.size(), nullptr, 0, nullptr, &k),
        GCERT_ERR_FORMAT);
    EXPECT_EQ(k, nullptr);
  }
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pem(nullptr, "", 0, nullptr, 0, nullptr, &k), GCERT_ERR_FORMAT);
}

TEST(Key, AKeyDoesNotMatchAnotherCertificate) {
  Loaded rsa;
  Loaded p256;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &rsa));
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[1], "p256.pk8.pem", &p256));
  EXPECT_EQ(gcert_key_matches(rsa.key, &p256.cert), GCERT_ERR_MISMATCH);   /* another kind */
  EXPECT_EQ(gcert_key_matches(p256.key, &rsa.cert), GCERT_ERR_MISMATCH);
  /* The same kind and another key: a P-256 certificate for a different key. */
  Loaded other;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[1], "p384.pk8.pem", &other));  /* a P-384 key, to be paired with ... */
  EXPECT_EQ(gcert_key_matches(other.key, &p256.cert), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_key_matches(nullptr, &p256.cert), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_matches(p256.key, nullptr), GCERT_ERR_INVALID);
}

TEST(Key, RsaNeedsBothModulusAndExponent) {
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &l));
  /* The certificate's own fields, with one changed at a time. */
  static const unsigned char three[1] = {3};
  GCERT_X509 other_e = l.cert;
  other_e.e = three;
  other_e.e_len = 1;
  EXPECT_EQ(gcert_key_matches(l.key, &other_e), GCERT_ERR_MISMATCH);
  Bytes n(l.cert.n, l.cert.n + l.cert.n_len);
  n.back() ^= 1;
  GCERT_X509 other_n = l.cert;
  other_n.n = n.data();
  EXPECT_EQ(gcert_key_matches(l.key, &other_n), GCERT_ERR_MISMATCH);
  /* A leading zero in the certificate's encoding is not a difference. */
  Bytes padded(1, 0);
  padded.insert(padded.end(), l.cert.n, l.cert.n + l.cert.n_len);
  GCERT_X509 zero_padded = l.cert;
  zero_padded.n = padded.data();
  zero_padded.n_len = padded.size();
  EXPECT_EQ(gcert_key_matches(l.key, &zero_padded), GCERT_OK);
}

TEST(Key, SameKindDifferentKey) {
  /* Two P-256 keys made here from fixed scalars. */
  unsigned char s1[32], s2[32], pub1[64], pub2[64];
  std::memset(s1, 0x11, 32);
  std::memset(s2, 0x22, 32);
  ASSERT_EQ(gsec_ecdsa_p256_public(s1, pub1), GSEC_OK);
  ASSERT_EQ(gsec_ecdsa_p256_public(s2, pub2), GSEC_OK);
  /* PKCS#8 for a P-256 key: the fixed prefix, then the SEC1 body with the scalar. */
  static const unsigned char prefix[] = {
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27,
    0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20};
  Bytes p8(prefix, prefix + sizeof prefix);
  p8.insert(p8.end(), s1, s1 + 32);
  GCERT_Key * k = nullptr;
  ASSERT_EQ(gcert_key_from_pkcs8(nullptr, p8.data(), p8.size(), &k), GCERT_OK);
  EXPECT_EQ(gcert_key_kind(k), GCERT_X509_P256);
  GCERT_X509 cert;
  std::memset(&cert, 0, sizeof cert);
  cert.key = GCERT_X509_P256;
  cert.point = pub1;
  cert.point_len = 64;
  EXPECT_EQ(gcert_key_matches(k, &cert), GCERT_OK);
  cert.point = pub2;
  EXPECT_EQ(gcert_key_matches(k, &cert), GCERT_ERR_MISMATCH);
  gcert_key_free(k);
}

TEST(Key, EncryptedKeys) {
  Bytes pem = load("rsa.enc.pem");
  Bytes pw = load("password");
  Loaded l;
  l.cert_der = load("rsa.cert.der");
  ASSERT_EQ(gcert_x509_parse(l.cert_der.data(), l.cert_der.size(), &l.cert), GCERT_OK);
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), pw.data(), pw.size(),
      nullptr, &l.key), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(l.key, &l.cert), GCERT_OK);

  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), "wrong", 5, nullptr, &k),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(k, nullptr);
  EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0, nullptr, &k),
      GCERT_ERR_INVALID);
  /* The work factor is the caller's to cap. */
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_pbe_iterations = 1;
  EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), pw.data(), pw.size(),
      &limits, &k), GCERT_ERR_LIMIT);
}

TEST(Key, SignaturesFromOpenSslVerifyAndOursVerifyToo) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    for (const auto & s : c.schemes) {
      if (s.file == nullptr) {
        continue;
      }
      Bytes theirs = load(s.file);
      EXPECT_EQ(gcert_x509_verify_signature(&l.cert, s.scheme, msg.data(), msg.size(),
          theirs.data(), theirs.size()), GCERT_OK) << "OpenSSL's " << s.file;
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 0;
      ASSERT_EQ(gcert_key_sign(l.key, s.scheme, msg.data(), msg.size(), sig, sizeof sig, &n),
          GCERT_OK) << s.file;
      EXPECT_EQ(gcert_x509_verify_signature(&l.cert, s.scheme, msg.data(), msg.size(), sig, n),
          GCERT_OK) << "ours, " << s.file;
      /* One altered bit of the message, and one of the signature. */
      Bytes bad = msg;
      bad[0] ^= 1;
      EXPECT_EQ(gcert_x509_verify_signature(&l.cert, s.scheme, bad.data(), bad.size(), sig, n),
          GCERT_ERR_MISMATCH) << s.file;
      sig[n - 1] ^= 1;
      EXPECT_EQ(gcert_x509_verify_signature(&l.cert, s.scheme, msg.data(), msg.size(), sig, n),
          GCERT_ERR_MISMATCH) << s.file;
    }
  }
}

TEST(Key, TheRemainingRsaSchemes) {
  /* Only some RSA schemes have an OpenSSL file in the table above. */
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &l));
  Bytes pss384 = load("rsa.pss-sha384.sig");
  Bytes pss512 = load("rsa.pss-sha512.sig");
  EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_RSA_PSS_SHA384, msg.data(),
      msg.size(), pss384.data(), pss384.size()), GCERT_OK);
  EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_RSA_PSS_SHA512, msg.data(),
      msg.size(), pss512.data(), pss512.size()), GCERT_OK);
  /* Not under the wrong digest. */
  EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_RSA_PSS_SHA256, msg.data(),
      msg.size(), pss384.data(), pss384.size()), GCERT_ERR_MISMATCH);
  /* PSS signatures are randomised; PKCS#1 ones are not. */
  unsigned char a[GCERT_SIG_MAX], b[GCERT_SIG_MAX];
  size_t an = 0, bn = 0;
  ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_RSA_PSS_SHA384, msg.data(), msg.size(), a,
      sizeof a, &an), GCERT_OK);
  ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_RSA_PSS_SHA384, msg.data(), msg.size(), b,
      sizeof b, &bn), GCERT_OK);
  EXPECT_FALSE(an == bn && std::memcmp(a, b, an) == 0);
  ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_RSA_PKCS1_SHA384, msg.data(), msg.size(), a,
      sizeof a, &an), GCERT_OK);
  ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_RSA_PKCS1_SHA384, msg.data(), msg.size(), b,
      sizeof b, &bn), GCERT_OK);
  EXPECT_TRUE(an == bn && std::memcmp(a, b, an) == 0);
  /* A PKCS#1 signature is not a PSS one. */
  EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_RSA_PSS_SHA384, msg.data(),
      msg.size(), a, an), GCERT_ERR_MISMATCH);
}

TEST(Key, ASchemeThatDoesNotFitTheKey) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded rsa;
  Loaded ec;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &rsa));
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[1], "p256.pk8.pem", &ec));
  unsigned char sig[GCERT_SIG_MAX];
  size_t n = 99;
  EXPECT_EQ(gcert_key_sign(rsa.key, GCERT_SIG_ECDSA_P256_SHA256, msg.data(), msg.size(),
      sig, sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(gcert_key_sign(ec.key, GCERT_SIG_ECDSA_P384_SHA384, msg.data(), msg.size(), sig,
      sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_key_sign(ec.key, GCERT_SIG_ED25519, msg.data(), msg.size(), sig,
      sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_key_sign(ec.key, static_cast<GCERT_SigScheme>(0x0000), msg.data(),
      msg.size(), sig, sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_x509_verify_signature(&ec.cert, GCERT_SIG_RSA_PSS_SHA256, msg.data(),
      msg.size(), sig, 64), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_x509_verify_signature(&rsa.cert, GCERT_SIG_ED25519, msg.data(), msg.size(),
      sig, 64), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_key_signature_max(nullptr), 0u);
  EXPECT_EQ(gcert_key_signature_max(rsa.key), 256u);
  EXPECT_EQ(gcert_key_signature_max(ec.key), 72u);
  Loaded p521;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[4], "p521.pk8.pem", &p521));
  EXPECT_EQ(gcert_key_signature_max(p521.key), 139u);
  EXPECT_EQ(gcert_key_scheme_fits(GCERT_SIG_RSA_PSS_SHA256, GCERT_X509_RSA), 1);
  EXPECT_EQ(gcert_key_scheme_fits(GCERT_SIG_RSA_PSS_SHA256, GCERT_X509_P256), 0);
  EXPECT_EQ(gcert_key_scheme_fits(static_cast<GCERT_SigScheme>(7), GCERT_X509_RSA), 0);
}

TEST(Key, EcdsaSignaturesAreStrictDer) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[1], "p256.pk8.pem", &l));
  unsigned char sig[GCERT_SIG_MAX];
  size_t n = 0;
  ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_ECDSA_P256_SHA256, msg.data(), msg.size(), sig,
      sizeof sig, &n), GCERT_OK);
  ASSERT_GE(n, 8u);
  EXPECT_EQ(sig[0], 0x30);
  EXPECT_EQ(sig[1], n - 2u);
  auto verify = [&](const Bytes & s) {
    return gcert_x509_verify_signature(&l.cert, GCERT_SIG_ECDSA_P256_SHA256, msg.data(),
        msg.size(), s.data(), s.size());
  };
  Bytes good(sig, sig + n);
  EXPECT_EQ(verify(good), GCERT_OK);
  Bytes trailing = good;
  trailing.push_back(0);
  EXPECT_EQ(verify(trailing), GCERT_ERR_MISMATCH);
  Bytes raw(good.begin(), good.end());
  raw.erase(raw.begin(), raw.begin() + 2);       /* r and s without the SEQUENCE */
  EXPECT_EQ(verify(raw), GCERT_ERR_MISMATCH);
  Bytes truncated(good.begin(), good.end() - 1);
  EXPECT_EQ(verify(truncated), GCERT_ERR_MISMATCH);
  Bytes empty_int = {0x30, 0x06, 0x02, 0x00, 0x02, 0x02, 0x01, 0x01};
  EXPECT_EQ(verify(empty_int), GCERT_ERR_MISMATCH);
  Bytes negative = {0x30, 0x08, 0x02, 0x02, 0xff, 0xff, 0x02, 0x02, 0x01, 0x01};
  EXPECT_EQ(verify(negative), GCERT_ERR_MISMATCH);
  Bytes zero_zero = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
  EXPECT_EQ(verify(zero_zero), GCERT_ERR_MISMATCH);
  Bytes padded_int(good);                        /* an unnecessary leading zero in r */
  padded_int.insert(padded_int.begin() + 4, 0x00);
  padded_int[1] = static_cast<unsigned char>(padded_int[1] + 1);
  padded_int[3] = static_cast<unsigned char>(padded_int[3] + 1);
  EXPECT_EQ(verify(padded_int), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_ECDSA_P256_SHA256, msg.data(),
      msg.size(), nullptr, 0), GCERT_ERR_INVALID);
}

TEST(Key, EveryEcdsaSignatureIsDerForAnyScalarWidth) {
  /* Signatures whose r or s has a high bit, or is short, need a sign byte
   * or a shorter encoding; sign enough that each case turns up. */
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[2], "p384.pk8.pem", &l));
  unsigned lens[200] = {0};
  for (unsigned i = 0; i < 200; i++) {
    unsigned char msg[4] = {static_cast<unsigned char>(i), 1, 2, 3};
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign(l.key, GCERT_SIG_ECDSA_P384_SHA384, msg, 4, sig, sizeof sig, &n),
        GCERT_OK);
    EXPECT_EQ(gcert_x509_verify_signature(&l.cert, GCERT_SIG_ECDSA_P384_SHA384, msg, 4, sig, n),
        GCERT_OK) << i;
    lens[i] = static_cast<unsigned>(n);
  }
  /* The lengths are not all the same, which is the sign-byte and
   * leading-zero cases being exercised. */
  bool varied = false;
  for (unsigned i = 1; i < 200; i++) {
    varied = varied || lens[i] != lens[0];
  }
  EXPECT_TRUE(varied);
}

TEST(Key, SigningBufferTooSmall) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign(l.key, c.schemes[0].scheme, msg.data(), msg.size(), sig,
        sizeof sig, &n), GCERT_OK);
    std::vector<unsigned char> exact(n);
    size_t m = 0;
    EXPECT_EQ(gcert_key_sign(l.key, c.schemes[0].scheme, msg.data(), msg.size(), exact.data(),
        exact.size(), &m), GCERT_OK) << c.name;
    EXPECT_EQ(m, n);
    std::vector<unsigned char> small(n - 1u, 0xaa);
    EXPECT_EQ(gcert_key_sign(l.key, c.schemes[0].scheme, msg.data(), msg.size(), small.data(),
        small.size(), &m), GCERT_ERR_LIMIT) << c.name;
    EXPECT_EQ(m, 0u);
    for (unsigned char b : small) {
      ASSERT_EQ(b, 0u) << c.name << ": the output was not wiped";
    }
  }
}

TEST(Key, AnAlteredRsaKeyIsCaughtWhenLoaded) {
  /* A PKCS#8 file can parse with a damaged private exponent (see
   * gcert_pkcs8_decrypt's note), and such a key signs garbage. The load
   * checks by signing and verifying. */
  Bytes pem = load("rsa.pk8.pem");
  Bytes der(pem.size());
  size_t n = 0;
  char label[32] = {0};
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der.data(), der.size(), &n, label,
      sizeof label - 1), GCERT_OK);
  der.resize(n);
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  GCERT_Key * k = nullptr;
  ASSERT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &k), GCERT_OK);
  gcert_key_free(k);
  unsigned char * d = const_cast<unsigned char *>(view.d);
  d[view.d_len / 2] ^= 0x40;
  EXPECT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &k), GCERT_ERR_MISMATCH);
  EXPECT_EQ(k, nullptr);
}

TEST(Key, MalformedKeysAreRefused) {
  Bytes pem = load("p256.pk8.pem");
  Bytes der(pem.size());
  size_t n = 0;
  char label[32] = {0};
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der.data(), der.size(), &n, label,
      sizeof label - 1), GCERT_OK);
  der.resize(n);
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pkcs8(nullptr, nullptr, 0, &k), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), nullptr), GCERT_ERR_INVALID);
  Bytes truncated(der.begin(), der.end() - 1);
  EXPECT_NE(gcert_key_from_pkcs8(nullptr, truncated.data(), truncated.size(), &k), GCERT_OK);
  EXPECT_EQ(k, nullptr);
  /* A zero scalar is not a key: PKCS#8 for P-256 with 32 zero bytes. */
  static const unsigned char prefix[] = {
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27,
    0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20};
  Bytes zero(prefix, prefix + sizeof prefix);
  zero.resize(zero.size() + 32, 0);
  EXPECT_NE(gcert_key_from_pkcs8(nullptr, zero.data(), zero.size(), &k), GCERT_OK);
  EXPECT_EQ(k, nullptr);
  /* The group order itself is out of range too: n for P-256. */
  static const unsigned char order[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
    0x25, 0x51};
  Bytes n_key(prefix, prefix + sizeof prefix);
  n_key.insert(n_key.end(), order, order + 32);
  EXPECT_NE(gcert_key_from_pkcs8(nullptr, n_key.data(), n_key.size(), &k), GCERT_OK);
  EXPECT_EQ(k, nullptr);
}

TEST(Key, EveryAllocationMayFail) {
  Bytes pem = load("rsa.pk8.pem");
  struct Counter {
    size_t calls = 0, fail_at = 0, live = 0;
  } probe;
  auto m = [](void * ctx, size_t n) -> void * {
    auto * f = static_cast<Counter *>(ctx);
    if (++f->calls == f->fail_at) return nullptr;
    void * p = std::malloc(n == 0 ? 1 : n);
    if (p) f->live++;
    return p;
  };
  auto c = [](void * ctx, size_t a, size_t b) -> void * {
    auto * f = static_cast<Counter *>(ctx);
    if (++f->calls == f->fail_at) return nullptr;
    void * p = std::calloc(a, b == 0 ? 1 : b);
    if (p) f->live++;
    return p;
  };
  auto r = [](void * ctx, void * old, size_t n) -> void * {
    auto * f = static_cast<Counter *>(ctx);
    if (++f->calls == f->fail_at) return nullptr;
    void * p = std::realloc(old, n == 0 ? 1 : n);
    if (p && !old) f->live++;
    return p;
  };
  auto fr = [](void * ctx, void * p) {
    auto * f = static_cast<Counter *>(ctx);
    if (p) f->live--;
    std::free(p);
  };
  /* The allocator outlives the key, as key.h says it must: the key keeps the
   * pointer to free itself with. (An earlier version declared it inside the
   * lambda and ASan, correctly, reported the free reading a dead stack frame.) */
  GCERT_Allocator probe_alloc = {&probe, m, c, r, fr};
  auto run = [&](Counter * ctr, GCERT_Allocator * al, GCERT_Key ** out) -> GCERT_Result {
    al->ctx = ctr;
    return gcert_key_from_pem(al, pem.data(), pem.size(), nullptr, 0, nullptr, out);
  };
  GCERT_Key * k = nullptr;
  ASSERT_EQ(run(&probe, &probe_alloc, &k), GCERT_OK);
  EXPECT_EQ(probe.live, 1u);       /* the key, and nothing else */
  gcert_key_free(k);              /* uses the allocator inside the key */
  EXPECT_EQ(probe.live, 0u);
  for (size_t i = 1; i <= probe.calls; i++) {
    Counter f;
    f.fail_at = i;
    GCERT_Allocator al = {&f, m, c, r, fr};
    GCERT_Key * kk = nullptr;
    EXPECT_EQ(run(&f, &al, &kk), GCERT_ERR_OOM) << "failing allocation " << i;
    EXPECT_EQ(kk, nullptr);
    EXPECT_EQ(f.live, 0u) << "leak after failing allocation " << i;
  }
}

namespace {

/* An allocator that checks every block it is handed back is all zeros: a
 * secret that was in it was wiped first. Blocks are of whatever size they were
 * asked for, and a block that never held a secret is zero because the
 * allocator zero-fills what it hands out. */
struct Audit {
  std::vector<std::pair<unsigned char *, size_t>> blocks;
  size_t freed = 0;
  size_t dirty = 0;
};

void * a_alloc(void * ctx, size_t n, bool zero) {
  Audit * a = static_cast<Audit *>(ctx);
  unsigned char * p = static_cast<unsigned char *>(std::malloc(n == 0 ? 1 : n));
  /* Fill with a pattern first, so a block that is never written looks dirty. */
  std::memset(p, zero ? 0 : 0xA5, n);
  a->blocks.push_back({p, n});
  return p;
}

} /* namespace */

TEST(Key, EverySecretIsWipedBeforeItsBlockIsFreed) {
  auto m = [](void * ctx, size_t n) -> void * { return a_alloc(ctx, n, false); };
  auto c = [](void * ctx, size_t a, size_t b) -> void * { return a_alloc(ctx, a * b, true); };
  auto r = [](void *, void *, size_t) -> void * { return nullptr; };
  auto fr = [](void * ctx, void * p) {
    Audit * a = static_cast<Audit *>(ctx);
    for (auto & blk : a->blocks) {
      if (blk.first == p) {
        a->freed++;
        for (size_t i = 0; i < blk.second; i++) {
          if (blk.first[i] != 0) {
            a->dirty++;
            break;
          }
        }
        std::free(p);
        blk.first = nullptr;
        return;
      }
    }
  };
  for (const char * file : {"rsa.pk8.pem", "p256.pk8.pem", "ed25519.pk8.pem", "rsa.legacy.pem",
      "rsa.enc.pem"}) {
    Audit audit;
    GCERT_Allocator al = {&audit, m, c, r, fr};
    Bytes pem = load(file);
    Bytes pw = load("password");
    GCERT_Key * k = nullptr;
    ASSERT_EQ(gcert_key_from_pem(&al, pem.data(), pem.size(), pw.data(), pw.size(), nullptr, &k),
        GCERT_OK) << file;
    gcert_key_free(k);
    EXPECT_GE(audit.freed, 2u) << file;      /* the decode buffer and the key, at least */
    EXPECT_EQ(audit.dirty, 0u) << file << ": a block went back to the allocator still holding bytes";
    for (auto & blk : audit.blocks) {
      EXPECT_EQ(blk.first, nullptr) << file << ": a block was never freed";
    }
  }
}

TEST(Key, ALoadThatFailsWipesWhatItCopied) {
  auto m = [](void * ctx, size_t n) -> void * { return a_alloc(ctx, n, false); };
  auto c = [](void * ctx, size_t a, size_t b) -> void * { return a_alloc(ctx, a * b, true); };
  auto r = [](void *, void *, size_t) -> void * { return nullptr; };
  auto fr = [](void * ctx, void * p) {
    Audit * a = static_cast<Audit *>(ctx);
    for (auto & blk : a->blocks) {
      if (blk.first == p) {
        a->freed++;
        for (size_t i = 0; i < blk.second; i++) {
          if (blk.first[i] != 0) {
            a->dirty++;
            break;
          }
        }
        std::free(p);
        blk.first = nullptr;
        return;
      }
    }
  };
  /* An RSA key with a damaged CRT value: it parses, is copied into the key
   * object, passes the check of d, and is refused when the CRT key is made. */
  Bytes pem = load("rsa.pk8.pem");
  Bytes der(pem.size());
  size_t n = 0;
  char label[32] = {0};
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der.data(), der.size(), &n, label,
      sizeof label - 1), GCERT_OK);
  der.resize(n);
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  const_cast<unsigned char *>(view.dp)[view.dp_len / 2] ^= 0x40;
  Audit audit;
  GCERT_Allocator al = {&audit, m, c, r, fr};
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pkcs8(&al, der.data(), der.size(), &k), GCERT_ERR_MISMATCH);
  EXPECT_EQ(k, nullptr);
  EXPECT_EQ(audit.freed, 1u);
  EXPECT_EQ(audit.dirty, 0u);
}

/* ---- RSA with and without CRT values ----------------------------------- */

namespace {

Bytes der_tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  const size_t n = body.size();
  if (n >= 0x100) {
    out.insert(out.end(), {0x82, static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)});
  } else if (n >= 0x80) {
    out.insert(out.end(), {0x81, static_cast<unsigned char>(n)});
  } else {
    out.push_back(static_cast<unsigned char>(n));
  }
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

Bytes der_uint(Bytes v) {
  if (v.empty() || (v[0] & 0x80) != 0) {
    v.insert(v.begin(), 0);
  }
  return der_tlv(0x02, v);
}

/* The numbers of rsa.pk8.pem: n, e, d, p, q, dP, dQ, qInv. */
std::vector<Bytes> rsa_numbers() {
  Bytes pem = load("rsa.pk8.pem");
  Bytes der(pem.size());
  size_t n = 0;
  char label[32] = {0};
  EXPECT_EQ(gcert_pem_decode(pem.data(), pem.size(), der.data(), der.size(), &n, label,
      sizeof label - 1), GCERT_OK);
  GCERT_Pkcs8 v;
  EXPECT_EQ(gcert_pkcs8_parse(der.data(), n, &v), GCERT_OK);
  auto b = [](const unsigned char * p, size_t len) { return Bytes(p, p + len); };
  return {b(v.n, v.n_len), b(v.e, v.e_len), b(v.d, v.d_len), b(v.p, v.p_len), b(v.q, v.q_len),
      b(v.dp, v.dp_len), b(v.dq, v.dq_len), b(v.qinv, v.qinv_len)};
}

/* An RSAPrivateKey of the first @p count of @p f. */
Bytes pkcs1_of(const std::vector<Bytes> & f, size_t count) {
  Bytes body = der_uint(Bytes{0});
  for (size_t i = 0; i < count; i++) {
    Bytes one = der_uint(f[i]);
    body.insert(body.end(), one.begin(), one.end());
  }
  return der_tlv(0x30, body);
}

Bytes pkcs8_of(const Bytes & pkcs1) {
  Bytes body = der_uint(Bytes{0});
  const Bytes alg = der_tlv(0x30, Bytes{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
      0x01, 0x01, 0x05, 0x00});
  const Bytes key = der_tlv(0x04, pkcs1);
  body.insert(body.end(), alg.begin(), alg.end());
  body.insert(body.end(), key.begin(), key.end());
  return der_tlv(0x30, body);
}

std::string pem_of(const char * label, const Bytes & der) {
  static const char * a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string b64;
  for (size_t i = 0; i < der.size(); i += 3) {
    const size_t left = der.size() - i;
    uint32_t v = static_cast<uint32_t>(der[i]) << 16;
    v |= left > 1 ? static_cast<uint32_t>(der[i + 1]) << 8 : 0u;
    v |= left > 2 ? der[i + 2] : 0u;
    b64 += a[v >> 18];
    b64 += a[(v >> 12) & 63];
    b64 += left > 1 ? a[(v >> 6) & 63] : '=';
    b64 += left > 2 ? a[v & 63] : '=';
    if (b64.size() % 65 == 64) {
      b64 += '\n';
    }
  }
  return std::string("-----BEGIN ") + label + "-----\n" + b64 + "\n-----END " + label + "-----\n";
}

/* Both doors to an RSAPrivateKey: inside PKCS#8, and as its own PEM block. */
GCERT_Result load_both(const Bytes & pkcs1, GCERT_Key ** a, GCERT_Key ** b) {
  const Bytes p8 = pkcs8_of(pkcs1);
  const std::string pem = pem_of("RSA PRIVATE KEY", pkcs1);
  GCERT_Result one = gcert_key_from_pkcs8(nullptr, p8.data(), p8.size(), a);
  GCERT_Result two = gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0, nullptr, b);
  EXPECT_EQ(one, two);
  return one;
}

Bytes sign_with(const GCERT_Key * k, GCERT_SigScheme scheme) {
  const Bytes msg = load("message");
  Bytes out(GCERT_SIG_MAX);
  size_t n = 0;
  EXPECT_EQ(gcert_key_sign(k, scheme, msg.data(), msg.size(), out.data(), out.size(), &n),
      GCERT_OK);
  out.resize(n);
  return out;
}

} /* namespace */

TEST(KeyRsaCrt, AKeyWithAndWithoutItsCrtValuesSignsTheSame) {
  const std::vector<Bytes> f = rsa_numbers();
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &l));
  std::vector<std::pair<const char *, Bytes>> forms = {{"all", pkcs1_of(f, 8)},
      {"n, e and d only", pkcs1_of(f, 3)}, {"one CRT value missing", pkcs1_of(f, 7)}};
  for (size_t i = 3; i < 8; i++) {
    std::vector<Bytes> zero = f;
    zero[i] = Bytes{0};
    forms.push_back({"a CRT value of zero", pkcs1_of(zero, 8)});
  }
  for (const auto & form : forms) {
    SCOPED_TRACE(form.first);
    GCERT_Key * a = nullptr;
    GCERT_Key * b = nullptr;
    ASSERT_EQ(load_both(form.second, &a, &b), GCERT_OK);
    for (const GCERT_Key * k : {a, b}) {
      for (const Case::S & s : kCases[0].schemes) {
        SCOPED_TRACE(s.file);
        const Bytes sig = sign_with(k, s.scheme);
        const Bytes msg = load("message");
        EXPECT_EQ(gcert_x509_verify_signature(&l.cert, s.scheme, msg.data(), msg.size(),
            sig.data(), sig.size()), GCERT_OK);
        if (s.scheme != GCERT_SIG_RSA_PSS_SHA256) {
          EXPECT_EQ(sig, load(s.file)) << "PKCS#1 v1.5 is deterministic";
        }
      }
    }
    gcert_key_free(a);
    gcert_key_free(b);
  }
}

TEST(KeyRsaCrt, CrtValuesThatAreNotOneKeyWithTheModulusAreRefused) {
  const std::vector<Bytes> f = rsa_numbers();
  for (size_t i = 3; i < 8; i++) {
    SCOPED_TRACE(i);
    std::vector<Bytes> bad = f;
    bad[i][bad[i].size() / 2] ^= 0x10;
    GCERT_Key * a = nullptr;
    GCERT_Key * b = nullptr;
    EXPECT_EQ(load_both(pkcs1_of(bad, 8), &a, &b), GCERT_ERR_MISMATCH);
    EXPECT_EQ(a, nullptr);
    EXPECT_EQ(b, nullptr);
  }
  /* Without them, a damaged private exponent is what is checked. */
  std::vector<Bytes> bad = f;
  bad[2][bad[2].size() / 2] ^= 0x10;
  GCERT_Key * a = nullptr;
  GCERT_Key * b = nullptr;
  EXPECT_EQ(load_both(pkcs1_of(bad, 3), &a, &b), GCERT_ERR_MISMATCH);
  /* With them, d is still checked, though it will not sign. */
  EXPECT_EQ(load_both(pkcs1_of(bad, 8), &a, &b), GCERT_ERR_MISMATCH);
}

/* RFC 8017 appendix A.1.2: a two-prime key ends at coefficient, and what
 * follows privateExponent is INTEGERs. */
TEST(KeyRsaCrt, NothingElseIsInAnRsaPrivateKey) {
  const std::vector<Bytes> f = rsa_numbers();
  auto with = [&](size_t count, const Bytes & extra) {
    const Bytes whole = pkcs1_of(f, count);
    GCERT_Der seq;
    EXPECT_EQ(gcert_der_tlv(whole.data(), whole.size(), &seq), GCERT_OK);
    Bytes body(seq.value, seq.value + seq.value_len);
    body.insert(body.end(), extra.begin(), extra.end());
    return der_tlv(0x30, body);
  };
  const std::vector<std::pair<size_t, Bytes>> bad = {
      {8, der_uint(Bytes{3})}, {8, {0x05, 0x00}}, {8, der_tlv(0x30, {})}, {8, {0x00}},
      {8, {0x02}}, {3, {0x05, 0x00}}, {3, der_tlv(0x04, {1})}, {7, {0x02, 0x01, 0x80}},
      {4, der_tlv(0x30, {})},
  };
  for (size_t i = 0; i < bad.size(); i++) {
    SCOPED_TRACE(i);
    GCERT_Key * a = nullptr;
    GCERT_Key * b = nullptr;
    EXPECT_EQ(load_both(with(bad[i].first, bad[i].second), &a, &b), GCERT_ERR_CORRUPT);
    EXPECT_EQ(a, nullptr);
    EXPECT_EQ(b, nullptr);
  }
  /* Version 1 is the multi-prime form, which is not read. */
  Bytes multi = pkcs1_of(f, 8);
  const Bytes version = {0x02, 0x01, 0x00};
  auto at = std::search(multi.begin(), multi.end(), version.begin(), version.end());
  ASSERT_NE(at, multi.end());
  at[2] = 1;
  GCERT_Key * a = nullptr;
  GCERT_Key * b = nullptr;
  EXPECT_EQ(load_both(multi, &a, &b), GCERT_ERR_UNSUPPORTED);
}

/* big-endian a + b - 1, as long as a plus the carry. */
static Bytes plus_less_one(const Bytes & a, const Bytes & b) {
  Bytes out(a.size() + 1u, 0);
  int carry = -1;
  for (size_t i = 0; i < out.size(); i++) {
    int v = carry;
    if (i < a.size()) {
      v += a[a.size() - 1u - i];
    }
    if (i < b.size()) {
      v += b[b.size() - 1u - i];
    }
    carry = v < 0 ? -1 : v >> 8;
    out[out.size() - 1u - i] = static_cast<unsigned char>(v & 0xff);
  }
  if (out[0] == 0) {
    out.erase(out.begin());
  }
  return out;
}

/* A d that is right modulo one prime's order and wrong modulo the other's:
 * d+(p-1) still undoes e modulo p, and d+(q-1) modulo q. */
TEST(KeyRsaCrt, ADThatAgreesWithOnlyOneHalfIsRefused) {
  const std::vector<Bytes> f = rsa_numbers();
  for (size_t prime : {static_cast<size_t>(3), static_cast<size_t>(4)}) {
    SCOPED_TRACE(prime);
    std::vector<Bytes> bad = f;
    bad[2] = plus_less_one(f[2], f[prime]);
    for (size_t fields : {static_cast<size_t>(3), static_cast<size_t>(8)}) {
      SCOPED_TRACE(fields);
      GCERT_Key * a = nullptr;
      GCERT_Key * b = nullptr;
      EXPECT_EQ(load_both(pkcs1_of(bad, fields), &a, &b), GCERT_ERR_MISMATCH);
      EXPECT_EQ(a, nullptr);
      EXPECT_EQ(b, nullptr);
    }
  }
}

/* A server's contexts share one key: several threads sign with it at once. */
TEST(KeyRsaCrt, ThreadsSignWithOneKey) {
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &l));
  const Bytes want = load("rsa.pkcs1-sha256.sig");
  std::vector<std::thread> threads;
  std::vector<int> wrong(4, 0);
  for (size_t t = 0; t < wrong.size(); t++) {
    threads.emplace_back([&, t] {
      for (int i = 0; i < 8; i++) {
        wrong[t] += sign_with(l.key, GCERT_SIG_RSA_PKCS1_SHA256) != want;
      }
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  EXPECT_EQ(wrong, std::vector<int>(4, 0));
}

/* ---- TLS 1.2 ----------------------------------------------------------- */

namespace {

/* Every code point the TLS 1.2 functions accept, and a spread of those they
 * refuse: MD5 and SHA-1 in every signature family (RFC 9155), SHA-224, DSA,
 * Ed448, and two that mean nothing. The last is
 * 0x0fff, not 0xffff: a C++ enum's values stop at the smallest bit width that
 * holds its enumerators, and a cast past that is undefined. */
const uint16_t kAccepted12[] = {
  0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807,
  0x0809, 0x080a, 0x080b};
const uint16_t kRefused12[] = {
  0x0101, 0x0102, 0x0103, 0x0201, 0x0202, 0x0203, 0x0301, 0x0302, 0x0303,
  0x0402, 0x0502, 0x0602, 0x0808, 0x0000, 0x0fff};
const uint32_t kKinds[] = {
  GCERT_X509_RSA, GCERT_X509_P256, GCERT_X509_P384, GCERT_X509_ED25519, GCERT_X509_P521,
  GCERT_X509_RSA_PSS};

GCERT_SigScheme sch(uint16_t code) {
  return static_cast<GCERT_SigScheme>(code);
}

/* Whether a code point signs with a key of @p kind under TLS 1.3, and under
 * TLS 1.2. */
bool fits13(uint16_t code, uint32_t kind) {
  switch (code) {
    case 0x0401: case 0x0501: case 0x0601: case 0x0804: case 0x0805: case 0x0806:
      return kind == GCERT_X509_RSA;
    case 0x0403: return kind == GCERT_X509_P256;
    case 0x0503: return kind == GCERT_X509_P384;
    case 0x0603: return kind == GCERT_X509_P521;
    case 0x0807: return kind == GCERT_X509_ED25519;
    case 0x0809: case 0x080a: case 0x080b: return kind == GCERT_X509_RSA_PSS;
    default: return false;
  }
}

bool is_ec(uint32_t kind) {
  return kind == GCERT_X509_P256 || kind == GCERT_X509_P384 ||
      kind == GCERT_X509_P521;
}

bool fits12(uint16_t code, uint32_t kind) {
  switch (code) {
    case 0x0403: case 0x0503: case 0x0603:
      return is_ec(kind);
    default:
      return fits13(code, kind);
  }
}

GCERT_Result verify12(const Loaded & l, uint16_t code, const Bytes & msg, const Bytes & sig) {
  return gcert_x509_verify_signature_tls12(&l.cert, sch(code), msg.data(), msg.size(),
      sig.data(), sig.size());
}

} /* namespace */

TEST(KeyTls12, TheFitsTableForBothReadings) {
  for (uint16_t code : kAccepted12) {
    for (uint32_t kind : kKinds) {
      EXPECT_EQ(gcert_key_scheme_fits(sch(code), kind), fits13(code, kind) ? 1 : 0)
          << std::hex << code << " kind " << kind;
      EXPECT_EQ(gcert_key_scheme_fits_tls12(sch(code), kind), fits12(code, kind) ? 1 : 0)
          << std::hex << code << " kind " << kind;
    }
    /* No code fits a kind that is not one. */
    EXPECT_EQ(gcert_key_scheme_fits(sch(code), 0), 0) << std::hex << code;
    EXPECT_EQ(gcert_key_scheme_fits_tls12(sch(code), 0), 0) << std::hex << code;
    EXPECT_EQ(gcert_key_scheme_fits_tls12(sch(code), 99), 0) << std::hex << code;
  }
  for (uint16_t code : kRefused12) {
    for (uint32_t kind : kKinds) {
      EXPECT_EQ(gcert_key_scheme_fits(sch(code), kind), 0) << std::hex << code;
      EXPECT_EQ(gcert_key_scheme_fits_tls12(sch(code), kind), 0) << std::hex << code;
    }
  }
  /* The rows that differ, spelled out. */
  EXPECT_EQ(gcert_key_scheme_fits(GCERT_SIG_ECDSA_P256_SHA256, GCERT_X509_P384), 0);
  EXPECT_EQ(gcert_key_scheme_fits_tls12(GCERT_SIG_ECDSA_P256_SHA256, GCERT_X509_P384), 1);
  EXPECT_EQ(gcert_key_scheme_fits(GCERT_SIG_ECDSA_P521_SHA512, GCERT_X509_P256), 0);
  EXPECT_EQ(gcert_key_scheme_fits_tls12(GCERT_SIG_ECDSA_P521_SHA512, GCERT_X509_P256), 1);
}

TEST(KeyTls12, OpenSslSignaturesVerifyIncludingAcrossCurves) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  struct {
    int which;        /* index into kCases */
    uint16_t code;
    const char * file;
  } const files[] = {
    {0, 0x0401, "rsa.pkcs1-sha256.sig"}, {0, 0x0501, "rsa.pkcs1-sha384.sig"},
    {0, 0x0601, "rsa.pkcs1-sha512.sig"}, {0, 0x0804, "rsa.pss-sha256.sig"},
    {0, 0x0805, "rsa.pss-sha384.sig"}, {0, 0x0806, "rsa.pss-sha512.sig"},
    {1, 0x0403, "p256.ecdsa-sha256.sig"}, {1, 0x0503, "p256.ecdsa-sha384.sig"},
    {1, 0x0603, "p256.ecdsa-sha512.sig"},   /* the digest is cut to the group order */
    {2, 0x0403, "p384.ecdsa-sha256.sig"}, {2, 0x0503, "p384.ecdsa-sha384.sig"},
    {2, 0x0603, "p384.ecdsa-sha512.sig"}, {3, 0x0807, "ed25519.ed25519.sig"},
    {4, 0x0403, "p521.ecdsa-sha256.sig"}, {4, 0x0503, "p521.ecdsa-sha384.sig"},
    {4, 0x0603, "p521.ecdsa-sha512.sig"},
  };
  for (const auto & f : files) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(kCases[f.which], std::string(kCases[f.which].name) + ".pk8.pem", &l));
    Bytes theirs = load(f.file);
    EXPECT_EQ(verify12(l, f.code, msg, theirs), GCERT_OK) << f.file;
    Bytes bad = msg;
    bad[0] ^= 1;
    EXPECT_EQ(verify12(l, f.code, bad, theirs), GCERT_ERR_MISMATCH) << f.file;
    /* Where the two readings agree, the TLS 1.3 verify says the same; where
     * they do not (another curve's hash), it refuses the scheme as before. */
    GCERT_Result r13 = gcert_x509_verify_signature(&l.cert, sch(f.code), msg.data(), msg.size(),
        theirs.data(), theirs.size());
    EXPECT_EQ(r13, fits13(f.code, kCases[f.which].kind) ? GCERT_OK : GCERT_ERR_UNSUPPORTED)
        << f.file;
  }
}

TEST(KeyTls12, TheTls13ReadingIsUnchanged) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded p384;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[2], "p384.pk8.pem", &p384));
  Bytes theirs = load("p384.ecdsa-sha256.sig");
  EXPECT_EQ(gcert_x509_verify_signature(&p384.cert, GCERT_SIG_ECDSA_P256_SHA256, msg.data(),
      msg.size(), theirs.data(), theirs.size()), GCERT_ERR_UNSUPPORTED);
  Bytes sha512 = load("p384.ecdsa-sha512.sig");
  EXPECT_EQ(gcert_x509_verify_signature(&p384.cert, GCERT_SIG_ECDSA_P521_SHA512, msg.data(),
      msg.size(), sha512.data(), sha512.size()), GCERT_ERR_UNSUPPORTED);
  unsigned char sig[GCERT_SIG_MAX];
  size_t n = 99;
  EXPECT_EQ(gcert_key_sign(p384.key, GCERT_SIG_ECDSA_P521_SHA512, msg.data(), msg.size(), sig,
      sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(gcert_key_sign(p384.key, GCERT_SIG_ECDSA_P256_SHA256, msg.data(), msg.size(), sig,
      sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
}

TEST(KeyTls12, EveryKeySignsWithEveryCodeThatFitsAndNoOther) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    for (uint16_t code : kAccepted12) {
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 99;
      GCERT_Result r = gcert_key_sign_tls12(l.key, sch(code), msg.data(), msg.size(), sig,
          sizeof sig, &n);
      if (!fits12(code, c.kind)) {
        EXPECT_EQ(r, GCERT_ERR_UNSUPPORTED) << c.name << " " << std::hex << code;
        EXPECT_EQ(n, 0u);
        Bytes junk(64, 0x30);
        EXPECT_EQ(verify12(l, code, msg, junk), GCERT_ERR_UNSUPPORTED)
            << c.name << " " << std::hex << code;
        continue;
      }
      ASSERT_EQ(r, GCERT_OK) << c.name << " " << std::hex << code;
      ASSERT_GT(n, 0u);
      Bytes ours(sig, sig + n);
      EXPECT_EQ(verify12(l, code, msg, ours), GCERT_OK) << c.name << " " << std::hex << code;
      if (is_ec(c.kind)) {
        /* One SEQUENCE over the whole output; past 127 bytes of contents,
         * which only P-521 reaches, the length takes a second byte. */
        EXPECT_EQ(ours[0], 0x30);
        if (ours[1] == 0x81) {
          EXPECT_EQ(c.kind, GCERT_X509_P521);
          EXPECT_GT(ours[2], 127u);
          EXPECT_EQ(ours[2], n - 3u);
        } else {
          EXPECT_EQ(ours[1], n - 2u);
        }
      }
      /* Where the readings agree, the TLS 1.3 verify accepts it too. */
      if (fits13(code, c.kind)) {
        EXPECT_EQ(gcert_x509_verify_signature(&l.cert, sch(code), msg.data(), msg.size(),
            ours.data(), ours.size()), GCERT_OK) << c.name << " " << std::hex << code;
      }
      Bytes bad = msg;
      bad[0] ^= 1;
      EXPECT_EQ(verify12(l, code, bad, ours), GCERT_ERR_MISMATCH)
          << c.name << " " << std::hex << code;
      Bytes flipped = ours;
      flipped[n - 1] ^= 1;
      EXPECT_EQ(verify12(l, code, msg, flipped), GCERT_ERR_MISMATCH)
          << c.name << " " << std::hex << code;
    }
  }
}

TEST(KeyTls12, ASignatureOverAnotherHashDoesNotVerify) {
  /* The plant: a signature that is valid, but over the digest of another
   * hash than the code point names. A verify that ignored the code point's
   * hash, or took the curve's own, would pass one of these. The control
   * beside each is the same signature under its own code, which passes. */
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded p384;
  Loaded p256;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[2], "p384.pk8.pem", &p384));
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[1], "p256.pk8.pem", &p256));
  Bytes theirs = load("p384.ecdsa-sha256.sig");
  EXPECT_EQ(verify12(p384, 0x0403, msg, theirs), GCERT_OK);
  EXPECT_EQ(verify12(p384, 0x0503, msg, theirs), GCERT_ERR_MISMATCH);
  EXPECT_EQ(verify12(p384, 0x0603, msg, theirs), GCERT_ERR_MISMATCH);
  Bytes p256_384 = load("p256.ecdsa-sha384.sig");
  EXPECT_EQ(verify12(p256, 0x0503, msg, p256_384), GCERT_OK);
  EXPECT_EQ(verify12(p256, 0x0403, msg, p256_384), GCERT_ERR_MISMATCH);
  EXPECT_EQ(verify12(p256, 0x0603, msg, p256_384), GCERT_ERR_MISMATCH);
  /* And our own, for every pair of distinct hashes on both curves. */
  const uint16_t ec[] = {0x0403, 0x0503, 0x0603};
  Loaded p521;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[4], "p521.pk8.pem", &p521));
  for (Loaded * l : {&p256, &p384, &p521}) {
    for (uint16_t made : ec) {
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 0;
      ASSERT_EQ(gcert_key_sign_tls12(l->key, sch(made), msg.data(), msg.size(), sig,
          sizeof sig, &n), GCERT_OK);
      Bytes ours(sig, sig + n);
      for (uint16_t read : ec) {
        EXPECT_EQ(verify12(*l, read, msg, ours), read == made ? GCERT_OK : GCERT_ERR_MISMATCH)
            << std::hex << made << " read as " << read;
      }
    }
  }
}

TEST(KeyTls12, LegacyAndUnknownCodesAreRefused) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    for (uint16_t code : kRefused12) {
      unsigned char sig[GCERT_SIG_MAX];
      std::memset(sig, 0xaa, sizeof sig);
      size_t n = 99;
      EXPECT_EQ(gcert_key_sign_tls12(l.key, sch(code), msg.data(), msg.size(), sig, sizeof sig,
          &n), GCERT_ERR_UNSUPPORTED) << c.name << " " << std::hex << code;
      EXPECT_EQ(n, 0u);
      for (unsigned char b : sig) {
        ASSERT_EQ(b, 0u) << c.name << " " << std::hex << code << ": the output was not wiped";
      }
      Bytes junk(c.kind == GCERT_X509_RSA ? 256 : 64, 0x30);
      EXPECT_EQ(verify12(l, code, msg, junk), GCERT_ERR_UNSUPPORTED)
          << c.name << " " << std::hex << code;
    }
  }
  /* A real SHA-1 signature, which the primitives could check, is still refused. */
  Loaded rsa;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[0], "rsa.pk8.pem", &rsa));
  Bytes theirs = load("rsa.pkcs1-sha256.sig");
  EXPECT_EQ(verify12(rsa, 0x0201, msg, theirs), GCERT_ERR_UNSUPPORTED);
}

TEST(KeyTls12, EcdsaSignaturesAreStrictDer) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  Loaded l;
  ASSERT_NO_FATAL_FAILURE(load_case(kCases[2], "p384.pk8.pem", &l));
  Bytes good = load("p384.ecdsa-sha256.sig");
  ASSERT_EQ(verify12(l, 0x0403, msg, good), GCERT_OK);
  Bytes trailing = good;
  trailing.push_back(0);
  EXPECT_EQ(verify12(l, 0x0403, msg, trailing), GCERT_ERR_MISMATCH);
  Bytes truncated(good.begin(), good.end() - 1);
  EXPECT_EQ(verify12(l, 0x0403, msg, truncated), GCERT_ERR_MISMATCH);
  Bytes raw(good.begin() + 2, good.end());
  EXPECT_EQ(verify12(l, 0x0403, msg, raw), GCERT_ERR_MISMATCH);
  Bytes zero_zero = {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00};
  EXPECT_EQ(verify12(l, 0x0403, msg, zero_zero), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_x509_verify_signature_tls12(&l.cert, GCERT_SIG_ECDSA_P256_SHA256, msg.data(),
      msg.size(), nullptr, 0), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_verify_signature_tls12(nullptr, GCERT_SIG_ECDSA_P256_SHA256, msg.data(),
      msg.size(), good.data(), good.size()), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_x509_verify_signature_tls12(&l.cert, GCERT_SIG_ECDSA_P256_SHA256, nullptr,
      1, good.data(), good.size()), GCERT_ERR_INVALID);
}

TEST(KeyTls12, SigningArgumentsAndBufferTooSmall) {
  Bytes msg = load("message");
  ASSERT_FALSE(msg.empty());
  for (const Case & c : kCases) {
    Loaded l;
    ASSERT_NO_FATAL_FAILURE(load_case(c, std::string(c.name) + ".pk8.pem", &l));
    for (uint16_t code : kAccepted12) {
      if (!fits12(code, c.kind)) {
        continue;
      }
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 0;
      ASSERT_EQ(gcert_key_sign_tls12(l.key, sch(code), msg.data(), msg.size(), sig, sizeof sig,
          &n), GCERT_OK);
      /* ECDSA here is deterministic (as SigningBufferTooSmall relies on), so
       * the same message signs to the same length again. */
      std::vector<unsigned char> small(n - 1u, 0xaa);
      size_t m = 99;
      EXPECT_EQ(gcert_key_sign_tls12(l.key, sch(code), msg.data(), msg.size(), small.data(),
          small.size(), &m), GCERT_ERR_LIMIT) << c.name << " " << std::hex << code;
      EXPECT_EQ(m, 0u);
      for (unsigned char b : small) {
        ASSERT_EQ(b, 0u) << c.name << " " << std::hex << code << ": the output was not wiped";
      }
    }
    size_t m = 99;
    unsigned char sig[GCERT_SIG_MAX];
    EXPECT_EQ(gcert_key_sign_tls12(l.key, GCERT_SIG_ED25519, msg.data(), msg.size(), sig,
        sizeof sig, nullptr), GCERT_ERR_INVALID);
    EXPECT_EQ(gcert_key_sign_tls12(nullptr, GCERT_SIG_ED25519, msg.data(), msg.size(), sig,
        sizeof sig, &m), GCERT_ERR_INVALID);
    EXPECT_EQ(m, 0u);
    EXPECT_EQ(gcert_key_sign_tls12(l.key, GCERT_SIG_ED25519, nullptr, 1, sig, sizeof sig, &m),
        GCERT_ERR_INVALID);
  }
}

/* A file of BEGIN lines without an END costs its own length to refuse, not
 * that times the number of lines, and a key after them is still found. */
TEST(KeyLoad, AFileOfUnendedBlocksIsReadInLinearTime) {
  for (const std::string & line : unended_pem_lines()) {
    auto refuse = [&line](size_t n) {
      const std::string text = repeat(line, n);
      GCERT_Key * k = nullptr;
      EXPECT_EQ(gcert_key_from_pem(nullptr, text.data(), text.size(), nullptr, 0, nullptr, &k),
          GCERT_ERR_FORMAT);
      EXPECT_EQ(k, nullptr);
    };
    EXPECT_LT(work_ratio(refuse, 1000), kLinearRatio) << line;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
