/**
 * @file
 *
 * Brainpool and Ed448 private keys: loading and writing them, signing CMS
 * messages and issuing certificates. The keys in tests/data/brainpool-keys
 * were written by OpenSSL (tools/make-brainpool-key-fixtures.sh). With
 * GCERT_TEST_OUT set to a directory, what is signed is also written there,
 * for another implementation to verify.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/brainpool-keys/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void keep(const std::string & name, const Bytes & data) {
  const char * dir = std::getenv("GCERT_TEST_OUT");
  if (dir != nullptr) {
    std::ofstream out(std::string(dir) + "/" + name, std::ios::binary);
    out.write(reinterpret_cast<const char *>(data.data()), data.size());
  }
}

typedef std::shared_ptr<GCERT_Key> Key;

Key pem(const std::string & name, const char * password = nullptr) {
  const Bytes file = load(name);
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pem(nullptr, file.data(), file.size(), password,
      password != nullptr ? std::strlen(password) : 0, nullptr, &k), GCERT_OK) << name;
  return Key(k, gcert_key_free);
}

struct Set {
  const char * name;
  uint32_t kind;
  size_t scalar_len;
  size_t signature_max;
  uint32_t hash;
};

const Set kSets[] = {
  {"bp256", GCERT_X509_BRAINPOOLP256R1, 32, 72, GSEC_RSA_SHA256},
  {"bp384", GCERT_X509_BRAINPOOLP384R1, 48, 104, GSEC_RSA_SHA384},
  {"bp512", GCERT_X509_BRAINPOOLP512R1, 64, 137, GSEC_RSA_SHA512},
  {"ed448", GCERT_X509_ED448, 57, 114, GSEC_RSA_SHAKE256},
};

Bytes pkcs8_of(const Key & key) {
  Bytes out(GCERT_PKCS8_DER_MAX);
  size_t n = 0;
  EXPECT_EQ(gcert_key_to_pkcs8(key.get(), out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

TEST(BrainpoolEd448Keys, LoadedMatchedAndWritten) {
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const std::string n = set.name;
    const Bytes der = load(n + ".cert.der");
    GCERT_X509 cert;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    std::vector<Key> keys = {pem(n + ".pk8.pem"), pem(n + ".enc.pem", "hunter2")};
    if (set.kind != GCERT_X509_ED448) {
      keys.push_back(pem(n + ".sec1.pem"));
    }
    for (const Key & key : keys) {
      ASSERT_NE(key, nullptr);
      EXPECT_EQ(gcert_key_kind(key.get()), set.kind);
      EXPECT_EQ(gcert_key_matches(key.get(), &cert), GCERT_OK);
      EXPECT_EQ(gcert_key_signature_max(key.get()), set.signature_max);
    }
    const Bytes written = pkcs8_of(keys[0]);
    keep(n + ".key.der", written);
    GCERT_Key * again = nullptr;
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, written.data(), written.size(), &again), GCERT_OK);
    EXPECT_EQ(gcert_key_kind(again), set.kind);
    EXPECT_EQ(gcert_key_matches(again, &cert), GCERT_OK);
    gcert_key_free(again);
    GCERT_Pkcs8 view;
    ASSERT_EQ(gcert_pkcs8_parse(written.data(), written.size(), &view), GCERT_OK);
    EXPECT_EQ(view.scalar_len, set.scalar_len);

    /* No TLS scheme signs with these, over a message or over a digest. */
    const unsigned char msg[64] = {0};
    unsigned char sig[256];
    size_t sig_len = 0;
    for (const GCERT_SigScheme scheme : {GCERT_SIG_ECDSA_P256_SHA256,
        GCERT_SIG_ECDSA_P384_SHA384, GCERT_SIG_ED25519}) {
      EXPECT_EQ(gcert_key_sign(keys[0].get(), scheme, msg, 32, sig, sizeof sig, &sig_len),
          GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(gcert_key_sign_tls12(keys[0].get(), scheme, msg, 32, sig, sizeof sig,
          &sig_len), GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(gcert_key_sign_digest(keys[0].get(), scheme, msg, 32, sig, sizeof sig,
          &sig_len), GCERT_ERR_UNSUPPORTED);
    }
  }
}

Bytes cms(const GCERT_CmsNewContent & content, const Bytes & cert, const Key & key,
    unsigned flags, uint32_t hash, GCERT_Result want) {
  GCERT_CmsNewSigner signer = {};
  signer.certificate = cert.data();
  signer.certificate_len = cert.size();
  signer.key = key.get();
  signer.flags = flags;
  signer.hash = hash;
  GCERT_CmsNewMessage message = {};
  message.content = content;
  message.signers = &signer;
  message.signer_count = 1;
  unsigned char * p = nullptr;
  size_t n = 0;
  EXPECT_EQ(gcert_cms_sign(nullptr, &message, &p, &n), want);
  const Bytes out(p, p + n);
  gcert_cms_encoding_free(nullptr, p);
  return out;
}

bool holds(const Bytes & in, const Bytes & what) {
  return std::search(in.begin(), in.end(), what.begin(), what.end()) != in.end();
}

TEST(BrainpoolEd448Keys, SignCms) {
  const std::string text = "signed with a curve of RFC 5639 or RFC 8032\n";
  GCERT_CmsNewContent content = {};
  content.data = text.data();
  content.data_len = text.size();
  keep("content", Bytes(text.begin(), text.end()));
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const std::string n = set.name;
    const Bytes cert = load(n + ".cert.der");
    const Key key = pem(n + ".pk8.pem");
    for (const unsigned flags : {0u, unsigned(GCERT_CMS_SIGN_NO_ATTRIBUTES)}) {
      const Bytes message = cms(content, cert, key, flags, 0, GCERT_OK);
      ASSERT_FALSE(message.empty());
      keep(n + (flags ? "-noattr.cms" : ".cms"), message);
      GCERT_Cms * parsed = nullptr;
      ASSERT_EQ(gcert_cms_parse(nullptr, message.data(), message.size(), 0, nullptr, &parsed),
          GCERT_OK);
      GCERT_CmsSignerReport report;
      ASSERT_EQ(gcert_cms_verify_signer(parsed, 0, nullptr, &report), GCERT_OK);
      EXPECT_EQ(report.signature, GCERT_CMS_SIGNATURE_VERIFIES);
      EXPECT_EQ(report.integrity, GCERT_CMS_INTEGRITY_INTACT);
      EXPECT_EQ(report.problems, 0u);
      EXPECT_EQ(report.hash, set.hash);
      gcert_cms_free(parsed);
      if (set.kind == GCERT_X509_ED448) {
        /* RFC 8419 section 3: the length said with signed attributes only. */
        const Bytes len512 = {0x30, 0x0f, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x12, 0x02, 0x02, 0x02, 0x00};
        EXPECT_EQ(holds(message, len512), flags == 0u);
      }
    }
    if (set.kind == GCERT_X509_ED448) {
      const Bytes plain = cms(content, cert, key, GCERT_CMS_SIGN_SHAKE256_WITHOUT_LENGTH, 0,
          GCERT_OK);
      keep(n + "-plain.cms", plain);
      EXPECT_FALSE(holds(plain, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x12}));
      cms(content, cert, key, 0, GSEC_RSA_SHA512, GCERT_ERR_UNSUPPORTED);
    }
  }
}

TEST(BrainpoolEd448Keys, IssueCertificates) {
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const std::string n = set.name;
    const Bytes der = load(n + ".cert.der");
    GCERT_X509 cert;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    const Key key = pem(n + ".pk8.pem");
    const Bytes written = pkcs8_of(key);
    GCERT_Pkcs8 view;
    ASSERT_EQ(gcert_pkcs8_parse(written.data(), written.size(), &view), GCERT_OK);
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(key.get(), &pub), GCERT_OK);

    const unsigned char serial = 7;
    GCERT_X509_Tbs tbs = {};
    tbs.serial = &serial;
    tbs.serial_len = 1;
    tbs.issuer = cert.subject;
    tbs.issuer_len = cert.subject_len;
    tbs.subject = cert.subject;
    tbs.subject_len = cert.subject_len;
    tbs.not_before = cert.not_before;
    tbs.not_after = cert.not_after;
    tbs.subject_key = set.kind;
    tbs.point = pub.point;
    tbs.point_len = pub.point_len;
    tbs.ca = 1;
    GCERT_X509_Signer signer = {};
    signer.key = set.kind;
    signer.d = view.scalar;
    signer.d_len = view.scalar_len;

    Bytes out(4096);
    size_t len = 0;
    ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
    out.resize(len);
    keep(n + ".issued.der", out);
    GCERT_X509 issued;
    ASSERT_EQ(gcert_x509_parse(out.data(), out.size(), &issued), GCERT_OK);
    EXPECT_EQ(issued.key, set.kind);
    EXPECT_EQ(gcert_key_matches(key.get(), &issued), GCERT_OK);
    EXPECT_EQ(gcert_x509_signed_by(&issued, &issued), GCERT_OK);
    EXPECT_EQ(gcert_x509_signed_by(&issued, &cert), GCERT_OK);

    signer.d_len--;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID);
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
