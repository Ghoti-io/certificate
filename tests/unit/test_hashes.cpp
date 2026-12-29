/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate.
 *
 * Ghoti.io Certificate is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/* SHA-224, SHA-3 and SHAKE in certificates, lists, encrypted keys, archives
 * and CMS, against what tools/make-hash-fixtures.py had OpenSSL write. */

#include "test_helpers.h"
extern "C" {
#include "../../src/der/der_int.h"
#include "../../src/core/digest_int.h"
#include "../../src/pkcs8/pbes2.h"
#include "../../src/x509/signed.h"
}

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/pkcs12.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/hmac.h>

#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes read_file(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/hashes/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

const struct {
  const char * name;
  uint32_t hash;
} kCertificates[] = {
    {"rsa-sha224", GSEC_RSA_SHA224}, {"rsa-sha3-224", GSEC_RSA_SHA3_224},
    {"rsa-sha3-256", GSEC_RSA_SHA3_256}, {"rsa-sha3-384", GSEC_RSA_SHA3_384},
    {"rsa-sha3-512", GSEC_RSA_SHA3_512}, {"ec-sha224", GSEC_RSA_SHA224},
    {"ec-sha3-224", GSEC_RSA_SHA3_224}, {"ec-sha3-256", GSEC_RSA_SHA3_256},
    {"ec-sha3-384", GSEC_RSA_SHA3_384}, {"ec-sha3-512", GSEC_RSA_SHA3_512},
    {"pss-shake128", GSEC_RSA_SHAKE128}, {"pss-shake256", GSEC_RSA_SHAKE256},
    {"ec-shake128", GSEC_RSA_SHAKE128}, {"ec-shake256", GSEC_RSA_SHAKE256}};

TEST(Hashes, SelfSignedCertificates) {
  for (const auto & c : kCertificates) {
    SCOPED_TRACE(c.name);
    Bytes der = read_file(std::string(c.name) + ".der");
    GCERT_X509 cert;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    EXPECT_EQ(cert.sig_hash, c.hash);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &cert), GCERT_OK);
    /* One bit of the signature, the certificate's last octets. */
    der.back() ^= 1;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &cert), GCERT_ERR_MISMATCH);
  }
}

TEST(Hashes, ARevocationList) {
  const Bytes ca_der = read_file("rsa-sha3-256-ca.der");
  const Bytes der = read_file("rsa-sha3-256.crl");
  GCERT_X509 ca;
  GCERT_Crl crl;
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  ASSERT_EQ(gcert_crl_parse(der.data(), der.size(), nullptr, &crl), GCERT_OK);
  EXPECT_EQ(crl.sig_hash, GSEC_RSA_SHA3_256);
  EXPECT_EQ(gcert_crl_signed_by(&crl, &ca), GCERT_OK);
}

/* Which identifiers take NULL parameters and which take none. */
TEST(Hashes, IdentifierParameters) {
  const Bytes rsa = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e};
  const Bytes rsa_sha3 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e};
  const Bytes pss_shake = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1e};
  const Bytes ec_shake = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x21};
  auto read = [](const Bytes & oid, bool null) {
    Bytes body = {0x06, static_cast<unsigned char>(oid.size())};
    body.insert(body.end(), oid.begin(), oid.end());
    if (null) {
      body.push_back(0x05);
      body.push_back(0x00);
    }
    Bytes der = {0x30, static_cast<unsigned char>(body.size())};
    der.insert(der.end(), body.begin(), body.end());
    const unsigned char * p = der.data();
    size_t left = der.size();
    GCERT_Der alg;
    EXPECT_EQ(gcert_der_next(&p, &left, &alg), GCERT_OK);
    uint32_t key, hash;
    GCERT_PssParams pss;
    return x509_sig_alg(&alg, &key, &hash, &pss);
  };
  for (const Bytes & oid : {rsa, rsa_sha3}) {
    EXPECT_EQ(read(oid, true), GCERT_OK);
    EXPECT_NE(read(oid, false), GCERT_OK);
  }
  for (const Bytes & oid : {pss_shake, ec_shake}) {
    EXPECT_EQ(read(oid, false), GCERT_OK);
    EXPECT_EQ(read(oid, true), GCERT_ERR_CORRUPT);
  }
}

TEST(Hashes, EncryptedKeys) {
  const Bytes plain = read_file("p8-plain.der");
  for (const char * prf : {"sha224", "sha3-224", "sha3-256", "sha3-384",
           "sha3-512"}) {
    SCOPED_TRACE(prf);
    const Bytes der = read_file(std::string("p8-") + prf + ".der");
    Bytes out(der.size());
    size_t n = 0;
    ASSERT_EQ(gcert_pkcs8_decrypt(der.data(), der.size(), "fixture", 7,
                  out.data(), out.size(), &n, nullptr), GCERT_OK);
    out.resize(n);
    EXPECT_EQ(out, plain);
  }
}

TEST(Hashes, AnArchiveUnderSha224) {
  const Bytes der = read_file("sha224.p12");
  Bytes scratch(der.size() * 2);
  GCERT_Pkcs12 out;
  EXPECT_EQ(gcert_pkcs12_open(der.data(), der.size(), "fixture", 7,
                scratch.data(), scratch.size(), &out, nullptr), GCERT_OK);
  EXPECT_EQ(gcert_pkcs12_open(der.data(), der.size(), "Fixture", 7,
                scratch.data(), scratch.size(), &out, nullptr),
      GCERT_ERR_MISMATCH);
}

/* An id the derivation has no function for is refused, not taken for another
 * hash. */
TEST(Hashes, TheDerivationRefusesAnUnknownHash) {
  unsigned char salt[8] = {1}, key[20];
  EXPECT_EQ(gcert_pkcs12_kdf(10, GSEC_HMAC_SHA3_256, 32, 64, salt, 8, salt, 8,
                1, 3, key, sizeof key), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(gcert_pkcs12_kdf(10, 0, 20, 64, salt, 8, salt, 8, 1, 3, key,
                sizeof key), GCERT_ERR_UNSUPPORTED);
  unsigned char out[GCERT_DIGEST_MAX];
  EXPECT_EQ(gcert_digest(0, "", 0, out), GCERT_ERR_UNSUPPORTED);
}

TEST(Hashes, MessagesFromOpenSsl) {
  const Bytes content = read_file("message");
  const struct {
    const char * name;
    uint32_t hash;
  } cases[] = {{"rsa-sha224", GSEC_RSA_SHA224},
      {"rsa-sha3-256", GSEC_RSA_SHA3_256}, {"ec-sha224", GSEC_RSA_SHA224},
      {"ec-sha3-384", GSEC_RSA_SHA3_384},
      {"mldsa-shake128", GSEC_RSA_SHAKE128},
      {"slh-shake128", GSEC_RSA_SHAKE128}};
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes der = read_file(std::string("cms-") + c.name + ".der");
    GCERT_Cms * cms = nullptr;
    ASSERT_EQ(gcert_cms_parse(nullptr, der.data(), der.size(), 0, nullptr, &cms),
        GCERT_OK);
    GCERT_CmsVerifyInput in = {};
    in.content = content.data();
    in.content_len = content.size();
    GCERT_CmsSignerReport r;
    ASSERT_EQ(gcert_cms_verify_signer(cms, 0, &in, &r), GCERT_OK);
    EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
    EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);
    EXPECT_EQ(r.problems, 0u);
    EXPECT_EQ(r.weaknesses, 0u);
    EXPECT_EQ(r.hash, c.hash);
    gcert_cms_free(cms);
  }
}

} // namespace

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
