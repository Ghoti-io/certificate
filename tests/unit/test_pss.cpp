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

/* RSASSA-PSS with its parameters (RFC 4055), against what
 * tools/make-pss-fixtures.py had OpenSSL write. In the fixtures `rsa`, `any`
 * and `lim` are one key pair under rsaEncryption, under id-RSASSA-PSS, and
 * under id-RSASSA-PSS limited to SHA-256, MGF1 with SHA-384 and a salt of 32
 * or more, so that a refusal here is for the identifier or the parameters and
 * not for the arithmetic. */

#include "test_helpers.h"
extern "C" {
#include "../../src/core/pss_int.h"
#include "../../src/key/key_int.h"
}

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/pkcs12.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes read_file(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/pss/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes operator+(Bytes a, const Bytes & b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}

Bytes tlv(unsigned char tag, const Bytes & body) {
  EXPECT_LT(body.size(), 128u);
  return Bytes{tag, static_cast<unsigned char>(body.size())} + body;
}

/* ---- the parameters ---------------------------------------------------- */

const Bytes kSha1 = {0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a};
Bytes sha2(unsigned char last) {
  return {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last};
}
const Bytes kNull = {0x05, 0x00};
const Bytes kMgf1 = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08};

Bytes hash_field(const Bytes & inside) { return tlv(0xa0, tlv(0x30, inside)); }
Bytes mgf_field(const Bytes & inside) { return tlv(0xa1, tlv(0x30, kMgf1 + tlv(0x30, inside))); }
Bytes int_field(unsigned char tag, const Bytes & value) { return tlv(tag, tlv(0x02, value)); }

GCERT_Result read_params(const Bytes & fields, GCERT_PssParams * out) {
  const Bytes der = tlv(0x30, fields);
  return gcert_pss_params_read(der.data(), der.size(), out);
}

void expect_params(const GCERT_PssParams & p, uint32_t hash, uint32_t mgf, size_t salt) {
  EXPECT_EQ(p.hash, hash);
  EXPECT_EQ(p.mgf_hash, mgf);
  EXPECT_EQ(p.salt_len, salt);
}

TEST(PssParams, DefaultsGivenOrNot) {
  GCERT_PssParams p;
  ASSERT_EQ(read_params({}, &p), GCERT_OK);
  expect_params(p, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20);
  /* RFC 4055 3.1: a reader takes the defaults written out. */
  for (const Bytes & null : {kNull, Bytes{}}) {
    ASSERT_EQ(read_params(hash_field(kSha1 + null) + mgf_field(kSha1 + null) +
                  int_field(0xa2, {20}) + int_field(0xa3, {1}), &p), GCERT_OK);
    expect_params(p, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20);
    ASSERT_EQ(read_params(hash_field(sha2(1) + null) + mgf_field(sha2(2) + null) +
                  int_field(0xa2, {0}), &p), GCERT_OK);
    expect_params(p, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 0);
  }
  ASSERT_EQ(read_params(int_field(0xa2, {0x02, 0x00}), &p), GCERT_OK);
  EXPECT_EQ(p.salt_len, 512u);
}

TEST(PssParams, WhatIsNotTheStructure) {
  const Bytes h = hash_field(sha2(1) + kNull);
  const Bytes m = mgf_field(sha2(1) + kNull);
  const Bytes s = int_field(0xa2, {32});
  const struct {
    const char * name;
    Bytes fields;
  } corrupt[] = {
      {"out of order", m + h},
      {"twice", s + s},
      {"a tag past 3", tlv(0xa4, {0x02, 0x01, 0x01})},
      {"a primitive tag", {0x82, 0x01, 0x20}},
      {"an untagged field", {0x02, 0x01, 0x20}},
      {"two values in a tag", tlv(0xa2, {0x02, 0x01, 0x20, 0x02, 0x01, 0x20})},
      {"an empty tag", {0xa2, 0x00}},
      {"a negative salt", int_field(0xa2, {0x80})},
      {"a salt not minimal", int_field(0xa2, {0x00, 0x20})},
      {"an empty integer", int_field(0xa2, {})},
      {"a salt that is no integer", tlv(0xa2, kNull)},
      {"a hash that is no identifier", tlv(0xa0, {0x02, 0x01, 0x01})},
      {"an identifier with two parameters", hash_field(sha2(1) + kNull + kNull)},
      {"an identifier without an oid", hash_field(kNull)},
      {"MGF1 without its digest", tlv(0xa1, tlv(0x30, kMgf1))},
      {"MGF1 of a NULL", tlv(0xa1, tlv(0x30, kMgf1 + kNull))},
  };
  for (const auto & c : corrupt) {
    SCOPED_TRACE(c.name);
    GCERT_PssParams p = {99, 99, 99};
    EXPECT_EQ(read_params(c.fields, &p), GCERT_ERR_CORRUPT);
    expect_params(p, 0, 0, 0);
  }
  GCERT_PssParams p;
  const Bytes whole = tlv(0x30, h + m + s);
  ASSERT_EQ(gcert_pss_params_read(whole.data(), whole.size(), &p), GCERT_OK);
  for (size_t n = 0; n < whole.size(); n++) {
    EXPECT_NE(gcert_pss_params_read(whole.data(), n, &p), GCERT_OK) << n;
  }
  const Bytes after = whole + Bytes{0};
  EXPECT_EQ(gcert_pss_params_read(after.data(), after.size(), &p), GCERT_ERR_CORRUPT);
  const Bytes set = tlv(0x31, h);
  EXPECT_EQ(gcert_pss_params_read(set.data(), set.size(), &p), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_pss_params_read(kNull.data(), kNull.size(), &p), GCERT_ERR_CORRUPT);
}

TEST(PssParams, WhatIsNotDone) {
  const Bytes md5 = {0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05};
  const Bytes sha3 = sha2(8);
  const Bytes mgf_other = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x09};
  const struct {
    const char * name;
    Bytes fields;
  } unsupported[] = {
      {"MD5", hash_field(md5 + kNull)},
      {"MD5 in MGF1", mgf_field(md5 + kNull)},
      {"SHAKE128", hash_field(sha2(0x0b))},
      {"SHAKE256 in MGF1", mgf_field(sha2(0x0c))},
      {"an unknown digest", hash_field(sha2(0x7f))},
      {"SHA-3 with NULL", hash_field(sha3 + kNull)},
      {"SHA-256 with other parameters", hash_field(sha2(1) + Bytes{0x04, 0x00})},
      {"another mask function",
          tlv(0xa1, tlv(0x30, mgf_other + tlv(0x30, sha2(1) + kNull)))},
      {"a salt of 513", int_field(0xa2, {0x02, 0x01})},
      {"a salt of three octets", int_field(0xa2, {0x01, 0x00, 0x00})},
      {"trailer field 2", int_field(0xa3, {2})},
      {"trailer field 0", int_field(0xa3, {0})},
  };
  for (const auto & c : unsupported) {
    SCOPED_TRACE(c.name);
    GCERT_PssParams p = {99, 99, 99};
    EXPECT_EQ(read_params(c.fields, &p), GCERT_ERR_UNSUPPORTED);
    expect_params(p, 0, 0, 0);
  }
  GCERT_PssParams p;
  EXPECT_EQ(read_params(hash_field(sha3), &p), GCERT_OK);
  EXPECT_EQ(p.hash, static_cast<uint32_t>(GSEC_RSA_SHA3_256));
}

TEST(PssParams, WrittenInDerAndReadBack) {
  const uint32_t hashes[] = {GSEC_RSA_SHA1, GSEC_RSA_SHA224, GSEC_RSA_SHA256,
      GSEC_RSA_SHA384, GSEC_RSA_SHA512, GSEC_RSA_SHA3_224, GSEC_RSA_SHA3_256,
      GSEC_RSA_SHA3_384, GSEC_RSA_SHA3_512};
  for (uint32_t hash : hashes) {
    for (uint32_t mgf : hashes) {
      for (size_t salt : {0u, 20u, 32u, 127u, 128u, 255u, 256u, 512u}) {
        const GCERT_PssParams in = {hash, mgf, salt};
        unsigned char out[GCERT_PSS_ALGORITHM_MAX];
        const size_t n = gcert_pss_algorithm_write(&in, out);
        ASSERT_GT(n, 13u);
        ASSERT_LE(n, sizeof out);
        GCERT_PssParams back;
        ASSERT_EQ(gcert_pss_params_read(out + 13, n - 13, &back), GCERT_OK)
            << hash << " " << mgf << " " << salt;
        expect_params(back, hash, mgf, salt);
      }
    }
  }
  unsigned char out[GCERT_PSS_ALGORITHM_MAX];
  /* The defaults are left out. */
  const GCERT_PssParams defaults = {GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20};
  ASSERT_EQ(gcert_pss_algorithm_write(&defaults, out), 15u);
  EXPECT_EQ(out[13], 0x30);
  EXPECT_EQ(out[14], 0);
  const GCERT_PssParams none = {0, 0, 0};
  EXPECT_EQ(gcert_pss_algorithm_write(&none, out), 13u);
  for (const GCERT_PssParams & bad : {GCERT_PssParams{GSEC_RSA_MD5, GSEC_RSA_SHA1, 20},
           GCERT_PssParams{GSEC_RSA_SHA256, GSEC_RSA_SHAKE256, 20},
           GCERT_PssParams{GSEC_RSA_SHA256, 0, 20},
           GCERT_PssParams{GSEC_RSA_SHA256, GSEC_RSA_SHA256, 513}}) {
    EXPECT_EQ(gcert_pss_algorithm_write(&bad, out), 0u);
  }
}

/* ---- certificates ------------------------------------------------------ */

GCERT_X509 cert_of(const Bytes & der) {
  GCERT_X509 cert;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
  return cert;
}

/* Every certificate here, its issuer, and what OpenSSL signed it with. */
const struct {
  const char * name;
  const char * issuer;
  uint32_t key;      /* of the certificate itself */
  uint32_t sig_key;
  uint32_t hash;
  uint32_t mgf;
  size_t salt;
} kCertificates[] = {
    {"rsa", "rsa", GCERT_X509_RSA, GCERT_X509_RSA, GSEC_RSA_SHA256, 0, 0},
    {"any", "any", GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32},
    {"lim", "lim", GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32},
    {"sha1", "sha1", GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20},
    {"s-rsa-sha1", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20},
    {"s-rsa-sha224", "any", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA224, GSEC_RSA_SHA224, 28},
    {"s-rsa-sha384", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA384, GSEC_RSA_SHA384, 48},
    {"s-rsa-sha512", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA512, GSEC_RSA_SHA512, 64},
    {"s-rsa-mgf384-salt0", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 0},
    {"s-rsa-salt20", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 20},
    {"s-rsa-mgfsha1", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA1, 32},
    {"s-rsa-saltmax", "rsa", GCERT_X509_RSA, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 222},
    {"s-any-sha512", "rsa", GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS, GSEC_RSA_SHA512, GSEC_RSA_SHA512, 64},
    {"s-lim-salt48", "lim", GCERT_X509_RSA_PSS, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 48},
    {"leaf-rsa", "rsa", GCERT_X509_P256, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32},
    {"leaf-any", "any", GCERT_X509_P256, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32},
    {"leaf-lim", "lim", GCERT_X509_P256, GCERT_X509_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32},
    {"leaf-sha1", "sha1", GCERT_X509_P256, GCERT_X509_RSA_PSS, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20},
};

TEST(PssCertificates, ReadAndVerified) {
  for (const auto & c : kCertificates) {
    SCOPED_TRACE(c.name);
    Bytes der = read_file(std::string(c.name) + ".der");
    const Bytes issuer_der = read_file(std::string(c.issuer) + ".der");
    GCERT_X509 cert = cert_of(der);
    const GCERT_X509 issuer = cert_of(issuer_der);
    EXPECT_EQ(cert.key, c.key);
    EXPECT_EQ(cert.sig_key, c.sig_key);
    EXPECT_EQ(cert.sig_hash, c.hash);
    if (c.sig_key == GCERT_X509_RSA_PSS) {
      expect_params(cert.sig_pss, c.hash, c.mgf, c.salt);
    } else {
      expect_params(cert.sig_pss, 0, 0, 0);
    }
    EXPECT_EQ(gcert_x509_signed_by(&cert, &issuer), GCERT_OK);
    der.back() ^= 1;
    cert = cert_of(der);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &issuer), GCERT_ERR_MISMATCH);
  }
  const Bytes lim = read_file("lim.der");
  const Bytes any = read_file("any.der");
  const Bytes sha1 = read_file("sha1.der");
  expect_params(cert_of(lim).key_pss, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32);
  expect_params(cert_of(any).key_pss, 0, 0, 0);
  expect_params(cert_of(sha1).key_pss, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20);
}

/* One key pair, so only the identifier and the parameters can refuse. */
TEST(PssCertificates, AnRsassaPssKeyHoldsToItsIdentifier) {
  const Bytes rsa_der = read_file("rsa.der");
  const Bytes any_der = read_file("any.der");
  const Bytes lim_der = read_file("lim.der");
  const GCERT_X509 rsa = cert_of(rsa_der);
  const GCERT_X509 any = cert_of(any_der);
  const GCERT_X509 lim = cert_of(lim_der);
  const struct {
    const char * name;
    bool any_takes;
    bool lim_takes;
  } cases[] = {
      {"s-rsa-pkcs1", false, false},       /* PKCS#1 v1.5 */
      {"rsa", false, false},               /* and again, from the twin's own */
      {"s-rsa-sha1", true, false},         /* another hash */
      {"s-rsa-sha512", true, false},
      {"s-rsa-salt20", true, false},       /* SHA-256, but MGF1 over it too */
      {"s-rsa-mgf384-salt0", true, false}, /* the right digests, a short salt */
      {"s-rsa-saltmax", true, false},
      {"lim", true, true},                 /* salt 32, the least */
      {"s-lim-salt48", true, true},        /* a longer one */
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes der = read_file(std::string(c.name) + ".der");
    const GCERT_X509 cert = cert_of(der);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &rsa), GCERT_OK);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &any), c.any_takes ? GCERT_OK : GCERT_ERR_MISMATCH);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &lim), c.lim_takes ? GCERT_OK : GCERT_ERR_MISMATCH);
  }
}

/* Where @p what starts for the @p nth time, or past the end. */
size_t find(const Bytes & in, const Bytes & what, int nth) {
  for (size_t i = 0; i + what.size() <= in.size(); i++) {
    if (std::memcmp(in.data() + i, what.data(), what.size()) == 0 && nth-- == 0) {
      return i;
    }
  }
  ADD_FAILURE() << "not found";
  return 0;
}

/* The salt's INTEGER, in the outer identifier only: the key and the hash are
 * what the inner one says, and the bytes are not. */
TEST(PssCertificates, TheTwoIdentifiersAreOne) {
  const Bytes salt = {0xa2, 0x03, 0x02, 0x01, 0x20};
  Bytes der = read_file("lim.der");
  /* The key's parameters are between the two, so the outer is the third. */
  const size_t at = find(der, salt, 2);
  der[at + 4] = 0x30;
  GCERT_X509 cert;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_ERR_CORRUPT);

  Bytes crl_der = read_file("lim.crl");
  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_OK);
  crl_der[find(crl_der, salt, 1) + 4] = 0x30;
  EXPECT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_ERR_CORRUPT);
}

TEST(PssCertificates, ListsAndResponses) {
  const struct {
    const char * issuer;
    uint32_t hash;
    uint32_t mgf;
    size_t salt;
  } cases[] = {{"any", GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32},
      {"lim", GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32},
      {"rsa", GSEC_RSA_SHA384, 0, 0}};
  const Bytes rsa_der = read_file("rsa.der");
  const Bytes lim_der = read_file("lim.der");
  const GCERT_X509 rsa = cert_of(rsa_der);
  const GCERT_X509 lim = cert_of(lim_der);
  for (const auto & c : cases) {
    SCOPED_TRACE(c.issuer);
    const Bytes ca_der = read_file(std::string(c.issuer) + ".der");
    const GCERT_X509 ca = cert_of(ca_der);
    Bytes crl_der = read_file(std::string(c.issuer) + ".crl");
    Bytes ocsp_der = read_file(std::string(c.issuer) + ".ocsp");
    GCERT_Crl crl;
    GCERT_Ocsp ocsp;
    ASSERT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_OK);
    ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
    EXPECT_EQ(crl.sig_key, GCERT_X509_RSA_PSS);
    EXPECT_EQ(ocsp.sig_key, GCERT_X509_RSA_PSS);
    EXPECT_EQ(crl.sig_hash, c.hash);
    EXPECT_EQ(ocsp.sig_hash, c.hash);
    if (c.mgf != 0) {
      expect_params(crl.sig_pss, c.hash, c.mgf, c.salt);
      expect_params(ocsp.sig_pss, c.hash, c.mgf, c.salt);
    }
    EXPECT_EQ(gcert_crl_signed_by(&crl, &ca), GCERT_OK);
    EXPECT_EQ(gcert_ocsp_signed_by(&ocsp, &ca), GCERT_OK);
    /* The limited twin takes only what was signed within its limit. */
    const GCERT_Result within = std::string(c.issuer) == "lim" ? GCERT_OK : GCERT_ERR_MISMATCH;
    EXPECT_EQ(gcert_crl_signed_by(&crl, &lim), within);
    EXPECT_EQ(gcert_ocsp_signed_by(&ocsp, &lim), within);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &rsa), GCERT_OK);
  }
}

/* ---- chains ------------------------------------------------------------ */

GCERT_Result path(const std::string & leaf_name, const std::string & anchor_name) {
  const Bytes leaf = read_file(leaf_name + ".der");
  const Bytes anchor = read_file(anchor_name + ".der");
  return gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0, anchor.data(),
      anchor.size(), cert_of(leaf).not_before + 10, 0);
}

TEST(PssChains, WhatIsTrusted) {
  EXPECT_EQ(path("leaf-any", "any"), GCERT_OK);
  EXPECT_EQ(path("leaf-lim", "lim"), GCERT_OK);
  EXPECT_EQ(path("leaf-rsa", "rsa"), GCERT_OK);
  EXPECT_EQ(path("leaf-rsa", "any"), GCERT_OK);
  EXPECT_EQ(path("leaf-rsa", "lim"), GCERT_ERR_MISMATCH);
  /* SHA-1, for the message or for the mask, is verified when asked and not
   * trusted. */
  EXPECT_EQ(path("leaf-sha1", "sha1"), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(path("leaf-mgfsha1", "rsa"), GCERT_ERR_UNSUPPORTED);
  const Bytes mgf = read_file("leaf-mgfsha1.der");
  const Bytes rsa = read_file("rsa.der");
  const GCERT_X509 child = cert_of(mgf);
  const GCERT_X509 parent = cert_of(rsa);
  EXPECT_EQ(gcert_x509_signed_by(&child, &parent), GCERT_OK);
  /* An RSASSA-PSS key has RSA's least size. */
  EXPECT_EQ(path("leaf-small", "small"), GCERT_ERR_UNSUPPORTED);
}

/* Only an RSA key, of either kind, verifies an RSASSA-PSS signature. */
TEST(PssCertificates, NoOtherKindOfIssuer) {
  const Bytes der = read_file("s-rsa-sha384.der");
  const GCERT_X509 cert = cert_of(der);
  for (const char * name : {"ed", "leaf-rsa"}) {
    const Bytes other_der = read_file(std::string(name) + ".der");
    const GCERT_X509 other = cert_of(other_der);
    EXPECT_EQ(gcert_x509_signed_by(&cert, &other), GCERT_ERR_MISMATCH) << name;
  }
}

TEST(PssChains, AKeyUsageThatNamesNoSigning) {
  EXPECT_EQ(path("ku-encipher", "ku-encipher"), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path("leaf-any", "ku-encipher"), GCERT_ERR_MISMATCH);
  /* The usage alone: the two differ in nothing else that a path looks at. */
  EXPECT_EQ(path("psskey-signs", "rsa"), GCERT_OK);
  EXPECT_EQ(path("psskey-enciphers", "rsa"), GCERT_ERR_MISMATCH);
  /* RFC 4055 1.2: keyCertSign and cRLSign are an authority's, not an end
   * entity's. */
  EXPECT_EQ(path("psskey-nonrepudiation", "rsa"), GCERT_OK);
  EXPECT_EQ(path("psskey-certsign", "rsa"), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path("psskey-authority", "rsa"), GCERT_OK);
  /* An anchor without basicConstraints is an authority. */
  EXPECT_EQ(path("leaf-nobc", "nobc"), GCERT_OK);
}

/* ---- private keys ------------------------------------------------------ */

struct KeyFree {
  void operator()(GCERT_Key * k) const { gcert_key_free(k); }
};
typedef std::unique_ptr<GCERT_Key, KeyFree> Key;

Key key_of(const Bytes & der) {
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &k), GCERT_OK);
  return Key(k);
}

Bytes written(const GCERT_Key * k) {
  unsigned char out[8192];
  size_t n = 0;
  EXPECT_EQ(gcert_key_to_pkcs8(k, out, sizeof out, &n), GCERT_OK);
  return Bytes(out, out + n);
}

TEST(PssKeys, ReadWrittenAndMatched) {
  const struct {
    const char * name;
    uint32_t kind;
    uint32_t pkcs8;
    uint32_t hash;
    uint32_t mgf;
    size_t salt;
  } cases[] = {{"rsa", GCERT_X509_RSA, GCERT_PKCS8_RSA, 0, 0, 0},
      {"any", GCERT_X509_RSA_PSS, GCERT_PKCS8_RSA_PSS, 0, 0, 0},
      {"lim", GCERT_X509_RSA_PSS, GCERT_PKCS8_RSA_PSS, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32},
      {"sha1", GCERT_X509_RSA_PSS, GCERT_PKCS8_RSA_PSS, GSEC_RSA_SHA1, GSEC_RSA_SHA1, 20}};
  const Bytes rsa_cert = read_file("rsa.der");
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes der = read_file(std::string(c.name) + ".p8");
    GCERT_Pkcs8 view;
    ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
    EXPECT_EQ(view.kind, c.pkcs8);
    expect_params(view.pss, c.hash, c.mgf, c.salt);
    const Key k = key_of(der);
    ASSERT_NE(k, nullptr);
    EXPECT_EQ(gcert_key_kind(k.get()), c.kind);
    EXPECT_GT(gcert_key_signature_max(k.get()), 0u);
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(k.get(), &pub), GCERT_OK);
    EXPECT_EQ(pub.kind, c.kind);
    EXPECT_EQ(pub.n_len, 256u);
    expect_params(pub.pss, c.hash, c.mgf, c.salt);
    /* What is written is read as the same key, with the same limit. */
    const Bytes again = written(k.get());
    GCERT_Pkcs8 reread;
    ASSERT_EQ(gcert_pkcs8_parse(again.data(), again.size(), &reread), GCERT_OK);
    EXPECT_EQ(reread.kind, c.pkcs8);
    expect_params(reread.pss, c.hash, c.mgf, c.salt);
    /* And as OpenSSL wrote it, where OpenSSL chose the form. */
    if (std::string(c.name) != "any") {
      EXPECT_EQ(again, der);
    }
    const Bytes cert_der = read_file(std::string(c.name) + ".der");
    const GCERT_X509 cert = cert_of(cert_der);
    EXPECT_EQ(gcert_key_matches(k.get(), &cert), GCERT_OK);
    /* The same numbers under the other identifier are not the same key. */
    if (std::string(c.name) != "sha1") {
      const GCERT_X509 other = cert_of(rsa_cert);
      EXPECT_EQ(gcert_key_matches(k.get(), &other),
          c.kind == GCERT_X509_RSA ? GCERT_OK : GCERT_ERR_MISMATCH);
    }
  }
}

/* A certificate that limits the key is matched only by a key that cannot sign
 * outside the limit. */
TEST(PssKeys, MatchingACertificateThatLimitsTheKey) {
  const Key lim = key_of(read_file("lim.p8"));
  const Key any = key_of(read_file("any.p8"));
  /* A parsed certificate points into its DER. */
  const Bytes limited_der = read_file("lim.der");
  const Bytes open_der = read_file("any.der");
  const GCERT_X509 limited = cert_of(limited_der);
  const GCERT_X509 open = cert_of(open_der);
  EXPECT_EQ(gcert_key_matches(lim.get(), &limited), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(lim.get(), &open), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(any.get(), &open), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(any.get(), &limited), GCERT_ERR_MISMATCH);
  const Bytes der = read_file("lim.p8");
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  const struct {
    GCERT_PssParams pss;
    GCERT_Result result;
  } cases[] = {
      {{GSEC_RSA_SHA256, GSEC_RSA_SHA384, 48}, GCERT_OK}, /* a longer salt */
      {{GSEC_RSA_SHA256, GSEC_RSA_SHA384, 31}, GCERT_ERR_MISMATCH},
      {{GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32}, GCERT_ERR_MISMATCH},
      {{GSEC_RSA_SHA384, GSEC_RSA_SHA384, 48}, GCERT_ERR_MISMATCH},
  };
  for (const auto & c : cases) {
    view.pss = c.pss;
    GCERT_Key * k = nullptr;
    ASSERT_EQ(gcert_key_from_parts(nullptr, &view, &k), GCERT_OK);
    EXPECT_EQ(gcert_key_matches(k, &limited), c.result) << c.pss.salt_len;
    gcert_key_free(k);
  }
}

TEST(PssKeys, FromPartsChecksTheLimit) {
  const Bytes der = read_file("lim.p8");
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  auto load = [](const GCERT_Pkcs8 & v) {
    GCERT_Key * k = nullptr;
    const GCERT_Result r = gcert_key_from_parts(nullptr, &v, &k);
    gcert_key_free(k);
    return r;
  };
  EXPECT_EQ(load(view), GCERT_OK);
  GCERT_Pkcs8 v = view;
  v.pss.hash = GSEC_RSA_MD5;
  EXPECT_EQ(load(v), GCERT_ERR_INVALID);
  v = view;
  v.pss.mgf_hash = 0;
  EXPECT_EQ(load(v), GCERT_ERR_INVALID);
  v = view;
  v.pss.salt_len = 513;
  EXPECT_EQ(load(v), GCERT_ERR_INVALID);
  v = view;
  v.kind = GCERT_PKCS8_RSA; /* a limit on a key that has none */
  EXPECT_EQ(load(v), GCERT_ERR_INVALID);
}

/* An id-RSASSA-PSS key's identifier takes the parameters or nothing. */
TEST(PssKeys, ParametersThatAreNotParameters) {
  Bytes der = read_file("sha1.p8");
  const size_t at = find(der, {0x01, 0x01, 0x0a, 0x30, 0x00}, 0);
  der[at + 3] = 0x05; /* NULL, which rsaEncryption takes */
  GCERT_Pkcs8 view;
  EXPECT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_ERR_CORRUPT);
  expect_params(view.pss, 0, 0, 0);
  Bytes cert = read_file("sha1.der");
  cert[find(cert, {0x01, 0x01, 0x0a, 0x30, 0x00}, 1) + 3] = 0x05;
  GCERT_X509 parsed;
  EXPECT_EQ(gcert_x509_parse(cert.data(), cert.size(), &parsed), GCERT_ERR_CORRUPT);
}

TEST(PssKeys, EncryptedAndArchived) {
  const Bytes enc = read_file("p8-enc.der");
  Bytes out(enc.size());
  size_t n = 0;
  ASSERT_EQ(gcert_pkcs8_decrypt(enc.data(), enc.size(), "fixture", 7, out.data(), out.size(),
                &n, nullptr), GCERT_OK);
  out.resize(n);
  EXPECT_EQ(out, read_file("lim.p8"));
  const Bytes p12 = read_file("lim.p12");
  Bytes scratch(65536);
  GCERT_Pkcs12 bag;
  ASSERT_EQ(gcert_pkcs12_open(p12.data(), p12.size(), "fixture", 7, scratch.data(),
                scratch.size(), &bag, nullptr), GCERT_OK);
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(bag.key, bag.key_len, &view), GCERT_OK);
  EXPECT_EQ(view.kind, GCERT_PKCS8_RSA_PSS);
  expect_params(view.pss, GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32);
}

/* ---- TLS's schemes ----------------------------------------------------- */

const struct {
  GCERT_SigScheme rsae;
  GCERT_SigScheme pss;
  const char * file;
} kSchemes[] = {
    {GCERT_SIG_RSA_PSS_SHA256, GCERT_SIG_RSA_PSS_PSS_SHA256, "tls-sha256.sig"},
    {GCERT_SIG_RSA_PSS_SHA384, GCERT_SIG_RSA_PSS_PSS_SHA384, "tls-sha384.sig"},
    {GCERT_SIG_RSA_PSS_SHA512, GCERT_SIG_RSA_PSS_PSS_SHA512, "tls-sha512.sig"}};

typedef GCERT_Result (*Verify)(const GCERT_X509 *, GCERT_SigScheme, const void *, size_t,
    const void *, size_t);
typedef GCERT_Result (*Sign)(const GCERT_Key *, GCERT_SigScheme, const void *, size_t, void *,
    size_t, size_t *);

/* What signs for CMS asks for parameters of its own choosing; the key is what
 * holds the limit, whoever asks. */
TEST(PssKeys, ADigestIsSignedOnlyWithinTheLimit) {
  const Key lim = key_of(read_file("lim.p8"));
  const Key any = key_of(read_file("any.p8"));
  const Bytes digest(32, 0x5a);
  const GCERT_PssParams fits = {GSEC_RSA_SHA256, GSEC_RSA_SHA384, 32};
  const GCERT_PssParams short_salt = {GSEC_RSA_SHA256, GSEC_RSA_SHA384, 31};
  const GCERT_PssParams other_mask = {GSEC_RSA_SHA256, GSEC_RSA_SHA256, 32};
  unsigned char out[512];
  size_t n = 0;
  auto sign = [&](const Key & k, const GCERT_PssParams * p) {
    return gcert_key_sign_hashed(k.get(), GSEC_RSA_SHA256, p, digest.data(),
        digest.size(), out, sizeof out, &n);
  };
  EXPECT_EQ(sign(lim, &fits), GCERT_OK);
  EXPECT_EQ(sign(lim, &short_salt), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(sign(lim, &other_mask), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(sign(any, &other_mask), GCERT_OK);
  /* No PKCS#1 v1.5, limited or not. */
  EXPECT_EQ(sign(lim, nullptr), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(sign(any, nullptr), GCERT_ERR_UNSUPPORTED);
}

TEST(PssSchemes, EachKeyHasItsOwn) {
  const Bytes message = read_file("message");
  const Bytes rsa_der = read_file("rsa.der");
  const Bytes any_der = read_file("any.der");
  const Bytes lim_der = read_file("lim.der");
  const GCERT_X509 rsa = cert_of(rsa_der);
  const GCERT_X509 any = cert_of(any_der);
  const GCERT_X509 lim = cert_of(lim_der);
  const Key rsa_key = key_of(read_file("rsa.p8"));
  const Key any_key = key_of(read_file("any.p8"));
  const Key lim_key = key_of(read_file("lim.p8"));
  for (Verify verify : {gcert_x509_verify_signature, gcert_x509_verify_signature_tls12}) {
    for (const auto & s : kSchemes) {
      SCOPED_TRACE(s.file);
      const Bytes sig = read_file(s.file);
      const auto check = [&](const GCERT_X509 & cert, GCERT_SigScheme scheme) {
        return verify(&cert, scheme, message.data(), message.size(), sig.data(), sig.size());
      };
      EXPECT_EQ(check(any, s.pss), GCERT_OK);
      EXPECT_EQ(check(rsa, s.rsae), GCERT_OK);
      /* RFC 8446 4.2.3: rsae is rsaEncryption's, pss id-RSASSA-PSS's. */
      EXPECT_EQ(check(any, s.rsae), GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(check(rsa, s.pss), GCERT_ERR_UNSUPPORTED);
      /* The limited key names MGF1 with SHA-384: no scheme with another. */
      EXPECT_EQ(check(lim, s.pss), GCERT_ERR_MISMATCH);
    }
    const Bytes junk(256, 1);
    for (GCERT_SigScheme pkcs1 : {GCERT_SIG_RSA_PKCS1_SHA256, GCERT_SIG_RSA_PKCS1_SHA384,
             GCERT_SIG_RSA_PKCS1_SHA512}) {
      EXPECT_EQ(verify(&any, pkcs1, message.data(), message.size(), junk.data(), junk.size()),
          GCERT_ERR_UNSUPPORTED);
    }
  }
  for (Sign sign : {gcert_key_sign, gcert_key_sign_tls12}) {
    for (const auto & s : kSchemes) {
      SCOPED_TRACE(s.file);
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 0;
      ASSERT_EQ(sign(any_key.get(), s.pss, message.data(), message.size(), sig, sizeof sig, &n),
          GCERT_OK);
      EXPECT_EQ(gcert_x509_verify_signature(&any, s.pss, message.data(), message.size(), sig, n),
          GCERT_OK);
      EXPECT_EQ(sign(any_key.get(), s.rsae, message.data(), message.size(), sig, sizeof sig, &n),
          GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(sign(rsa_key.get(), s.pss, message.data(), message.size(), sig, sizeof sig, &n),
          GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(sign(lim_key.get(), s.pss, message.data(), message.size(), sig, sizeof sig, &n),
          GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(n, 0u);
    }
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    EXPECT_EQ(sign(any_key.get(), GCERT_SIG_RSA_PKCS1_SHA256, message.data(), message.size(),
                  sig, sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
  }
}

/* A key limited as TLS signs (MGF1 over the hash, salt no longer than it)
 * takes its own scheme and no other. */
TEST(PssSchemes, ALimitTlsCanMeet) {
  const Bytes message = read_file("message");
  const Bytes der = read_file("lim.p8");
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  const Bytes any_der = read_file("any.der");
  for (size_t salt : {0u, 48u, 49u}) {
    SCOPED_TRACE(salt);
    view.pss = {GSEC_RSA_SHA384, GSEC_RSA_SHA384, salt};
    GCERT_Key * raw = nullptr;
    ASSERT_EQ(gcert_key_from_parts(nullptr, &view, &raw), GCERT_OK);
    const Key k(raw);
    unsigned char sig[GCERT_SIG_MAX];
    size_t n = 0;
    EXPECT_EQ(gcert_key_sign(k.get(), GCERT_SIG_RSA_PSS_PSS_SHA384, message.data(),
                  message.size(), sig, sizeof sig, &n),
        salt <= 48u ? GCERT_OK : GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(gcert_key_sign(k.get(), GCERT_SIG_RSA_PSS_PSS_SHA256, message.data(),
                  message.size(), sig, sizeof sig, &n), GCERT_ERR_UNSUPPORTED);
    /* Verifying under a certificate with such a limit: the salt of a TLS
     * signature is the digest's length, 48, so 49 refuses it. */
    GCERT_X509 limited = cert_of(any_der);
    limited.key_pss = view.pss;
    const Bytes theirs = read_file("tls-sha384.sig");
    EXPECT_EQ(gcert_x509_verify_signature(&limited, GCERT_SIG_RSA_PSS_PSS_SHA384, message.data(),
                  message.size(), theirs.data(), theirs.size()),
        salt <= 48u ? GCERT_OK : GCERT_ERR_MISMATCH);
  }
}

/* ---- CMS ---------------------------------------------------------------- */

struct Verified {
  GCERT_CmsSignerReport report;
  GCERT_Result result;
};

Verified cms_verify(const Bytes & message, const Bytes & certificate, const Bytes & content) {
  Verified v = {};
  GCERT_Cms * cms = nullptr;
  v.result = gcert_cms_parse(nullptr, message.data(), message.size(), 0, nullptr, &cms);
  if (v.result != GCERT_OK) {
    return v;
  }
  GCERT_CmsVerifyInput in = {};
  in.content = content.data();
  in.content_len = content.size();
  in.signer_certificate = certificate.data();
  in.signer_certificate_len = certificate.size();
  v.result = gcert_cms_verify_signer(cms, 0, &in, &v.report);
  v.report.certificate = nullptr;
  gcert_cms_free(cms);
  return v;
}

TEST(PssCms, WhatOpenSslSigned) {
  const Bytes content = read_file("message");
  const struct {
    const char * message;
    const char * certificate;
    bool good;
  } cases[] = {
      {"cms-any", "any", true},
      {"cms-lim", "lim", true},
      /* rsaEncryption over a PSS signature: what the identifier says, and it
       * says PKCS#1 v1.5. */
      {"cms-any-misnamed", "any", false},
      {"cms-any-misnamed", "rsa", false},
      {"cms-rsa-pkcs1", "rsa", true},
      {"cms-rsa-pkcs1", "any", false}, /* PKCS#1 v1.5 */
      {"cms-rsa-pkcs1", "lim", false},
      {"cms-rsa-pss", "rsa", true},
      {"cms-rsa-pss", "any", true},
      {"cms-rsa-pss", "lim", false}, /* MGF1 with SHA-256 */
      {"cms-rsa-pss-salt20", "any", true},
      {"cms-rsa-pss-salt20", "lim", false}, /* a salt of 20 */
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(std::string(c.message) + " " + c.certificate);
    const Verified v = cms_verify(read_file(std::string(c.message) + ".der"),
        read_file(std::string(c.certificate) + ".der"), content);
    ASSERT_EQ(v.result, GCERT_OK);
    EXPECT_EQ(v.report.signature == GCERT_CMS_SIGNATURE_VERIFIES, c.good);
    if (c.good) {
      EXPECT_EQ(v.report.integrity, GCERT_CMS_INTEGRITY_INTACT);
      EXPECT_EQ(v.report.problems, 0u);
    }
  }
}

/* The same PKCS#1 v1.5 signature under the identifier that names its digest:
 * an rsaEncryption key takes it, an id-RSASSA-PSS key takes neither. */
TEST(PssCms, PkcsOneUnderEitherName) {
  const Bytes content = read_file("message");
  Bytes message = read_file("cms-rsa-pkcs1.der");
  const unsigned char rsa_oid[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
      0x0d, 0x01, 0x01, 0x01};
  /* The last one is the SignerInfo's signatureAlgorithm; it is not signed. */
  const auto at = std::find_end(message.begin(), message.end(), rsa_oid,
      rsa_oid + sizeof rsa_oid);
  ASSERT_NE(at, message.end());
  *(at + 10) = 0x0b; /* sha256WithRSAEncryption */
  for (const char * name : {"rsa", "any", "lim"}) {
    SCOPED_TRACE(name);
    const Verified v = cms_verify(message,
        read_file(std::string(name) + ".der"), content);
    ASSERT_EQ(v.result, GCERT_OK);
    EXPECT_EQ(v.report.signature == GCERT_CMS_SIGNATURE_VERIFIES,
        std::string(name) == "rsa");
  }
}

struct Elsewhere {
  GCERT_CmsSignRequest seen;
};

GCERT_Result sign_elsewhere(void * context, const GCERT_CmsSignRequest * request,
    void *, size_t, size_t *) {
  static_cast<Elsewhere *>(context)->seen = *request;
  return GCERT_ERR_IO;
}

TEST(PssCms, SignedWithinTheLimit) {
  const Bytes content = read_file("message");
  const struct {
    const char * name;
    uint32_t hash;
    unsigned flags;
    GCERT_Result result;
  } cases[] = {
      {"any", 0, 0, GCERT_OK}, /* PSS, asked for or not */
      {"any", GSEC_RSA_SHA3_384, GCERT_CMS_SIGN_PSS, GCERT_OK},
      {"any", GSEC_RSA_SHAKE256, GCERT_CMS_SIGN_PSS, GCERT_ERR_UNSUPPORTED},
      {"lim", 0, 0, GCERT_OK},
      {"lim", GSEC_RSA_SHA256, 0, GCERT_OK},
      {"lim", GSEC_RSA_SHA384, 0, GCERT_ERR_UNSUPPORTED},
      {"sha1", 0, 0, GCERT_ERR_UNSUPPORTED}, /* SHA-1 is not signed with */
      /* nor for the mask alone, whatever the digest */
      {"mgf1", 0, 0, GCERT_ERR_UNSUPPORTED},
      {"mgf1", GSEC_RSA_SHA256, GCERT_CMS_SIGN_PSS, GCERT_ERR_UNSUPPORTED},
      {"sha1", GSEC_RSA_SHA256, 0, GCERT_ERR_UNSUPPORTED},
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(std::string(c.name) + " " + std::to_string(c.hash));
    const Bytes cert = read_file(std::string(c.name) + ".der");
    const Key key = key_of(read_file(std::string(c.name) + ".p8"));
    GCERT_CmsNewSigner signer = {};
    signer.certificate = cert.data();
    signer.certificate_len = cert.size();
    signer.key = key.get();
    signer.hash = c.hash;
    signer.flags = c.flags;
    GCERT_CmsNewMessage m = {};
    m.content.data = content.data();
    m.content.data_len = content.size();
    m.content.detached = 1;
    m.signers = &signer;
    m.signer_count = 1;
    unsigned char * out = nullptr;
    size_t n = 0;
    ASSERT_EQ(gcert_cms_sign(nullptr, &m, &out, &n), c.result);
    if (c.result != GCERT_OK) {
      continue;
    }
    const Bytes message(out, out + n);
    gcert_cms_encoding_free(nullptr, out);
    const Verified v = cms_verify(message, cert, content);
    ASSERT_EQ(v.result, GCERT_OK);
    EXPECT_EQ(v.report.signature, GCERT_CMS_SIGNATURE_VERIFIES);
    EXPECT_EQ(v.report.problems, 0u);
    EXPECT_EQ(v.report.weaknesses, 0u);
    EXPECT_EQ(v.report.pss, 1);

    /* And what a signer elsewhere is asked for. */
    Elsewhere e = {};
    signer.key = nullptr;
    signer.sign = sign_elsewhere;
    signer.sign_context = &e;
    ASSERT_EQ(gcert_cms_sign(nullptr, &m, &out, &n), GCERT_ERR_IO);
    EXPECT_EQ(e.seen.pss, 1);
    const bool lim = std::string(c.name) == "lim";
    EXPECT_EQ(e.seen.mgf_hash, lim ? static_cast<uint32_t>(GSEC_RSA_SHA384) : e.seen.hash);
    EXPECT_EQ(e.seen.salt_len, e.seen.digest_len);
  }
}

/* CMS chooses within the certificate's limit, so a key without parameters
 * signs for a certificate that has them. */
TEST(PssCms, AnUnlimitedKeyUnderALimitedCertificate) {
  const Bytes content = read_file("message");
  const Bytes cert = read_file("lim.der");
  const Key key = key_of(read_file("any.p8"));
  GCERT_CmsNewSigner signer = {};
  signer.certificate = cert.data();
  signer.certificate_len = cert.size();
  signer.key = key.get();
  GCERT_CmsNewMessage m = {};
  m.content.data = content.data();
  m.content.data_len = content.size();
  m.content.detached = 1;
  m.signers = &signer;
  m.signer_count = 1;
  unsigned char * out = nullptr;
  size_t n = 0;
  ASSERT_EQ(gcert_cms_sign(nullptr, &m, &out, &n), GCERT_OK);
  const Bytes message(out, out + n);
  gcert_cms_encoding_free(nullptr, out);
  const Verified v = cms_verify(message, cert, content);
  ASSERT_EQ(v.result, GCERT_OK);
  EXPECT_EQ(v.report.signature, GCERT_CMS_SIGNATURE_VERIFIES);
}

/* What verifies and is still called weak, and what is not. */
TEST(PssCms, Weaknesses) {
  const Bytes content = read_file("message");
  const struct {
    const char * message;
    const char * certificate;
    uint32_t weaknesses;
  } cases[] = {
      {"cms-rsa-pss", "rsa", 0},
      {"cms-rsa-mgfsha1", "rsa", GCERT_CMS_WEAK_DIGEST},
      {"cms-rsa-mgfsha1", "any", GCERT_CMS_WEAK_DIGEST},
      {"cms-small", "small", GCERT_CMS_WEAK_RSA_KEY},
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(std::string(c.message) + " " + c.certificate);
    const Verified v = cms_verify(read_file(std::string(c.message) + ".der"),
        read_file(std::string(c.certificate) + ".der"), content);
    ASSERT_EQ(v.result, GCERT_OK);
    EXPECT_EQ(v.report.signature, GCERT_CMS_SIGNATURE_VERIFIES);
    EXPECT_EQ(v.report.weaknesses, c.weaknesses);
  }
}

/* A certificate that asks for a longer salt than the digest gets it. */
TEST(PssCms, ALongerSaltWhereTheKeyAsks) {
  const Bytes der = read_file("any.p8");
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
  GCERT_PssParams out;
  for (size_t salt : {0u, 32u, 33u, 200u}) {
    view.pss = {GSEC_RSA_SHA256, GSEC_RSA_SHA512, salt};
    ASSERT_EQ(gcert_pss_choose(&view.pss, GSEC_RSA_SHA256, &out), 1);
    expect_params(out, GSEC_RSA_SHA256, GSEC_RSA_SHA512, salt > 32u ? salt : 32u);
    EXPECT_EQ(gcert_pss_allows(&view.pss, &out), 1);
    EXPECT_EQ(gcert_pss_choose(&view.pss, GSEC_RSA_SHA384, &out), 0);
  }
}

} /* namespace */

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
