/**
 * @file
 *
 * Verification with Brainpool (RFC 5639) and Ed448 (RFC 8032) keys: paths,
 * lists, responses, CMS messages and time-stamps. The files in
 * tests/data/brainpool were written by OpenSSL
 * (tools/make-brainpool-ed448-fixtures.sh), so what is verified here is
 * another implementation's signing.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/tsp.h>
#include <ghoti.io/certificate/x509.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/brainpool/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

GCERT_X509 parse(const Bytes & der) {
  GCERT_X509 c{};
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  return c;
}

struct Set {
  const char * name;
  uint32_t kind;
  uint32_t sig_kind;
  size_t key_len;
};

const Set kSets[] = {
  {"bp256", GCERT_X509_BRAINPOOLP256R1, GCERT_X509_ECDSA, 64},
  {"bp384", GCERT_X509_BRAINPOOLP384R1, GCERT_X509_ECDSA, 96},
  {"bp512", GCERT_X509_BRAINPOOLP512R1, GCERT_X509_ECDSA, 128},
  {"ed448", GCERT_X509_ED448, GCERT_X509_ED448, 57},
};

GCERT_Result path(const Bytes & leaf, const Bytes & anchor) {
  return gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0, anchor.data(),
      anchor.size(), parse(leaf).not_before + 3600, 0);
}

TEST(BrainpoolEd448, CertificatesAndPaths) {
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const std::string n = set.name;
    const Bytes ca = load(n + "-ca.der");
    const Bytes leaf = load(n + "-leaf.der");
    const GCERT_X509 issuer = parse(ca);
    const GCERT_X509 subject = parse(leaf);
    EXPECT_EQ(issuer.key, set.kind);
    EXPECT_EQ(issuer.point_len, set.key_len);
    EXPECT_EQ(subject.sig_key, set.sig_kind);
    EXPECT_EQ(gcert_x509_signed_by(&subject, &issuer), GCERT_OK);
    EXPECT_EQ(path(leaf, ca), GCERT_OK);
    Bytes forged = leaf;
    forged[forged.size() - 2] ^= 1;
    const GCERT_X509 bad = parse(forged);
    EXPECT_EQ(gcert_x509_signed_by(&bad, &issuer), GCERT_ERR_MISMATCH);
    EXPECT_NE(path(forged, ca), GCERT_OK);
  }
  /* A signature of one curve does not verify under another of its width. */
  const Bytes leaf = load("bp256-leaf.der");
  GCERT_X509 other = parse(load("bp256-ca.der"));
  const GCERT_X509 subject = parse(leaf);
  other.key = GCERT_X509_P256;
  EXPECT_NE(gcert_x509_signed_by(&subject, &other), GCERT_OK);
}

/* The TLS signature schemes are unchanged: none signs with these keys, and
 * none verifies under them, in either reading. */
TEST(BrainpoolEd448, NoTlsSchemeFits) {
  const unsigned char byte = 0;
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const Bytes leaf = load(std::string(set.name) + "-leaf.der");
    const GCERT_X509 c = parse(leaf);
    for (unsigned s = 0; s <= 0xffffu; s++) {
      const GCERT_SigScheme scheme = static_cast<GCERT_SigScheme>(s);
      ASSERT_FALSE(gcert_key_scheme_fits(scheme, c.key)) << s;
      ASSERT_FALSE(gcert_key_scheme_fits_tls12(scheme, c.key)) << s;
    }
    EXPECT_EQ(gcert_x509_verify_signature_tls12(&c, GCERT_SIG_ECDSA_P256_SHA256,
        &byte, 1, &byte, 1), GCERT_ERR_UNSUPPORTED);
  }
}

TEST(BrainpoolEd448, CrlAndOcsp) {
  for (const Set & set : kSets) {
    SCOPED_TRACE(set.name);
    const std::string n = set.name;
    const Bytes ca = load(n + "-ca.der");
    const Bytes leaf = load(n + "-leaf.der");
    const Bytes revoked = load(n + "-revoked.der");
    const GCERT_X509 issuer = parse(ca);
    const GCERT_X509 good = parse(leaf);
    const GCERT_X509 bad = parse(revoked);

    const Bytes list = load(n + ".crl");
    GCERT_Crl crl;
    ASSERT_EQ(gcert_crl_parse(list.data(), list.size(), nullptr, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_OK);
    GCERT_CrlCandidate candidate = {&crl, nullptr};
    GCERT_Revocation r;
    const int64_t now = crl.this_update + 60;
    ASSERT_EQ(gcert_crl_check(&good, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
    EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
    ASSERT_EQ(gcert_crl_check(&bad, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
    EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED);
    Bytes tampered = list;
    tampered[tampered.size() - 2] ^= 1;
    ASSERT_EQ(gcert_crl_parse(tampered.data(), tampered.size(), nullptr, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_ERR_MISMATCH);

    for (const bool is_revoked : {false, true}) {
      const Bytes response = load(n + (is_revoked ? "-revoked.ocsp" : "-leaf.ocsp"));
      GCERT_Ocsp ocsp;
      ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK);
      ASSERT_EQ(gcert_ocsp_check(&ocsp, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
          GCERT_OK);
      EXPECT_EQ(r.status, is_revoked ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_GOOD)
          << r.reason;
      Bytes forged(ocsp.sig, ocsp.sig + ocsp.sig_len);
      forged.back() ^= 1;
      GCERT_Ocsp other = ocsp;
      other.sig = forged.data();
      ASSERT_EQ(gcert_ocsp_check(&other, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
          GCERT_OK);
      EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
      EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE);
    }
  }
}

GCERT_CmsSignerReport cms_report(const Bytes & message) {
  GCERT_CmsSignerReport report{};
  GCERT_Cms * cms = nullptr;
  EXPECT_EQ(gcert_cms_parse(nullptr, message.data(), message.size(), 0, nullptr, &cms),
      GCERT_OK);
  if (cms != nullptr) {
    EXPECT_EQ(gcert_cms_verify_signer(cms, 0, nullptr, &report), GCERT_OK);
    gcert_cms_free(cms);
  }
  return report;
}

TEST(BrainpoolEd448, CmsSignedData) {
  const Bytes content = load("content");
  for (const Set & set : kSets) {
    const bool ed = set.kind == GCERT_X509_ED448;
    for (const char * suffix : {".cms", "-noattr.cms"}) {
      if (ed && std::strcmp(suffix, ".cms") != 0) {
        continue; /* OpenSSL makes none */
      }
      const std::string name = std::string(set.name) + suffix;
      SCOPED_TRACE(name);
      Bytes message = load(name);
      GCERT_CmsSignerReport r = cms_report(message);
      EXPECT_EQ(r.key, set.kind);
      EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
      EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);
      EXPECT_EQ(r.problems, 0u);
      EXPECT_EQ(r.weaknesses, 0u);
      message[message.size() - 2] ^= 1;
      EXPECT_EQ(cms_report(message).signature, GCERT_CMS_SIGNATURE_FAILS);
    }
  }
  /* RFC 8419 section 3.1: Ed448 goes with SHAKE256 and nothing else. */
  const GCERT_CmsSignerReport r = cms_report(load("ed448-sha512.cms"));
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_FAILS);
  EXPECT_NE(r.problems & GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH, 0u);
}

/* @p der, one DER value, with every AlgorithmIdentifier that is id-shake256
 * alone replaced by @p with, and the lengths around it made again. */
Bytes restate_shake(const Bytes & der, const Bytes & with) {
  const Bytes shake = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
      0x03, 0x04, 0x02, 0x0c};
  if (der == shake) {
    return with;
  }
  if ((der[0] & 0x20) == 0) {
    return der;
  }
  size_t at = 2;
  if ((der[1] & 0x80) != 0) {
    at += der[1] & 0x7f;
  }
  Bytes body;
  while (at < der.size()) {
    size_t head = 2;
    size_t len = der[at + 1];
    if ((len & 0x80) != 0) {
      const size_t n = len & 0x7f;
      len = 0;
      for (size_t i = 0; i < n; i++) {
        len = (len << 8) | der[at + 2 + i];
      }
      head += n;
    }
    const Bytes child(der.begin() + at, der.begin() + at + head + len);
    const Bytes made = restate_shake(child, with);
    body.insert(body.end(), made.begin(), made.end());
    at += head + len;
  }
  Bytes out = {der[0]};
  if (body.size() < 128) {
    out.push_back(static_cast<unsigned char>(body.size()));
  } else if (body.size() < 256) {
    out.insert(out.end(), {0x81, static_cast<unsigned char>(body.size())});
  } else {
    out.insert(out.end(), {0x82, static_cast<unsigned char>(body.size() >> 8),
        static_cast<unsigned char>(body.size())});
  }
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

/* RFC 8419 section 2.3: id-shake256-len with 512 is the digest of signed
 * attributes under Ed448, beside id-shake256. OpenSSL writes the second, so
 * its message is restated as the first: the digest algorithm is not signed. */
TEST(BrainpoolEd448, ShakeWithItsLengthSaid) {
  const Bytes message = load("ed448.cms");
  Bytes len512 = {0x30, 0x0f, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
      0x04, 0x02, 0x12, 0x02, 0x02, 0x02, 0x00};
  const Bytes said = restate_shake(message, len512);
  ASSERT_NE(said, message);
  GCERT_CmsSignerReport r = cms_report(said);
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);
  EXPECT_EQ(r.problems, 0u);
  len512[15] = 0x01; /* 256 bits is not this digest */
  r = cms_report(restate_shake(message, len512));
  EXPECT_NE(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
}

TEST(BrainpoolEd448, TimeStamps) {
  const Bytes content = load("content");
  /* OpenSSL makes no Ed448 time-stamp. */
  for (const char * name : {"bp256", "bp384", "bp512"}) {
    SCOPED_TRACE(name);
    const Bytes tsr = load(std::string(name) + ".tsr");
    GCERT_TspResponse response;
    ASSERT_EQ(gcert_tsp_response_parse(tsr.data(), tsr.size(), &response), GCERT_OK);
    Bytes token(response.token, response.token + response.token_len);
    for (const bool tamper : {false, true}) {
      if (tamper) {
        token[token.size() - 2] ^= 1;
      }
      GCERT_TspToken * t = nullptr;
      ASSERT_EQ(gcert_tsp_token_parse(nullptr, token.data(), token.size(), 0, nullptr, &t),
          GCERT_OK);
      GCERT_TspVerifyInput input = {};
      input.data = content.data();
      input.data_len = content.size();
      GCERT_TspReport report;
      EXPECT_EQ(gcert_tsp_token_verify(t, &input, &report), GCERT_OK);
      EXPECT_EQ(report.problems == 0u, !tamper) << report.problems;
      gcert_tsp_token_free(t);
    }
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
