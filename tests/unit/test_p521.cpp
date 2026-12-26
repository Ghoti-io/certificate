/**
 * @file
 *
 * P-521 where a key or a signature is wider than the other curves': lists,
 * responses, archives, keys and issuing. The files in tests/data/p521 were
 * written by OpenSSL (tools/make-p521-fixtures.sh), so what is read here is
 * another implementation's encoding.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

const int64_t kFar = 4000000000;  /* past every clock here, inside a century */

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/p521/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

GCERT_X509 parse(const Bytes & der) {
  GCERT_X509 c;
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  return c;
}

GCERT_Result path(const Bytes & leaf, const Bytes & anchor) {
  return gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0, anchor.data(),
      anchor.size(), parse(leaf).not_before + 3600, 0);
}

struct Key {
  GCERT_Key * key = nullptr;
  Key() = default;
  Key(const Key &) = delete;
  ~Key() { gcert_key_free(key); }
  GCERT_Result pem(const std::string & name, const char * password = nullptr) {
    Bytes file = load(name);
    return gcert_key_from_pem(nullptr, file.data(), file.size(), password,
        password != nullptr ? std::strlen(password) : 0, nullptr, &key);
  }
};

Bytes tlv(unsigned char tag, const Bytes & v) {
  Bytes out(1, tag);
  if (v.size() > 127u) {
    out.push_back(0x81);
  }
  out.push_back(static_cast<unsigned char>(v.size()));
  out.insert(out.end(), v.begin(), v.end());
  return out;
}

Bytes join(const std::vector<Bytes> & parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

const Bytes kOidEc = {0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
const Bytes kOidP521 = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};
const Bytes kOidP384 = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};

/* RFC 5915's ECPrivateKey, with the curve in [0] when @p oid is given. */
Bytes sec1(const Bytes & scalar, const Bytes * oid) {
  std::vector<Bytes> fields = {{0x02, 0x01, 0x01}, tlv(0x04, scalar)};
  if (oid != nullptr) {
    fields.push_back(tlv(0xa0, *oid));
  }
  return tlv(0x30, join(fields));
}

Bytes pkcs8(const Bytes & scalar) {
  return tlv(0x30, join({{0x02, 0x01, 0x00}, tlv(0x30, join({kOidEc, kOidP521})),
      tlv(0x04, sec1(scalar, nullptr))}));
}

std::string ec_pem(const Bytes & der) {
  char text[1024];
  size_t n = 0;
  EXPECT_EQ(gcert_pem_encode("EC PRIVATE KEY", der.data(), der.size(), text, sizeof text, &n),
      GCERT_OK);
  return std::string(text, n);
}

GCERT_Result from_ec_pem(const Bytes & der, uint32_t * kind) {
  std::string text = ec_pem(der);
  GCERT_Key * k = nullptr;
  GCERT_Result r = gcert_key_from_pem(nullptr, text.data(), text.size(), nullptr, 0, nullptr, &k);
  *kind = gcert_key_kind(k);
  gcert_key_free(k);
  return r;
}

}  // namespace

TEST(P521X509, ChainsAcrossCurves) {
  Bytes ca = load("p521-ca.der");
  EXPECT_EQ(path(load("p521-leaf.der"), ca), GCERT_OK);
  EXPECT_EQ(path(load("p384-under-p521.der"), ca), GCERT_OK);
  EXPECT_EQ(path(load("p521-under-p384.der"), load("p384-ca.der")), GCERT_OK);
  EXPECT_EQ(path(load("p521-under-p384.der"), ca), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(load("p521-leaf.der"), load("p384-ca.der")), GCERT_ERR_MISMATCH);
  GCERT_X509 c = parse(load("p521-leaf.der"));
  EXPECT_EQ(c.key, GCERT_X509_P521);
  EXPECT_EQ(c.point_len, 132u);
  EXPECT_EQ(c.sig_key, GCERT_X509_ECDSA);
  EXPECT_EQ(c.sig_len, 132u);
  Bytes flipped = load("p521-leaf.der");
  flipped.back() ^= 1;
  EXPECT_EQ(path(flipped, ca), GCERT_ERR_MISMATCH);
}

TEST(P521Revocation, CrlAndOcsp) {
  Bytes ca = load("p521-ca.der");
  Bytes leaf = load("p521-leaf.der");
  Bytes revoked = load("p521-revoked.der");
  Bytes list = load("p521.crl");
  GCERT_X509 issuer = parse(ca);
  GCERT_X509 good = parse(leaf);
  GCERT_X509 bad = parse(revoked);

  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(list.data(), list.size(), nullptr, &crl), GCERT_OK);
  EXPECT_EQ(crl.sig_len, 132u);
  EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_OK);
  GCERT_CrlCandidate candidate = {&crl, nullptr};
  GCERT_Revocation r;
  int64_t now = crl.this_update + 60;
  ASSERT_EQ(gcert_crl_check(&good, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  ASSERT_EQ(gcert_crl_check(&bad, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED);
  Bytes tampered = list;
  tampered.back() ^= 1;
  ASSERT_EQ(gcert_crl_parse(tampered.data(), tampered.size(), nullptr, &crl), GCERT_OK);
  EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_ERR_MISMATCH);

  for (const char * which : {"p521-leaf.ocsp", "p521-revoked.ocsp", "p521-delegated.ocsp"}) {
    Bytes response = load(which);
    GCERT_Ocsp ocsp;
    ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK) << which;
    EXPECT_EQ(ocsp.sig_len, 132u) << which;
    const bool is_revoked = std::strcmp(which, "p521-revoked.ocsp") == 0;
    ASSERT_EQ(gcert_ocsp_check(&ocsp, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
        GCERT_OK);
    EXPECT_EQ(r.status, is_revoked ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_GOOD)
        << which << " reason " << r.reason;
    Bytes forged(ocsp.sig, ocsp.sig + ocsp.sig_len);
    forged[131] ^= 1;
    GCERT_Ocsp other = ocsp;
    other.sig = forged.data();
    ASSERT_EQ(gcert_ocsp_check(&other, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
        GCERT_OK);
    EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE) << which;
    EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE) << which;
  }
}

TEST(P521Key, EncryptedFileAndPkcs12) {
  GCERT_X509 c;
  Bytes leaf = load("p521-leaf.der");
  c = parse(leaf);
  Key enc;
  ASSERT_EQ(enc.pem("p521.enc.pem", "hunter2"), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(enc.key, &c), GCERT_OK);

  Bytes pfx = load("p521.p12");
  static unsigned char scratch[GCERT_PKCS12_DER_MAX];
  GCERT_Pkcs12 bag;
  ASSERT_EQ(gcert_pkcs12_open(pfx.data(), pfx.size(), "hunter2", 7, scratch, sizeof scratch,
      &bag, nullptr), GCERT_OK);
  ASSERT_EQ(bag.cert_count, 2u);
  GCERT_Key * key = nullptr;
  ASSERT_EQ(gcert_key_from_pkcs8(nullptr, bag.key, bag.key_len, &key), GCERT_OK);
  EXPECT_EQ(gcert_key_matches(key, &c), GCERT_OK);
  gcert_key_free(key);
}

/* RFC 5915 section 3 fixes the scalar at 66 bytes, and the first of them is 0
 * or 1, so an encoder that drops leading zeros writes 65 about half the time.
 * That is refused, as a short scalar is on the other curves. */
TEST(P521Key, TheScalarIsSixtySixBytes) {
  Bytes one(66, 0);
  one.back() = 1;
  Bytes short_one(one.begin() + 1, one.end());
  Bytes long_one = one;
  long_one.insert(long_one.begin(), 0);
  GCERT_Key * k = nullptr;
  Bytes good = pkcs8(one);
  ASSERT_EQ(gcert_key_from_pkcs8(nullptr, good.data(), good.size(), &k), GCERT_OK);
  EXPECT_EQ(gcert_key_kind(k), GCERT_X509_P521);
  gcert_key_free(k);
  for (const Bytes & scalar : {short_one, long_one}) {
    Bytes bad = pkcs8(scalar);
    k = nullptr;
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, bad.data(), bad.size(), &k), GCERT_ERR_CORRUPT);
    EXPECT_EQ(k, nullptr);
  }
  uint32_t kind = 0;
  /* SEC1: with the curve named, and without it, where the length names it. */
  EXPECT_EQ(from_ec_pem(sec1(one, &kOidP521), &kind), GCERT_OK);
  EXPECT_EQ(kind, GCERT_X509_P521);
  EXPECT_EQ(from_ec_pem(sec1(one, nullptr), &kind), GCERT_OK);
  EXPECT_EQ(kind, GCERT_X509_P521);
  EXPECT_EQ(from_ec_pem(sec1(short_one, &kOidP521), &kind), GCERT_ERR_CORRUPT);
  EXPECT_EQ(from_ec_pem(sec1(short_one, nullptr), &kind), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(from_ec_pem(sec1(one, &kOidP384), &kind), GCERT_ERR_CORRUPT);
  /* Zero and the group order are not keys. */
  Bytes zero(66, 0);
  EXPECT_EQ(from_ec_pem(sec1(zero, &kOidP521), &kind), GCERT_ERR_CORRUPT);
  Bytes huge(66, 0xff);
  EXPECT_EQ(from_ec_pem(sec1(huge, &kOidP521), &kind), GCERT_ERR_CORRUPT);
}

/* A signature is up to 139 bytes, past the short form of a DER length, and its
 * halves are 65 or 66. Sign until both SEQUENCE forms have been met, and give
 * the output exactly the room each needs. */
TEST(P521Key, SignaturesOfEveryLengthFitTheirBuffer) {
  Key key;
  ASSERT_EQ(key.pem("p521-leaf.pem"), GCERT_OK);
  Bytes leaf = load("p521-leaf.der");
  GCERT_X509 c = parse(leaf);
  ASSERT_EQ(gcert_key_signature_max(key.key), 139u);
  bool long_form = false;
  size_t longest = 0;
  for (unsigned i = 0; i < 64u; i++) {
    unsigned char msg = static_cast<unsigned char>(i);
    Bytes sig(139, 0);
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign(key.key, GCERT_SIG_ECDSA_P521_SHA512, &msg, 1, sig.data(),
        sig.size(), &n), GCERT_OK);
    ASSERT_LE(n, 139u);
    long_form = long_form || sig[1] == 0x81;
    longest = n > longest ? n : longest;
    Bytes exact(sig.begin(), sig.begin() + n);
    EXPECT_EQ(gcert_x509_verify_signature(&c, GCERT_SIG_ECDSA_P521_SHA512, &msg, 1,
        exact.data(), exact.size()), GCERT_OK);
    /* Signing is deterministic, so one byte less is the same signature. */
    Bytes small(n - 1, 0xa5);
    size_t unused = 99;
    EXPECT_EQ(gcert_key_sign(key.key, GCERT_SIG_ECDSA_P521_SHA512, &msg, 1, small.data(),
        small.size(), &unused), GCERT_ERR_LIMIT);
    EXPECT_EQ(unused, 0u);
    EXPECT_EQ(small, Bytes(n - 1, 0));
  }
  EXPECT_TRUE(long_form);
  EXPECT_GE(longest, 138u);
}

TEST(P521Issue, IssuesUnderOpenSslsKey) {
  Key key;
  ASSERT_EQ(key.pem("p521-leaf.pem"), GCERT_OK);
  GCERT_KeyPublic pub;
  ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
  EXPECT_EQ(pub.kind, GCERT_X509_P521);
  EXPECT_EQ(pub.point_len, 132u);
  Bytes der = load("p521-leaf.pem");
  Bytes info(der.size());
  size_t pos = 0;
  size_t info_len = 0;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  ASSERT_EQ(gcert_pem_next(der.data(), der.size(), &pos, info.data(), info.size(), &info_len,
      label, sizeof label), GCERT_OK);
  GCERT_Pkcs8 view;
  ASSERT_EQ(gcert_pkcs8_parse(info.data(), info_len, &view), GCERT_OK);
  ASSERT_EQ(view.kind, GCERT_PKCS8_P521);

  static const unsigned char name[] = {
    0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x04, 't', 'e', 's', 't'};
  static const unsigned char serial[] = {0x05};
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = name;
  tbs.issuer_len = sizeof name;
  tbs.subject = name;
  tbs.subject_len = sizeof name;
  tbs.serial = serial;
  tbs.serial_len = sizeof serial;
  tbs.not_before = 1600000000;
  tbs.not_after = kFar;
  tbs.subject_key = pub.kind;
  tbs.point = pub.point;
  tbs.point_len = pub.point_len;
  tbs.ca = 1;
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_P521;
  signer.d = view.scalar;
  signer.d_len = view.scalar_len;
  Bytes out(GCERT_X509_DER_MAX);
  size_t len = 0;
  ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  out.resize(len);
  GCERT_X509 c = parse(out);
  EXPECT_EQ(c.key, GCERT_X509_P521);
  EXPECT_EQ(c.sig_hash, GSEC_RSA_SHA512);
  EXPECT_EQ(gcert_x509_signed_by(&c, &c), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(out.data(), out.size(), nullptr, nullptr, 0, out.data(),
      out.size(), 1700000000, 0), GCERT_OK);
  signer.d_len = view.scalar_len - 1;
  Bytes again(GCERT_X509_DER_MAX);
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, again.data(), again.size(), &len), GCERT_ERR_INVALID);
  signer.d_len = view.scalar_len;
  tbs.point_len = 96;
  EXPECT_NE(gcert_x509_issue(&tbs, &signer, again.data(), again.size(), &len), GCERT_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
