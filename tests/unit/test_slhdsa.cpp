/**
 * @file
 *
 * SLH-DSA (FIPS 205) in certificates, CRLs, OCSP, keys and archives, as
 * RFC 9909 encodes it, in its pure and HashSLH-DSA forms. The files in
 * tests/data/slhdsa were signed by OpenSSL (tools/make-slhdsa-fixtures.sh), so
 * what is read here is another implementation's signature. OpenSSL has no
 * HashSLH-DSA identifiers; for those files it signed the message FIPS 205
 * algorithm 23 builds, which tools/slhdsa_prehash.py makes from the standard.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/security/slhdsa.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

const int64_t kFar = 4000000000;  /* past every clock here, inside a century */

struct Set {
  std::string name;
  uint32_t set;     /* GSEC_SLHDSA_* */
  int hashed;
  uint32_t kind;
  uint32_t pkcs8;
  unsigned char oid_last;
};

/* The twelve pure sets and then the twelve HashSLH-DSA ones, each in the order
 * of FIPS 205's table 2, which is the order of the identifiers. */
std::vector<Set> all_sets() {
  static const char * const names[12] = {"sha2-128s", "sha2-128f", "sha2-192s",
    "sha2-192f", "sha2-256s", "sha2-256f", "shake-128s", "shake-128f", "shake-192s",
    "shake-192f", "shake-256s", "shake-256f"};
  std::vector<Set> out;
  for (int hashed = 0; hashed < 2; hashed++) {
    for (uint32_t i = 0; i < 12; i++) {
      Set s;
      s.name = std::string(hashed ? "hash-" : "") + names[i];
      s.set = i + 1;
      s.hashed = hashed;
      s.kind = (hashed ? GCERT_X509_HASH_SLHDSA_SHA2_128S : GCERT_X509_SLHDSA_SHA2_128S) + i;
      s.pkcs8 = (hashed ? GCERT_PKCS8_HASH_SLHDSA_SHA2_128S : GCERT_PKCS8_SLHDSA_SHA2_128S) + i;
      s.oid_last = (unsigned char)((hashed ? 35 : 20) + i);
      out.push_back(s);
    }
  }
  return out;
}

Set set_named(const std::string & name) {
  for (const Set & s : all_sets()) {
    if (s.name == name) {
      return s;
    }
  }
  ADD_FAILURE() << name;
  return Set();
}

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/slhdsa/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

GCERT_X509 parse(const Bytes & der) {
  GCERT_X509 c;
  std::memset(&c, 0, sizeof c);
  EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &c), GCERT_OK);
  return c;
}

/* A time inside every fixture's validity. */
int64_t inside(const Bytes & cert) {
  return parse(cert).not_before + 3600;
}

GCERT_Result path(const Bytes & leaf, const Bytes & anchor) {
  return gcert_x509_path(leaf.data(), leaf.size(), nullptr, nullptr, 0, anchor.data(),
      anchor.size(), inside(leaf), 0);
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

/* The PrivateKeyInfo inside a PEM fixture. */
Bytes pkcs8_of(const std::string & name) {
  Bytes file = load(name);
  Bytes out(file.size());
  size_t pos = 0;
  size_t n = 0;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  EXPECT_EQ(gcert_pem_next(file.data(), file.size(), &pos, out.data(), out.size(), &n, label,
      sizeof label), GCERT_OK) << name;
  out.resize(n);
  return out;
}

/* The 4n private key bytes of a fixture's key. */
Bytes private_of(const std::string & name) {
  Bytes der = pkcs8_of(name);
  GCERT_Pkcs8 v;
  EXPECT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &v), GCERT_OK) << name;
  if (v.scalar == nullptr) {
    ADD_FAILURE() << name;
    return Bytes();
  }
  return Bytes(v.scalar, v.scalar + v.scalar_len);
}

Bytes tlv(unsigned char tag, const Bytes & v) {
  Bytes out;
  out.push_back(tag);
  if (v.size() < 128) {
    out.push_back((unsigned char)v.size());
  } else if (v.size() < 256) {
    out.push_back(0x81);
    out.push_back((unsigned char)v.size());
  } else {
    out.push_back(0x82);
    out.push_back((unsigned char)(v.size() >> 8));
    out.push_back((unsigned char)v.size());
  }
  out.insert(out.end(), v.begin(), v.end());
  return out;
}

Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

Bytes oid_of(const Set & s) {
  return Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, s.oid_last};
}

/* A PrivateKeyInfo around the privateKey bytes @p inner. */
Bytes private_key_info(const Set & s, const Bytes & inner, unsigned char version = 0,
    const Bytes & params = Bytes(), const Bytes & tail = Bytes()) {
  return tlv(0x30, cat({tlv(0x02, {version}), tlv(0x30, cat({tlv(0x06, oid_of(s)), params})),
      tlv(0x04, inner), tail}));
}

GCERT_Result load_pkcs8(const Bytes & der) {
  GCERT_Key * key = nullptr;
  GCERT_Result r = gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &key);
  EXPECT_EQ(key != nullptr, r == GCERT_OK);
  gcert_key_free(key);
  return r;
}

/* The AlgorithmIdentifier of @p s as it stands in a certificate. */
Bytes alg_of(const Set & s) {
  return tlv(0x30, tlv(0x06, oid_of(s)));
}

/* Where each copy of @p what starts in @p der. */
std::vector<size_t> find_all(const Bytes & der, const Bytes & what) {
  std::vector<size_t> at;
  for (size_t i = 0; i + what.size() <= der.size(); i++) {
    if (std::memcmp(der.data() + i, what.data(), what.size()) == 0) {
      at.push_back(i);
    }
  }
  return at;
}

}  // namespace

/* ---- certificates ------------------------------------------------------ */

TEST(SlhDsaX509, EverySetInBothFormsVerifiesItsOwnCa) {
  for (const Set & s : all_sets()) {
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 c = parse(ca);
    EXPECT_EQ(c.key, s.kind) << s.name;
    EXPECT_EQ(c.sig_key, s.kind) << s.name;
    EXPECT_EQ(c.point_len, gsec_slhdsa_public_key_len(s.set)) << s.name;
    EXPECT_EQ(c.sig_len, gsec_slhdsa_signature_len(s.set)) << s.name;
    EXPECT_EQ(gcert_x509_signed_by(&c, &c), GCERT_OK) << s.name;
    EXPECT_EQ(path(ca, ca), GCERT_OK) << s.name;
    Bytes flipped = ca;
    flipped.back() ^= 1;
    GCERT_X509 bad = parse(flipped);
    EXPECT_EQ(gcert_x509_signed_by(&bad, &c), GCERT_ERR_MISMATCH) << s.name;
  }
}

/* RFC 9909 section 8: a key of one form neither makes nor verifies a signature
 * of the other. The two CAs of a set hold the same key bytes. */
TEST(SlhDsaX509, PureAndHashedDoNotCross) {
  for (const Set & s : all_sets()) {
    if (s.hashed) {
      continue;
    }
    Bytes pure_der = load(s.name + "-ca.der");
    Bytes hash_der = load("hash-" + s.name + "-ca.der");
    GCERT_X509 pure = parse(pure_der);
    GCERT_X509 hash = parse(hash_der);
    ASSERT_EQ(pure.point_len, hash.point_len);
    EXPECT_EQ(std::memcmp(pure.point, hash.point, pure.point_len), 0) << s.name;
    EXPECT_EQ(gcert_x509_signed_by(&pure, &hash), GCERT_ERR_MISMATCH) << s.name;
    EXPECT_EQ(gcert_x509_signed_by(&hash, &pure), GCERT_ERR_MISMATCH) << s.name;
    /* Each signature under the other's identifier, with the issuer's key kind
     * to match: the bytes themselves must not verify. */
    GCERT_X509 crossed = pure;
    crossed.sig_key = hash.sig_key;
    EXPECT_EQ(gcert_x509_signed_by(&crossed, &hash), GCERT_ERR_MISMATCH) << s.name;
    crossed = hash;
    crossed.sig_key = pure.sig_key;
    EXPECT_EQ(gcert_x509_signed_by(&crossed, &pure), GCERT_ERR_MISMATCH) << s.name;
  }
}

TEST(SlhDsaX509, ASignatureOrKeyOfTheWrongLengthDoesNotVerify) {
  for (const char * name : {"sha2-128s", "shake-192f", "hash-sha2-256f"}) {
    Set s = set_named(name);
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    const size_t n = gsec_slhdsa_signature_len(s.set);
    for (size_t length : {size_t{0}, size_t{64}, n - 1, n + 1}) {
      Bytes sig(length + 1);
      for (size_t i = 0; i < length; i++) {
        sig[i] = i < n ? issuer.sig[i] : 0;
      }
      GCERT_X509 other = issuer;
      other.sig = sig.data();
      other.sig_len = length;
      EXPECT_EQ(gcert_x509_signed_by(&other, &issuer), GCERT_ERR_MISMATCH) << name << length;
    }
    GCERT_X509 shortkey = issuer;
    shortkey.point_len--;
    EXPECT_EQ(gcert_x509_signed_by(&issuer, &shortkey), GCERT_ERR_MISMATCH) << name;
  }
}

TEST(SlhDsaX509, EncodingsRfc9909DoesNotAllow) {
  Set s = set_named("sha2-128s");
  Bytes ca = load("sha2-128s-ca.der");
  const Bytes alg = alg_of(s);
  /* tbsCertificate.signature, the subject key, and the outer algorithm. */
  std::vector<size_t> at = find_all(ca, alg);
  ASSERT_EQ(at.size(), 3u);
  GCERT_X509 c;
  /* The next set's identifier over this key: its public key is as long, so it
   * reads as that key, and verifies nothing. */
  Bytes next = ca;
  next[at[1] + alg.size() - 1] = 21;
  ASSERT_EQ(gcert_x509_parse(next.data(), next.size(), &c), GCERT_OK);
  GCERT_X509 issuer = parse(ca);
  EXPECT_EQ(gcert_x509_signed_by(&issuer, &c), GCERT_ERR_MISMATCH);
  /* A 192 set's identifier over a 128 key: the length does not fit. */
  Bytes wide = ca;
  wide[at[1] + alg.size() - 1] = 22;
  EXPECT_EQ(gcert_x509_parse(wide.data(), wide.size(), &c), GCERT_ERR_CORRUPT);
  /* The inner and outer signature algorithms must be one. */
  Bytes split = ca;
  split[at[0] + alg.size() - 1] = 21;
  EXPECT_NE(gcert_x509_parse(split.data(), split.size(), &c), GCERT_OK);
  /* An identifier in the sigAlgs arc that is none of ours (32 to 34 are
   * HashML-DSA). */
  Bytes unknown = ca;
  unknown[at[0] + alg.size() - 1] = 34;
  unknown[at[2] + alg.size() - 1] = 34;
  EXPECT_EQ(gcert_x509_parse(unknown.data(), unknown.size(), &c), GCERT_ERR_UNSUPPORTED);
}

TEST(SlhDsaX509, ParametersMustBeAbsent) {
  Set s = set_named("sha2-128s");
  Bytes key = private_of("sha2-128s.key.pem");
  /* Issue a certificate, then add a NULL to each AlgorithmIdentifier by
   * building the pieces again. */
  Bytes ca = load("sha2-128s-ca.der");
  GCERT_X509 c = parse(ca);
  const Bytes alg = alg_of(s);
  const Bytes with_null = tlv(0x30, cat({tlv(0x06, oid_of(s)), tlv(0x05, {})}));
  const Bytes pub(c.point, c.point + c.point_len);
  Bytes bits = pub;
  bits.insert(bits.begin(), 0x00);
  Bytes sig(c.sig, c.sig + c.sig_len);
  sig.insert(sig.begin(), 0x00);
  const Bytes name(c.subject, c.subject + c.subject_len);
  const Bytes validity = tlv(0x30, cat({tlv(0x17, {'2', '0', '0', '1', '0', '1', '0', '0', '0',
      '0', '0', '0', 'Z'}), tlv(0x17, {'4', '9', '0', '1', '0', '1', '0', '0', '0', '0', '0',
      '0', 'Z'})}));
  auto build = [&](int which) {
    Bytes tbs = tlv(0x30, cat({tlv(0x02, {1}), which == 1 ? with_null : alg, name, validity, name,
        tlv(0x30, cat({which == 2 ? with_null : alg, tlv(0x03, bits)}))}));
    return tlv(0x30, cat({tbs, which == 1 ? with_null : alg, tlv(0x03, sig)}));
  };
  GCERT_X509 out;
  Bytes good = build(0);
  EXPECT_EQ(gcert_x509_parse(good.data(), good.size(), &out), GCERT_OK);
  for (int which : {1, 2}) {
    Bytes bad = build(which);
    EXPECT_EQ(gcert_x509_parse(bad.data(), bad.size(), &out), GCERT_ERR_CORRUPT) << which;
  }
}

TEST(SlhDsaX509, ChainsThatMixSlhDsaAndEcdsa) {
  for (const char * name : {"sha2-128f", "sha2-256f", "hash-sha2-128f"}) {
    Bytes leaf = load(std::string(name) + "-leaf.der");
    Bytes ca = load(std::string(name) + "-ca.der");
    GCERT_X509 c = parse(leaf);
    EXPECT_EQ(c.key, GCERT_X509_P256) << name;
    EXPECT_EQ(c.sig_key, set_named(name).kind) << name;
    EXPECT_EQ(path(leaf, ca), GCERT_OK) << name;
    EXPECT_EQ(path(leaf, load("ec-ca.der")), GCERT_ERR_MISMATCH) << name;
  }
  EXPECT_EQ(path(load("slh-under-ec.der"), load("ec-ca.der")), GCERT_OK);
  EXPECT_EQ(path(load("slh-under-ec.der"), load("sha2-128f-ca.der")), GCERT_ERR_MISMATCH);
}

TEST(SlhDsaX509, KeyUsageThatRfc9909ForbidsIsNotTrusted) {
  /* A forbidden bit beside keyCertSign, for a pure set and a HashSLH-DSA one. */
  for (const char * name : {"sha2-128f", "hash-sha2-128f"}) {
    SCOPED_TRACE(name);
    Bytes ca = load(std::string(name) + "-ca.der");
    Bytes bad_ca = load(std::string(name) + "-badku-ca.der");
    GCERT_X509 c = parse(bad_ca);  /* it reads, and its signature is good */
    EXPECT_EQ(c.key, set_named(name).kind);
    EXPECT_EQ(gcert_x509_signed_by(&c, &c), GCERT_OK);
    EXPECT_EQ(path(bad_ca, bad_ca), GCERT_ERR_MISMATCH);
    EXPECT_EQ(path(ca, ca), GCERT_OK);
  }
}

TEST(SlhDsaX509, AKeyUsageWithoutASigningUseIsNotTrusted) {
  /* A leaf: a CA's keyUsage without keyCertSign is refused before this rule
   * is reached. */
  Bytes leaf = load("nosign-leaf.der");
  Bytes ca = load("nosign-ca.der");
  GCERT_X509 c = parse(leaf);
  GCERT_X509 issuer = parse(ca);
  EXPECT_EQ(c.key, set_named("sha2-128f").kind);
  EXPECT_TRUE(c.key_usage_set);
  EXPECT_EQ(c.key_usage, 0u);
  EXPECT_EQ(gcert_x509_signed_by(&c, &issuer), GCERT_OK);
  EXPECT_EQ(path(leaf, ca), GCERT_ERR_MISMATCH);
}

/* Through the builder, with the largest signatures there are. */
TEST(SlhDsaX509, ChainBuildOverTheLargestSignature) {
  Bytes ca = load("sha2-256f-ca.der");
  Bytes leaf = load("sha2-256f-leaf.der");
  EXPECT_GT(ca.size(), 49856u);
  EXPECT_LE(ca.size(), (size_t)GCERT_X509_DER_MAX);
  GCERT_TrustStore * trust = nullptr;
  ASSERT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
  ASSERT_EQ(gcert_trust_add_der(trust, ca.data(), ca.size()), GCERT_OK);
  GCERT_Chain chain;
  EXPECT_EQ(gcert_chain_build(trust, leaf.data(), leaf.size(), nullptr, nullptr, 0, inside(leaf),
      0, nullptr, &chain), GCERT_OK);
  gcert_trust_free(trust);
}

/* ---- CRLs and OCSP ----------------------------------------------------- */

TEST(SlhDsaRevocation, CrlAndOcsp) {
  for (const char * name : {"sha2-128f", "sha2-256f", "hash-sha2-128f"}) {
    Set s = set_named(name);
    const std::string n = name;
    Bytes ca = load(n + "-ca.der");
    Bytes leaf = load(n + "-leaf.der");
    Bytes revoked = load(n + "-revoked.der");
    Bytes list = load(n + ".crl");
    GCERT_X509 issuer = parse(ca);
    GCERT_X509 good = parse(leaf);
    GCERT_X509 bad = parse(revoked);

    GCERT_Crl crl;
    ASSERT_EQ(gcert_crl_parse(list.data(), list.size(), nullptr, &crl), GCERT_OK) << n;
    EXPECT_EQ(crl.sig_key, s.kind);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_OK) << n;
    GCERT_CrlCandidate candidate = {&crl, nullptr};
    GCERT_Revocation r;
    int64_t now = crl.this_update + 60;
    ASSERT_EQ(gcert_crl_check(&good, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
    EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD) << n;
    ASSERT_EQ(gcert_crl_check(&bad, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
    EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED) << n;
    Bytes tampered = list;
    tampered.back() ^= 1;
    ASSERT_EQ(gcert_crl_parse(tampered.data(), tampered.size(), nullptr, &crl), GCERT_OK);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_ERR_MISMATCH) << n;

    for (const char * which : {"-leaf.ocsp", "-revoked.ocsp", "-delegated.ocsp"}) {
      Bytes response = load(n + which);
      GCERT_Ocsp ocsp;
      ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK) << n << which;
      EXPECT_EQ(ocsp.sig_key, s.kind);
      const bool is_revoked = std::strcmp(which, "-revoked.ocsp") == 0;
      ASSERT_EQ(gcert_ocsp_check(&ocsp, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
          GCERT_OK);
      EXPECT_EQ(r.status, is_revoked ? GCERT_REVOCATION_REVOKED : GCERT_REVOCATION_GOOD)
          << n << which << " reason " << r.reason;
      Bytes forged(ocsp.sig, ocsp.sig + ocsp.sig_len);
      forged[10] ^= 1;
      GCERT_Ocsp other = ocsp;
      other.sig = forged.data();
      ASSERT_EQ(gcert_ocsp_check(&other, &issuer, is_revoked ? &bad : &good, now, nullptr, &r),
          GCERT_OK);
      EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE) << n << which;
      EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE) << n << which;
    }
  }
}

/* A response with a delegated responder carries two of these signatures and is
 * past a certificate's 64 KiB; the store keeps it and the path check reads it
 * from there. One past the response's own bound is refused. */
TEST(SlhDsaRevocation, AResponseLargerThanACertificate) {
  Bytes response = load("sha2-256f-delegated.ocsp");
  ASSERT_GT(response.size(), (size_t)GCERT_X509_DER_MAX);
  ASSERT_LE(response.size(), (size_t)GCERT_OCSP_DER_MAX);
  Bytes ca = load("sha2-256f-ca.der");
  Bytes leaf = load("sha2-256f-leaf.der");
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK);
  GCERT_X509 certs[2] = {parse(leaf), parse(ca)};
  int64_t now = ocsp.produced_at + 60;
  GCERT_RevocationStore * store = nullptr;
  ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
  int stored = 0;
  ASSERT_EQ(gcert_revstore_add_ocsp(store, response.data(), response.size(), GCERT_STORE_FETCHED,
      now, &stored), GCERT_OK);
  EXPECT_EQ(stored, 1);
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = certs;
  in.path_len = 2;
  in.store = store;
  GCERT_RevocationResult * result = nullptr;
  ASSERT_EQ(gcert_revocation_check_path(&in, now, &result), GCERT_OK);
  EXPECT_EQ(result->verdict, GCERT_PATH_CHECKED);
  gcert_revocation_result_free(result);

  Bytes big(GCERT_OCSP_DER_MAX + 1u, 0);
  EXPECT_EQ(gcert_ocsp_parse(big.data(), big.size(), &ocsp), GCERT_ERR_LIMIT);
  EXPECT_EQ(gcert_revstore_add_ocsp(store, big.data(), big.size(), GCERT_STORE_FETCHED, now,
      &stored), GCERT_ERR_LIMIT);
  big.resize(GCERT_OCSP_DER_MAX);
  EXPECT_EQ(gcert_ocsp_parse(big.data(), big.size(), &ocsp), GCERT_ERR_CORRUPT);
  gcert_revstore_free(store);
}

/* ---- private keys ------------------------------------------------------ */

TEST(SlhDsaKey, EveryKeyLoadsAndMatchesItsOwnCa) {
  for (const Set & s : all_sets()) {
    Bytes der = pkcs8_of(s.name + ".key.pem");
    GCERT_Pkcs8 v;
    ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &v), GCERT_OK) << s.name;
    EXPECT_EQ(v.kind, s.pkcs8) << s.name;
    EXPECT_EQ(v.scalar_len, gsec_slhdsa_private_key_len(s.set)) << s.name;
    EXPECT_EQ(v.expanded, nullptr);
    EXPECT_EQ(v.pub, nullptr);

    Key key;
    ASSERT_EQ(key.pem(s.name + ".key.pem"), GCERT_OK) << s.name;
    EXPECT_EQ(gcert_key_kind(key.key), s.kind);
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    EXPECT_EQ(gcert_key_matches(key.key, &issuer), GCERT_OK) << s.name;
    /* The same key bytes under the other form's identifier are another kind
     * of key. */
    Bytes other = load((s.hashed ? s.name.substr(5) : "hash-" + s.name) + "-ca.der");
    GCERT_X509 sibling = parse(other);
    EXPECT_EQ(gcert_key_matches(key.key, &sibling), GCERT_ERR_MISMATCH) << s.name;
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
    EXPECT_EQ(pub.kind, s.kind);
    ASSERT_EQ(pub.point_len, gsec_slhdsa_public_key_len(s.set));
    EXPECT_EQ(std::memcmp(pub.point, issuer.point, pub.point_len), 0) << s.name;
  }
}

/* The twelve code points of draft-reddy-tls-slhdsa, 0x0911 to 0x091C, each
 * fit the pure set in its place and nothing else; TLS 1.2 has none, and no
 * code point fits a HashSLH-DSA key. */
TEST(SlhDsaKey, ExactlyOneSchemeFitsAPureSet) {
  for (uint32_t code = 0; code <= 0xffffu; code++) {
    GCERT_SigScheme scheme = static_cast<GCERT_SigScheme>(code);
    for (const Set & s : all_sets()) {
      const int fits = !s.hashed && code == 0x0911u + s.set - 1u;
      ASSERT_EQ(gcert_key_scheme_fits(scheme, s.kind), fits) << code << " " << s.name;
      ASSERT_EQ(gcert_key_scheme_fits_tls12(scheme, s.kind), 0) << code;
    }
  }
}

TEST(SlhDsaKey, APureKeySignsUnderItsSchemeAndNoOther) {
  const unsigned char message[] = "message";
  for (const Set & s : all_sets()) {
    Key key;
    ASSERT_EQ(key.pem(s.name + ".key.pem"), GCERT_OK) << s.name;
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    const size_t len = gsec_slhdsa_signature_len(s.set);
    EXPECT_EQ(gcert_key_signature_max(key.key), s.hashed ? 0u : len) << s.name;
    const GCERT_SigScheme own = static_cast<GCERT_SigScheme>(0x0911u + s.set - 1u);
    const GCERT_SigScheme next = static_cast<GCERT_SigScheme>(0x0911u + s.set % 12u);
    for (GCERT_SigScheme scheme : {GCERT_SIG_ED25519, GCERT_SIG_MLDSA44, next, own}) {
      if (!s.hashed && scheme == own) {
        continue;
      }
      Bytes sig(GCERT_SIG_MAX, 0xa5);
      size_t n = 99;
      EXPECT_EQ(gcert_key_sign(key.key, scheme, message, sizeof message, sig.data(), sig.size(),
          &n), GCERT_ERR_UNSUPPORTED) << s.name;
      EXPECT_EQ(n, 0u);
      EXPECT_EQ(sig, Bytes(GCERT_SIG_MAX, 0));
      EXPECT_EQ(gcert_x509_verify_signature(&issuer, scheme, message, sizeof message, issuer.sig,
          issuer.sig_len), GCERT_ERR_UNSUPPORTED);
    }
    EXPECT_EQ(gcert_x509_verify_signature_tls12(&issuer, own, message, sizeof message,
        issuer.sig, issuer.sig_len), GCERT_ERR_UNSUPPORTED);
    Bytes sig12(GCERT_SIG_SLHDSA_MAX, 0xa5);
    size_t n12 = 99;
    EXPECT_EQ(gcert_key_sign_tls12(key.key, own, message, sizeof message, sig12.data(),
        sig12.size(), &n12), GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(n12, 0u);
  }
}

/* A signature made under the scheme verifies against the key's certificate,
 * with the empty context, and a changed message or signature does not; one
 * byte too little room is a limit and leaves nothing behind. The s sets take
 * seconds to sign, so the fast sets and one small one stand for the table,
 * which the loops above walk whole. */
TEST(SlhDsaKey, ItsSignatureVerifies) {
  const unsigned char message[] = "a CertificateVerify's content";
  for (const char * name : {"sha2-128s", "sha2-128f", "sha2-192f", "sha2-256f",
      "shake-128f", "shake-192f", "shake-256f"}) {
    Set s = set_named(name);
    Key key;
    ASSERT_EQ(key.pem(s.name + ".key.pem"), GCERT_OK) << name;
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 cert = parse(ca);
    const GCERT_SigScheme scheme = static_cast<GCERT_SigScheme>(0x0911u + s.set - 1u);
    const size_t len = gcert_key_signature_max(key.key);
    ASSERT_EQ(len, gsec_slhdsa_signature_len(s.set));
    Bytes sig(len, 0xa5);
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign(key.key, scheme, message, sizeof message, sig.data(), len - 1u, &n),
        GCERT_ERR_LIMIT) << name;
    EXPECT_EQ(n, 0u);
    EXPECT_EQ(sig[0], 0u);
    ASSERT_EQ(gcert_key_sign(key.key, scheme, message, sizeof message, sig.data(), sig.size(),
        &n), GCERT_OK) << name;
    ASSERT_EQ(n, len);
    EXPECT_EQ(gsec_slhdsa_verify(s.set, cert.point, cert.point_len, message, sizeof message,
        sig.data(), n, nullptr, 0), GSEC_OK) << name;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, scheme, message, sizeof message, sig.data(), n),
        GCERT_OK) << name;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, scheme, message, sizeof message - 1u,
        sig.data(), n), GCERT_ERR_MISMATCH) << name;
    sig[n - 1u] ^= 1u;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, scheme, message, sizeof message, sig.data(), n),
        GCERT_ERR_MISMATCH) << name;
    EXPECT_EQ(gcert_x509_verify_signature(&cert, scheme, message, sizeof message, sig.data(),
        n - 1u), GCERT_ERR_MISMATCH) << name;
  }
}

TEST(SlhDsaKey, TheEncodingAndItsContradictions) {
  for (const char * name : {"sha2-128f", "shake-192f", "hash-shake-256f"}) {
    Set s = set_named(name);
    const Bytes sk = private_of(s.name + ".key.pem");
    ASSERT_EQ(sk.size(), gsec_slhdsa_private_key_len(s.set));
    const size_t n = sk.size() / 4;
    const Bytes pub(sk.begin() + 2 * n, sk.end());
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk)), GCERT_OK) << name;

    Bytes cut(sk.begin(), sk.end() - 1);
    Bytes longer = sk;
    longer.push_back(0);
    const Bytes bad[] = {
      cut,
      longer,
      Bytes(),
      tlv(0x04, sk),  /* wrapped, as RFC 8410's keys are: RFC 9909's are not */
      pub,
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      EXPECT_EQ(load_pkcs8(private_key_info(s, bad[i])), GCERT_ERR_CORRUPT) << name << " " << i;
    }
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 0, tlv(0x05, {}))), GCERT_ERR_CORRUPT) << name;

    /* A seed or a root that is damaged: PK.root is no longer the seeds'. SK.prf
     * takes no part in the public key, so nothing can tell. */
    for (size_t at : {size_t{0}, 2 * n, 3 * n}) {
      Bytes damaged = sk;
      damaged[at] ^= 1;
      EXPECT_EQ(load_pkcs8(private_key_info(s, damaged)), GCERT_ERR_CORRUPT) << name << at;
    }
    Bytes prf = sk;
    prf[n] ^= 1;
    EXPECT_EQ(load_pkcs8(private_key_info(s, prf)), GCERT_OK) << name;

    auto with_pub = [](const Bytes & key) {
      Bytes bits = key;
      bits.insert(bits.begin(), 0x00);
      return tlv(0x81, bits);
    };
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 1, Bytes(), with_pub(pub))), GCERT_OK) << name;
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 1, Bytes(),
        cat({tlv(0xa0, {}), with_pub(pub)}))), GCERT_OK) << name;
    Bytes other = pub;
    other[1] ^= 1;
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 1, Bytes(), with_pub(other))),
        GCERT_ERR_CORRUPT) << name;
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 0, Bytes(), with_pub(pub))),
        GCERT_ERR_CORRUPT) << name;
    Bytes short_pub(pub.begin(), pub.end() - 1);
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 1, Bytes(), with_pub(short_pub))),
        GCERT_ERR_CORRUPT) << name;
    EXPECT_EQ(load_pkcs8(private_key_info(s, sk, 1, Bytes(),
        cat({with_pub(pub), with_pub(pub)}))), GCERT_ERR_CORRUPT) << name;
  }
}

TEST(SlhDsaKey, EncryptedAndPkcs12) {
  for (const char * name : {"sha2-128f", "sha2-256f"}) {
    const std::string n = name;
    Bytes ca = load(n + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    Key encrypted;
    ASSERT_EQ(encrypted.pem(n + ".enc.pem", "hunter2"), GCERT_OK) << n;
    EXPECT_EQ(gcert_key_matches(encrypted.key, &issuer), GCERT_OK) << n;

    Bytes pfx = load(n + ".p12");
    static unsigned char scratch[GCERT_PKCS12_DER_MAX];
    GCERT_Pkcs12 bag;
    ASSERT_EQ(gcert_pkcs12_open(pfx.data(), pfx.size(), "hunter2", 7, scratch, sizeof scratch,
        &bag, nullptr), GCERT_OK) << n;
    ASSERT_EQ(bag.cert_count, 2u);
    Bytes leaf = load(n + "-leaf.der");
    GCERT_X509 c = parse(leaf);
    Key key;
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, bag.key, bag.key_len, &key.key), GCERT_OK) << n;
    EXPECT_EQ(gcert_key_matches(key.key, &c), GCERT_OK) << n;
    size_t found = 0;
    for (size_t i = 0; i < bag.cert_count; i++) {
      found += bag.cert_lens[i] == ca.size() &&
          std::memcmp(bag.certs[i], ca.data(), ca.size()) == 0;
    }
    EXPECT_EQ(found, 1u) << n;
  }
  /* The certificates alone are past the old 64 KiB of one encrypted bag. */
  EXPECT_GT(load("sha2-256f.p12").size(), 65536u);
  Bytes big(GCERT_PKCS12_DER_MAX + 1u, 0);
  static unsigned char scratch[64];
  GCERT_Pkcs12 bag;
  EXPECT_EQ(gcert_pkcs12_open(big.data(), big.size(), "", 0, scratch, sizeof scratch, &bag,
      nullptr), GCERT_ERR_LIMIT);
}

/* ---- issuing ----------------------------------------------------------- */

namespace {

const unsigned char kName[] = {
  0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03,
  0x0c, 0x04, 't', 'e', 's', 't'};
const unsigned char kSerial[] = {0x05};

GCERT_X509_Tbs tbs_for(const GCERT_KeyPublic & pub) {
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = kName;
  tbs.issuer_len = sizeof kName;
  tbs.subject = kName;
  tbs.subject_len = sizeof kName;
  tbs.serial = kSerial;
  tbs.serial_len = sizeof kSerial;
  tbs.not_before = 1600000000;
  tbs.not_after = kFar;
  tbs.subject_key = pub.kind;
  tbs.point = pub.point;
  tbs.point_len = pub.point_len;
  return tbs;
}

GCERT_X509_Signer signer_for(uint32_t kind, const Bytes & d) {
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = kind;
  signer.d = d.data();
  signer.d_len = d.size();
  return signer;
}

}  // namespace

/* The fast sets sign here, one of each pre-hash, and one small set of each
 * form: "s" signing is slow enough that the whole table is left to the sets'
 * verification above. */
TEST(SlhDsaIssue, SignsAndReadsBack) {
  for (const char * name : {"sha2-128f", "sha2-192f", "sha2-256f", "shake-128f", "shake-256f",
      "hash-sha2-128f", "hash-sha2-192f", "hash-shake-128f", "hash-shake-192f", "sha2-128s",
      "hash-shake-128s"}) {
    Set s = set_named(name);
    Key key;
    ASSERT_EQ(key.pem(s.name + ".key.pem"), GCERT_OK) << name;
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
    GCERT_X509_Tbs tbs = tbs_for(pub);
    tbs.ca = 1;
    const Bytes d = private_of(s.name + ".key.pem");
    GCERT_X509_Signer signer = signer_for(s.kind, d);
    Bytes out(GCERT_X509_DER_MAX);
    size_t len = 0;
    ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK) << name;
    out.resize(len);
    GCERT_X509 c = parse(out);
    EXPECT_EQ(c.key, s.kind);
    EXPECT_EQ(c.sig_key, s.kind);
    EXPECT_EQ(c.sig_len, gsec_slhdsa_signature_len(s.set));
    EXPECT_EQ(gcert_x509_signed_by(&c, &c), GCERT_OK) << name;
    /* And by the fixture's CA, which holds the same key: the same signature
     * rule read what OpenSSL made. */
    Bytes ca = load(s.name + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    EXPECT_EQ(gcert_x509_signed_by(&c, &issuer), GCERT_OK) << name;
  }
}

TEST(SlhDsaIssue, Refusals) {
  Set s = set_named("sha2-256f");
  Key key;
  ASSERT_EQ(key.pem("sha2-256f.key.pem"), GCERT_OK);
  GCERT_KeyPublic pub;
  ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
  GCERT_X509_Tbs tbs = tbs_for(pub);
  Bytes d = private_of("sha2-256f.key.pem");
  GCERT_X509_Signer signer = signer_for(s.kind, d);
  Bytes out(GCERT_X509_DER_MAX, 0xa5);
  size_t len = 99;

  Bytes cut(d.begin(), d.end() - 1);
  signer = signer_for(s.kind, cut);
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID);
  EXPECT_EQ(out, Bytes(GCERT_X509_DER_MAX, 0));
  Bytes damaged = d;
  damaged[0] ^= 1;
  signer = signer_for(s.kind, damaged);
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID);
  signer = signer_for(s.kind, d);

  /* A keyUsage an SLH-DSA key may not have: keyEncipherment (bit 2). */
  const unsigned char usage[] = {
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04,
    0x03, 0x02, 0x05, 0xa0};
  tbs.extensions = usage;
  tbs.extensions_len = sizeof usage;
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID);
  tbs.extensions = nullptr;
  tbs.extensions_len = 0;

  tbs.point_len--;
  EXPECT_NE(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  tbs.point_len++;

  /* 49856 bytes of signature leave a certificate under 16 KiB for the rest. */
  Bytes dns(15000, 'a');
  tbs.dns = dns.data();
  tbs.dns_len = dns.size();
  ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  EXPECT_GT(len, 49856u + 15000u);
  GCERT_X509 c;
  EXPECT_EQ(gcert_x509_parse(out.data(), len, &c), GCERT_OK);
  dns.assign(16000, 'a');
  tbs.dns = dns.data();
  tbs.dns_len = dns.size();
  len = 99;
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_LIMIT);
  EXPECT_EQ(len, 99u);
}

/* An SLH-DSA CA over a key of another kind, and the reverse. */
TEST(SlhDsaIssue, OverAndUnderOtherKeys) {
  Set s = set_named("sha2-128f");
  Bytes leaf = load("sha2-128f-leaf.der");
  GCERT_X509 p256 = parse(leaf);
  GCERT_KeyPublic pub;
  std::memset(&pub, 0, sizeof pub);
  pub.kind = p256.key;
  pub.point = p256.point;
  pub.point_len = p256.point_len;
  GCERT_X509_Tbs tbs = tbs_for(pub);
  Bytes ca = load("sha2-128f-ca.der");
  GCERT_X509 issuer = parse(ca);
  tbs.issuer = issuer.subject;
  tbs.issuer_len = issuer.subject_len;
  const Bytes d = private_of("sha2-128f.key.pem");
  GCERT_X509_Signer signer = signer_for(s.kind, d);
  Bytes out(GCERT_X509_DER_MAX);
  size_t len = 0;
  ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  out.resize(len);
  EXPECT_EQ(gcert_x509_path(out.data(), out.size(), nullptr, nullptr, 0, ca.data(), ca.size(),
      inside(ca), 0), GCERT_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
