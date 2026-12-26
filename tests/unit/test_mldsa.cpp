/**
 * @file
 *
 * ML-DSA (FIPS 204) in certificates, CRLs, OCSP, keys and archives, as
 * RFC 9881 encodes it. The files in tests/data/mldsa were written by OpenSSL
 * (tools/make-mldsa-fixtures.sh), so what is read here is another
 * implementation's encoding.
 *
 * Also what happens when there is no memory to verify a signature: ML-DSA
 * allocates while it verifies, and "no memory" must never read as "the
 * signature is bad", still less be remembered as that. The verify functions
 * are wrapped by the linker to fail on demand, on Linux (see the Makefile).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <algorithm>
#include <ghoti.io/security/mldsa.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

/* The wrapped names are the versioned ones the macros expand to. */
#define GCERT_T_CAT(a, b) a##b
#define GCERT_T_XCAT(a, b) GCERT_T_CAT(a, b)

namespace {

/* 1: every wrapped verify fails for want of memory. */
int g_no_memory = 0;
/* How many times a wrapped verify was called. */
size_t g_verifies = 0;

}  // namespace

#define GCERT_T_WRAP(fn) \
  extern "C" GSEC_Result GCERT_T_XCAT(__real_, fn)(const void *, size_t, const void *, size_t, \
      const void *, size_t, const void *, size_t); \
  extern "C" GSEC_Result GCERT_T_XCAT(__wrap_, fn)(const void * pk, size_t pk_len, \
      const void * data, size_t n, const void * sig, size_t sig_len, const void * ctx, \
      size_t ctx_len) { \
    g_verifies++; \
    if (g_no_memory) { \
      return GSEC_ERR_OOM; \
    } \
    return GCERT_T_XCAT(__real_, fn)(pk, pk_len, data, n, sig, sig_len, ctx, ctx_len); \
  }

#ifdef __linux__
GCERT_T_WRAP(gsec_mldsa44_verify)
GCERT_T_WRAP(gsec_mldsa65_verify)
GCERT_T_WRAP(gsec_mldsa87_verify)
#endif

namespace {

typedef std::vector<unsigned char> Bytes;

const int64_t kFar = 4000000000;  /* past every clock here, inside a century */

struct Set {
  const char * name;
  uint32_t kind;
  uint32_t pkcs8;
  GCERT_SigScheme scheme;
  size_t pk_len;
  size_t sk_len;
  size_t sig_len;
};

const Set kSets[] = {
  {"mldsa44", GCERT_X509_MLDSA44, GCERT_PKCS8_MLDSA44, GCERT_SIG_MLDSA44, 1312, 2560, 2420},
  {"mldsa65", GCERT_X509_MLDSA65, GCERT_PKCS8_MLDSA65, GCERT_SIG_MLDSA65, 1952, 4032, 3309},
  {"mldsa87", GCERT_X509_MLDSA87, GCERT_PKCS8_MLDSA87, GCERT_SIG_MLDSA87, 2592, 4896, 4627},
};

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/mldsa/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

GCERT_X509 parse(const Bytes & der) {
  GCERT_X509 c;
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

/* A PrivateKeyInfo around the privateKey bytes @p inner. */
Bytes private_key_info(const Set & s, const Bytes & inner, unsigned char version = 0,
    const Bytes & params = Bytes(), const Bytes & tail = Bytes()) {
  unsigned char last = s.kind == GCERT_X509_MLDSA44 ? 0x11
      : s.kind == GCERT_X509_MLDSA65 ? 0x12 : 0x13;
  Bytes oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last};
  return tlv(0x30, cat({tlv(0x02, {version}), tlv(0x30, cat({tlv(0x06, oid), params})),
      tlv(0x04, inner), tail}));
}

/* The seed and the expanded key, cut out of the three fixtures. */
struct Parts {
  Bytes seed;
  Bytes expanded;
  Bytes pub;
};

Parts parts_of(const Set & s) {
  Parts p;
  Bytes der = pkcs8_of(std::string(s.name) + ".both.pem");
  GCERT_Pkcs8 v;
  EXPECT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &v), GCERT_OK);
  p.seed.assign(v.scalar, v.scalar + v.scalar_len);
  p.expanded.assign(v.expanded, v.expanded + v.expanded_len);
  Bytes cert = load(std::string(s.name) + "-leaf.der");
  GCERT_X509 c = parse(cert);
  p.pub.assign(c.point, c.point + c.point_len);
  return p;
}

GCERT_Result load_pkcs8(const Bytes & der) {
  GCERT_Key * key = nullptr;
  GCERT_Result r = gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &key);
  EXPECT_EQ(key != nullptr, r == GCERT_OK);
  gcert_key_free(key);
  return r;
}

}  // namespace

/* ---- certificates ------------------------------------------------------ */

TEST(MlDsaX509, OpenSslCertificatesParseAndValidate) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Bytes ca = load(n + "-ca.der");
    Bytes leaf = load(n + "-leaf.der");
    GCERT_X509 c = parse(leaf);
    GCERT_X509 issuer = parse(ca);
    EXPECT_EQ(c.key, s.kind) << n;
    EXPECT_EQ(c.sig_key, s.kind) << n;
    EXPECT_EQ(c.point_len, s.pk_len) << n;
    EXPECT_EQ(c.sig_len, s.sig_len) << n;
    EXPECT_EQ(gcert_x509_signed_by(&c, &issuer), GCERT_OK) << n;
    EXPECT_EQ(gcert_x509_signed_by(&issuer, &issuer), GCERT_OK) << n;
    EXPECT_EQ(gcert_x509_signed_by(&issuer, &c), GCERT_ERR_MISMATCH) << n;
    EXPECT_EQ(path(leaf, ca), GCERT_OK) << n;
    Bytes flipped = leaf;
    flipped.back() ^= 1;
    EXPECT_EQ(path(flipped, ca), GCERT_ERR_MISMATCH) << n;
  }
}

TEST(MlDsaX509, AnotherSetsCaDoesNotVerify) {
  Bytes leaf = load("mldsa44-leaf.der");
  GCERT_X509 c = parse(leaf);
  for (const char * other : {"mldsa65-ca.der", "mldsa87-ca.der"}) {
    Bytes ca = load(other);
    GCERT_X509 issuer = parse(ca);
    EXPECT_EQ(gcert_x509_signed_by(&c, &issuer), GCERT_ERR_MISMATCH) << other;
  }
}

TEST(MlDsaX509, ChainsThatMixMlDsaAndEcdsa) {
  EXPECT_EQ(path(load("p256-under-mldsa.der"), load("mldsa65-ca.der")), GCERT_OK);
  EXPECT_EQ(path(load("mldsa-under-ec.der"), load("ec-ca.der")), GCERT_OK);
  EXPECT_EQ(path(load("p256-under-mldsa.der"), load("ec-ca.der")), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(load("mldsa-under-ec.der"), load("mldsa65-ca.der")), GCERT_ERR_MISMATCH);
}

TEST(MlDsaX509, ASignatureOfTheWrongLengthDoesNotVerify) {
  for (const Set & s : kSets) {
    Bytes ca = load(std::string(s.name) + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    ASSERT_EQ(issuer.sig_len, s.sig_len);
    for (size_t length : {size_t{0}, size_t{64}, s.sig_len - 1, s.sig_len + 1}) {
      Bytes sig(length);
      for (size_t i = 0; i < length; i++) {
        sig[i] = i < s.sig_len ? issuer.sig[i] : 0;
      }
      GCERT_X509 other = issuer;
      other.sig = length != 0 ? sig.data() : issuer.sig;
      other.sig_len = length;
      EXPECT_EQ(gcert_x509_signed_by(&other, &issuer), GCERT_ERR_MISMATCH) << s.name << length;
    }
  }
}

TEST(MlDsaX509, KeyUsageThatRfc9881ForbidsIsNotTrusted) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Bytes bad = load(n + "-badku.der");
    Bytes ca = load(n + "-ca.der");
    Bytes bad_ca = load(n + "-badku-ca.der");
    GCERT_X509 c = parse(bad);  /* it reads */
    GCERT_X509 issuer = parse(ca);
    EXPECT_EQ(gcert_x509_signed_by(&c, &issuer), GCERT_OK) << n;
    EXPECT_EQ(path(bad, ca), GCERT_ERR_MISMATCH) << n;
    EXPECT_EQ(path(bad_ca, bad_ca), GCERT_ERR_MISMATCH) << n;
    EXPECT_EQ(path(ca, ca), GCERT_OK) << n;
  }
}

/* The DER of a fixture with the first occurrence of @p from replaced. The two
 * are one length, so no length field changes. */
static Bytes replaced(Bytes der, const Bytes & from, const Bytes & to) {
  EXPECT_EQ(from.size(), to.size());
  for (size_t i = 0; i + from.size() <= der.size(); i++) {
    if (std::memcmp(der.data() + i, from.data(), from.size()) == 0) {
      std::memcpy(der.data() + i, to.data(), to.size());
      return der;
    }
  }
  ADD_FAILURE() << "not found";
  return der;
}

/* @p der with a NULL added inside each AlgorithmIdentifier @p alg whose
 * number, counted from 1 in the order they appear, is in @p which; every
 * length that holds one is rewritten. */
static Bytes with_null(const unsigned char * p, size_t n, const Bytes & alg,
    const std::vector<int> & which, int & seen) {
  Bytes out;
  size_t at = 0;
  while (at + 2 <= n) {
    const unsigned char tag = p[at];
    size_t head = 2;
    size_t len = p[at + 1];
    if (len >= 0x80) {
      const size_t count = len & 0x7f;
      len = 0;
      for (size_t i = 0; i < count; i++) {
        len = (len << 8) | p[at + 2 + i];
      }
      head += count;
    }
    const unsigned char * value = p + at + head;
    Bytes body;
    if (head + len == alg.size() && std::memcmp(p + at, alg.data(), alg.size()) == 0 &&
        std::count(which.begin(), which.end(), ++seen) != 0) {
      body.assign(value, value + len);
      body.push_back(0x05);
      body.push_back(0x00);
    }
    else if ((tag & 0x20) != 0) {
      body = with_null(value, len, alg, which, seen);
    }
    else {
      body.assign(value, value + len);
    }
    out.push_back(tag);
    if (body.size() < 0x80) {
      out.push_back(static_cast<unsigned char>(body.size()));
    }
    else if (body.size() < 0x100) {
      out.push_back(0x81);
      out.push_back(static_cast<unsigned char>(body.size()));
    }
    else {
      out.push_back(0x82);
      out.push_back(static_cast<unsigned char>(body.size() >> 8));
      out.push_back(static_cast<unsigned char>(body.size()));
    }
    out.insert(out.end(), body.begin(), body.end());
    at += head + len;
  }
  return out;
}

TEST(MlDsaX509, EncodingsRfc9881DoesNotAllow) {
  Bytes leaf = load("mldsa44-leaf.der");
  const Bytes alg = {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11};
  GCERT_X509 c;
  /* HashML-DSA-44 (.20), which section 8.3 forbids, as the outer and inner
   * signature algorithm: not a certificate this reads. */
  Bytes pre = alg;
  pre.back() = 0x20;
  Bytes hashed = replaced(replaced(leaf, alg, pre), alg, pre);
  EXPECT_EQ(gcert_x509_parse(hashed.data(), hashed.size(), &c), GCERT_ERR_UNSUPPORTED);
  /* A public key one byte short of its set, by naming the next set over a
   * 44 key: the length no longer fits. */
  Bytes wide = alg;
  wide.back() = 0x12;
  Bytes spki_alg = leaf;
  size_t seen = 0;
  for (size_t i = 0; i + alg.size() <= spki_alg.size(); i++) {
    if (std::memcmp(spki_alg.data() + i, alg.data(), alg.size()) == 0) {
      /* The leaf is signed by a 44 CA: tbs.signature, then the subject key,
       * then the outer algorithm. */
      if (++seen == 2) {
        std::memcpy(spki_alg.data() + i, wide.data(), wide.size());
      }
    }
  }
  ASSERT_EQ(seen, 3u);
  EXPECT_EQ(gcert_x509_parse(spki_alg.data(), spki_alg.size(), &c), GCERT_ERR_CORRUPT);
  /* Parameters where section 3 says there are none: on the key (the second),
   * and on the signature, inside and outside the tbsCertificate alike. */
  for (const std::vector<int> & which : {std::vector<int>{}, std::vector<int>{2},
           std::vector<int>{1, 3}}) {
    int count = 0;
    Bytes made = with_null(leaf.data(), leaf.size(), alg, which, count);
    ASSERT_EQ(count, 3);
    ASSERT_EQ(made.size() > leaf.size(), !which.empty());
    EXPECT_EQ(gcert_x509_parse(made.data(), made.size(), &c),
        which.empty() ? GCERT_OK : GCERT_ERR_CORRUPT)
        << which.size();
  }
}

/* ---- CRLs and OCSP ----------------------------------------------------- */

TEST(MlDsaRevocation, CrlAndOcsp) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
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
    ASSERT_EQ(gcert_crl_check(&bad, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
    EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE) << n;

    for (const char * which : {"-leaf.ocsp", "-revoked.ocsp", "-delegated.ocsp"}) {
      Bytes response = load(n + which);
      GCERT_Ocsp ocsp;
      ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK) << which;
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

/* ---- private keys ------------------------------------------------------ */

TEST(MlDsaKey, EveryFormOpenSslWritesLoadsAndSigns) {
  const Bytes message = load("message");
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Bytes leaf = load(n + "-leaf.der");
    Bytes ca = load(n + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    Bytes theirs = load(n + ".sig");
    EXPECT_EQ(gcert_x509_verify_signature(&issuer, s.scheme, message.data(), message.size(),
        theirs.data(), theirs.size()), GCERT_OK) << n;
    theirs[0] ^= 1;
    EXPECT_EQ(gcert_x509_verify_signature(&issuer, s.scheme, message.data(), message.size(),
        theirs.data(), theirs.size()), GCERT_ERR_MISMATCH) << n;

    /* The leaf's key in the three forms, and encrypted. The .seed and
     * .expanded files are of the CA key; the leaf key is .both's own form. */
    Key mine;
    ASSERT_EQ(mine.pem(n + "-leaf.pem"), GCERT_OK) << n;
    GCERT_X509 cert = parse(leaf);
    EXPECT_EQ(gcert_key_kind(mine.key), s.kind);
    EXPECT_EQ(gcert_key_matches(mine.key, &cert), GCERT_OK);
    EXPECT_EQ(gcert_key_matches(mine.key, &issuer), GCERT_ERR_MISMATCH);
    for (const char * form : {".both.pem", ".seed.pem", ".expanded.pem", ".enc.pem"}) {
      Key key;
      ASSERT_EQ(key.pem(n + form, std::strcmp(form, ".enc.pem") == 0 ? "hunter2" : nullptr),
          GCERT_OK) << n << form;
      EXPECT_EQ(gcert_key_matches(key.key, &issuer), GCERT_OK) << n << form;
      GCERT_KeyPublic pub;
      ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
      EXPECT_EQ(pub.kind, s.kind);
      ASSERT_EQ(pub.point_len, s.pk_len);
      EXPECT_EQ(std::memcmp(pub.point, issuer.point, s.pk_len), 0) << n << form;
      Bytes sig(GCERT_SIG_MAX);
      size_t len = 0;
      ASSERT_EQ(gcert_key_sign(key.key, s.scheme, message.data(), message.size(), sig.data(),
          sig.size(), &len), GCERT_OK) << n << form;
      ASSERT_EQ(len, s.sig_len);
      EXPECT_EQ(gcert_x509_verify_signature(&issuer, s.scheme, message.data(), message.size(),
          sig.data(), len), GCERT_OK) << n << form;
      EXPECT_EQ(gcert_x509_verify_signature(&issuer, s.scheme, message.data(),
          message.size() - 1, sig.data(), len), GCERT_ERR_MISMATCH);
    }
  }
}

TEST(MlDsaKey, SchemesFitOneSetAndNeverTls12) {
  const Bytes message = load("message");
  for (const Set & s : kSets) {
    Key key;
    ASSERT_EQ(key.pem(std::string(s.name) + ".seed.pem"), GCERT_OK);
    Bytes ca = load(std::string(s.name) + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    for (const Set & other : kSets) {
      EXPECT_EQ(gcert_key_scheme_fits(other.scheme, s.kind), other.kind == s.kind ? 1 : 0);
      EXPECT_EQ(gcert_key_scheme_fits_tls12(other.scheme, s.kind), 0);
    }
    for (uint32_t kind : {GCERT_X509_RSA, GCERT_X509_P256, GCERT_X509_P384,
        GCERT_X509_ED25519, GCERT_X509_P521}) {
      EXPECT_EQ(gcert_key_scheme_fits(s.scheme, kind), 0);
    }
    Bytes sig(GCERT_SIG_MAX, 0xa5);
    size_t len = 99;
    EXPECT_EQ(gcert_key_sign_tls12(key.key, s.scheme, message.data(), message.size(), sig.data(),
        sig.size(), &len), GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(len, 0u);
    EXPECT_EQ(gcert_key_sign(key.key, GCERT_SIG_ED25519, message.data(), message.size(),
        sig.data(), sig.size(), &len), GCERT_ERR_UNSUPPORTED);
    EXPECT_EQ(gcert_key_sign(key.key, s.scheme, message.data(), message.size(), sig.data(),
        s.sig_len - 1, &len), GCERT_ERR_LIMIT);
    EXPECT_EQ(len, 0u);
    ASSERT_EQ(gcert_key_sign(key.key, s.scheme, message.data(), message.size(), sig.data(),
        s.sig_len, &len), GCERT_OK);
    EXPECT_EQ(gcert_x509_verify_signature_tls12(&issuer, s.scheme, message.data(),
        message.size(), sig.data(), len), GCERT_ERR_UNSUPPORTED);
  }
}

TEST(MlDsaKey, TheThreeChoicesAndTheirContradictions) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Parts p = parts_of(s);
    ASSERT_EQ(p.seed.size(), 32u);
    ASSERT_EQ(p.expanded.size(), s.sk_len);
    /* The .both fixture is the CA's key. */
    Bytes ca = load(n + "-ca.der");
    GCERT_X509 issuer = parse(ca);
    Bytes pub(issuer.point, issuer.point + issuer.point_len);
    auto both = [](const Bytes & seed, const Bytes & expanded) {
      return tlv(0x30, cat({tlv(0x04, seed), tlv(0x04, expanded)}));
    };
    EXPECT_EQ(load_pkcs8(private_key_info(s, tlv(0x80, p.seed))), GCERT_OK) << n;
    EXPECT_EQ(load_pkcs8(private_key_info(s, tlv(0x04, p.expanded))), GCERT_OK) << n;
    EXPECT_EQ(load_pkcs8(private_key_info(s, both(p.seed, p.expanded))), GCERT_OK) << n;

    /* A seed that is not the one the expanded key came from, and the other way
     * about: RFC 9881 says to reject the pair. */
    Bytes seed = p.seed;
    seed[5] ^= 1;
    EXPECT_EQ(load_pkcs8(private_key_info(s, both(seed, p.expanded))), GCERT_ERR_CORRUPT) << n;
    Bytes expanded = p.expanded;
    expanded[40] ^= 1;  /* K, which the public key does not show */
    EXPECT_EQ(load_pkcs8(private_key_info(s, both(p.seed, expanded))), GCERT_ERR_CORRUPT) << n;
    /* An expanded key alone whose tr is not the hash of its public key. */
    Bytes wrong_tr = p.expanded;
    wrong_tr[70] ^= 1;
    EXPECT_EQ(load_pkcs8(private_key_info(s, tlv(0x04, wrong_tr))), GCERT_ERR_CORRUPT) << n;

    /* Lengths and tags. */
    Bytes shorter(p.seed.begin(), p.seed.end() - 1);
    Bytes cut(p.expanded.begin(), p.expanded.end() - 1);
    const Bytes bad[] = {
      tlv(0x80, shorter),
      tlv(0x04, cut),
      tlv(0x04, p.seed),                    /* a seed under the expandedKey's tag */
      p.seed,                               /* and under no tag */
      p.expanded,
      tlv(0xa0, tlv(0x04, p.seed)),         /* an explicit [0] */
      tlv(0x81, p.seed),
      both(shorter, p.expanded),
      both(p.seed, cut),
      tlv(0x30, tlv(0x04, p.seed)),
      tlv(0x30, cat({tlv(0x04, p.seed), tlv(0x04, p.expanded), tlv(0x05, {})})),
      cat({tlv(0x80, p.seed), tlv(0x05, {})}),
      Bytes(),
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
      EXPECT_EQ(load_pkcs8(private_key_info(s, bad[i])), GCERT_ERR_CORRUPT) << n << " " << i;
    }
    /* Parameters where there must be none. */
    EXPECT_EQ(load_pkcs8(private_key_info(s, tlv(0x80, p.seed), 0, tlv(0x05, {}))),
        GCERT_ERR_CORRUPT) << n;

    /* RFC 5958's publicKey, in a version 2 structure only, and only its own. */
    auto with_pub = [](const Bytes & key) {
      Bytes bits = key;
      bits.insert(bits.begin(), 0x00);
      return tlv(0x81, bits);
    };
    const Bytes inner = tlv(0x80, p.seed);
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 1, Bytes(), with_pub(pub))), GCERT_OK) << n;
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 1, Bytes(),
        cat({tlv(0xa0, {}), with_pub(pub)}))), GCERT_OK) << n;
    Bytes other = pub;
    other[100] ^= 1;
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 1, Bytes(), with_pub(other))),
        GCERT_ERR_CORRUPT) << n;
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 0, Bytes(), with_pub(pub))),
        GCERT_ERR_CORRUPT) << n;
    Bytes short_pub(pub.begin(), pub.end() - 1);
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 1, Bytes(), with_pub(short_pub))),
        GCERT_ERR_CORRUPT) << n;
    EXPECT_EQ(load_pkcs8(private_key_info(s, inner, 1, Bytes(),
        cat({with_pub(pub), with_pub(pub)}))), GCERT_ERR_CORRUPT) << n;
  }
}

TEST(MlDsaKey, Pkcs12CarriesTheKeyAndTheChain) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Bytes pfx = load(n + ".p12");
    static unsigned char scratch[GCERT_PKCS12_DER_MAX];
    GCERT_Pkcs12 bag;
    ASSERT_EQ(gcert_pkcs12_open(pfx.data(), pfx.size(), "hunter2", 7, scratch, sizeof scratch,
        &bag, nullptr), GCERT_OK) << n;
    ASSERT_EQ(bag.cert_count, 2u);
    GCERT_Key * key = nullptr;
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, bag.key, bag.key_len, &key), GCERT_OK) << n;
    Bytes leaf = load(n + "-leaf.der");
    GCERT_X509 c = parse(leaf);
    EXPECT_EQ(gcert_key_matches(key, &c), GCERT_OK) << n;
    gcert_key_free(key);
  }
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
  tbs.n = pub.n;
  tbs.n_len = pub.n_len;
  tbs.e = pub.e;
  tbs.e_len = pub.e_len;
  return tbs;
}

}  // namespace

TEST(MlDsaIssue, SignsWithTheSeedOrTheExpandedKey) {
  for (const Set & s : kSets) {
    const std::string n = s.name;
    Parts p = parts_of(s);
    Key key;
    ASSERT_EQ(key.pem(n + ".both.pem"), GCERT_OK);
    GCERT_KeyPublic pub;
    ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
    GCERT_X509_Tbs tbs = tbs_for(pub);
    tbs.ca = 1;
    for (const Bytes & d : {p.seed, p.expanded}) {
      GCERT_X509_Signer signer;
      std::memset(&signer, 0, sizeof signer);
      signer.key = s.kind;
      signer.d = d.data();
      signer.d_len = d.size();
      Bytes out(GCERT_X509_DER_MAX);
      size_t len = 0;
      ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK) << n;
      out.resize(len);
      GCERT_X509 c = parse(out);
      EXPECT_EQ(c.key, s.kind);
      EXPECT_EQ(c.sig_key, s.kind);
      EXPECT_EQ(gcert_x509_signed_by(&c, &c), GCERT_OK) << n;
      EXPECT_EQ(gcert_x509_path(out.data(), out.size(), nullptr, nullptr, 0, out.data(),
          out.size(), 1700000000, 0), GCERT_OK) << n;
      /* One byte short of room is refused and leaves nothing behind. */
      Bytes small(len - 1, 0xa5);
      size_t unused = 99;
      EXPECT_EQ(gcert_x509_issue(&tbs, &signer, small.data(), small.size(), &unused),
          GCERT_ERR_LIMIT);
      EXPECT_EQ(unused, 99u);
      EXPECT_EQ(small, Bytes(len - 1, 0));
    }
    GCERT_X509_Signer signer;
    std::memset(&signer, 0, sizeof signer);
    signer.key = s.kind;
    signer.d = p.expanded.data();
    signer.d_len = p.expanded.size() - 1;
    Bytes out(GCERT_X509_DER_MAX);
    size_t len = 0;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID);
    signer.d = p.seed.data();
    signer.d_len = p.seed.size();
    /* A keyUsage an ML-DSA key may not have: keyEncipherment (bit 2). */
    const unsigned char usage[] = {
      0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04,
      0x03, 0x02, 0x05, 0xa0};
    tbs.extensions = usage;
    tbs.extensions_len = sizeof usage;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_INVALID)
        << n;
    tbs.extensions_len = 0;
    tbs.extensions = nullptr;
    tbs.point_len = s.pk_len - 1;
    EXPECT_NE(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  }
}

TEST(MlDsaIssue, AnExtensionLongerThanTheOldBuffers) {
  Key key;
  ASSERT_EQ(key.pem("mldsa87.both.pem"), GCERT_OK);
  GCERT_KeyPublic pub;
  ASSERT_EQ(gcert_key_public(key.key, &pub), GCERT_OK);
  GCERT_X509_Tbs tbs = tbs_for(pub);
  Parts p = parts_of(kSets[2]);
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_MLDSA87;
  signer.d = p.seed.data();
  signer.d_len = p.seed.size();
  Bytes dns(20000, 'a');
  tbs.dns = dns.data();
  tbs.dns_len = dns.size();
  Bytes out(GCERT_X509_DER_MAX);
  size_t len = 0;
  ASSERT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_OK);
  EXPECT_GT(len, 20000u + 2592u + 4627u);
  GCERT_X509 c;
  EXPECT_EQ(gcert_x509_parse(out.data(), len, &c), GCERT_OK);
  dns.assign(70000, 'a');
  tbs.dns = dns.data();
  tbs.dns_len = dns.size();
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &len), GCERT_ERR_LIMIT);
}

/* ---- no memory --------------------------------------------------------- */

#ifdef __linux__
#define GCERT_T_NEEDS_WRAP() static_cast<void>(0)
#else
#define GCERT_T_NEEDS_WRAP() GTEST_SKIP() << "no --wrap in this platform's linker"
#endif

namespace {

struct NoMemory {
  NoMemory() { g_no_memory = 1; }
  ~NoMemory() { g_no_memory = 0; }
};

}  // namespace

TEST(MlDsaNoMemory, IsNotABadSignature) {
  GCERT_T_NEEDS_WRAP();
  Bytes ca = load("mldsa65-ca.der");
  Bytes leaf = load("mldsa65-leaf.der");
  Bytes list = load("mldsa65.crl");
  Bytes response = load("mldsa65-leaf.ocsp");
  Bytes delegated = load("mldsa65-delegated.ocsp");
  GCERT_X509 issuer = parse(ca);
  GCERT_X509 good = parse(leaf);
  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(list.data(), list.size(), nullptr, &crl), GCERT_OK);
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(response.data(), response.size(), &ocsp), GCERT_OK);
  GCERT_Ocsp by_responder;
  ASSERT_EQ(gcert_ocsp_parse(delegated.data(), delegated.size(), &by_responder), GCERT_OK);
  GCERT_TrustStore * trust = nullptr;
  ASSERT_EQ(gcert_trust_new(nullptr, nullptr, &trust), GCERT_OK);
  ASSERT_EQ(gcert_trust_add_der(trust, ca.data(), ca.size()), GCERT_OK);
  GCERT_CrlCandidate candidate = {&crl, nullptr};
  GCERT_Revocation r;
  GCERT_Chain chain;
  int64_t now = crl.this_update + 60;
  size_t before = g_verifies;
  {
    NoMemory none;
    EXPECT_EQ(gcert_x509_signed_by(&good, &issuer), GCERT_ERR_OOM);
    ASSERT_GT(g_verifies, before) << "the wrap is not in the link";
    EXPECT_EQ(path(leaf, ca), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_chain_build(trust, leaf.data(), leaf.size(), nullptr, nullptr, 0, now, 0,
        nullptr, &chain), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_crl_signed_by(&crl, &issuer), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_crl_check(&good, &issuer, &candidate, 1, nullptr, now, &r), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_ocsp_signed_by(&ocsp, &issuer), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_ocsp_check(&ocsp, &issuer, &good, now, nullptr, &r), GCERT_ERR_OOM);
    EXPECT_EQ(gcert_ocsp_check(&by_responder, &issuer, &good, now, nullptr, &r), GCERT_ERR_OOM);
  }
  EXPECT_EQ(gcert_chain_build(trust, leaf.data(), leaf.size(), nullptr, nullptr, 0, now, 0,
      nullptr, &chain), GCERT_OK);
  EXPECT_EQ(gcert_crl_check(&good, &issuer, &candidate, 1, nullptr, now, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  gcert_trust_free(trust);
}

/* The whole path check keeps what it verified in a store that outlives it. A
 * verification that could not be made must not be kept there as one that
 * failed: the next check, with memory to spare, has to make it. */
TEST(MlDsaNoMemory, IsNotRememberedByTheStore) {
  GCERT_T_NEEDS_WRAP();
  Bytes ca = load("mldsa44-ca.der");
  Bytes revoked = load("mldsa44-revoked.der");
  Bytes response = load("mldsa44-revoked.ocsp");
  Bytes list = load("mldsa44.crl");
  GCERT_X509 path_certs[2] = {parse(revoked), parse(ca)};
  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(list.data(), list.size(), nullptr, &crl), GCERT_OK);
  int64_t now = crl.this_update + 60;

  for (unsigned kind : {GCERT_EVIDENCE_OCSP, GCERT_EVIDENCE_CRL}) {
    GCERT_RevocationStore * store = nullptr;
    ASSERT_EQ(gcert_revstore_new(nullptr, nullptr, &store), GCERT_OK);
    int stored = 0;
    ASSERT_EQ(kind == GCERT_EVIDENCE_OCSP
        ? gcert_revstore_add_ocsp(store, response.data(), response.size(),
              GCERT_STORE_FETCHED, now, &stored)
        : gcert_revstore_add_crl(store, list.data(), list.size(), GCERT_STORE_FETCHED, now,
              &stored), GCERT_OK);
    ASSERT_EQ(stored, 1);
    GCERT_RevocationCheck in;
    std::memset(&in, 0, sizeof in);
    in.path = path_certs;
    in.path_len = 2;
    in.store = store;
    GCERT_RevocationResult * result = nullptr;
    {
      NoMemory none;
      size_t before = g_verifies;
      EXPECT_EQ(gcert_revocation_check_path(&in, now, &result), GCERT_ERR_OOM) << kind;
      EXPECT_GT(g_verifies, before);
      EXPECT_EQ(result, nullptr);
    }
    ASSERT_EQ(gcert_revocation_check_path(&in, now, &result), GCERT_OK);
    EXPECT_EQ(result->verdict, GCERT_PATH_REVOKED) << kind;
    gcert_revocation_result_free(result);
    gcert_revstore_free(store);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
