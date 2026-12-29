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

/**
 * @file
 *
 * Writing private keys, keys made from numbers, and signing a digest.
 */

#include "test_helpers.h"

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>
#include <ghoti.io/certificate/pkcs12.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/mldsa.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>
#include <ghoti.io/security/slhdsa.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes read_file(const std::string & path) {
  std::ifstream in(gsectest::data_dir() + "/" + path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* The DER of the first block of a PEM file. */
Bytes pem_der(const Bytes & pem) {
  Bytes out(pem.size() + 1u);
  size_t pos = 0;
  size_t n = 0;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  EXPECT_EQ(gcert_pem_next(pem.data(), pem.size(), &pos, out.data(), out.size(), &n, label,
      sizeof label), GCERT_OK);
  out.resize(n);
  return out;
}

struct Key {
  GCERT_Key * k = nullptr;
  Key() = default;
  Key(const Key &) = delete;
  Key & operator=(const Key &) = delete;
  ~Key() { gcert_key_free(k); }
};

Bytes written(const GCERT_Key * k) {
  Bytes out(GCERT_PKCS8_DER_MAX);
  size_t n = 0;
  EXPECT_EQ(gcert_key_to_pkcs8(k, out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

Bytes public_of(const GCERT_Key * k) {
  GCERT_KeyPublic pub;
  EXPECT_EQ(gcert_key_public(k, &pub), GCERT_OK);
  Bytes out;
  if (pub.kind == GCERT_X509_RSA) {
    out.assign(pub.n, pub.n + pub.n_len);
    out.insert(out.end(), pub.e, pub.e + pub.e_len);
  } else {
    out.assign(pub.point, pub.point + pub.point_len);
  }
  return out;
}

const char * const kClassic[] = {"rsa", "p256", "p384", "p521", "ed25519"};

const char * const kSlh[] = {"sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f",
    "sha2-256s", "sha2-256f", "shake-128s", "shake-128f", "shake-192s", "shake-192f",
    "shake-256s", "shake-256f"};

/* Every private key fixture of every type the library reads. */
std::vector<std::string> every_fixture() {
  std::vector<std::string> out;
  for (const char * name : kClassic) {
    out.push_back(std::string("keys/") + name + ".pk8.pem");
  }
  for (const char * set : {"44", "65", "87"}) {
    for (const char * form : {"seed", "expanded", "both"}) {
      out.push_back(std::string("mldsa/mldsa") + set + "." + form + ".pem");
    }
  }
  for (const char * set : kSlh) {
    out.push_back(std::string("slhdsa/") + set + ".key.pem");
    out.push_back(std::string("slhdsa/hash-") + set + ".key.pem");
  }
  return out;
}

void load_fixture(const std::string & path, Key * out) {
  Bytes pem = read_file(path);
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0, nullptr, &out->k),
      GCERT_OK) << path;
}

/* Written, read back, and written again: the same key and the same bytes. */
void round_trip(const GCERT_Key * k) {
  const Bytes der = written(k);
  Key again;
  ASSERT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &again.k), GCERT_OK);
  EXPECT_EQ(gcert_key_kind(again.k), gcert_key_kind(k));
  EXPECT_EQ(public_of(again.k), public_of(k));
  EXPECT_EQ(written(again.k), der);
}

} /* namespace */

TEST(KeyWrite, EveryKeyTypeRoundTrips) {
  const std::vector<std::string> all = every_fixture();
  ASSERT_EQ(all.size(), 5u + 9u + 24u);
  for (const std::string & path : all) {
    SCOPED_TRACE(path);
    Key l;
    ASSERT_NO_FATAL_FAILURE(load_fixture(path, &l));
    ASSERT_NO_FATAL_FAILURE(round_trip(l.k));
  }
}

/* Where the form leaves a writer no choice, the bytes are those OpenSSL wrote.
 * An ML-DSA file with both forms is written with the seed alone. */
TEST(KeyWrite, TheBytesAreTheOtherWritersBytes) {
  std::vector<std::pair<std::string, std::string>> same;
  same.emplace_back("keys/rsa.pk8.pem", "keys/rsa.pk8.pem");
  same.emplace_back("keys/ed25519.pk8.pem", "keys/ed25519.pk8.pem");
  for (const char * set : {"44", "65", "87"}) {
    const std::string base = std::string("mldsa/mldsa") + set + ".";
    same.emplace_back(base + "seed.pem", base + "seed.pem");
    same.emplace_back(base + "expanded.pem", base + "expanded.pem");
    same.emplace_back(base + "both.pem", base + "seed.pem");
  }
  for (const char * set : kSlh) {
    const std::string pure = std::string("slhdsa/") + set + ".key.pem";
    const std::string hash = std::string("slhdsa/hash-") + set + ".key.pem";
    same.emplace_back(pure, pure);
    same.emplace_back(hash, hash);
  }
  for (const auto & pair : same) {
    SCOPED_TRACE(pair.first);
    Key l;
    ASSERT_NO_FATAL_FAILURE(load_fixture(pair.first, &l));
    EXPECT_EQ(written(l.k), pem_der(read_file(pair.second)));
  }
}

/* The view a parser gives, handed back, makes the same key. */
TEST(KeyParts, EveryKeyTypeIsMadeFromItsNumbers) {
  for (const std::string & path : every_fixture()) {
    SCOPED_TRACE(path);
    const Bytes der = pem_der(read_file(path));
    GCERT_Pkcs8 view;
    ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
    Key from_file;
    Key from_numbers;
    ASSERT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &from_file.k), GCERT_OK);
    ASSERT_EQ(gcert_key_from_parts(nullptr, &view, &from_numbers.k), GCERT_OK);
    EXPECT_EQ(written(from_numbers.k), written(from_file.k));
  }
}

TEST(KeyParts, RefusesWhatIsNotAKey) {
  const Bytes der = pem_der(read_file("keys/rsa.pk8.pem"));
  GCERT_Pkcs8 rsa;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &rsa), GCERT_OK);
  GCERT_Key * k = reinterpret_cast<GCERT_Key *>(1);
  EXPECT_EQ(gcert_key_from_parts(nullptr, nullptr, &k), GCERT_ERR_INVALID);
  EXPECT_EQ(k, nullptr);
  EXPECT_EQ(gcert_key_from_parts(nullptr, &rsa, nullptr), GCERT_ERR_INVALID);

  auto made = [](const GCERT_Pkcs8 & v) {
    Key out;
    return gcert_key_from_parts(nullptr, &v, &out.k);
  };
  GCERT_Pkcs8 v = rsa;
  v.qinv = nullptr;
  v.qinv_len = 0;
  EXPECT_EQ(made(v), GCERT_ERR_INVALID) << "four CRT values";
  v = rsa;
  v.p = nullptr;
  EXPECT_EQ(made(v), GCERT_ERR_INVALID) << "a length with no bytes";
  v = rsa;
  v.d = nullptr;
  v.d_len = 0;
  EXPECT_EQ(made(v), GCERT_ERR_INVALID);
  v = rsa;
  v.kind = 999u;
  v.scalar = rsa.n;
  v.scalar_len = 32;
  EXPECT_EQ(made(v), GCERT_ERR_UNSUPPORTED);
  v = rsa;
  v.pub = rsa.n;
  v.pub_len = rsa.n_len;
  EXPECT_EQ(made(v), GCERT_ERR_CORRUPT) << "a public key that is not this one";
  Bytes other_p(rsa.p, rsa.p + rsa.p_len);
  other_p.back() ^= 2u;
  v = rsa;
  v.p = other_p.data();
  EXPECT_EQ(made(v), GCERT_ERR_MISMATCH);

  /* d alone signs, and has no written form. */
  v = rsa;
  v.p = v.q = v.dp = v.dq = v.qinv = nullptr;
  v.p_len = v.q_len = v.dp_len = v.dq_len = v.qinv_len = 0;
  Key alone;
  ASSERT_EQ(gcert_key_from_parts(nullptr, &v, &alone.k), GCERT_OK);
  unsigned char out[GCERT_PKCS8_DER_MAX];
  size_t n = 1;
  std::memset(out, 0xa5, sizeof out);
  EXPECT_EQ(gcert_key_to_pkcs8(alone.k, out, sizeof out, &n), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(n, 0u);
  EXPECT_TRUE(std::all_of(out, out + sizeof out, [](unsigned char c) { return c == 0; }));

  /* An elliptic scalar of another width, and one with nothing given. */
  GCERT_Pkcs8 ec;
  std::memset(&ec, 0, sizeof ec);
  ec.kind = GCERT_PKCS8_P256;
  EXPECT_EQ(made(ec), GCERT_ERR_INVALID);
  unsigned char scalar[48];
  std::memset(scalar, 1, sizeof scalar);
  ec.scalar = scalar;
  ec.scalar_len = 31;
  EXPECT_EQ(made(ec), GCERT_ERR_CORRUPT);
  std::memset(scalar, 0, sizeof scalar);
  ec.scalar_len = 32;
  EXPECT_EQ(made(ec), GCERT_ERR_CORRUPT) << "zero is not a scalar";
}

/* Numbers nothing wrote: random scalars and seeds, and pairs from security's
 * generators. */
TEST(KeyParts, FreshNumbersRoundTrip) {
  struct Curve {
    uint32_t kind;
    size_t width;
  };
  const Curve curves[] = {{GCERT_PKCS8_P256, 32}, {GCERT_PKCS8_P384, 48},
      {GCERT_PKCS8_P521, 66}, {GCERT_PKCS8_ED25519, 32}};
  for (const Curve & c : curves) {
    for (int round = 0; round < 8; round++) {
      SCOPED_TRACE(c.kind);
      unsigned char scalar[66];
      ASSERT_EQ(gsec_random_bytes(scalar, c.width, nullptr), GSEC_OK);
      /* Below the order: its top bits are ones. */
      scalar[0] = c.kind == GCERT_PKCS8_ED25519 ? scalar[0] : (c.width == 66 ? 0 : 1);
      if (round == 0 && c.kind != GCERT_PKCS8_ED25519) {
        std::memset(scalar, 0, c.width - 1u); /* leading zeros */
        scalar[c.width - 1u] = 5;
      }
      GCERT_Pkcs8 v;
      std::memset(&v, 0, sizeof v);
      v.kind = c.kind;
      v.scalar = scalar;
      v.scalar_len = c.width;
      Key k;
      ASSERT_EQ(gcert_key_from_parts(nullptr, &v, &k.k), GCERT_OK);
      ASSERT_NO_FATAL_FAILURE(round_trip(k.k));
    }
  }
  unsigned char seed[32];
  std::vector<unsigned char> pk(GSEC_MLDSA87_PK_LEN);
  std::vector<unsigned char> sk(GSEC_MLDSA87_SK_LEN);
  ASSERT_EQ(gsec_mldsa87_keygen(seed, pk.data(), sk.data()), GSEC_OK);
  GCERT_Pkcs8 v;
  std::memset(&v, 0, sizeof v);
  v.kind = GCERT_PKCS8_MLDSA87;
  v.expanded = sk.data();
  v.expanded_len = sk.size();
  Key expanded;
  ASSERT_EQ(gcert_key_from_parts(nullptr, &v, &expanded.k), GCERT_OK);
  /* The longest key there is. */
  EXPECT_GT(written(expanded.k).size(), static_cast<size_t>(GSEC_MLDSA87_SK_LEN));
  EXPECT_LE(written(expanded.k).size(), static_cast<size_t>(GCERT_PKCS8_DER_MAX));
  ASSERT_NO_FATAL_FAILURE(round_trip(expanded.k));
}

/* A field of another kind does not stand in for the one the kind needs. */
TEST(KeyParts, AFieldTheKindNeedsThatIsAbsentIsInvalid) {
  const unsigned char some[64] = {1};
  for (uint32_t kind : {GCERT_PKCS8_P256, GCERT_PKCS8_P384, GCERT_PKCS8_P521,
           GCERT_PKCS8_ED25519, GCERT_PKCS8_SLHDSA_SHA2_128S}) {
    SCOPED_TRACE(kind);
    GCERT_Pkcs8 v;
    std::memset(&v, 0, sizeof v);
    v.kind = kind;
    v.expanded = some;
    v.expanded_len = sizeof some;
    GCERT_Key * k = nullptr;
    EXPECT_EQ(gcert_key_from_parts(nullptr, &v, &k), GCERT_ERR_INVALID);
    EXPECT_EQ(k, nullptr);
  }
}

/* Leading zeros are allowed, however many, and a number that is too large is
 * not one with leading zeros. */
TEST(KeyParts, RsaNumbersTakeLeadingZeros) {
  const Bytes der = pem_der(read_file("keys/rsa.pk8.pem"));
  GCERT_Pkcs8 rsa;
  ASSERT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &rsa), GCERT_OK);
  Key plain;
  ASSERT_EQ(gcert_key_from_parts(nullptr, &rsa, &plain.k), GCERT_OK);

  std::vector<Bytes> held;
  held.reserve(8);
  GCERT_Pkcs8 padded = rsa;
  auto pad = [&held](const unsigned char ** p, size_t * n) {
    Bytes b(600, 0);
    b.insert(b.end(), *p, *p + *n);
    held.push_back(b);
    *p = held.back().data();
    *n = held.back().size();
  };
  pad(&padded.n, &padded.n_len);
  pad(&padded.e, &padded.e_len);
  pad(&padded.d, &padded.d_len);
  pad(&padded.p, &padded.p_len);
  pad(&padded.q, &padded.q_len);
  pad(&padded.dp, &padded.dp_len);
  pad(&padded.dq, &padded.dq_len);
  pad(&padded.qinv, &padded.qinv_len);
  Key from_padded;
  ASSERT_EQ(gcert_key_from_parts(nullptr, &padded, &from_padded.k), GCERT_OK);
  EXPECT_EQ(written(from_padded.k), written(plain.k));

  struct Field {
    const unsigned char * GCERT_Pkcs8::* at;
    size_t GCERT_Pkcs8::* len;
  };
  const Field fields[] = {{&GCERT_Pkcs8::d, &GCERT_Pkcs8::d_len},
      {&GCERT_Pkcs8::p, &GCERT_Pkcs8::p_len},
      {&GCERT_Pkcs8::q, &GCERT_Pkcs8::q_len},
      {&GCERT_Pkcs8::dp, &GCERT_Pkcs8::dp_len},
      {&GCERT_Pkcs8::dq, &GCERT_Pkcs8::dq_len},
      {&GCERT_Pkcs8::qinv, &GCERT_Pkcs8::qinv_len}};
  /* One byte longer than the modulus is not this key's number; longer than
   * any modulus taken is not supported. */
  const Bytes past_this(rsa.n_len + 1u, 0x5b);
  const Bytes past_all(600, 0x5b);
  for (const Field & field : fields) {
    for (const Bytes * large : {&past_this, &past_all}) {
      GCERT_Pkcs8 v = rsa;
      v.*field.at = large->data();
      v.*field.len = large->size();
      GCERT_Key * k = nullptr;
      EXPECT_EQ(gcert_key_from_parts(nullptr, &v, &k),
          large == &past_all ? GCERT_ERR_UNSUPPORTED : GCERT_ERR_MISMATCH);
      EXPECT_EQ(k, nullptr);
    }
  }

  /* Without the CRT values, d is all there is to judge. */
  GCERT_Pkcs8 alone = rsa;
  alone.p = alone.q = alone.dp = alone.dq = alone.qinv = nullptr;
  alone.p_len = alone.q_len = alone.dp_len = alone.dq_len = alone.qinv_len = 0;
  alone.d = past_this.data();
  alone.d_len = past_this.size();
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_parts(nullptr, &alone, &k), GCERT_ERR_MISMATCH);
  EXPECT_EQ(k, nullptr);
}

/* "Wiped on any failure" includes a call that was wrong to make. */
TEST(KeyWrite, ARefusedCallWipesTheOutput) {
  const Bytes der = pem_der(read_file("keys/ed25519.pk8.pem"));
  Bytes out(256);
  size_t n = 1;
  auto dirty = [&out] { std::fill(out.begin(), out.end(), 0xa5); };
  const Bytes zeros(out.size(), 0);

  dirty();
  EXPECT_EQ(gcert_key_to_pkcs8(nullptr, out.data(), out.size(), &n),
      GCERT_ERR_INVALID);
  EXPECT_EQ(out, zeros);
  dirty();
  EXPECT_EQ(gcert_key_to_pkcs8(nullptr, out.data(), out.size(), nullptr),
      GCERT_ERR_INVALID);
  EXPECT_EQ(out, zeros);
  dirty();
  EXPECT_EQ(gcert_pkcs8_encrypt(nullptr, 0, "x", 1, nullptr, out.data(),
      out.size(), &n), GCERT_ERR_INVALID);
  EXPECT_EQ(out, zeros);
  dirty();
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), "x", 1, nullptr,
      out.data(), out.size(), nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(out, zeros);
  dirty();
  EXPECT_EQ(gcert_pkcs8_decrypt(nullptr, 1, "x", 1, out.data(), out.size(),
      &n, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(out, zeros);
  dirty();
  EXPECT_EQ(gcert_pkcs8_decrypt(der.data(), 0, "x", 1, out.data(), out.size(),
      &n, nullptr), GCERT_ERR_CORRUPT);
  EXPECT_EQ(out, zeros);
}

TEST(KeyWrite, BufferAndArguments) {
  Key l;
  ASSERT_NO_FATAL_FAILURE(load_fixture("keys/p256.pk8.pem", &l));
  const Bytes der = written(l.k);
  Bytes out(der.size(), 0xa5);
  size_t n = 7;
  EXPECT_EQ(gcert_key_to_pkcs8(l.k, out.data(), out.size() - 1u, &n), GCERT_ERR_LIMIT);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(out.back(), 0xa5);
  EXPECT_EQ(std::count(out.begin(), out.end(), 0), static_cast<long>(out.size() - 1u));
  EXPECT_EQ(gcert_key_to_pkcs8(l.k, out.data(), out.size(), &n), GCERT_OK);
  EXPECT_EQ(out, der);
  EXPECT_EQ(gcert_key_to_pkcs8(l.k, nullptr, 0, &n), GCERT_ERR_LIMIT);
  EXPECT_EQ(gcert_key_to_pkcs8(l.k, nullptr, 1, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_to_pkcs8(nullptr, out.data(), out.size(), &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_to_pkcs8(l.k, out.data(), out.size(), nullptr), GCERT_ERR_INVALID);
}

namespace {

Bytes encrypted(const Bytes & der, const std::string & password,
    const GCERT_Pkcs8Encryption * options) {
  Bytes out(der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD);
  size_t n = 0;
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), password.data(), password.size(),
      options, out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

Bytes decrypted(const Bytes & der, const std::string & password) {
  Bytes out(der.size());
  size_t n = 0;
  EXPECT_EQ(gcert_pkcs8_decrypt(der.data(), der.size(), password.data(), password.size(),
      out.data(), out.size(), &n, nullptr), GCERT_OK);
  out.resize(n);
  return out;
}

bool contains(const Bytes & all, const Bytes & part) {
  return std::search(all.begin(), all.end(), part.begin(), part.end()) != all.end();
}

} /* namespace */

TEST(KeyEncrypt, EveryCipherAndPrfOpensAgain) {
  const Bytes der = pem_der(read_file("keys/ed25519.pk8.pem"));
  for (uint32_t cipher : {0u, GCERT_PKCS8_AES256_CBC, GCERT_PKCS8_AES192_CBC,
           GCERT_PKCS8_AES128_CBC}) {
    for (uint32_t prf : {0u, GCERT_PKCS8_PBKDF2_SHA256, GCERT_PKCS8_PBKDF2_SHA384,
             GCERT_PKCS8_PBKDF2_SHA512}) {
      SCOPED_TRACE(cipher * 10u + prf);
      const GCERT_Pkcs8Encryption options = {cipher, prf, 1000u};
      const Bytes out = encrypted(der, "secret", &options);
      EXPECT_LE(out.size(), der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD);
      EXPECT_EQ(decrypted(out, "secret"), der);
    }
  }
}

/* The contents of the OCTET STRING that stands @p skip bytes after @p oid. */
static Bytes octets_after(const Bytes & der, const Bytes & oid, size_t skip) {
  auto at = std::search(der.begin(), der.end(), oid.begin(), oid.end());
  size_t i = static_cast<size_t>(at - der.begin()) + oid.size() + skip;
  if (at == der.end() || i + 2 > der.size() || der[i] != 0x04 ||
      i + 2 + der[i + 1] > der.size()) {
    ADD_FAILURE() << "no OCTET STRING there";
    return Bytes();
  }
  return Bytes(der.begin() + static_cast<long>(i + 2),
      der.begin() + static_cast<long>(i + 2 + der[i + 1]));
}

TEST(KeyEncrypt, TheDefaultsAndFreshSaltAndIv) {
  const Bytes der = pem_der(read_file("keys/ed25519.pk8.pem"));
  const Bytes a = encrypted(der, "secret", nullptr);
  const GCERT_Pkcs8Encryption zero = {0, 0, 0};
  const Bytes b = encrypted(der, "secret", &zero);
  /* Each of the two alone: a fixed salt or a fixed IV would leave the whole
   * outputs different all the same. */
  const Bytes salt_oid = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
      0x05, 0x0c};
  const Bytes iv_oid = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
      0x01, 0x2a};
  /* The salt follows the SEQUENCE header of PBKDF2's parameters; the IV
   * follows the cipher. */
  const Bytes salt_a = octets_after(a, salt_oid, 2);
  const Bytes iv_a = octets_after(a, iv_oid, 0);
  EXPECT_EQ(salt_a.size(), 16u);
  EXPECT_EQ(iv_a.size(), 16u);
  EXPECT_NE(salt_a, octets_after(b, salt_oid, 2));
  EXPECT_NE(iv_a, octets_after(b, iv_oid, 0));
  EXPECT_NE(salt_a, Bytes(16, 0));
  EXPECT_NE(iv_a, Bytes(16, 0));
  EXPECT_EQ(decrypted(a, "secret"), der);
  EXPECT_EQ(decrypted(b, "secret"), der);
  /* 600000 as an INTEGER, the OIDs of HMAC-SHA-256 and AES-256-CBC. */
  EXPECT_TRUE(contains(a, {0x02, 0x03, 0x09, 0x27, 0xc0}));
  EXPECT_TRUE(contains(a, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09}));
  EXPECT_TRUE(contains(a, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a}));
  EXPECT_FALSE(contains(a, Bytes(der.end() - 16, der.end())));
}

namespace {

Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out = {tag};
  const size_t n = body.size();
  if (n > 255) {
    out.insert(out.end(), {0x82, static_cast<unsigned char>(n >> 8),
        static_cast<unsigned char>(n)});
  } else if (n > 127) {
    out.insert(out.end(), {0x81, static_cast<unsigned char>(n)});
  } else {
    out.push_back(static_cast<unsigned char>(n));
  }
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

} /* namespace */

/* Every padding length, and lengths that move the outer DER head: an Ed25519
 * key with an attribute of every size. */
TEST(KeyEncrypt, EveryLength) {
  const Bytes key = pem_der(read_file("keys/ed25519.pk8.pem"));
  ASSERT_EQ(key.size(), 48u);
  const GCERT_Pkcs8Encryption options = {0, 0, 1u};
  for (size_t body = 0; body < 300; body++) {
    SCOPED_TRACE(body);
    Bytes attribute = {0x06, 0x01, 0x2a};
    const Bytes values = tlv(0x31, tlv(0x04, Bytes(body, 0x5a)));
    attribute.insert(attribute.end(), values.begin(), values.end());
    Bytes content(key.begin() + 2, key.end());
    const Bytes attributes = tlv(0xa0, tlv(0x30, attribute));
    content.insert(content.end(), attributes.begin(), attributes.end());
    const Bytes der = tlv(0x30, content);
    const Bytes out = encrypted(der, "", &options);
    EXPECT_LE(out.size(), der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD);
    EXPECT_EQ(decrypted(out, ""), der);
  }
}

TEST(KeyEncrypt, Refusals) {
  const Bytes der = pem_der(read_file("keys/ed25519.pk8.pem"));
  Bytes out(der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD, 0xa5);
  const Bytes zero(out.size());
  size_t n = 9;
  GCERT_Pkcs8Encryption options = {0, 0, 1u};
  auto call = [&](const Bytes & in, size_t cap) {
    std::fill(out.begin(), out.end(), 0xa5);
    return gcert_pkcs8_encrypt(in.data(), in.size(), "pw", 2, &options, out.data(), cap, &n);
  };
  ASSERT_EQ(call(der, out.size()), GCERT_OK);
  const size_t need = n;
  EXPECT_EQ(call(der, need), GCERT_OK);
  EXPECT_EQ(call(der, need - 1u), GCERT_ERR_LIMIT);
  EXPECT_EQ(n, 0u);
  EXPECT_EQ(std::count(out.begin(), out.begin() + static_cast<long>(need - 1u), 0),
      static_cast<long>(need - 1u));
  options.cipher = 4;
  EXPECT_EQ(call(der, out.size()), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(out, zero);
  options.cipher = 0;
  options.prf = 4;
  EXPECT_EQ(call(der, out.size()), GCERT_ERR_UNSUPPORTED);
  options.prf = 0;
  options.iterations = GCERT_PBE_ITERATIONS_DEFAULT + 1u;
  EXPECT_EQ(call(der, out.size()), GCERT_ERR_LIMIT);
  options.iterations = 1;
  Bytes cut(der.begin(), der.end() - 1);
  EXPECT_EQ(call(cut, out.size()), GCERT_ERR_CORRUPT);
  EXPECT_EQ(call(Bytes{0x30, 0x03, 0x02, 0x01, 0x00}, out.size()), GCERT_ERR_CORRUPT);
  /* An X25519 key: well formed, and not one that could be opened again. */
  Bytes x25519 = der;
  ASSERT_EQ(x25519[11], 0x70);
  x25519[11] = 0x6e;
  EXPECT_EQ(call(x25519, out.size()), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(call(Bytes(GCERT_PKCS12_DER_MAX, 0x30), out.size()), GCERT_ERR_LIMIT);
  EXPECT_EQ(gcert_pkcs8_encrypt(nullptr, 0, "pw", 2, nullptr, out.data(), out.size(), &n),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), nullptr, 2, nullptr, out.data(),
      out.size(), &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), "pw", 2, nullptr, nullptr, 1, &n),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), "pw", 2, nullptr, out.data(),
      out.size(), nullptr), GCERT_ERR_INVALID);
}

/* What item 5 of a key's life needs: generate, store under a password, load,
 * sign, and verify with the public half taken before it was stored. */
TEST(KeyWrite, AGeneratedRsaKeyIsStoredAndLoaded) {
  GSEC_RsaPrivateKey * rsa = nullptr;
  ASSERT_EQ(gsec_rsa_keygen(2048, nullptr, 0, &rsa), GSEC_OK);
  Key made;
  ASSERT_EQ(gcert_key_from_rsa(nullptr, rsa, &made.k), GCERT_OK);
  gsec_rsa_private_key_free(rsa);
  ASSERT_EQ(gcert_key_kind(made.k), GCERT_X509_RSA);
  const Bytes publics = public_of(made.k);
  const Bytes der = written(made.k);
  const GCERT_Pkcs8Encryption options = {0, 0, 1000u};
  const Bytes sealed = encrypted(der, "correct horse", &options);
  Bytes pem(sealed.size() * 2u + 128u);
  size_t n = 0;
  ASSERT_EQ(gcert_pem_encode("ENCRYPTED PRIVATE KEY", sealed.data(), sealed.size(), pem.data(),
      pem.size(), &n), GCERT_OK);
  Key back;
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), n, "correct horse", 13, nullptr, &back.k),
      GCERT_OK);
  EXPECT_EQ(public_of(back.k), publics);
  EXPECT_EQ(written(back.k), der);

  Key none;
  EXPECT_EQ(gcert_key_from_rsa(nullptr, nullptr, &none.k), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_from_rsa(nullptr, nullptr, nullptr), GCERT_ERR_INVALID);
}

namespace {

struct DigestScheme {
  GCERT_SigScheme scheme;
  size_t len;
  bool rsa;
  bool pss;
};

const DigestScheme kDigestSchemes[] = {
  {GCERT_SIG_RSA_PKCS1_SHA256, 32, true, false},
  {GCERT_SIG_RSA_PKCS1_SHA384, 48, true, false},
  {GCERT_SIG_RSA_PKCS1_SHA512, 64, true, false},
  {GCERT_SIG_RSA_PSS_SHA256, 32, true, true},
  {GCERT_SIG_RSA_PSS_SHA384, 48, true, true},
  {GCERT_SIG_RSA_PSS_SHA512, 64, true, true},
  {GCERT_SIG_ECDSA_P256_SHA256, 32, false, false},
  {GCERT_SIG_ECDSA_P384_SHA384, 48, false, false},
  {GCERT_SIG_ECDSA_P521_SHA512, 64, false, false},
};

Bytes digest_of(const Bytes & msg, size_t len) {
  Bytes out(64);
  GSEC_Result made = len == 32 ? gsec_sha256(msg.data(), msg.size(), out.data())
      : len == 48 ? gsec_sha384(msg.data(), msg.size(), out.data())
                  : gsec_sha512(msg.data(), msg.size(), out.data());
  EXPECT_EQ(made, GSEC_OK);
  out.resize(len);
  return out;
}

Bytes signed_digest(const GCERT_Key * k, GCERT_SigScheme scheme, const Bytes & digest) {
  Bytes out(gcert_key_signature_max(k));
  size_t n = 0;
  EXPECT_EQ(gcert_key_sign_digest(k, scheme, digest.data(), digest.size(), out.data(),
      out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

void sign_both_ways(const GCERT_Key * k, const GCERT_X509 * cert) {
  const Bytes msg = {'d', 'i', 'g', 'e', 's', 't'};
  const bool rsa = gcert_key_kind(k) == GCERT_X509_RSA;
  for (const DigestScheme & s : kDigestSchemes) {
    SCOPED_TRACE(s.scheme);
    EXPECT_EQ(gcert_key_scheme_fits_digest(s.scheme, gcert_key_kind(k)), s.rsa == rsa ? 1 : 0);
    const Bytes digest = digest_of(msg, s.len);
    if (s.rsa != rsa) {
      Bytes out(600, 0xa5);
      size_t n = 1;
      EXPECT_EQ(gcert_key_sign_digest(k, s.scheme, digest.data(), digest.size(), out.data(),
          out.size(), &n), GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(n, 0u);
      EXPECT_EQ(out, Bytes(600, 0));
      continue;
    }
    const Bytes sig = signed_digest(k, s.scheme, digest);
    EXPECT_EQ(gcert_x509_verify_signature_tls12(cert, s.scheme, msg.data(), msg.size(),
        sig.data(), sig.size()), GCERT_OK);
    if (!s.pss) {
      Bytes whole(gcert_key_signature_max(k));
      size_t n = 0;
      ASSERT_EQ(gcert_key_sign_tls12(k, s.scheme, msg.data(), msg.size(), whole.data(),
          whole.size(), &n), GCERT_OK);
      whole.resize(n);
      EXPECT_EQ(sig, whole);
      if (gcert_key_scheme_fits(s.scheme, gcert_key_kind(k))) {
        whole.assign(gcert_key_signature_max(k), 0);
        ASSERT_EQ(gcert_key_sign(k, s.scheme, msg.data(), msg.size(), whole.data(),
            whole.size(), &n), GCERT_OK);
        whole.resize(n);
        EXPECT_EQ(sig, whole);
      }
    } else {
      EXPECT_NE(signed_digest(k, s.scheme, digest), sig) << "a fresh salt";
    }
    for (size_t wrong : {size_t{0}, s.len - 1u, s.len + 1u}) {
      Bytes d(wrong, 1);
      d.reserve(1); /* a pointer even when empty */
      Bytes out(600, 0xa5);
      size_t n = 1;
      EXPECT_EQ(gcert_key_sign_digest(k, s.scheme, d.data(), d.size(), out.data(), out.size(),
          &n), GCERT_ERR_INVALID) << wrong;
      EXPECT_EQ(n, 0u);
      EXPECT_EQ(out, Bytes(600, 0));
    }
    Bytes small(8, 0xa5);
    size_t n = 1;
    EXPECT_EQ(gcert_key_sign_digest(k, s.scheme, digest.data(), digest.size(), small.data(),
        small.size(), &n), GCERT_ERR_LIMIT);
    EXPECT_EQ(small, Bytes(8, 0));
  }
}

} /* namespace */

TEST(KeyDigest, SignsWhatTheMessageFormSigns) {
  for (const char * name : {"rsa", "p256", "p384", "p521"}) {
    SCOPED_TRACE(name);
    Key l;
    ASSERT_NO_FATAL_FAILURE(load_fixture(std::string("keys/") + name + ".pk8.pem", &l));
    const Bytes der = read_file(std::string("keys/") + name + ".cert.der");
    GCERT_X509 cert;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK);
    ASSERT_NO_FATAL_FAILURE(sign_both_ways(l.k, &cert));
    if (gcert_key_kind(l.k) != GCERT_X509_RSA) {
      continue;
    }
    /* The same with d alone. */
    const Bytes pk8 = pem_der(read_file("keys/rsa.pk8.pem"));
    GCERT_Pkcs8 v;
    ASSERT_EQ(gcert_pkcs8_parse(pk8.data(), pk8.size(), &v), GCERT_OK);
    v.p = v.q = v.dp = v.dq = v.qinv = nullptr;
    v.p_len = v.q_len = v.dp_len = v.dq_len = v.qinv_len = 0;
    Key alone;
    ASSERT_EQ(gcert_key_from_parts(nullptr, &v, &alone.k), GCERT_OK);
    ASSERT_NO_FATAL_FAILURE(sign_both_ways(alone.k, &cert));
  }
}

TEST(KeyDigest, KeysThatSignTheMessageItselfRefuse) {
  const Bytes digest(64, 1);
  for (const char * path : {"keys/ed25519.pk8.pem", "mldsa/mldsa44.seed.pem",
           "slhdsa/sha2-128f.key.pem", "slhdsa/hash-sha2-128f.key.pem"}) {
    SCOPED_TRACE(path);
    Key l;
    ASSERT_NO_FATAL_FAILURE(load_fixture(path, &l));
    for (GCERT_SigScheme s : {GCERT_SIG_ED25519, GCERT_SIG_MLDSA44,
             GCERT_SIG_SLHDSA_SHA2_128F, GCERT_SIG_RSA_PKCS1_SHA256,
             GCERT_SIG_ECDSA_P256_SHA256}) {
      EXPECT_EQ(gcert_key_scheme_fits_digest(s, gcert_key_kind(l.k)), 0);
      Bytes out(64, 0xa5);
      size_t n = 1;
      EXPECT_EQ(gcert_key_sign_digest(l.k, s, digest.data(), 32, out.data(), out.size(), &n),
          GCERT_ERR_UNSUPPORTED);
      EXPECT_EQ(n, 0u);
      EXPECT_EQ(out, Bytes(64, 0));
    }
  }
  Key rsa;
  ASSERT_NO_FATAL_FAILURE(load_fixture("keys/rsa.pk8.pem", &rsa));
  unsigned char out[512];
  size_t n = 0;
  EXPECT_EQ(gcert_key_sign_digest(rsa.k, GCERT_SIG_RSA_PKCS1_SHA256, nullptr, 0, out,
      sizeof out, &n), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_key_sign_digest(nullptr, GCERT_SIG_RSA_PKCS1_SHA256, digest.data(), 32, out,
      sizeof out, &n), GCERT_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
