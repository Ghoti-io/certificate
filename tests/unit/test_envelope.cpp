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

/**
 * @file
 *
 * CMS EnvelopedData and AuthEnvelopedData. The to-*.der messages were made by
 * openssl cms (tools/make-envelope-fixtures.sh) and rfc9936.der is the example
 * of RFC 9936 appendix C; the rest is what this library builds.
 */

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/certificate/envelope.h>

#include "../test_helpers.h"

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/envelope/" + name,
      std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

/* A recipient: its certificate, and its private key in whichever form. */
struct Who {
  std::string name;
  Bytes cert;
  Bytes pk8;
  GCERT_Key * key = nullptr;

  explicit Who(const std::string & n) : name(n), cert(load(n + ".der")) {
    if (n[0] == 'x' || n[0] == 'm') {
      pk8 = load(n + ".pk8");
    } else {
      Bytes pem = load(n + ".key.pem");
      EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0,
          nullptr, &key), GCERT_OK) << n;
    }
  }
  Who(const Who &) = delete;
  ~Who() { gcert_key_free(key); }

  GCERT_CmsDecryptInput input() const {
    GCERT_CmsDecryptInput in;
    std::memset(&in, 0, sizeof in);
    if (key != nullptr) {
      in.key = key;
    } else {
      in.private_key = pk8.data();
      in.private_key_len = pk8.size();
    }
    in.certificate = cert.data();
    in.certificate_len = cert.size();
    return in;
  }

  GCERT_CmsNewRecipient to(unsigned flags = 0) const {
    GCERT_CmsNewRecipient r;
    std::memset(&r, 0, sizeof r);
    r.certificate = cert.data();
    r.certificate_len = cert.size();
    r.flags = flags;
    return r;
  }
};

const std::string kKekId = "shared";

GCERT_CmsDecryptInput kek_input(const Bytes & kek) {
  GCERT_CmsDecryptInput in;
  std::memset(&in, 0, sizeof in);
  in.kek = kek.data();
  in.kek_len = kek.size();
  in.kek_id = kKekId.data();
  in.kek_id_len = kKekId.size();
  return in;
}

GCERT_CmsNewRecipient kek_to(const Bytes & kek) {
  GCERT_CmsNewRecipient r;
  std::memset(&r, 0, sizeof r);
  r.kek = kek.data();
  r.kek_len = kek.size();
  r.kek_id = kKekId.data();
  r.kek_id_len = kKekId.size();
  return r;
}

/* What a decryption came to; the content only on success. */
struct Opened {
  GCERT_Result result;
  Bytes content;
};

Opened open(const Bytes & message, const GCERT_CmsDecryptInput & in,
    size_t recipient = GCERT_CMS_ANY_RECIPIENT,
    const GCERT_Allocator * a = nullptr) {
  GCERT_CmsEnvelope * e = nullptr;
  Opened o;
  o.result = gcert_cms_envelope_parse(a, message.data(), message.size(), 0,
      nullptr, &e);
  if (o.result != GCERT_OK) {
    EXPECT_EQ(e, nullptr);
    return o;
  }
  unsigned char * out = reinterpret_cast<unsigned char *>(1);
  size_t len = 99;
  o.result = gcert_cms_decrypt(a, e, recipient, &in, &out, &len);
  if (o.result == GCERT_OK) {
    o.content.assign(out, out + len);
    gcert_cms_encoding_free(a, out);
  } else {
    EXPECT_EQ(out, nullptr);
    EXPECT_EQ(len, 0u);
  }
  gcert_cms_envelope_free(e);
  return o;
}

Bytes build(const Bytes & content, GCERT_CmsCipher cipher,
    const std::vector<GCERT_CmsNewRecipient> & to) {
  GCERT_CmsNewEnvelope n;
  std::memset(&n, 0, sizeof n);
  n.content = content.data();
  n.content_len = content.size();
  n.cipher = cipher;
  n.recipients = to.data();
  n.recipient_count = to.size();
  unsigned char * out = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_OK);
  Bytes made(out, out + len);
  gcert_cms_encoding_free(nullptr, out);
  return made;
}

/* The parsed view, for as long as this lives. */
struct View {
  GCERT_CmsEnvelope * e = nullptr;
  const GCERT_CmsEnvelopedData * d = nullptr;
  explicit View(const Bytes & message) {
    EXPECT_EQ(gcert_cms_envelope_parse(nullptr, message.data(), message.size(),
        0, nullptr, &e), GCERT_OK);
    d = gcert_cms_enveloped_data(e);
  }
  View(const View &) = delete;
  ~View() { gcert_cms_envelope_free(e); }
};

/* Where @p part, a member of the view of @p message, starts in the message. */
size_t offset_of(const Bytes & message, const unsigned char * part, size_t n) {
  Bytes want(part, part + n);
  for (size_t i = 0; i + n <= message.size(); i++) {
    if (std::memcmp(message.data() + i, want.data(), n) == 0) {
      return i;
    }
  }
  ADD_FAILURE() << "not found";
  return 0;
}

const GCERT_CmsCipher kCiphers[] = {GCERT_CMS_AES_128_CBC,
    GCERT_CMS_AES_192_CBC, GCERT_CMS_AES_256_CBC, GCERT_CMS_AES_128_GCM,
    GCERT_CMS_AES_192_GCM, GCERT_CMS_AES_256_GCM};

bool gcm(GCERT_CmsCipher c) { return c >= GCERT_CMS_AES_128_GCM; }

const char * const kNames[] = {"rsa", "p256", "p384", "p521", "x25519",
    "mlkem512", "mlkem768", "mlkem1024"};

TEST(Envelope, OpensWhatOpensslEncrypted) {
  const Bytes message = load("message");
  const struct {
    const char * file;
    const char * who;
  } cases[] = {{"rsa-v15-aes128", "rsa"}, {"rsa-v15-aes256-gcm", "rsa"},
      {"rsa-oaep-sha1", "rsa"}, {"rsa-oaep-sha256", "rsa"},
      {"rsa-keyid", "rsa"}, {"two-rsa", "rsa"}, {"two-rsa", "other"},
      {"p256-aes128", "p256"}, {"p256-sha256", "p256"}, {"p256-des3", "p256"},
      {"p384-gcm", "p384"}, {"p521", "p521"}, {"des3", "rsa"}, {"des", "rsa"},
      {"rc2-40", "rsa"}, {"rc2-64", "rsa"}, {"rc2-128", "rsa"},
      {"rc4", "rsa"}, {"streamed", "rsa"}};
  for (const auto & c : cases) {
    Who who(c.who);
    const Bytes m = load(std::string("to-") + c.file +
        (std::strcmp(c.file, "streamed") == 0 ? ".ber" : ".der"));
    Opened o = open(m, who.input());
    EXPECT_EQ(o.result, GCERT_OK) << c.file << " " << c.who;
    EXPECT_EQ(o.content, message) << c.file << " " << c.who;
  }
  const Bytes kek = load("kek");
  for (const char * f : {"to-kek-aes256.der", "to-kek-gcm.der"}) {
    Opened o = open(load(f), kek_input(kek));
    EXPECT_EQ(o.result, GCERT_OK) << f;
    EXPECT_EQ(o.content, message) << f;
  }
}

/* RFC 9936 appendix C: ML-KEM-512, HKDF-SHA256, AES-128 wrap and GCM. The
 * private key is the appendix's seed with the key OpenSSL expands it to. */
TEST(Envelope, OpensTheMlKemExampleOfRfc9936) {
  const Bytes m = load("rfc9936.der");
  const Bytes pk8 = load("rfc9936.pk8");
  GCERT_CmsDecryptInput in;
  std::memset(&in, 0, sizeof in);
  in.private_key = pk8.data();
  in.private_key_len = pk8.size();
  Opened o = open(m, in);
  ASSERT_EQ(o.result, GCERT_OK);
  EXPECT_EQ(std::string(o.content.begin(), o.content.end()), "Hello, world!");
  /* The appendix's own form, a seed alone, is not one security can expand. */
  const Bytes seed = load("rfc9936-seed.pk8");
  in.private_key = seed.data();
  in.private_key_len = seed.size();
  EXPECT_EQ(open(m, in).result, GCERT_ERR_UNSUPPORTED);
}

TEST(Envelope, ReportsWhatIsWeak) {
  const struct {
    const char * file;
    unsigned content;
    unsigned key;
  } cases[] = {
      {"to-rsa-v15-aes128.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED,
          GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
      {"to-rsa-v15-aes256-gcm.der", 0, GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
      {"to-rsa-oaep-sha256.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED, 0},
      {"to-p256-des3.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED |
          GCERT_CMS_ENVELOPE_WEAK_CIPHER,
          GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
      {"to-des.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED |
          GCERT_CMS_ENVELOPE_WEAK_CIPHER,
          GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
      {"to-rc2-40.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED |
          GCERT_CMS_ENVELOPE_WEAK_CIPHER,
          GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
      {"to-rc4.der", GCERT_CMS_ENVELOPE_UNAUTHENTICATED |
          GCERT_CMS_ENVELOPE_WEAK_CIPHER,
          GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT},
  };
  for (const auto & c : cases) {
    const Bytes m = load(c.file);
    View v(m);
    ASSERT_NE(v.d, nullptr);
    EXPECT_EQ(v.d->weaknesses, c.content) << c.file;
    ASSERT_EQ(v.d->recipient_count, 1u);
    EXPECT_EQ(v.d->recipients[0].weaknesses, c.key) << c.file;
  }
}

TEST(Envelope, RoundTripsEveryRecipientAndCipher) {
  const Bytes kek16(16, 0x11), kek24(24, 0x22), kek32(32, 0x33);
  for (const char * name : kNames) {
    Who who(name);
    for (GCERT_CmsCipher cipher : kCiphers) {
      for (unsigned flags : {0u, GCERT_CMS_ENCRYPT_BY_KEY_ID}) {
        for (size_t len : {0u, 1u, 16u, 1000u}) {
          if (len != 1000u && cipher != GCERT_CMS_AES_128_CBC &&
              cipher != GCERT_CMS_AES_256_GCM) {
            continue;
          }
          const Bytes content(len, 0x5a);
          const Bytes m = build(content, cipher, {who.to(flags)});
          Opened o = open(m, who.input());
          ASSERT_EQ(o.result, GCERT_OK)
              << name << " " << cipher << " " << flags << " " << len;
          EXPECT_EQ(o.content, content);
          View v(m);
          EXPECT_EQ(v.d->authenticated, gcm(cipher) ? 1 : 0);
        }
      }
    }
  }
  for (const Bytes * kek : {&kek16, &kek24, &kek32}) {
    for (GCERT_CmsCipher cipher : kCiphers) {
      const Bytes content(33, 0x44);
      Opened o = open(build(content, cipher, {kek_to(*kek)}), kek_input(*kek));
      ASSERT_EQ(o.result, GCERT_OK);
      EXPECT_EQ(o.content, content);
    }
  }
  Who rsa("rsa");
  const Bytes content(20, 7);
  for (uint32_t hash : {GSEC_RSA_SHA1, GSEC_RSA_SHA384, GSEC_RSA_SHA512}) {
    GCERT_CmsNewRecipient r = rsa.to();
    r.hash = hash;
    Opened o = open(build(content, GCERT_CMS_AES_256_CBC, {r}), rsa.input());
    EXPECT_EQ(o.result, GCERT_OK) << hash;
    EXPECT_EQ(o.content, content) << hash;
  }
  Opened o = open(build(content, GCERT_CMS_AES_256_GCM,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15)}), rsa.input());
  EXPECT_EQ(o.result, GCERT_OK);
  EXPECT_EQ(o.content, content);
}

TEST(Envelope, ManyRecipientsAndHowOneIsPicked) {
  const Bytes kek(32, 0x33);
  const Bytes content(40, 0x21);
  Who rsa("rsa"), other("other"), p256("p256"), p384("p384"), x("x25519"),
      kem("mlkem768");
  const Bytes m = build(content, GCERT_CMS_AES_128_CBC, {rsa.to(), other.to(),
      p256.to(), p384.to(), x.to(), kem.to(), kek_to(kek)});
  View v(m);
  ASSERT_EQ(v.d->recipient_count, 7u);
  for (const Who * who : {&rsa, &other, &p256, &p384, &x, &kem}) {
    Opened o = open(m, who->input());
    EXPECT_EQ(o.result, GCERT_OK) << who->name;
    EXPECT_EQ(o.content, content) << who->name;
  }
  EXPECT_EQ(open(m, kek_input(kek)).content, content);
  /* Without a certificate: one recipient that fits is taken, two are not
   * guessed between, and an index says which. */
  GCERT_CmsDecryptInput in = x.input();
  in.certificate = nullptr;
  in.certificate_len = 0;
  EXPECT_EQ(open(m, in).content, content);
  in = rsa.input();
  in.certificate = nullptr;
  in.certificate_len = 0;
  EXPECT_EQ(open(m, in).result, GCERT_ERR_INVALID);
  size_t opened = 0;
  for (size_t i = 0; i < v.d->recipient_count; i++) {
    Opened o = open(m, in, i);
    if (v.d->recipients[i].kind != GCERT_CMS_RECIPIENT_KEY_TRANSPORT) {
      EXPECT_EQ(o.result, GCERT_ERR_FORMAT) << i;
    } else if (o.result == GCERT_OK && o.content == content) {
      opened++;
    }
  }
  EXPECT_EQ(opened, 1u);
  EXPECT_EQ(open(m, in, 7).result, GCERT_ERR_INVALID);
  /* A certificate that names no recipient. */
  Who p521("p521");
  EXPECT_EQ(open(m, p521.input()).result, GCERT_ERR_FORMAT);
  /* An identifier that names no KEK. */
  in = kek_input(kek);
  in.kek_id_len--;
  EXPECT_EQ(open(m, in).result, GCERT_ERR_FORMAT);
}

/* Every failure that depends on a secret is one result with nothing given. */
TEST(Envelope, FailuresThatDependOnASecretAreOneResult) {
  const Bytes content(64, 0x66);
  const Bytes kek(32, 0x33), wrong_kek(32, 0x34);
  Who rsa("rsa"), other("other"), p256("p256"), x("x25519"), kem("mlkem768");
  struct Case {
    const Who * who;
    unsigned flags;
  } cases[] = {{&rsa, 0}, {&rsa, GCERT_CMS_ENCRYPT_PKCS1_V15}, {&p256, 0},
      {&x, 0}, {&kem, 0}, {nullptr, 0}};
  for (const Case & c : cases) {
    const Bytes m = build(content, GCERT_CMS_AES_128_GCM,
        {c.who != nullptr ? c.who->to(c.flags) : kek_to(kek)});
    GCERT_CmsDecryptInput in =
        c.who != nullptr ? c.who->input() : kek_input(kek);
    ASSERT_EQ(open(m, in).result, GCERT_OK);
    View v(m);
    const GCERT_CmsRecipient & r = v.d->recipients[0];
    const size_t spots[] = {
        offset_of(m, r.encrypted_key, r.encrypted_key_len),
        offset_of(m, r.encrypted_key, r.encrypted_key_len) +
            r.encrypted_key_len - 1u,
        offset_of(m, v.d->encrypted_content, v.d->encrypted_content_len),
        offset_of(m, v.d->mac, v.d->mac_len)};
    for (size_t at : spots) {
      Bytes bad = m;
      bad[at] ^= 1u;
      EXPECT_EQ(open(bad, in).result, GCERT_ERR_MISMATCH) << at;
    }
    if (r.kem_ciphertext != nullptr) {
      Bytes bad = m;
      bad[offset_of(m, r.kem_ciphertext, r.kem_ciphertext_len)] ^= 1u;
      EXPECT_EQ(open(bad, in).result, GCERT_ERR_MISMATCH);
    }
  }
  /* The wrong key. */
  const Bytes m = build(content, GCERT_CMS_AES_128_GCM,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15), kek_to(kek)});
  GCERT_CmsDecryptInput in = other.input();
  in.certificate = nullptr;
  in.certificate_len = 0;
  EXPECT_EQ(open(m, in).result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(open(m, kek_input(wrong_kek)).result, GCERT_ERR_MISMATCH);
  EXPECT_EQ(open(m, kek_input(Bytes(16, 1))).result, GCERT_ERR_MISMATCH);
}

/* RSA PKCS #1 v1.5: an encrypted key with a bad padding, one with a good
 * padding around a key of another length, and a right one whose content
 * padding is bad answer alike. */
TEST(Envelope, RsaV15AndCbcPaddingGiveNoSecondAnswer) {
  const Bytes content(32, 0x10);
  Who rsa("rsa");
  const Bytes m = build(content, GCERT_CMS_AES_128_CBC,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15)});
  View v(m);
  const size_t key_at = offset_of(m, v.d->recipients[0].encrypted_key,
      v.d->recipients[0].encrypted_key_len);
  const size_t key_len = v.d->recipients[0].encrypted_key_len;
  /* A key of 32 octets where the content wants 16. */
  const Bytes longer = build(content, GCERT_CMS_AES_256_CBC,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15)});
  View lv(longer);
  Bytes swapped = m;
  std::memcpy(swapped.data() + key_at, lv.d->recipients[0].encrypted_key,
      key_len);
  /* One answer in 256 or so has a padding that checks by chance, as under any
   * wrong key; the rest are one result. */
  size_t lucky = 0;
  for (int i = 0; i < 64; i++) {
    Bytes bad = m;
    bad[key_at + 1 + (size_t)i * 3] ^= 0x40u;
    Opened o = open(bad, rsa.input());
    if (o.result == GCERT_OK) {
      EXPECT_NE(o.content, content);
      lucky++;
    } else {
      EXPECT_EQ(o.result, GCERT_ERR_MISMATCH) << i;
    }
    /* The same ciphertext, the same answer: the substitute key is derived. */
    EXPECT_EQ(open(bad, rsa.input()).content, o.content);
  }
  EXPECT_LE(lucky, 4u);
  Opened o = open(swapped, rsa.input());
  EXPECT_TRUE(o.result == GCERT_ERR_MISMATCH || o.content != content);
  /* The content's own padding: the last octet of the block before the last
   * changes the last octet of the plain text. */
  const size_t ct = offset_of(m, v.d->encrypted_content,
      v.d->encrypted_content_len);
  Bytes bad = m;
  bad[ct + v.d->encrypted_content_len - 17u] ^= 0x20u;
  EXPECT_EQ(open(bad, rsa.input()).result, GCERT_ERR_MISMATCH);
}

TEST(Envelope, AuthenticatedOnlyRefusesEnvelopedData) {
  const Bytes content(10, 1);
  Who rsa("rsa");
  GCERT_CmsDecryptInput in = rsa.input();
  in.flags = GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY;
  EXPECT_EQ(open(build(content, GCERT_CMS_AES_128_CBC, {rsa.to()}), in).result,
      GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(open(build(content, GCERT_CMS_AES_128_GCM, {rsa.to()}), in).result,
      GCERT_OK);
}

TEST(Envelope, ContentTypeOtherThanDataIsAuthenticated) {
  const Bytes content(10, 1);
  const unsigned char type[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
      0x09, 0x10, 0x01, 0x04};
  Who rsa("rsa");
  GCERT_CmsNewRecipient r = rsa.to();
  for (GCERT_CmsCipher cipher : {GCERT_CMS_AES_128_CBC,
           GCERT_CMS_AES_128_GCM}) {
    GCERT_CmsNewEnvelope n;
    std::memset(&n, 0, sizeof n);
    n.content_type = type;
    n.content_type_len = sizeof type;
    n.content = content.data();
    n.content_len = content.size();
    n.cipher = cipher;
    n.recipients = &r;
    n.recipient_count = 1;
    unsigned char * out = nullptr;
    size_t len = 0;
    ASSERT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_OK);
    const Bytes m(out, out + len);
    gcert_cms_encoding_free(nullptr, out);
    View v(m);
    EXPECT_EQ(Bytes(v.d->content_type,
                  v.d->content_type + v.d->content_type_len),
        Bytes(type, type + sizeof type));
    EXPECT_EQ(open(m, rsa.input()).content, content);
    if (gcm(cipher)) {
      ASSERT_NE(v.d->auth_attributes, nullptr);
      /* Another content type in the clear than the one authenticated. */
      Bytes bad = m;
      const size_t at = offset_of(m, type, sizeof type);
      bad[at + sizeof type - 1u] ^= 1u;
      GCERT_CmsEnvelope * e = nullptr;
      const GCERT_Result first = gcert_cms_envelope_parse(nullptr, bad.data(),
          bad.size(), 0, nullptr, &e);
      EXPECT_EQ(first, GCERT_ERR_CORRUPT);
      gcert_cms_envelope_free(e);
    }
  }
}

TEST(Envelope, DetachedContentAndZeroPadding) {
  const Bytes content(48, 9);
  Who rsa("rsa");
  const Bytes m = build(content, GCERT_CMS_AES_128_CBC, {rsa.to()});
  Bytes padded = m;
  padded.insert(padded.end(), 8, 0);
  GCERT_CmsEnvelope * e = nullptr;
  EXPECT_EQ(gcert_cms_envelope_parse(nullptr, padded.data(), padded.size(), 0,
      nullptr, &e), GCERT_ERR_CORRUPT);
  ASSERT_EQ(gcert_cms_envelope_parse(nullptr, padded.data(), padded.size(),
      GCERT_CMS_ZERO_PADDED, nullptr, &e), GCERT_OK);
  EXPECT_EQ(gcert_cms_enveloped_data(e)->encoded_len, m.size());
  GCERT_CmsDecryptInput in = rsa.input();
  in.content = content.data();
  in.content_len = content.size();
  unsigned char * out = nullptr;
  size_t len = 0;
  /* The message has its content: none is to be given. */
  EXPECT_EQ(gcert_cms_decrypt(nullptr, e, GCERT_CMS_ANY_RECIPIENT, &in, &out,
      &len), GCERT_ERR_INVALID);
  gcert_cms_envelope_free(e);
}

TEST(Envelope, WhatEncryptingRefuses) {
  const Bytes content(10, 1);
  const Bytes kek(16, 2);
  Who rsa("rsa");
  GCERT_CmsNewRecipient r = rsa.to();
  GCERT_CmsNewEnvelope n;
  std::memset(&n, 0, sizeof n);
  n.content = content.data();
  n.content_len = content.size();
  n.cipher = GCERT_CMS_AES_128_CBC;
  n.recipients = &r;
  n.recipient_count = 1;
  unsigned char * out = nullptr;
  size_t len = 0;
  auto run = [&] { return gcert_cms_encrypt(nullptr, &n, &out, &len); };
  n.cipher = static_cast<GCERT_CmsCipher>(0);
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  n.cipher = static_cast<GCERT_CmsCipher>(7);
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  n.cipher = GCERT_CMS_AES_128_CBC;
  n.recipient_count = 0;
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  n.recipient_count = 1;
  r.kek = kek.data();
  r.kek_len = kek.size();
  EXPECT_EQ(run(), GCERT_ERR_INVALID) << "both a certificate and a key";
  r = kek_to(kek);
  r.kek_len = 15;
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  r = kek_to(kek);
  r.kek_id_len = 0;
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  r = rsa.to();
  r.hash = GSEC_RSA_SHAKE128;
  EXPECT_EQ(run(), GCERT_ERR_UNSUPPORTED);
  Who p256("p256");
  r = p256.to(GCERT_CMS_ENCRYPT_PKCS1_V15);
  EXPECT_EQ(run(), GCERT_ERR_INVALID);
  EXPECT_EQ(out, nullptr);
  EXPECT_EQ(len, 0u);
  /* A 1024-bit key only when asked for. */
  const Bytes weak = load("rsa1024.der");
  std::memset(&r, 0, sizeof r);
  r.certificate = weak.data();
  r.certificate_len = weak.size();
  EXPECT_EQ(run(), GCERT_ERR_UNSUPPORTED);
  r.flags = GCERT_CMS_ENCRYPT_WEAK_RSA;
  EXPECT_EQ(run(), GCERT_OK);
  gcert_cms_encoding_free(nullptr, out);
}

/* Every prefix is refused, and no altered octet is accepted as another content
 * when the content is authenticated. */
TEST(Envelope, TruncatedAndAlteredMessages) {
  const Bytes content(20, 0x2b);
  Who p256("p256"), kem("mlkem512");
  for (const Who * who : {&p256, &kem}) {
    const Bytes m = build(content, GCERT_CMS_AES_128_GCM, {who->to()});
    for (size_t n = 0; n < m.size(); n++) {
      GCERT_CmsEnvelope * e = nullptr;
      EXPECT_NE(gcert_cms_envelope_parse(nullptr, m.data(), n, 0, nullptr, &e),
          GCERT_OK) << n;
      gcert_cms_envelope_free(e);
    }
    const GCERT_CmsDecryptInput in = who->input();
    for (size_t i = 0; i < m.size(); i++) {
      Bytes bad = m;
      bad[i] ^= 0x01u;
      Opened o = open(bad, in);
      if (o.result == GCERT_OK) {
        EXPECT_EQ(o.content, content) << i;
      }
    }
  }
}

TEST(Envelope, TheBoundOnRecipients) {
  const Bytes content(4, 1);
  const Bytes kek(16, 2);
  const Bytes m = build(content, GCERT_CMS_AES_128_CBC,
      {kek_to(kek), kek_to(kek), kek_to(kek)});
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_cms_entries = 2;
  GCERT_CmsEnvelope * e = nullptr;
  EXPECT_EQ(gcert_cms_envelope_parse(nullptr, m.data(), m.size(), 0, &limits,
      &e), GCERT_ERR_LIMIT);
  limits.max_cms_entries = 16;
  EXPECT_EQ(gcert_cms_envelope_parse(nullptr, m.data(), m.size(), 0, &limits,
      &e), GCERT_OK);
  gcert_cms_envelope_free(e);
  /* A key agreement's encrypted keys count once beside its RecipientInfo. */
  Who p256("p256");
  const Bytes agreed = build(content, GCERT_CMS_AES_128_CBC, {p256.to()});
  limits.max_cms_entries = 2;
  e = nullptr;
  EXPECT_EQ(gcert_cms_envelope_parse(nullptr, agreed.data(), agreed.size(), 0,
      &limits, &e), GCERT_OK);
  gcert_cms_envelope_free(e);
}

struct Failing {
  size_t calls = 0;
  size_t fail_at = 0;
  size_t live = 0;
  GCERT_Allocator a;

  Failing() {
    a.ctx = this;
    a.malloc_fn = [](void * ctx, size_t n) -> void * {
      auto * f = static_cast<Failing *>(ctx);
      if (++f->calls == f->fail_at) return nullptr;
      f->live++;
      return std::malloc(n == 0 ? 1 : n);
    };
    a.calloc_fn = [](void * ctx, size_t m, size_t n) -> void * {
      auto * f = static_cast<Failing *>(ctx);
      if (++f->calls == f->fail_at) return nullptr;
      f->live++;
      return std::calloc(m == 0 ? 1 : m, n == 0 ? 1 : n);
    };
    a.realloc_fn = [](void * ctx, void * old, size_t n) -> void * {
      auto * f = static_cast<Failing *>(ctx);
      if (++f->calls == f->fail_at) return nullptr;
      f->live += old == nullptr;
      return std::realloc(old, n == 0 ? 1 : n);
    };
    a.free_fn = [](void * ctx, void * p) {
      auto * f = static_cast<Failing *>(ctx);
      f->live -= p != nullptr;
      std::free(p);
    };
  }
};

TEST(Envelope, EveryAllocationFailureIsOutOfMemory) {
  const Bytes content(100, 3);
  const Bytes kek(32, 4);
  Who rsa("rsa"), p256("p256"), kem("mlkem768");
  const std::vector<GCERT_CmsNewRecipient> to = {rsa.to(), p256.to(), kem.to(),
      kek_to(kek)};
  for (GCERT_CmsCipher cipher : {GCERT_CMS_AES_128_CBC,
           GCERT_CMS_AES_256_GCM}) {
    GCERT_CmsNewEnvelope n;
    std::memset(&n, 0, sizeof n);
    n.content = content.data();
    n.content_len = content.size();
    n.cipher = cipher;
    n.recipients = to.data();
    n.recipient_count = to.size();
    size_t at = 1;
    for (;; at++) {
      Failing f;
      f.fail_at = at;
      unsigned char * out = nullptr;
      size_t len = 0;
      const GCERT_Result r = gcert_cms_encrypt(&f.a, &n, &out, &len);
      if (r == GCERT_OK) {
        gcert_cms_encoding_free(&f.a, out);
        EXPECT_EQ(f.live, 0u);
        break;
      }
      ASSERT_EQ(r, GCERT_ERR_OOM) << at;
      ASSERT_EQ(f.live, 0u) << at;
    }
    EXPECT_GT(at, 5u);
    const Bytes m = build(content, cipher, to);
    for (const GCERT_CmsDecryptInput & in : {p256.input(), kem.input()}) {
      for (at = 1;; at++) {
        Failing f;
        f.fail_at = at;
        const Opened o = open(m, in, GCERT_CMS_ANY_RECIPIENT, &f.a);
        ASSERT_EQ(f.live, 0u) << at;
        if (o.result == GCERT_OK) {
          break;
        }
        ASSERT_EQ(o.result, GCERT_ERR_OOM) << at;
      }
      EXPECT_GT(at, 5u);
    }
  }
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
