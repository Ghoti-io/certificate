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
 * openssl cms (tools/make-envelope-fixtures.sh), except the to-ccm-*.der, which
 * are Bouncy Castle's (tools/make-envelope-ccm-fixtures.sh), and rfc9936.der is
 * the example of RFC 9936 appendix C; the rest is what this library builds.
 */

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <ghoti.io/certificate/envelope.h>
#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/aes_ccm.h>
#include <ghoti.io/security/aes_kw.h>
#include <ghoti.io/security/chacha20_poly1305.h>
#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/hkdf.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/pbkdf2.h>
#include <ghoti.io/security/rc2.h>
#include <ghoti.io/security/rc4.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/x25519.h>

#include "../ber_build.h"
extern "C" {
#include "../../src/cms/envelope_int.h"
}
#include "../test_helpers.h"

namespace {

typedef std::vector<unsigned char> Bytes;
using berbuild::cat;
using berbuild::tlv;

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
    const GCERT_Allocator * a = nullptr,
    const GCERT_Limits * limits = nullptr) {
  GCERT_CmsEnvelope * e = nullptr;
  Opened o;
  o.result = gcert_cms_envelope_parse(a, message.data(), message.size(), 0,
      limits, &e);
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

/* open() with this as the shortest content tag accepted. */
Opened open_tag(const Bytes & message, const GCERT_CmsDecryptInput & in,
    uint32_t shortest) {
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.min_cms_tag_len = shortest;
  return open(message, in, GCERT_CMS_ANY_RECIPIENT, nullptr, &limits);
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
    GCERT_CMS_AES_192_GCM, GCERT_CMS_AES_256_GCM,
    GCERT_CMS_CHACHA20_POLY1305, GCERT_CMS_AES_128_CCM,
    GCERT_CMS_AES_192_CCM, GCERT_CMS_AES_256_CCM};

/* Whether a cipher makes AuthEnvelopedData. */
bool aead(GCERT_CmsCipher c) { return c >= GCERT_CMS_AES_128_GCM; }

const char * const kNames[] = {"rsa", "p256", "p384", "p521", "x25519",
    "mlkem512", "mlkem768", "mlkem1024", "bp256", "bp384", "bp512", "x448"};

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
      {"rc4", "rsa"}, {"streamed", "rsa"}, {"bp256-sha1", "bp256"},
      {"bp256", "bp256"}, {"bp384", "bp384"}, {"bp512", "bp512"},
      /* Composed from OpenSSL's primitives: its cms encrypts to neither. */
      {"x25519-x963", "x25519"}, {"x25519-hkdf", "x25519"},
      {"x448-x963", "x448"}, {"x448-hkdf", "x448"}};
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
              cipher != GCERT_CMS_AES_256_GCM &&
              cipher != GCERT_CMS_CHACHA20_POLY1305 &&
              cipher != GCERT_CMS_AES_256_CCM) {
            continue;
          }
          const Bytes content(len, 0x5a);
          const Bytes m = build(content, cipher, {who.to(flags)});
          Opened o = open(m, who.input());
          ASSERT_EQ(o.result, GCERT_OK)
              << name << " " << cipher << " " << flags << " " << len;
          EXPECT_EQ(o.content, content);
          View v(m);
          EXPECT_EQ(v.d->authenticated, aead(cipher) ? 1 : 0);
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

/* A recipient's certificate is read for its key, which is whole octets. Its
 * signature is not checked here, so the key's last bit can be cleared to leave
 * one unused bit well-formed DER. */
TEST(Envelope, ARecipientKeyDeclaringUnusedBitsIsRefused) {
  Who x("x25519");
  Bytes cert = x.cert;
  /* An X25519 SubjectPublicKeyInfo, up to and with the unused-bits octet. */
  const unsigned char head[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b,
      0x65, 0x6e, 0x03, 0x21, 0x00};
  auto at = std::search(cert.begin(), cert.end(), std::begin(head),
      std::end(head));
  ASSERT_NE(at, cert.end());
  unsigned char * key = &*at + sizeof head;
  key[31] &= 0xfeu;
  const Bytes content(16, 0x5a);
  GCERT_CmsNewRecipient r = x.to();
  r.certificate = cert.data();
  const Bytes m = build(content, GCERT_CMS_AES_128_CBC, {r});
  GCERT_CmsDecryptInput in = x.input();
  in.certificate = cert.data();
  key[-1] = 1;

  GCERT_CmsNewEnvelope n;
  std::memset(&n, 0, sizeof n);
  n.content = content.data();
  n.content_len = content.size();
  n.cipher = GCERT_CMS_AES_128_CBC;
  n.recipients = &r;
  n.recipient_count = 1;
  unsigned char * out = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_ERR_CORRUPT);
  gcert_cms_encoding_free(nullptr, out);
  EXPECT_EQ(open(m, in).result, GCERT_ERR_CORRUPT);
}

/* The identifiers RFC 5753, RFC 5639 and RFC 8418 give for what is written,
 * and the failures that belong to key agreement alone. */
/* The DER in @p der with every value that is @p was replaced by @p is, and the
 * lengths around it written again. @p changed counts them. */
Bytes rewritten(const Bytes & der, const Bytes & was, const Bytes & is,
    size_t * changed) {
  Bytes out;
  size_t at = 0;
  while (at < der.size()) {
    size_t head = 2;
    size_t length = der[at + 1];
    if (length >= 0x80u) {
      const size_t digits = length & 0x7fu;
      length = 0;
      for (size_t i = 0; i < digits; i++) {
        length = (length << 8) | der[at + 2 + i];
      }
      head += digits;
    }
    const Bytes whole(der.begin() + at, der.begin() + at + head + length);
    const Bytes value(whole.begin() + head, whole.end());
    Bytes next = whole;
    if (whole == was) {
      next = is;
      (*changed)++;
    } else if ((der[at] & 0x20u) != 0) {
      next = tlv(der[at], rewritten(value, was, is, changed));
    }
    out.insert(out.end(), next.begin(), next.end());
    at += head + length;
  }
  return out;
}

/* RFC 5753 7.1.2: the originator's parameters are absent, NULL, or the
 * recipient's curve, and no other. */
TEST(Envelope, TheOriginatorsParametersNameTheRecipientsCurve) {
  const Bytes kEcPublicKey = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
  const Bytes p256 = {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  const Bytes p384 = {0x2b, 0x81, 0x04, 0x00, 0x22};
  const Bytes p521 = {0x2b, 0x81, 0x04, 0x00, 0x23};
  const Bytes bp256 = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07};
  const Bytes bp384 = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b};
  const Bytes bp512 = {0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d};
  const Bytes x25519 = {0x2b, 0x65, 0x6e};
  const struct {
    const char * name;
    const Bytes * curve;
  } own[] = {{"p256", &p256}, {"p384", &p384}, {"p521", &p521},
      {"bp256", &bp256}, {"bp384", &bp384}, {"bp512", &bp512}};
  const Bytes content(20, 0x44);
  for (const auto & c : own) {
    Who who(c.name);
    const Bytes m = build(content, GCERT_CMS_AES_128_CBC, {who.to()});
    const auto algorithm = [&](const Bytes & parameters) {
      return tlv(0x30, cat({tlv(0x06, kEcPublicKey), parameters}));
    };
    const Bytes written = algorithm(tlv(0x06, *c.curve));
    const auto with = [&](const Bytes & parameters) {
      size_t changed = 0;
      const Bytes out =
          rewritten(m, written, algorithm(parameters), &changed);
      EXPECT_EQ(changed, 1u) << c.name;
      return open(out, who.input());
    };
    EXPECT_EQ(with(tlv(0x06, *c.curve)).content, content) << c.name;
    EXPECT_EQ(with(Bytes()).content, content) << c.name;
    EXPECT_EQ(with(Bytes{0x05, 0x00}).content, content) << c.name;
    for (const auto & other : own) {
      if (other.curve != c.curve) {
        EXPECT_EQ(with(tlv(0x06, *other.curve)).result, GCERT_ERR_MISMATCH)
            << c.name << " given " << other.name;
      }
    }
    /* A curve agreed on otherwise and no curve at all are not this one's; a
     * curve spelled out, or anything else, is not a parameter here. */
    EXPECT_EQ(with(tlv(0x06, x25519)).result, GCERT_ERR_MISMATCH) << c.name;
    EXPECT_EQ(with(tlv(0x06, kEcPublicKey)).result, GCERT_ERR_MISMATCH);
    EXPECT_EQ(with(Bytes{0x30, 0x00}).result, GCERT_ERR_CORRUPT) << c.name;
    EXPECT_EQ(with(Bytes{0x02, 0x01, 0x01}).result, GCERT_ERR_CORRUPT);
  }
}

TEST(Envelope, KeyAgreementOnBrainpoolAndMontgomeryCurves) {
  const Bytes content(48, 0x3c);
  /* dhSinglePass-stdDH-sha256kdf, -sha384kdf and -sha512kdf. */
  const struct {
    const char * name;
    unsigned char scheme;
    size_t originator;
    size_t wrapped_with; /* the last arc of the AES key wrap */
  } cases[] = {{"bp256", 1, 65, 5}, {"bp384", 2, 97, 45}, {"bp512", 3, 129, 45},
      {"x25519", 1, 32, 5}, {"x448", 3, 56, 45}};
  for (const auto & c : cases) {
    Who who(c.name);
    const Bytes m = build(content, GCERT_CMS_AES_128_GCM, {who.to()});
    View v(m);
    const GCERT_CmsRecipient & r = v.d->recipients[0];
    ASSERT_EQ(r.kind, GCERT_CMS_RECIPIENT_KEY_AGREEMENT) << c.name;
    ASSERT_EQ(r.algorithm.oid_len, 6u) << c.name;
    EXPECT_EQ(r.algorithm.oid[5], c.scheme) << c.name;
    ASSERT_NE(r.wrap.oid, nullptr);
    EXPECT_EQ(r.wrap.oid[r.wrap.oid_len - 1u], c.wrapped_with) << c.name;
    EXPECT_EQ(r.originator_key_len, c.originator) << c.name;
    EXPECT_EQ(open(m, who.input()).content, content) << c.name;
    /* An originator key that is no point, or is of small order. */
    Bytes bad = m;
    const size_t at = offset_of(m, r.originator_key, r.originator_key_len);
    if (c.name[0] == 'x') {
      std::fill(bad.begin() + at, bad.begin() + at + r.originator_key_len, 0);
    } else {
      bad[at + r.originator_key_len - 1u] ^= 1u;
    }
    EXPECT_EQ(open(bad, who.input()).result, GCERT_ERR_MISMATCH) << c.name;
  }
  /* A key of one curve does not open, and is not picked for, another's. */
  Who x("x25519"), x448("x448"), bp256("bp256"), p256("p256");
  const Bytes to_x = build(content, GCERT_CMS_AES_128_CBC, {x.to()});
  GCERT_CmsDecryptInput in = x448.input();
  in.certificate = nullptr;
  in.certificate_len = 0;
  EXPECT_EQ(open(to_x, in).result, GCERT_ERR_FORMAT);
  EXPECT_EQ(open(to_x, in, 0).result, GCERT_ERR_FORMAT);
  /* Two curves of one width: the point of one is not on the other. */
  const Bytes to_p = build(content, GCERT_CMS_AES_128_CBC, {p256.to()});
  in = bp256.input();
  in.certificate = nullptr;
  in.certificate_len = 0;
  EXPECT_EQ(open(to_p, in).result, GCERT_ERR_MISMATCH);
  /* A certificate whose key is the zero point encrypts to nobody. */
  Bytes cert = x448.cert;
  const unsigned char head[] = {0x30, 0x42, 0x30, 0x05, 0x06, 0x03, 0x2b,
      0x65, 0x6f, 0x03, 0x39, 0x00};
  auto found = std::search(cert.begin(), cert.end(), std::begin(head),
      std::end(head));
  ASSERT_NE(found, cert.end());
  std::fill(found + sizeof head, found + sizeof head + 56, 0);
  GCERT_CmsNewRecipient r = x448.to();
  r.certificate = cert.data();
  GCERT_CmsNewEnvelope n;
  std::memset(&n, 0, sizeof n);
  n.cipher = GCERT_CMS_AES_128_CBC;
  n.recipients = &r;
  n.recipient_count = 1;
  unsigned char * out = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_ERR_CORRUPT);
  EXPECT_EQ(out, nullptr);
}

/* Every failure that depends on a secret is one result with nothing given. */
TEST(Envelope, FailuresThatDependOnASecretAreOneResult) {
  const Bytes content(64, 0x66);
  const Bytes kek(32, 0x33), wrong_kek(32, 0x34);
  Who rsa("rsa"), other("other"), p256("p256"), x("x25519"), kem("mlkem768");
  Who bp256("bp256"), bp384("bp384"), bp512("bp512"), x448("x448");
  struct Case {
    const Who * who;
    unsigned flags;
  } cases[] = {{&rsa, 0}, {&rsa, GCERT_CMS_ENCRYPT_PKCS1_V15}, {&p256, 0},
      {&x, 0}, {&kem, 0}, {&bp256, 0}, {&bp384, 0}, {&bp512, 0}, {&x448, 0},
      {nullptr, 0}};
  for (const Case & c : cases) {
    for (GCERT_CmsCipher cipher :
        {GCERT_CMS_AES_128_GCM, GCERT_CMS_AES_128_CCM}) {
    const Bytes m = build(content, cipher,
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
    if (aead(cipher)) {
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
  n.cipher = static_cast<GCERT_CmsCipher>(GCERT_CMS_AES_256_CCM + 1);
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
           GCERT_CMS_AES_256_GCM, GCERT_CMS_AES_256_CCM}) {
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

/* ---- messages no writer here makes --------------------------------------- */

/* A DER value taken apart, so that a test can change one part and have every
 * length around it follow. */
struct Node {
  unsigned char tag = 0;
  Bytes value;            /* primitive */
  std::vector<Node> kids; /* constructed */

  Node() = default;
  Node(unsigned char t, Bytes v) : tag(t), value(std::move(v)) {}
  Node(unsigned char t, std::initializer_list<Node> k) : tag(t), kids(k) {}

  Bytes der() const {
    Bytes body = value;
    if ((tag & 0x20u) != 0) {
      for (const Node & k : kids) {
        const Bytes b = k.der();
        body.insert(body.end(), b.begin(), b.end());
      }
    }
    Bytes out(1, tag);
    if (body.size() < 0x80u) {
      out.push_back(static_cast<unsigned char>(body.size()));
    } else {
      Bytes n;
      for (size_t v = body.size(); v != 0; v >>= 8) {
        n.insert(n.begin(), static_cast<unsigned char>(v & 0xffu));
      }
      out.push_back(static_cast<unsigned char>(0x80u | n.size()));
      out.insert(out.end(), n.begin(), n.end());
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
  }

  static Node parse(const unsigned char *& p) {
    Node node;
    node.tag = *p++;
    size_t n = *p++;
    if (n >= 0x80u) {
      size_t octets = n & 0x7fu;
      for (n = 0; octets != 0; octets--) {
        n = n * 256u + *p++;
      }
    }
    const unsigned char * end = p + n;
    if ((node.tag & 0x20u) != 0) {
      while (p < end) {
        node.kids.push_back(parse(p));
      }
    } else {
      node.value.assign(p, end);
      p = end;
    }
    return node;
  }
  static Node parse(const Bytes & b) {
    const unsigned char * p = b.data();
    return parse(p);
  }
};

/* The parts of a message built or fixture-made in DER, without
 * originatorInfo. */
Node & body(Node & m) { return m.kids[1].kids[0]; }
Node & first_recipient(Node & m) { return body(m).kids[1].kids[0]; }
Node & content_algorithm(Node & m) { return body(m).kids[2].kids[1]; }
Node & content_of(Node & m) { return body(m).kids[2].kids[2]; }

const Bytes kRc4 = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x04};
const Bytes kRc2 = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02};
const Bytes kAes128Cbc = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02};
const Bytes kAes128Gcm = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06};
const Bytes kAes128Ccm = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x07};

/* Zeros, or another octet, where the stack below the caller has been. */
__attribute__((noinline)) void paint(unsigned char with) {
  volatile unsigned char area[1u << 16];
  for (size_t i = 0; i < sizeof area; i++) {
    area[i] = with;
  }
}

/* Decrypt with the stack below painted after the parse, so that what a
 * buffer nobody writes would hold is @p with. */
Opened open_painted(const Bytes & message, const GCERT_CmsDecryptInput & in,
    unsigned char with) {
  View v(message);
  Opened o;
  unsigned char * out = nullptr;
  size_t len = 0;
  paint(with);
  o.result = gcert_cms_decrypt(nullptr, v.e, GCERT_CMS_ANY_RECIPIENT, &in,
      &out, &len);
  if (o.result == GCERT_OK) {
    o.content.assign(out, out + len);
    gcert_cms_encoding_free(nullptr, out);
  }
  return o;
}

/* Put @p text under @p key with the message's own GCM nonce. */
void seal_gcm(Node & m, const Bytes & key, const Bytes & text) {
  const Bytes nonce = content_algorithm(m).kids[1].kids[0].value;
  Bytes ct(text.size()), tag(16);
  ASSERT_EQ(gsec_aes_gcm_encrypt(key.data(), key.size(), nonce.data(),
      nonce.size(), nullptr, 0, text.data(), text.size(), ct.data(),
      tag.data(), tag.size()), GSEC_OK);
  content_of(m).value = ct;
  body(m).kids.back().value = tag;
}

/* RFC 3394 section 2.2.1. */
Bytes wrap_key(const Bytes & kek, const Bytes & cek) {
  GSEC_Aes aes;
  EXPECT_EQ(gsec_aes_encrypt_init(&aes, kek.data(), kek.size()), GSEC_OK);
  const size_t n = cek.size() / 8u;
  Bytes out(8, 0xa6);
  out.insert(out.end(), cek.begin(), cek.end());
  for (size_t j = 0; j < 6; j++) {
    for (size_t i = 1; i <= n; i++) {
      unsigned char block[16];
      std::memcpy(block, out.data(), 8);
      std::memcpy(block + 8, out.data() + 8u * i, 8);
      EXPECT_EQ(gsec_aes_encrypt_block(&aes, block, block), GSEC_OK);
      block[7] ^= static_cast<unsigned char>(n * j + i);
      std::memcpy(out.data(), block, 8);
      std::memcpy(out.data() + 8u * i, block + 8, 8);
    }
  }
  return out;
}

/* A v1.5 recipient's altered encrypted key must not come out as a key anyone
 * can know: content sealed under zeros, the stack zeroed first. */
TEST(Envelope, AnAlteredRsaV15KeyIsNeverAKeyTheSenderKnows) {
  Who rsa("rsa");
  const Bytes forged(32, 'F');
  Node m = Node::parse(build(Bytes(32, 1), GCERT_CMS_AES_128_GCM,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15)}));
  seal_gcm(m, Bytes(16, 0), forged);
  GCERT_CmsDecryptInput in = rsa.input();
  in.flags = GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY;
  for (size_t i = 0; i < 16; i++) {
    Node bad = m;
    first_recipient(bad).kids.back().value[1 + i * 7] ^= 1u;
    const Bytes message = bad.der();
    EXPECT_EQ(open_painted(message, in, 0).result, GCERT_ERR_MISMATCH) << i;
    EXPECT_EQ(open_painted(message, in, 0).result, GCERT_ERR_MISMATCH) << i;
  }
}

/* The numbers of an RSA key, and the same key loaded from n, e and d alone. */
struct Numbers {
  Bytes n, e, d;
  std::unique_ptr<GCERT_Key, void (*)(GCERT_Key *)> d_key{nullptr,
      gcert_key_free};
  explicit Numbers(const Who & who) {
    Bytes pk8(GCERT_PKCS8_DER_MAX);
    size_t pk8_len = 0;
    EXPECT_EQ(gcert_key_to_pkcs8(who.key, pk8.data(), pk8.size(), &pk8_len),
        GCERT_OK);
    pk8.resize(pk8_len);
    /* PrivateKeyInfo's privateKey holds RSAPrivateKey; keep n, e and d. */
    Node info = Node::parse(pk8);
    Node numbers = Node::parse(info.kids[2].value);
    n = numbers.kids[1].value;
    e = numbers.kids[2].value;
    d = numbers.kids[3].value;
    numbers.kids.resize(4);
    info.kids[2].value = numbers.der();
    const Bytes plain = info.der();
    GCERT_Key * loaded = nullptr;
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, plain.data(), plain.size(),
        &loaded), GCERT_OK);
    d_key.reset(loaded);
  }
};

/* The content key that stands for a bad padding, written again here from its
 * definition: the key derivation key of draft-irtf-cfrg-rsa-guidance (HMAC,
 * under the SHA-256 of d at the modulus's length, of the ciphertext), expanded
 * to @p len octets by its PRF under the label security uses for a known
 * length. */
Bytes substitute_of(const Numbers & numbers, const Bytes & cipher, size_t len) {
  Bytes d = numbers.d;
  while (d.size() > cipher.size() && d[0] == 0) {
    d.erase(d.begin());
  }
  d.insert(d.begin(), cipher.size() - d.size(), 0);
  unsigned char hash[32];
  unsigned char kdk[32];
  EXPECT_EQ(gsec_sha256(d.data(), d.size(), hash), GSEC_OK);
  EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, hash, sizeof hash, cipher.data(),
      cipher.size(), kdk), GSEC_OK);
  Bytes out;
  for (unsigned i = 0; out.size() < len; i++) {
    const Bytes in = {static_cast<unsigned char>(i >> 8),
        static_cast<unsigned char>(i), 'f', 'i', 'x', 'e', 'd', ' ', 'l', 'e',
        'n', 'g', 't', 'h', static_cast<unsigned char>((len * 8u) >> 8),
        static_cast<unsigned char>(len * 8u)};
    unsigned char block[32];
    EXPECT_EQ(gsec_hmac(GSEC_HMAC_SHA256, kdk, sizeof kdk, in.data(),
        in.size(), block), GSEC_OK);
    out.insert(out.end(), block, block + sizeof block);
  }
  out.resize(len);
  return out;
}

/* The substitute must hang on a secret for every ciphertext. Here the sender
 * seals content under keys it can make without one: zeros, which a buffer
 * nobody writes would hold, and octets of the ciphertext or of its digest. One
 * altered ciphertext in a few hundred decrypts, at whatever length it comes
 * to, to no octets at all, so the population holds some of those. */
TEST(Envelope, NoAlteredRsaV15KeyAcceptsForgedContent) {
  Who rsa("rsa");
  const Numbers numbers(rsa);
  const Node m = Node::parse(build(Bytes(32, 1), GCERT_CMS_AES_128_GCM,
      {rsa.to(GCERT_CMS_ENCRYPT_PKCS1_V15)}));
  const GCERT_CmsDecryptInput in = rsa.input();
  Node bad = m;
  Bytes & key = first_recipient(bad).kids.back().value;
  size_t accepted = 0;
  size_t empty = 0;
  for (uint32_t i = 0; i < 3000; i++) {
    /* A ciphertext below the modulus, the same in every run. */
    for (size_t at = 0; at < key.size(); at += 32) {
      const uint32_t seed[2] = {i, static_cast<uint32_t>(at)};
      unsigned char digest[32];
      ASSERT_EQ(gsec_sha256(seed, sizeof seed, digest), GSEC_OK);
      std::memcpy(key.data() + at, digest,
          std::min<size_t>(32, key.size() - at));
    }
    key[0] = 0;
    unsigned char digest[32];
    ASSERT_EQ(gsec_sha256(key.data(), key.size(), digest), GSEC_OK);
    for (const Bytes & guess : {Bytes(16, 0), Bytes(digest, digest + 16),
             Bytes(key.end() - 16, key.end())}) {
      seal_gcm(bad, guess, Bytes(32, 'F'));
      accepted += open(bad.der(), in).result == GCERT_OK ? 1u : 0u;
    }
    Bytes plain(key.size());
    size_t plain_len = 1;
    ASSERT_EQ(gsec_rsa_pkcs1_v15_decrypt(numbers.n.data(), numbers.n.size(),
        numbers.e.data(), numbers.e.size(), numbers.d.data(), numbers.d.size(),
        key.data(), key.size(), plain.data(), plain.size(), &plain_len),
        GSEC_OK);
    empty += plain_len == 0 ? 1u : 0u;
  }
  EXPECT_EQ(accepted, 0u);
  EXPECT_GT(empty, 0u);
  /* Content sealed under the holder's substitute is accepted, so the guesses
   * above were refused for being wrong. */
  seal_gcm(bad, substitute_of(numbers, key, 16), Bytes(32, 'F'));
  EXPECT_EQ(open(bad.der(), in).result, GCERT_OK);
}

/* The sender chooses the content key's length, so the substitute has to
 * depend on it: here it is pinned, octet for octet, at short lengths and at 16
 * and more. RC4 shows which key was used. */
TEST(Envelope, TheRsaV15SubstituteKeyIsBoundToItsLength) {
  Who rsa("rsa");
  const Numbers numbers(rsa);
  Node m = Node::parse(load("to-rc4.der"));
  const Bytes sealed = content_of(m).value;
  for (size_t i = 0; i < 4; i++) {
    Node bad = m;
    Bytes & cipher = first_recipient(bad).kids.back().value;
    cipher[3 + i * 11] ^= 0x10u;
    const Bytes message = bad.der();
    for (size_t len : {5u, 8u, 15u, 16u, 24u, 32u, 40u}) {
      const Bytes key = substitute_of(numbers, cipher, len);
      Bytes want(sealed.size());
      ASSERT_EQ(gsec_rc4(key.data(), key.size(), sealed.data(), sealed.size(),
          want.data()), GSEC_OK);
      GCERT_CmsDecryptInput in = rsa.input();
      in.content_key_len = len;
      const Opened opened = open(message, in);
      ASSERT_EQ(opened.result, GCERT_OK) << i << " " << len;
      EXPECT_EQ(opened.content, want) << i << " " << len;
      in.key = numbers.d_key.get();
      EXPECT_EQ(open(message, in).content, want) << i << " " << len;
    }
  }
}

/* With RC4 the substitute key shows: it is another for every ciphertext, the
 * same for the same one, and not what the stack held. */
TEST(Envelope, TheRsaV15SubstituteKeyComesFromTheCiphertext) {
  Who rsa("rsa");
  const Node m = Node::parse(load("to-rc4.der"));
  std::vector<Bytes> seen = {load("message")};
  const Numbers numbers(rsa);
  for (size_t i = 0; i < 8; i++) {
    Node bad = m;
    first_recipient(bad).kids.back().value[3 + i * 11] ^= 0x10u;
    const Bytes message = bad.der();
    const Opened once = open_painted(message, rsa.input(), 0);
    const Opened again = open_painted(message, rsa.input(), 0xaa);
    ASSERT_EQ(once.result, GCERT_OK) << i;
    /* The numbers without the CRT values are the same key. */
    GCERT_CmsDecryptInput d_only = rsa.input();
    d_only.key = numbers.d_key.get();
    EXPECT_EQ(open(message, d_only).content, once.content) << i;
    EXPECT_EQ(once.content, again.content) << i;
    for (const Bytes & other : seen) {
      EXPECT_NE(once.content, other) << i;
    }
    seen.push_back(once.content);
  }
}

TEST(Envelope, TheContentCipherMustSuitTheContentType) {
  Who rsa("rsa");
  const Bytes content(16, 5);
  Node aead = Node::parse(build(content, GCERT_CMS_AES_128_GCM, {rsa.to()}));
  content_algorithm(aead) = Node(0x30, {Node(0x06, kAes128Cbc),
      Node(0x04, Bytes(16, 0))});
  body(aead).kids.back().value.clear();
  EXPECT_EQ(open(aead.der(), rsa.input()).result, GCERT_ERR_CORRUPT);
  Node plain = Node::parse(build(content, GCERT_CMS_AES_128_CBC, {rsa.to()}));
  content_algorithm(plain) = Node(0x30, {Node(0x06, kAes128Gcm),
      Node(0x30, {Node(0x04, Bytes(12, 0)), Node(0x02, {16})})});
  EXPECT_EQ(open(plain.der(), rsa.input()).result, GCERT_ERR_CORRUPT);
  content_algorithm(plain) = Node(0x30, {Node(0x06, kAes128Ccm),
      Node(0x30, {Node(0x04, Bytes(7, 0))})});
  EXPECT_EQ(open(plain.der(), rsa.input()).result, GCERT_ERR_CORRUPT);
}

TEST(Envelope, GcmTagLengths) {
  Who rsa("rsa");
  const Bytes content(20, 5);
  const Node m = Node::parse(build(content, GCERT_CMS_AES_128_GCM, {rsa.to()}));
  const struct {
    unsigned char declared;
    size_t given;
    GCERT_Result want;
  } cases[] = {{16, 16, GCERT_OK}, {12, 12, GCERT_OK},
      {16, 12, GCERT_ERR_CORRUPT}, {12, 16, GCERT_ERR_CORRUPT},
      {16, 17, GCERT_ERR_CORRUPT}, {11, 11, GCERT_ERR_UNSUPPORTED},
      {1, 1, GCERT_ERR_UNSUPPORTED}, {17, 16, GCERT_ERR_CORRUPT}};
  for (const auto & c : cases) {
    Node changed = m;
    content_algorithm(changed).kids[1] = Node(0x30,
        {content_algorithm(changed).kids[1].kids[0],
            Node(0x02, {c.declared})});
    body(changed).kids.back().value.resize(c.given, 0);
    EXPECT_EQ(open(changed.der(), rsa.input()).result, c.want)
        << (int)c.declared << " " << c.given;
  }
}

/* The message's X25519 recipient given another originator key, user keying
 * material and derivation, with the wrapped key and content made to match. */
void rekey_x25519(Node & m, const Bytes & z, const Bytes * ukm, bool hkdf,
    const Bytes & text) {
  Node & kari = first_recipient(m);
  Node wrap = kari.kids[2].kids[1];
  if (hkdf) { /* dhSinglePass-stdDH-hkdf-sha256-scheme (RFC 8418) */
    kari.kids[2].kids[0].value = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x09, 0x10, 0x03, 0x13};
  }
  /* ECC-CMS-SharedInfo (RFC 5753 7.2). */
  Node info(0x30, {wrap});
  if (ukm != nullptr) {
    info.kids.push_back(Node(0xa0, {Node(0x04, *ukm)}));
  }
  info.kids.push_back(Node(0xa2, {Node(0x04, {0, 0, 0, 128})}));
  const Bytes si = info.der();
  unsigned char kek[32];
  if (hkdf) {
    ASSERT_EQ(gsec_hkdf(GSEC_HMAC_SHA256,
        ukm != nullptr ? ukm->data() : nullptr,
        ukm != nullptr ? ukm->size() : 0, z.data(), z.size(), si.data(),
        si.size(), kek, 16), GSEC_OK);
  } else {
    Bytes input = z;
    const unsigned char counter[] = {0, 0, 0, 1};
    input.insert(input.end(), counter, counter + 4);
    input.insert(input.end(), si.begin(), si.end());
    ASSERT_EQ(gsec_sha256(input.data(), input.size(), kek), GSEC_OK);
  }
  const Bytes cek(16, 0x42);
  kari.kids[3].kids[0].kids[1].value = wrap_key(Bytes(kek, kek + 16), cek);
  if (ukm != nullptr) {
    kari.kids.insert(kari.kids.begin() + 2,
        Node(0xa1, {Node(0x04, *ukm)}));
  }
  seal_gcm(m, cek, text);
}

/* originatorKey names the recipient's curve (RFC 5753 sections 3.1.1 and
 * 7.1.2), a message that leaves it out is still opened, and X25519's has no
 * parameters (RFC 8418 section 3.1). */
TEST(Envelope, TheOriginatorKeyNamesItsCurve) {
  struct Curve {
    const char * name;
    Bytes oid;
  };
  const Curve curves[] = {
      {"p256", {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}},
      {"p384", {0x2b, 0x81, 0x04, 0x00, 0x22}},
      {"p521", {0x2b, 0x81, 0x04, 0x00, 0x23}},
      {"x25519", {}}};
  const Bytes content(10, 'c');
  for (const Curve & curve : curves) {
    SCOPED_TRACE(curve.name);
    const Who who(curve.name);
    const Bytes message = build(content, GCERT_CMS_AES_128_GCM, {who.to()});
    if (const char * out = std::getenv("GCERT_TEST_OUT")) {
      std::ofstream(std::string(out) + "/to-" + curve.name + ".der",
          std::ios::binary)
          .write(reinterpret_cast<const char *>(message.data()),
              static_cast<std::streamsize>(message.size()));
    }
    {
      const View view(message);
      ASSERT_NE(view.d, nullptr);
      const GCERT_CmsAlgorithm & a = view.d->recipients[0].originator_algorithm;
      Bytes want;
      if (!curve.oid.empty()) {
        want = {0x06, static_cast<unsigned char>(curve.oid.size())};
        want.insert(want.end(), curve.oid.begin(), curve.oid.end());
      }
      EXPECT_EQ(Bytes(a.parameters, a.parameters + a.parameters_len), want);
    }
    if (curve.oid.empty()) {
      continue;
    }
    /* The same message with the parameters left out, as it was written. */
    Node m = Node::parse(message);
    Node & kari = first_recipient(m);
    Node & algorithm = kari.kids[1].kids[0].kids[0];
    ASSERT_EQ(algorithm.kids.size(), 2u);
    algorithm.kids.pop_back();
    const Opened o = open(m.der(), who.input());
    ASSERT_EQ(o.result, GCERT_OK);
    EXPECT_EQ(o.content, content);
  }
}

TEST(Envelope, UserKeyingMaterialEntersTheDerivation) {
  Who x("x25519");
  const Bytes text(24, 'u');
  const Bytes ukm(20, 0x77);
  const Bytes message = build(Bytes(8, 0), GCERT_CMS_AES_128_GCM, {x.to()});
  /* The private key is the last 32 octets of its PKCS #8. */
  const Bytes scalar(x.pk8.end() - 32, x.pk8.end());
  Node m = Node::parse(message);
  const Bytes point = first_recipient(m).kids[1].kids[0].kids[1].value;
  Bytes z(32);
  ASSERT_EQ(gsec_x25519(scalar.data(), point.data() + 1, z.data()), GSEC_OK);
  for (bool hkdf : {false, true}) {
    for (const Bytes * with : {static_cast<const Bytes *>(nullptr), &ukm}) {
      Node changed = m;
      rekey_x25519(changed, z, with, hkdf, text);
      const Opened o = open(changed.der(), x.input());
      EXPECT_EQ(o.result, GCERT_OK) << hkdf << " " << (with != nullptr);
      EXPECT_EQ(o.content, text);
    }
  }
}

/* RFC 7748 section 6.1: an all-zero shared secret is refused, though the key
 * wrapped under it is right. */
TEST(Envelope, AnX25519PointOfSmallOrderIsRefused) {
  Who x("x25519");
  Node m = Node::parse(build(Bytes(8, 0), GCERT_CMS_AES_128_GCM, {x.to()}));
  Bytes & point = first_recipient(m).kids[1].kids[0].kids[1].value;
  std::memset(point.data() + 1, 0, 32);
  rekey_x25519(m, Bytes(32, 0), nullptr, false, Bytes(24, 's'));
  EXPECT_EQ(open_painted(m.der(), x.input(), 0).result, GCERT_ERR_MISMATCH);
}

/* RC4 content checks nothing, so only the wrap can refuse. */
TEST(Envelope, TheKeyWrapChecksItself) {
  const Bytes kek(32, 0x33), wrong(32, 0x34);
  Node m = Node::parse(build(Bytes(32, 1), GCERT_CMS_AES_128_CBC,
      {kek_to(kek)}));
  content_algorithm(m) = Node(0x30, {Node(0x06, kRc4)});
  EXPECT_EQ(open(m.der(), kek_input(kek)).result, GCERT_OK);
  EXPECT_EQ(open(m.der(), kek_input(wrong)).result, GCERT_ERR_MISMATCH);
  first_recipient(m).kids.back().value[9] ^= 1u;
  EXPECT_EQ(open(m.der(), kek_input(kek)).result, GCERT_ERR_MISMATCH);
  /* The Triple DES wrap, in OpenSSL's message. */
  Who p256("p256");
  Node d = Node::parse(load("to-p256-des3.der"));
  content_algorithm(d) = Node(0x30, {Node(0x06, kRc4)});
  GCERT_CmsDecryptInput in = p256.input();
  in.content_key_len = 24;
  EXPECT_EQ(open(d.der(), in).result, GCERT_OK);
  first_recipient(d).kids[3].kids[0].kids[1].value[9] ^= 1u;
  EXPECT_EQ(open(d.der(), in).result, GCERT_ERR_MISMATCH);
}

TEST(Envelope, TheContentKeyHasTheLengthTheCipherImplies) {
  const Bytes kek(32, 0x33);
  Node m = Node::parse(build(Bytes(32, 1), GCERT_CMS_AES_192_CBC,
      {kek_to(kek)}));
  content_algorithm(m).kids[0].value = kAes128Cbc;
  EXPECT_EQ(open(m.der(), kek_input(kek)).result, GCERT_ERR_MISMATCH);
  /* A stream cipher would take 24 octets as it takes 16. */
  content_algorithm(m) = Node(0x30, {Node(0x06, kRc4)});
  EXPECT_EQ(open(m.der(), kek_input(kek)).result, GCERT_ERR_MISMATCH);
  /* RC2 at 40 effective bits implies 5 octets: a longer key is taken only
   * from a caller who says so. */
  Node r = Node::parse(build(Bytes(32, 1), GCERT_CMS_AES_128_CBC,
      {kek_to(kek)}));
  content_algorithm(r) = Node(0x30, {Node(0x06, kRc4)});
  GCERT_CmsDecryptInput in = kek_input(kek);
  in.content_key_len = 5;
  EXPECT_EQ(open(r.der(), in).result, GCERT_ERR_MISMATCH);
  content_algorithm(r) = Node(0x30, {Node(0x06, kRc2),
      Node(0x30, {Node(0x02, {0x00, 0xa0}), Node(0x04, Bytes(8, 0))})});
  content_of(r).value.assign(32, 0);
  EXPECT_EQ(open(r.der(), kek_input(kek)).result, GCERT_ERR_MISMATCH);
}

/* RFC 2268 6: the version 160, 120 and 58 are 40, 64 and 128 effective
 * bits. */
TEST(Envelope, Rc2EffectiveKeyBits) {
  const Bytes kek(32, 0x33);
  const Node m = Node::parse(build(Bytes(8, 1), GCERT_CMS_AES_128_CBC,
      {kek_to(kek)}));
  const struct {
    Bytes version;
    uint32_t bits;
  } cases[] = {{{0x00, 0xa0}, 40}, {{0x78}, 64}, {{0x3a}, 128}};
  const Bytes iv(8, 0x24);
  for (const auto & c : cases) {
    for (unsigned seed = 0; seed < 8; seed++) {
      Bytes cek(16);
      for (size_t i = 0; i < cek.size(); i++) {
        cek[i] = static_cast<unsigned char>(seed * 37u + i * 91u + 3u);
      }
      /* "block" and its padding. */
      const Bytes padded = {'b', 'l', 'o', 'c', 'k', 3, 3, 3};
      Bytes ct(8);
      ASSERT_EQ(gsec_rc2_cbc_encrypt(cek.data(), cek.size(), c.bits,
          iv.data(), padded.data(), padded.size(), ct.data()), GSEC_OK);
      Node r = m;
      first_recipient(r).kids.back().value = wrap_key(kek, cek);
      content_algorithm(r) = Node(0x30, {Node(0x06, kRc2),
          Node(0x30, {Node(0x02, c.version), Node(0x04, iv)})});
      content_of(r).value = ct;
      GCERT_CmsDecryptInput in = kek_input(kek);
      in.content_key_len = cek.size();
      const Opened o = open(r.der(), in);
      EXPECT_EQ(o.result, GCERT_OK) << c.bits << " " << seed;
      EXPECT_EQ(o.content, Bytes(padded.begin(), padded.begin() + 5));
    }
  }
}

TEST(Envelope, KemParametersMustMatchTheKey) {
  Who kem("mlkem768");
  const Node m = Node::parse(build(Bytes(8, 1), GCERT_CMS_AES_128_GCM,
      {kem.to()}));
  /* OtherRecipientInfo: the type, then KEMRecipientInfo. */
  Node shorter = m;
  first_recipient(shorter).kids[1].kids[5].value = {16};
  EXPECT_EQ(open(shorter.der(), kem.input()).result, GCERT_ERR_CORRUPT);
  Node other = m;
  first_recipient(other).kids[1].kids[2].kids[0].value.back() = 1; /* 512 */
  EXPECT_EQ(open(other.der(), kem.input()).result, GCERT_ERR_MISMATCH);
}

/* RFC 9935: a key holding the seed and the expanded key must hold one key. */
TEST(Envelope, AnMlKemSeedOfAnotherKeyIsRefused) {
  Bytes pk8 = load("rfc9936.pk8");
  const Bytes message = load("rfc9936.der");
  GCERT_CmsDecryptInput in;
  std::memset(&in, 0, sizeof in);
  in.private_key = pk8.data();
  in.private_key_len = pk8.size();
  EXPECT_EQ(open(message, in).result, GCERT_OK);
  size_t seed = 0;
  while (seed + 2 < pk8.size() && !(pk8[seed] == 0x04 && pk8[seed + 1] == 0x40)) {
    seed++;
  }
  ASSERT_LT(seed + 2 + 64, pk8.size());
  pk8[seed + 2 + 40] ^= 1u;
  EXPECT_EQ(open(message, in).result, GCERT_ERR_CORRUPT);
}

/* ---- password recipients ------------------------------------------------- */

/* A PasswordRecipientInfo's parts, which are by default those of the second
 * test vector of RFC 3211 section 3: PBKDF2 with HMAC-SHA-1 and a Triple DES
 * key-encryption key around a 32-octet content key. */
struct Pwri {
  Bytes version = {0x02, 0x01, 0x00};
  Bytes salt = {0x12, 0x34, 0x56, 0x78, 0x78, 0x56, 0x34, 0x12};
  Bytes iterations = {0x01, 0xf4};
  Bytes more;  /* keyLength and prf, as they are written */
  Bytes kdf_oid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c};
  Bytes wrap_oid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07};
  Bytes iv = {0xba, 0xf1, 0xca, 0x79, 0x31, 0x21, 0x3c, 0x4e};
  Bytes wrapped = {0xc0, 0x3c, 0x51, 0x4a, 0xbd, 0xb9, 0xe2, 0xc5, 0xaa, 0xc0,
      0x38, 0x57, 0x2b, 0x5e, 0x24, 0x55, 0x38, 0x76, 0xb3, 0x77, 0xaa, 0xfb,
      0x82, 0xec, 0xa5, 0xa9, 0xd7, 0x3f, 0x8a, 0xb1, 0x43, 0xd9, 0xec, 0x74,
      0xe6, 0xca, 0xd7, 0xdb, 0x26, 0x0c};
  bool has_kdf = true;

  /* An EnvelopedData of @p content under @p cek with AES-256-CBC. */
  Bytes message(const Bytes & cek, const Bytes & content) const {
    const Bytes kPwriKek = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09,
        0x10, 0x03, 0x09};
    Bytes info = version;
    if (has_kdf) {
      info = cat({info, tlv(0xa0, cat({tlv(0x06, kdf_oid),
          tlv(0x30, cat({tlv(0x04, salt), tlv(0x02, iterations), more}))}))});
    }
    info = cat({info, tlv(0x30, cat({tlv(0x06, kPwriKek),
        tlv(0x30, cat({tlv(0x06, wrap_oid), tlv(0x04, iv)}))})),
        tlv(0x04, wrapped)});
    const Bytes content_iv(16, 0x24);
    Bytes padded = content;
    const size_t pad = 16u - content.size() % 16u;
    padded.insert(padded.end(), pad, static_cast<unsigned char>(pad));
    Bytes sealed(padded.size());
    EXPECT_EQ(gsec_aes_cbc_encrypt(cek.data(), cek.size(), content_iv.data(),
        padded.data(), padded.size(), sealed.data()), GSEC_OK);
    const Bytes data_oid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x01};
    const Bytes enveloped = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07,
        0x03};
    const Bytes aes256 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01,
        0x2a};
    const Bytes body = tlv(0x30, cat({{0x02, 0x01, 0x03},
        tlv(0x31, tlv(0xa3, info)),
        tlv(0x30, cat({tlv(0x06, data_oid),
            tlv(0x30, cat({tlv(0x06, aes256), tlv(0x04, content_iv)})),
            tlv(0x80, sealed)}))}));
    return tlv(0x30, cat({tlv(0x06, enveloped), tlv(0xa0, body)}));
  }
};

const char kRfc3211Password[] =
    "All n-entities must communicate with other n-entities via n-1 "
    "entiteeheehees";

const Bytes kRfc3211Cek = {0x8c, 0x63, 0x7d, 0x88, 0x72, 0x23, 0xa2, 0xf9,
    0x65, 0xb5, 0x66, 0xeb, 0x01, 0x4b, 0x0f, 0xa5, 0xd5, 0x23, 0x00, 0xa3,
    0xf7, 0xea, 0x40, 0xff, 0xfc, 0x57, 0x72, 0x03, 0xc7, 0x1b, 0xaf, 0x3b};

GCERT_CmsDecryptInput password_input(const std::string & password) {
  GCERT_CmsDecryptInput in;
  std::memset(&in, 0, sizeof in);
  in.password = password.data();
  in.password_len = password.size();
  return in;
}

GCERT_CmsNewRecipient password_to(const std::string & password,
    uint32_t iterations = 1000) {
  GCERT_CmsNewRecipient r;
  std::memset(&r, 0, sizeof r);
  r.password = password.data();
  r.password_len = password.size();
  r.iterations = iterations;
  return r;
}

/* Decrypt with a ceiling on iterations given at the parse. */
Opened open_limited(const Bytes & message, const GCERT_CmsDecryptInput & in,
    uint32_t most) {
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_pbe_iterations = most;
  GCERT_CmsEnvelope * e = nullptr;
  Opened o;
  o.result = gcert_cms_envelope_parse(nullptr, message.data(), message.size(),
      0, &limits, &e);
  unsigned char * out = nullptr;
  size_t len = 0;
  if (o.result == GCERT_OK) {
    o.result = gcert_cms_decrypt(nullptr, e, GCERT_CMS_ANY_RECIPIENT, &in,
        &out, &len);
  }
  if (o.result == GCERT_OK) {
    o.content.assign(out, out + len);
    gcert_cms_encoding_free(nullptr, out);
  }
  gcert_cms_envelope_free(e);
  return o;
}

TEST(Envelope, OpensThePasswordVectorOfRfc3211) {
  const Bytes content(21, 0x77);
  const Bytes m = Pwri().message(kRfc3211Cek, content);
  View v(m);
  ASSERT_NE(v.d, nullptr);
  ASSERT_EQ(v.d->recipients[0].kind, GCERT_CMS_RECIPIENT_PASSWORD);
  EXPECT_EQ(v.d->recipients[0].weaknesses,
      GCERT_CMS_ENVELOPE_WEAK_KEY_MANAGEMENT);
  EXPECT_EQ(v.d->recipients[0].encrypted_key_len, 40u);
  Opened o = open(m, password_input(kRfc3211Password));
  ASSERT_EQ(o.result, GCERT_OK);
  EXPECT_EQ(o.content, content);
  EXPECT_EQ(open(m, password_input("wrong")).result, GCERT_ERR_MISMATCH);
}

TEST(Envelope, RoundTripsPasswordRecipients) {
  const std::string password = "correct horse";
  for (GCERT_CmsCipher cipher : kCiphers) {
    const Bytes content(50, 0x18);
    const Bytes m = build(content, cipher, {password_to(password)});
    View v(m);
    ASSERT_NE(v.d, nullptr);
    EXPECT_EQ(v.d->version, aead(cipher) ? 0u : 3u);
    const GCERT_CmsRecipient & r = v.d->recipients[0];
    EXPECT_EQ(r.kind, GCERT_CMS_RECIPIENT_PASSWORD);
    EXPECT_EQ(r.id_kind, GCERT_CMS_SIGNER_ID_NONE);
    EXPECT_EQ(r.weaknesses, 0u);
    /* The key and its four octets to a whole block, two at least. */
    const bool wide = cipher == GCERT_CMS_AES_256_CBC ||
        cipher == GCERT_CMS_AES_256_GCM ||
        cipher == GCERT_CMS_AES_256_CCM ||
        cipher == GCERT_CMS_CHACHA20_POLY1305;
    EXPECT_EQ(r.encrypted_key_len, wide ? 48u : 32u) << cipher;
    Opened o = open(m, password_input(password));
    ASSERT_EQ(o.result, GCERT_OK) << cipher;
    EXPECT_EQ(o.content, content);
    EXPECT_EQ(open(m, password_input("correct horsf")).result,
        GCERT_ERR_MISMATCH);
  }
  const Bytes content(8, 1);
  for (uint32_t hash : {GSEC_RSA_SHA224, GSEC_RSA_SHA384, GSEC_RSA_SHA512}) {
    GCERT_CmsNewRecipient r = password_to(password);
    r.hash = hash;
    EXPECT_EQ(open(build(content, GCERT_CMS_AES_128_CBC, {r}),
        password_input(password)).content, content) << hash;
  }
  /* An empty password is a password, and the default count is the default. */
  EXPECT_EQ(open(build(content, GCERT_CMS_AES_128_CBC, {password_to("")}),
      password_input("")).content, content);
  const Bytes slow = build(content, GCERT_CMS_AES_128_CBC,
      {password_to(password, 0)});
  EXPECT_EQ(open_limited(slow, password_input(password),
      GCERT_PKCS8_ITERATIONS_DEFAULT - 1u).result, GCERT_ERR_LIMIT);
  EXPECT_EQ(open_limited(slow, password_input(password),
      GCERT_PKCS8_ITERATIONS_DEFAULT).content, content);
  /* Beside a certificate's recipient, each opens as itself; two passwords need
   * the index. */
  Who rsa("rsa");
  const std::string other = "another";
  const Bytes both = build(content, GCERT_CMS_AES_256_GCM,
      {rsa.to(), password_to(password), password_to(other)});
  EXPECT_EQ(open(both, rsa.input()).content, content);
  EXPECT_EQ(open(both, password_input(password)).result, GCERT_ERR_INVALID);
  GCERT_CmsDecryptInput in = password_input(other);
  in.certificate = rsa.cert.data();
  in.certificate_len = rsa.cert.size();
  EXPECT_EQ(open(both, in).result, GCERT_ERR_INVALID);
  View v(both);
  size_t opened = 0;
  for (size_t i = 0; i < v.d->recipient_count; i++) {
    const Opened o = open(both, password_input(other), i);
    if (v.d->recipients[i].kind != GCERT_CMS_RECIPIENT_PASSWORD) {
      EXPECT_EQ(o.result, GCERT_ERR_FORMAT);
    } else if (o.result == GCERT_OK) {
      opened++;
    } else {
      EXPECT_EQ(o.result, GCERT_ERR_MISMATCH);
    }
  }
  EXPECT_EQ(opened, 1u);
  /* A password and a key are two things to open with. */
  in = password_input(password);
  in.kek = content.data();
  in.kek_len = content.size();
  EXPECT_EQ(open(both, in).result, GCERT_ERR_INVALID);
}

TEST(Envelope, BoundsAndRefusesPasswordRecipients) {
  const Bytes content(21, 0x77);
  const std::string password = kRfc3211Password;
  const GCERT_CmsDecryptInput in = password_input(password);
  const auto result = [&](const Pwri & p) {
    return open(p.message(kRfc3211Cek, content), in).result;
  };
  /* Counts above the limit are refused before anything is derived, however
   * they are written; none at all is no derivation. */
  Pwri p;
  EXPECT_EQ(open_limited(p.message(kRfc3211Cek, content), in, 499).result,
      GCERT_ERR_LIMIT);
  EXPECT_EQ(open_limited(p.message(kRfc3211Cek, content), in, 500).result,
      GCERT_OK);
  EXPECT_EQ(open_limited(p.message(kRfc3211Cek, content), in, 0).result,
      GCERT_ERR_LIMIT);
  p.iterations = {0x00, 0x98, 0x96, 0x81}; /* one past the default */
  EXPECT_EQ(result(p), GCERT_ERR_LIMIT);
  p.iterations = {0x00, 0xff, 0xff, 0xff, 0xff};
  EXPECT_EQ(result(p), GCERT_ERR_LIMIT);
  p.iterations = {0x01, 0x00, 0x00, 0x00, 0x00};
  EXPECT_EQ(result(p), GCERT_ERR_LIMIT);
  p.iterations = {0x00};
  EXPECT_EQ(result(p), GCERT_ERR_CORRUPT);
  p = Pwri();
  p.more = {0x02, 0x01, 0x18}; /* keyLength 24, Triple DES's */
  EXPECT_EQ(result(p), GCERT_OK);
  p.more = {0x02, 0x01, 0x10};
  EXPECT_EQ(result(p), GCERT_ERR_CORRUPT);
  p = Pwri();
  p.version = {0x02, 0x01, 0x01};
  EXPECT_EQ(result(p), GCERT_ERR_UNSUPPORTED);
  p = Pwri();
  p.has_kdf = false;
  EXPECT_EQ(result(p), GCERT_ERR_UNSUPPORTED);
  p = Pwri();
  p.kdf_oid.back() = 0x0d;
  EXPECT_EQ(result(p), GCERT_ERR_UNSUPPORTED);
  p = Pwri();
  p.wrap_oid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02}; /* RC2 */
  EXPECT_EQ(result(p), GCERT_ERR_UNSUPPORTED);
  p = Pwri();
  p.iv.push_back(0);
  EXPECT_EQ(result(p), GCERT_ERR_CORRUPT);
  /* Lengths that no wrapped key has. */
  for (size_t len : {0u, 8u, 12u, 280u}) {
    p = Pwri();
    p.wrapped.resize(len, 0x5c);
    EXPECT_EQ(result(p), GCERT_ERR_CORRUPT) << len;
  }
  /* Any octet of the wrapped key changed is a wrong password. The IV is not
   * covered so: see design.md. */
  for (size_t at = 0; at < Pwri().wrapped.size(); at++) {
    p = Pwri();
    p.wrapped[at] ^= 1u;
    EXPECT_EQ(result(p), GCERT_ERR_MISMATCH) << at;
  }
}

/* The count and the check octets, each wrong by itself, wrapped here as
 * RFC 3211 2.3.1 says with an AES key from PBKDF2. */
TEST(Envelope, APasswordWrapThatIsWrongInsideIsAMismatch) {
  const std::string password = "pw";
  const Bytes cek(32, 0x42), content(5, 9), iv(16, 0x13), salt(8, 0x31);
  Bytes kek(32);
  ASSERT_EQ(gsec_pbkdf2(GSEC_PBKDF2_SHA1, password.data(), password.size(),
      salt.data(), salt.size(), 10, kek.data(), kek.size(), nullptr), GSEC_OK);
  const auto message = [&](const Bytes & formatted) {
    Bytes first(formatted.size()), second(formatted.size());
    EXPECT_EQ(gsec_aes_cbc_encrypt(kek.data(), kek.size(), iv.data(),
        formatted.data(), formatted.size(), first.data()), GSEC_OK);
    EXPECT_EQ(gsec_aes_cbc_encrypt(kek.data(), kek.size(),
        first.data() + first.size() - 16u, first.data(), first.size(),
        second.data()), GSEC_OK);
    Pwri p;
    p.salt = salt;
    p.iterations = {0x0a};
    p.wrap_oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a};
    p.iv = iv;
    p.wrapped = second;
    return p.message(cek, content);
  };
  Bytes good = cat({{32, 0xbd, 0xbd, 0xbd}, cek, Bytes(12, 0)});
  EXPECT_EQ(open(message(good), password_input(password)).content, content);
  /* A count of 0, 2, more than there is, another than the cipher's, and the
   * most an octet holds. */
  for (unsigned count : {0u, 2u, 45u, 16u, 255u}) {
    Bytes bad = good;
    bad[0] = static_cast<unsigned char>(count);
    EXPECT_EQ(open(message(bad), password_input(password)).result,
        GCERT_ERR_MISMATCH) << count;
  }
  for (size_t at = 1; at < 4; at++) {
    Bytes bad = good;
    bad[at] ^= 0x80u;
    EXPECT_EQ(open(message(bad), password_input(password)).result,
        GCERT_ERR_MISMATCH) << at;
  }
}

/* The count is the wrapped key's own octet, and the caller of the unwrap has
 * room for GCERT_CMS_CEK_MAX. Each bound on it is reached here by a block that
 * every other check passes, and at the unwrap itself, into more room than it
 * is given elsewhere: a bound that is missing is then a wrong answer rather
 * than an overrun, or a length that some later comparison hides. */
TEST(Envelope, ThePasswordUnwrapBoundsItsCount) {
  const Bytes kek(32, 0x27), iv(16, 0x13);
  /* Wrap, as RFC 3211 2.3.1, a block of @p size with a count of @p count and
   * the check octets right for it, and unwrap it. */
  const auto unwrap = [&](size_t size, unsigned count, size_t * out_len) {
    Bytes formatted(size, 0x5a), first(size), second(size);
    formatted[0] = static_cast<unsigned char>(count);
    for (size_t i = 0; i < 3; i++) {
      formatted[1 + i] = static_cast<unsigned char>(~formatted[4 + i]);
    }
    EXPECT_EQ(gsec_aes_cbc_encrypt(kek.data(), kek.size(), iv.data(),
        formatted.data(), size, first.data()), GSEC_OK);
    EXPECT_EQ(gsec_aes_cbc_encrypt(kek.data(), kek.size(),
        first.data() + size - 16u, first.data(), size, second.data()), GSEC_OK);
    unsigned char out[512];
    return gcert_cms_pwri_unwrap(kek.data(), kek.size(), 0, iv.data(),
        second.data(), size, out, out_len);
  };
  size_t n = 0;
  EXPECT_EQ(unwrap(144, GCERT_CMS_CEK_MAX, &n), GCERT_OK);
  EXPECT_EQ(n, GCERT_CMS_CEK_MAX);
  EXPECT_EQ(unwrap(32, 28, &n), GCERT_OK);
  EXPECT_EQ(n, 28u);
  /* Over the most, though the block holds that many. */
  const struct {
    size_t size;
    unsigned count;
  } over[] = {{144, 129}, {272, 129}, {272, 200}, {272, 255}};
  for (const auto & c : over) {
    EXPECT_EQ(unwrap(c.size, c.count, &n), GCERT_ERR_MISMATCH)
        << c.size << " " << c.count;
  }
  /* Past the end of the block, though not over the most. */
  for (unsigned count : {29u, 32u, 128u}) {
    EXPECT_EQ(unwrap(32, count, &n), GCERT_ERR_MISMATCH) << count;
  }
}

TEST(Envelope, RefusesToBuildAPasswordRecipientThatIsWrong) {
  const std::string password = "pw";
  const Bytes content(4, 2);
  const auto result = [&](const GCERT_CmsNewRecipient & r) {
    GCERT_CmsNewEnvelope n;
    std::memset(&n, 0, sizeof n);
    n.content = content.data();
    n.content_len = content.size();
    n.cipher = GCERT_CMS_AES_128_CBC;
    n.recipients = &r;
    n.recipient_count = 1;
    unsigned char * out = nullptr;
    size_t len = 0;
    const GCERT_Result made = gcert_cms_encrypt(nullptr, &n, &out, &len);
    gcert_cms_encoding_free(nullptr, out);
    return made;
  };
  GCERT_CmsNewRecipient r = password_to(password, 10000001u);
  EXPECT_EQ(result(r), GCERT_ERR_LIMIT);
  r = password_to(password);
  r.hash = GSEC_RSA_SHA1;
  EXPECT_EQ(result(r), GCERT_ERR_UNSUPPORTED);
  r = password_to(password);
  r.flags = GCERT_CMS_ENCRYPT_BY_KEY_ID;
  EXPECT_EQ(result(r), GCERT_ERR_INVALID);
  r = password_to(password);
  r.kek = content.data();
  r.kek_len = 16;
  EXPECT_EQ(result(r), GCERT_ERR_INVALID);
  const Bytes kek(16, 1);
  r = kek_to(kek);
  r.iterations = 5;
  EXPECT_EQ(result(r), GCERT_ERR_INVALID);
}

TEST(Envelope, OpensOpensslsPasswordMessages) {
  const Bytes message = load("message");
  const std::string password = "a test password";
  for (const char * file : {"to-pwri-aes128", "to-pwri-aes256",
           "to-pwri-des3"}) {
    const Bytes m = load(std::string(file) + ".der");
    Opened o = open(m, password_input(password));
    EXPECT_EQ(o.result, GCERT_OK) << file;
    EXPECT_EQ(o.content, message) << file;
    EXPECT_EQ(open(m, password_input("a test passwore")).result,
        GCERT_ERR_MISMATCH) << file;
  }
}

/* RFC 8103 has no example message and OpenSSL's cms no ChaCha20-Poly1305, so
 * what is built is taken apart here with security's AES key wrap and AEAD:
 * the content key unwraps to 32 octets, the nonce is the parameter, the tag
 * the mac, and the authenticated attributes, as a SET OF, the other data. */
TEST(Envelope, ChaCha20Poly1305IsWhatRfc8103Says) {
  const Bytes kek(32, 0x6b), content(100, 0x2e);
  const Bytes type = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10,
      0x01, 0x04}; /* id-ct-TSTInfo: any type that is not id-data */
  const GCERT_CmsNewRecipient to = kek_to(kek);
  GCERT_CmsNewEnvelope n;
  std::memset(&n, 0, sizeof n);
  n.content = content.data();
  n.content_len = content.size();
  n.content_type = type.data();
  n.content_type_len = type.size();
  n.cipher = GCERT_CMS_CHACHA20_POLY1305;
  n.recipients = &to;
  n.recipient_count = 1;
  unsigned char * out = nullptr;
  size_t len = 0;
  ASSERT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_OK);
  const Bytes m(out, out + len);
  gcert_cms_encoding_free(nullptr, out);
  View v(m);
  ASSERT_NE(v.d, nullptr);
  EXPECT_EQ(v.d->authenticated, 1);
  EXPECT_EQ(v.d->weaknesses, 0u);
  const Bytes oid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10,
      0x03, 0x12};
  EXPECT_EQ(Bytes(v.d->content_algorithm.oid,
      v.d->content_algorithm.oid + v.d->content_algorithm.oid_len), oid);
  ASSERT_EQ(v.d->content_algorithm.parameters_len, 14u);
  ASSERT_EQ(v.d->content_algorithm.parameters[1], 12u);
  ASSERT_EQ(v.d->mac_len, 16u);
  ASSERT_NE(v.d->auth_attributes, nullptr);
  const GCERT_CmsRecipient & r = v.d->recipients[0];
  Bytes cek(32);
  ASSERT_EQ(r.encrypted_key_len, 40u);
  ASSERT_EQ(gsec_aes_kw_unwrap(kek.data(), kek.size(), r.encrypted_key,
      r.encrypted_key_len, cek.data(), cek.size()), GSEC_OK);
  Bytes plain(v.d->encrypted_content_len);
  ASSERT_EQ(gsec_chacha20_poly1305_decrypt(cek.data(),
      v.d->content_algorithm.parameters + 2, v.d->auth_attributes,
      v.d->auth_attributes_len, v.d->encrypted_content,
      v.d->encrypted_content_len, plain.data(), v.d->mac), GSEC_OK);
  EXPECT_EQ(plain, content);
  EXPECT_EQ(open(m, kek_input(kek)).content, content);
  /* A tag, a nonce or the content changed. */
  const size_t spots[] = {
      offset_of(m, v.d->mac, v.d->mac_len),
      offset_of(m, v.d->content_algorithm.parameters, 14) + 2u,
      offset_of(m, v.d->encrypted_content, v.d->encrypted_content_len)};
  for (size_t at : spots) {
    Bytes bad = m;
    bad[at] ^= 1u;
    EXPECT_EQ(open(bad, kek_input(kek)).result, GCERT_ERR_MISMATCH) << at;
  }
  /* An authenticated attribute changed. The content type it names is the
   * message's too, and the two must agree before anything is decrypted, so
   * both are changed alike: only the tag can then tell. */
  Bytes both = m;
  size_t changed = 0;
  for (size_t at = 0; at + type.size() <= both.size(); at++) {
    if (std::equal(type.begin(), type.end(), both.begin() + at)) {
      both[at + type.size() - 1u] ^= 1u;
      changed++;
    }
  }
  ASSERT_EQ(changed, 2u);
  EXPECT_EQ(open(both, kek_input(kek)).result, GCERT_ERR_MISMATCH);
  /* A nonce of another length is not one. */
  Bytes bad = m;
  bad[offset_of(m, v.d->content_algorithm.parameters, 14)] = 0x05;
  EXPECT_EQ(open(bad, kek_input(kek)).result, GCERT_ERR_CORRUPT);
}

/* Bouncy Castle's AES-CCM messages: 12-octet nonces with the tag length left
 * to its DEFAULT of 12, and one with a 13-octet nonce, a 4-octet tag and an
 * authenticated content type. */
TEST(Envelope, OpensWhatBouncyCastleEncryptedWithAesCcm) {
  const Bytes message = load("message");
  const Bytes kek = load("kek");
  Who rsa("rsa"), p256("p256"), kem("mlkem512");
  GCERT_CmsDecryptInput password;
  std::memset(&password, 0, sizeof password);
  password.password = "a test password";
  password.password_len = 15;
  const struct {
    const char * file;
    GCERT_CmsDecryptInput in;
    unsigned weaknesses;
  } cases[] = {{"rsa", rsa.input(), 0}, {"p256", p256.input(), 0},
      {"kek", kek_input(kek), 0}, {"pwri", password, 0},
      {"mlkem512", kem.input(), 0},
      {"short-tag", kek_input(kek), GCERT_CMS_ENVELOPE_WEAK_TAG}};
  for (const auto & c : cases) {
    const Bytes m = load(std::string("to-ccm-") + c.file + ".der");
    const Opened o = open_tag(m, c.in, c.weaknesses != 0 ? 4 : 0);
    EXPECT_EQ(o.result, GCERT_OK) << c.file;
    EXPECT_EQ(open(m, c.in).result,
        c.weaknesses != 0 ? GCERT_ERR_LIMIT : GCERT_OK) << c.file;
    EXPECT_EQ(o.content, message) << c.file;
    View v(m);
    ASSERT_NE(v.d, nullptr);
    EXPECT_EQ(v.d->authenticated, 1) << c.file;
    EXPECT_EQ(v.d->weaknesses, c.weaknesses) << c.file;
  }
}

/* What is built is RFC 5084's: the parameters a 7-octet nonce and a 16-octet
 * tag, the authenticated attributes, as a SET OF, the other data. */
TEST(Envelope, AesCcmIsWhatRfc5084Says) {
  const Bytes kek(32, 0x6b), content(100, 0x2e);
  const Bytes type = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10,
      0x01, 0x04}; /* id-ct-TSTInfo: any type that is not id-data */
  const GCERT_CmsNewRecipient to = kek_to(kek);
  const struct {
    GCERT_CmsCipher cipher;
    size_t key_len;
    unsigned char arc;
  } ciphers[] = {{GCERT_CMS_AES_128_CCM, 16, 0x07},
      {GCERT_CMS_AES_192_CCM, 24, 0x1b}, {GCERT_CMS_AES_256_CCM, 32, 0x2f}};
  for (const auto & c : ciphers) {
    GCERT_CmsNewEnvelope n;
    std::memset(&n, 0, sizeof n);
    n.content = content.data();
    n.content_len = content.size();
    n.content_type = type.data();
    n.content_type_len = type.size();
    n.cipher = c.cipher;
    n.recipients = &to;
    n.recipient_count = 1;
    unsigned char * out = nullptr;
    size_t len = 0;
    ASSERT_EQ(gcert_cms_encrypt(nullptr, &n, &out, &len), GCERT_OK);
    const Bytes m(out, out + len);
    gcert_cms_encoding_free(nullptr, out);
    View v(m);
    ASSERT_NE(v.d, nullptr);
    EXPECT_EQ(v.d->authenticated, 1);
    EXPECT_EQ(v.d->version, 0u);
    EXPECT_EQ(v.d->weaknesses, 0u);
    Bytes oid = kAes128Ccm;
    oid.back() = c.arc;
    EXPECT_EQ(Bytes(v.d->content_algorithm.oid,
        v.d->content_algorithm.oid + v.d->content_algorithm.oid_len), oid);
    const Bytes parameters(v.d->content_algorithm.parameters,
        v.d->content_algorithm.parameters +
            v.d->content_algorithm.parameters_len);
    ASSERT_EQ(parameters.size(), 14u);
    const Bytes nonce(parameters.begin() + 4, parameters.begin() + 11);
    EXPECT_EQ(parameters, Node(0x30, {Node(0x04, nonce),
        Node(0x02, {16})}).der());
    ASSERT_EQ(v.d->mac_len, 16u);
    ASSERT_NE(v.d->auth_attributes, nullptr);
    const GCERT_CmsRecipient & r = v.d->recipients[0];
    Bytes cek(c.key_len);
    ASSERT_EQ(r.encrypted_key_len, c.key_len + 8u);
    ASSERT_EQ(gsec_aes_kw_unwrap(kek.data(), kek.size(), r.encrypted_key,
        r.encrypted_key_len, cek.data(), cek.size()), GSEC_OK);
    Bytes plain(v.d->encrypted_content_len);
    ASSERT_EQ(gsec_aes_ccm_decrypt(cek.data(), cek.size(), nonce.data(),
        nonce.size(), v.d->auth_attributes, v.d->auth_attributes_len,
        v.d->encrypted_content, v.d->encrypted_content_len, plain.data(),
        v.d->mac, v.d->mac_len), GSEC_OK);
    EXPECT_EQ(plain, content);
    EXPECT_EQ(open(m, kek_input(kek)).content, content);
    /* The content type named twice and changed alike: only the tag tells. */
    Bytes both = m;
    size_t changed = 0;
    for (size_t at = 0; at + type.size() <= both.size(); at++) {
      if (std::equal(type.begin(), type.end(), both.begin() + at)) {
        both[at + type.size() - 1u] ^= 1u;
        changed++;
      }
    }
    ASSERT_EQ(changed, 2u);
    EXPECT_EQ(open(both, kek_input(kek)).result, GCERT_ERR_MISMATCH);
  }
}

/* The message's content sealed again with this nonce and tag length, and
 * these parameters put on it, under the content key @p cek. */
Bytes seal_ccm(const Node & original, const Bytes & cek, const Bytes & text,
    const Bytes & nonce, size_t tag_len, const Node & parameters) {
  Node m = original;
  Bytes ct(text.size()), tag(tag_len);
  EXPECT_EQ(gsec_aes_ccm_encrypt(cek.data(), cek.size(), nonce.data(),
      nonce.size(), nullptr, 0, text.data(), text.size(), ct.data(),
      tag.data(), tag.size()), GSEC_OK);
  content_algorithm(m).kids[1] = parameters;
  content_of(m).value = ct;
  body(m).kids.back().value = tag;
  return m.der();
}

/* A message for a shared key, with its content key taken out. */
struct CcmMessage {
  Bytes kek = Bytes(32, 0x6b);
  Bytes cek = Bytes(16);
  Node node;
  CcmMessage() {
    const Bytes m = build(Bytes(4, 0), GCERT_CMS_AES_128_CCM, {kek_to(kek)});
    View v(m);
    EXPECT_EQ(gsec_aes_kw_unwrap(kek.data(), kek.size(),
        v.d->recipients[0].encrypted_key,
        v.d->recipients[0].encrypted_key_len, cek.data(), cek.size()),
        GSEC_OK);
    node = Node::parse(m);
  }
};

TEST(Envelope, AesCcmReadsEveryNonceAndTagLength) {
  const CcmMessage c;
  const Bytes text(40, 0x5c);
  for (size_t n = 7; n <= 13; n++) {
    const Bytes nonce(n, static_cast<unsigned char>(n));
    for (unsigned char tag : {4, 6, 8, 10, 12, 14, 16}) {
      /* DEFAULT 12: absent, and stated as BER allows. */
      std::vector<Node> forms = {
          Node(0x30, {Node(0x04, nonce), Node(0x02, {tag})})};
      if (tag == 12) {
        forms.push_back(Node(0x30, {Node(0x04, nonce)}));
      }
      for (const Node & parameters : forms) {
        const Bytes m = seal_ccm(c.node, c.cek, text, nonce, tag, parameters);
        EXPECT_EQ(open(m, kek_input(c.kek)).result,
            tag < 8 ? GCERT_ERR_LIMIT : GCERT_OK) << n << " " << (int)tag;
        const Opened o = open_tag(m, kek_input(c.kek), 4);
        EXPECT_EQ(o.result, GCERT_OK) << n << " " << (int)tag;
        EXPECT_EQ(o.content, text) << n << " " << (int)tag;
        View v(m);
        EXPECT_EQ(v.d->weaknesses,
            tag < 8 ? GCERT_CMS_ENVELOPE_WEAK_TAG : 0u) << (int)tag;
      }
    }
  }
}

TEST(Envelope, AesCcmParametersAreStrict) {
  const CcmMessage c;
  const Bytes text(40, 0x5c), nonce(12, 9);
  const Node octets(0x04, nonce);
  const auto with = [&](const Node & icv) {
    return Node(0x30, {octets, icv});
  };
  const std::pair<const char *, Node> cases[] = {
      {"nonce of 6", Node(0x30, {Node(0x04, Bytes(6, 9))})},
      {"nonce of 14", Node(0x30, {Node(0x04, Bytes(14, 9))})},
      {"empty nonce", Node(0x30, {Node(0x04, Bytes())})},
      {"no nonce", Node(0x30, {Node(0x02, {12})})},
      {"empty sequence", Node(0x30, std::initializer_list<Node>{})},
      {"not a sequence", octets},
      {"a set", Node(0x31, {octets})},
      {"nonce of another type", Node(0x30, {Node(0x0c, nonce)})},
      {"ICV negative", with(Node(0x02, {0xf0}))},
      {"ICV with a leading zero", with(Node(0x02, {0x00, 0x0c}))},
      {"ICV empty", with(Node(0x02, Bytes()))},
      {"ICV enumerated", with(Node(0x0a, {12}))},
      {"a third member", Node(0x30, {octets, Node(0x02, {12}),
          Node(0x02, {12})})}};
  /* Sealed as a lax reader would take it, with a 12-octet tag. The limit on
   * short tags is out of the way, so that only the parameters can refuse. */
  for (const auto & one : cases) {
    const Bytes m = seal_ccm(c.node, c.cek, text, nonce, 12, one.second);
    EXPECT_EQ(open_tag(m, kek_input(c.kek), 1).result, GCERT_ERR_CORRUPT)
        << one.first;
  }
  /* A length RFC 5084 does not name, with a tag of just that length, so that
   * no later check of the tag's length can be what refuses it. 268 is given
   * both its own length and that of its first octet. */
  const struct {
    Bytes icv;
    size_t mac;
  } lengths[] = {{{0}, 0}, {{1}, 1}, {{2}, 2}, {{3}, 3}, {{5}, 5}, {{7}, 7},
      {{9}, 9}, {{11}, 11}, {{13}, 13}, {{15}, 15}, {{17}, 17}, {{18}, 18},
      {{0x01, 0x0c}, 268}, {{0x01, 0x0c}, 1}, {{0x01, 0x0c}, 12}};
  for (const auto & one : lengths) {
    Node changed = Node::parse(seal_ccm(c.node, c.cek, text, nonce, 12,
        with(Node(0x02, one.icv))));
    body(changed).kids.back().value.resize(one.mac, 0);
    EXPECT_EQ(open_tag(changed.der(), kek_input(c.kek), 1).result,
        GCERT_ERR_CORRUPT) << (int)one.icv.back() << " " << one.mac;
  }
  Node m = Node::parse(seal_ccm(c.node, c.cek, text, nonce, 12,
      Node(0x30, {octets})));
  content_algorithm(m).kids.pop_back();
  EXPECT_EQ(open(m.der(), kek_input(c.kek)).result, GCERT_ERR_CORRUPT);
  /* A tag of another length than the parameters say. */
  for (size_t given : {0u, 10u, 11u, 13u, 16u}) {
    Node changed = Node::parse(seal_ccm(c.node, c.cek, text, nonce, 12,
        Node(0x30, {octets})));
    body(changed).kids.back().value.resize(given, 0);
    EXPECT_EQ(open(changed.der(), kek_input(c.kek)).result,
        GCERT_ERR_CORRUPT) << given;
  }
}

/* The content algorithm is not authenticated, so a message sent with a 16-octet
 * GCM tag can be made to ask for a CCM tag of 4: the least accepted is what
 * stands against that. */
TEST(Envelope, ARelabeledGcmMessageIsHeldToTheShortestTag) {
  const Bytes kek(32, 0x6b), content(40, 0x2e);
  Node m = Node::parse(build(content, GCERT_CMS_AES_128_GCM, {kek_to(kek)}));
  const Bytes nonce = content_algorithm(m).kids[1].kids[0].value;
  content_algorithm(m).kids[0].value = kAes128Ccm;
  for (unsigned char tag : {4, 6, 8}) {
    Node changed = m;
    content_algorithm(changed).kids[1] = Node(0x30,
        {Node(0x04, nonce), Node(0x02, {tag})});
    body(changed).kids.back().value.resize(tag);
    const Bytes relabeled = changed.der();
    View v(relabeled);
    ASSERT_NE(v.d, nullptr);
    EXPECT_EQ(v.d->weaknesses,
        tag < 8 ? GCERT_CMS_ENVELOPE_WEAK_TAG : 0u) << (int)tag;
    GCERT_CmsDecryptInput in = kek_input(kek);
    in.flags = GCERT_CMS_DECRYPT_AUTHENTICATED_ONLY;
    /* Refused for its length by default; let through, it fails as any forgery
     * does. */
    EXPECT_EQ(open(relabeled, in).result,
        tag < 8 ? GCERT_ERR_LIMIT : GCERT_ERR_MISMATCH) << (int)tag;
    EXPECT_EQ(open_tag(relabeled, in, 4).result, GCERT_ERR_MISMATCH)
        << (int)tag;
  }
}

/* The least tag accepted is the caller's: 0 is the default of 8, and it may be
 * raised above what RFC 5084 recommends. */
TEST(Envelope, TheShortestContentTagAccepted) {
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  EXPECT_EQ(limits.min_cms_tag_len, 8u);
  const CcmMessage c;
  const Bytes text(40, 0x5c), nonce(12, 9);
  const auto sealed = [&](unsigned char tag) {
    return seal_ccm(c.node, c.cek, text, nonce, tag,
        Node(0x30, {Node(0x04, nonce), Node(0x02, {tag})}));
  };
  const GCERT_CmsDecryptInput in = kek_input(c.kek);
  EXPECT_EQ(open_tag(sealed(6), in, 0).result, GCERT_ERR_LIMIT);
  EXPECT_EQ(open_tag(sealed(8), in, 0).result, GCERT_OK);
  EXPECT_EQ(open_tag(sealed(4), in, 6).result, GCERT_ERR_LIMIT);
  EXPECT_EQ(open_tag(sealed(6), in, 6).result, GCERT_OK);
  EXPECT_EQ(open_tag(sealed(12), in, 16).result, GCERT_ERR_LIMIT);
  EXPECT_EQ(open_tag(sealed(16), in, 16).result, GCERT_OK);
  EXPECT_EQ(open_tag(sealed(16), in, 17).result, GCERT_ERR_LIMIT);
  /* The other AEAD ciphers are held to it alike. */
  for (GCERT_CmsCipher cipher :
      {GCERT_CMS_AES_256_GCM, GCERT_CMS_CHACHA20_POLY1305}) {
    const Bytes m = build(text, cipher, {kek_to(c.kek)});
    EXPECT_EQ(open_tag(m, in, 16).result, GCERT_OK);
    EXPECT_EQ(open_tag(m, in, 17).result, GCERT_ERR_LIMIT);
  }
  /* EnvelopedData has no tag to measure. */
  EXPECT_EQ(open_tag(build(text, GCERT_CMS_AES_256_CBC, {kek_to(c.kek)}), in,
      16).result, GCERT_OK);
}

/* A 13-octet nonce leaves a 2-octet length field: 65535 octets, no more. */
TEST(Envelope, AesCcmContentFitsItsNoncesLengthField) {
  const CcmMessage c;
  const Bytes nonce(13, 1), text(65535, 0x11);
  const Node parameters(0x30, {Node(0x04, nonce)});
  const Bytes m = seal_ccm(c.node, c.cek, text, nonce, 12, parameters);
  EXPECT_EQ(open(m, kek_input(c.kek)).content, text);
  Node longer = Node::parse(m);
  content_of(longer).value.push_back(0);
  EXPECT_EQ(open(longer.der(), kek_input(c.kek)).result, GCERT_ERR_CORRUPT);
}

}  // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
