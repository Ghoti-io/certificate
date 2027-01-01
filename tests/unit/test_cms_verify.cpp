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
 * Verifying and building CMS SignedData: round trips under every key kind,
 * messages OpenSSL made, messages assembled here that break one rule each, and
 * tampering.
 */

#include "test_helpers.h"

#include "../ber_build.h"
#include "../../src/cms/cms_int.h"
extern "C" {
#include "../../src/core/digest_int.h"
#include "../../src/der/der_int.h"
#include "../../src/key/key_int.h"
}

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/der.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/sha1.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha512.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace berbuild;

namespace {

Bytes read_file(const std::string & path) {
  std::ifstream in(gsectest::data_dir() + "/" + path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes text(const std::string & s) { return Bytes(s.begin(), s.end()); }

/* A test key and its certificate. */
struct Id {
  Bytes cert;
  std::shared_ptr<GCERT_Key> key;
  GCERT_X509 view;
};

Id load(const std::string & key, const std::string & cert) {
  Id id;
  const Bytes pem = read_file(key);
  GCERT_Key * k = nullptr;
  EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0,
                nullptr, &k), GCERT_OK) << key;
  id.key = std::shared_ptr<GCERT_Key>(k, gcert_key_free);
  id.cert = read_file(cert);
  EXPECT_EQ(gcert_x509_parse(id.cert.data(), id.cert.size(), &id.view), GCERT_OK) << cert;
  return id;
}

Id plain(const std::string & name) {
  return load("keys/" + name + ".pk8.pem", "keys/" + name + ".cert.der");
}

struct Free {
  void operator()(GCERT_Cms * c) const { gcert_cms_free(c); }
};
typedef std::unique_ptr<GCERT_Cms, Free> Cms;

Cms parse(const Bytes & in) {
  GCERT_Cms * cms = nullptr;
  EXPECT_EQ(gcert_cms_parse(nullptr, in.data(), in.size(), 0, nullptr, &cms), GCERT_OK);
  return Cms(cms);
}

GCERT_CmsSignerReport verify(const Bytes & message,
    const GCERT_CmsVerifyInput * input = nullptr, size_t index = 0) {
  GCERT_CmsSignerReport report;
  Cms cms = parse(message);
  std::memset(&report, 0xaa, sizeof report);
  if (cms == nullptr) {
    return GCERT_CmsSignerReport{};
  }
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), index, input, &report), GCERT_OK);
  /* The certificate points into the message, which goes away here. */
  if (report.certificate != nullptr) {
    static Bytes kept;
    kept.assign(report.certificate, report.certificate + report.certificate_len);
    report.certificate = kept.data();
  }
  return report;
}

GCERT_CmsVerifyInput detached(const Bytes & content) {
  GCERT_CmsVerifyInput in = {};
  in.content = content.empty() ? static_cast<const void *>("") : content.data();
  in.content_len = content.size();
  return in;
}

#define EXPECT_GOOD(r)                                              \
  do {                                                              \
    EXPECT_EQ((r).signature, GCERT_CMS_SIGNATURE_VERIFIES);         \
    EXPECT_EQ((r).integrity, GCERT_CMS_INTEGRITY_INTACT);           \
    EXPECT_EQ((r).problems, 0u);                                    \
  } while (0)

/* ---- building with the library ----------------------------------------- */

GCERT_CmsNewSigner signer_of(const Id & id) {
  GCERT_CmsNewSigner s = {};
  s.certificate = id.cert.data();
  s.certificate_len = id.cert.size();
  s.key = id.key.get();
  return s;
}

GCERT_CmsNewMessage message_of(const Bytes & content,
    const GCERT_CmsNewSigner * signers, size_t count, bool is_detached = false) {
  GCERT_CmsNewMessage m = {};
  m.content.data = content.data();
  m.content.data_len = content.size();
  m.content.detached = is_detached;
  m.signers = signers;
  m.signer_count = count;
  return m;
}

GCERT_Result build(const GCERT_CmsNewMessage & m, Bytes * out) {
  unsigned char * p = reinterpret_cast<unsigned char *>(1);
  size_t n = 99;
  GCERT_Result r = gcert_cms_sign(nullptr, &m, &p, &n);
  if (r != GCERT_OK) {
    EXPECT_EQ(p, nullptr);
    EXPECT_EQ(n, 0u);
    out->clear();
    return r;
  }
  out->assign(p, p + n);
  gcert_cms_encoding_free(nullptr, p);
  return r;
}

const Bytes kContent = text("The quick brown fox signs the lazy dog.\n");

/* Every key kind, attached and detached, with and without attributes. */
TEST(CmsRoundTrip, EveryKeyKind) {
  struct Case {
    std::string key, cert;
    uint32_t hash;
  };
  const std::vector<Case> cases = {
      {"keys/rsa.pk8.pem", "keys/rsa.cert.der", GSEC_RSA_SHA256},
      {"keys/p256.pk8.pem", "keys/p256.cert.der", GSEC_RSA_SHA256},
      {"keys/p384.pk8.pem", "keys/p384.cert.der", GSEC_RSA_SHA384},
      {"keys/p521.pk8.pem", "keys/p521.cert.der", GSEC_RSA_SHA512},
      {"keys/ed25519.pk8.pem", "keys/ed25519.cert.der", GSEC_RSA_SHA512},
      {"mldsa/mldsa44.seed.pem", "mldsa/mldsa44-ca.der", GSEC_RSA_SHA512},
      {"mldsa/mldsa65.seed.pem", "mldsa/mldsa65-ca.der", GSEC_RSA_SHA512},
      {"mldsa/mldsa87.seed.pem", "mldsa/mldsa87-ca.der", GSEC_RSA_SHA512},
      {"slhdsa/sha2-128f.key.pem", "slhdsa/sha2-128f-ca.der", GSEC_RSA_SHA256},
      {"slhdsa/sha2-192f.key.pem", "slhdsa/sha2-192f-ca.der", GSEC_RSA_SHA512},
      {"slhdsa/shake-128f.key.pem", "slhdsa/shake-128f-ca.der", GSEC_RSA_SHAKE128},
      {"slhdsa/shake-192f.key.pem", "slhdsa/shake-192f-ca.der", GSEC_RSA_SHAKE256},
  };
  for (const Case & c : cases) {
    SCOPED_TRACE(c.key);
    const Id id = load(c.key, c.cert);
    for (int variant = 0; variant < 4; variant++) {
      SCOPED_TRACE(variant);
      GCERT_CmsNewSigner s = signer_of(id);
      const bool is_detached = (variant & 1) != 0;
      if ((variant & 2) != 0) {
        s.flags = GCERT_CMS_SIGN_NO_ATTRIBUTES;
      }
      const GCERT_CmsNewMessage m = message_of(kContent, &s, 1, is_detached);
      Bytes out;
      ASSERT_EQ(build(m, &out), GCERT_OK);
      const GCERT_CmsVerifyInput in = detached(kContent);
      GCERT_CmsSignerReport r = verify(out, is_detached ? &in : nullptr);
      EXPECT_GOOD(r);
      EXPECT_EQ(r.hash, c.hash);
      EXPECT_EQ(r.key, id.view.key);
      EXPECT_EQ(r.weaknesses, 0u);
      /* The SLH-DSA certificates here are CAs', whose keyUsage does not
       * allow signing a message. */
      const bool usage = id.view.key_usage_set &&
          (id.view.key_usage & (GCERT_X509_KU_DIGITAL_SIGNATURE |
              GCERT_X509_KU_CONTENT_COMMITMENT)) == 0;
      EXPECT_EQ(r.notes, usage ? GCERT_CMS_NOTE_KEY_USAGE : 0u);
      EXPECT_EQ(r.has_signing_certificate_v2, (variant & 2) == 0);
      EXPECT_EQ(r.has_algorithm_protection, (variant & 2) == 0);
      EXPECT_EQ(Bytes(r.certificate, r.certificate + r.certificate_len), id.cert);

      /* Other content, of the same length. */
      Bytes other = kContent;
      other[0] ^= 1;
      if (is_detached) {
        const GCERT_CmsVerifyInput wrong = detached(other);
        r = verify(out, &wrong);
        if ((variant & 2) != 0) {
          EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_FAILS);
          EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
        } else {
          EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
          EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_ALTERED);
          EXPECT_EQ(r.problems, 0u);
        }
      }

      /* One bit of the signature. */
      Bytes bad = out;
      {
        Cms cms = parse(out);
        const GCERT_CmsSigner & parsed = gcert_cms_signed_data(cms.get())->signers[0];
        const Bytes sig(parsed.signature, parsed.signature + parsed.signature_len);
        auto at = std::search(bad.begin(), bad.end(), sig.begin(), sig.end());
        ASSERT_NE(at, bad.end());
        at[sig.size() / 2] ^= 0x04;
      }
      r = verify(bad, is_detached ? &in : nullptr);
      EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_FAILS);
      EXPECT_NE(r.problems & GCERT_CMS_PROBLEM_BAD_SIGNATURE, 0u);
    }
  }
}

TEST(CmsRoundTrip, PssKeyIdAndHashes) {
  const Id id = plain("rsa");
  for (uint32_t hash : {GSEC_RSA_SHA256, GSEC_RSA_SHA384, GSEC_RSA_SHA512}) {
    for (unsigned flags : {0u, GCERT_CMS_SIGN_PSS, GCERT_CMS_SIGN_BY_KEY_ID}) {
      if ((flags & GCERT_CMS_SIGN_BY_KEY_ID) != 0 && id.view.ski_len == 0) {
        continue;
      }
      GCERT_CmsNewSigner s = signer_of(id);
      s.hash = hash;
      s.flags = flags;
      const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
      Bytes out;
      ASSERT_EQ(build(m, &out), GCERT_OK);
      const GCERT_CmsSignerReport r = verify(out);
      EXPECT_GOOD(r);
      EXPECT_EQ(r.hash, hash);
      EXPECT_EQ(r.pss, (flags & GCERT_CMS_SIGN_PSS) != 0 ? 1 : 0);
    }
  }
}

TEST(CmsRoundTrip, DigestOfDetachedContent) {
  const Id id = plain("p256");
  unsigned char digest[32];
  ASSERT_EQ(gsec_sha256(kContent.data(), kContent.size(), digest), GSEC_OK);
  GCERT_CmsNewSigner s = signer_of(id);
  GCERT_CmsNewMessage m = {};
  m.content.digest = digest;
  m.content.digest_len = 32;
  m.content.digest_hash = GSEC_RSA_SHA256;
  m.content.detached = 1;
  m.signers = &s;
  m.signer_count = 1;
  Bytes out;
  ASSERT_EQ(build(m, &out), GCERT_OK);
  GCERT_CmsVerifyInput in = {};
  in.content_digest = digest;
  in.content_digest_len = 32;
  in.content_hash = GSEC_RSA_SHA256;
  EXPECT_GOOD(verify(out, &in));
  const GCERT_CmsVerifyInput whole = detached(kContent);
  EXPECT_GOOD(verify(out, &whole));

  GCERT_CmsSignerReport r = verify(out);
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_VERIFIES);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
  EXPECT_EQ(r.problems, GCERT_CMS_PROBLEM_CONTENT_MISSING);

  unsigned char long_digest[64];
  ASSERT_EQ(gsec_sha512(kContent.data(), kContent.size(), long_digest), GSEC_OK);
  in.content_digest = long_digest;
  in.content_digest_len = 64;
  in.content_hash = GSEC_RSA_SHA512;
  r = verify(out, &in);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
  EXPECT_EQ(r.problems, GCERT_CMS_PROBLEM_CONTENT_OTHER_DIGEST);
  /* What was given was not looked at, so there is no answer about it. */
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_NOT_CHECKED);

  /* Arguments that do not go together. */
  Cms cms = parse(out);
  in.content_digest_len = 32;
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 0, &in, &r), GCERT_ERR_INVALID);
  in = detached(kContent);
  in.content_digest = digest;
  in.content_digest_len = 32;
  in.content_hash = GSEC_RSA_SHA256;
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 0, &in, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 1, nullptr, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_cms_verify_signer(nullptr, 0, nullptr, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 0, nullptr, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_NOT_CHECKED);
}

TEST(CmsRoundTrip, ContentGivenForAMessageThatCarriesIt) {
  const Id id = plain("ed25519");
  GCERT_CmsNewSigner s = signer_of(id);
  Bytes out;
  ASSERT_EQ(build(message_of(kContent, &s, 1), &out), GCERT_OK);
  /* The caller's own file, and a message that brought another content: a
   * good signature of the message is not one of the file. */
  for (const Bytes & given : {kContent, text("something else")}) {
    const GCERT_CmsVerifyInput in = detached(given);
    const GCERT_CmsSignerReport r = verify(out, &in);
    EXPECT_EQ(r.problems, GCERT_CMS_PROBLEM_CONTENT_CONFLICT);
    EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
    EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_NOT_CHECKED);
  }
}

TEST(CmsRoundTrip, SeveralSignersAndOtherThings) {
  const Id rsa = plain("rsa");
  const Id ec = plain("p256");
  const Id ed = plain("ed25519");
  GCERT_CmsNewSigner s[3] = {signer_of(rsa), signer_of(ec), signer_of(ed)};
  s[1].has_signing_time = 1;
  s[1].signing_time = 1700000000;
  GCERT_CmsNewMessage m = message_of(kContent, s, 3);
  const GCERT_CmsValue extra[2] = {{rsa.cert.data(), rsa.cert.size()},
      {ec.cert.data(), ec.cert.size()}};
  const Bytes crl = read_file("cms/crl.der");
  const GCERT_CmsValue crls[1] = {{crl.data(), crl.size()}};
  const Bytes ocsp = read_file("certs/rev-ocsp-good.der");
  const GCERT_CmsValue responses[1] = {{ocsp.data(), ocsp.size()}};
  m.certificates = extra;
  m.certificate_count = 2;
  m.crls = crls;
  m.crl_count = 1;
  m.ocsp_responses = responses;
  m.ocsp_response_count = 1;
  Bytes out;
  ASSERT_EQ(build(m, &out), GCERT_OK);
  Cms cms = parse(out);
  const GCERT_CmsSignedData * d = gcert_cms_signed_data(cms.get());
  EXPECT_EQ(d->version, 5u);
  EXPECT_EQ(d->version_expected, 5u);
  ASSERT_EQ(d->signer_count, 3u);
  EXPECT_EQ(d->certificate_count, 3u); /* each once */
  ASSERT_EQ(d->revocation_count, 2u);
  int timed = 0;
  for (size_t i = 0; i < 3; i++) {
    const GCERT_CmsSignerReport r = verify(out, nullptr, i);
    EXPECT_GOOD(r);
    if (d->signers[i].has_signing_time) {
      EXPECT_EQ(d->signers[i].signing_time, 1700000000);
      timed++;
    }
  }
  EXPECT_EQ(timed, 1);

  /* The output is in DER: reading and re-ordering it changes nothing, and it
   * verifies with the signed attributes exactly as sent. */
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(d->signers[i].signed_attributes_der, 1);
  }
}

TEST(CmsRoundTrip, ContentTypeOtherThanData) {
  const Id id = plain("p256");
  const Bytes type = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04};
  GCERT_CmsNewSigner s = signer_of(id);
  GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  m.content.type = type.data();
  m.content.type_len = type.size();
  Bytes out;
  ASSERT_EQ(build(m, &out), GCERT_OK);
  EXPECT_GOOD(verify(out));
  Cms cms = parse(out);
  EXPECT_EQ(gcert_cms_signed_data(cms.get())->version, 3u);
  s.flags = GCERT_CMS_SIGN_NO_ATTRIBUTES;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
}

/* ---- signing elsewhere -------------------------------------------------- */

struct Elsewhere {
  const GCERT_Key * key;
  GCERT_SigScheme scheme;
  GCERT_Result fail;
  bool wrong;
  unsigned calls;
};

GCERT_Result sign_elsewhere(void * context, const GCERT_CmsSignRequest * request,
    void * signature, size_t capacity, size_t * signature_len) {
  Elsewhere * e = static_cast<Elsewhere *>(context);
  e->calls++;
  if (e->fail != GCERT_OK) {
    return e->fail;
  }
  Bytes digest(request->digest, request->digest + request->digest_len);
  if (e->wrong) {
    digest[0] ^= 1;
  }
  return gcert_key_sign_digest(e->key, e->scheme, digest.data(), digest.size(),
      signature, capacity, signature_len);
}

/* Every hash under every key that takes it: read back, the signature verifies
 * and names the hash. */
TEST(CmsRoundTrip, EveryHash) {
  const uint32_t hashes[] = {GSEC_RSA_SHA224, GSEC_RSA_SHA256,
      GSEC_RSA_SHA384, GSEC_RSA_SHA512, GSEC_RSA_SHA3_224, GSEC_RSA_SHA3_256,
      GSEC_RSA_SHA3_384, GSEC_RSA_SHA3_512, GSEC_RSA_SHAKE128,
      GSEC_RSA_SHAKE256};
  struct Case {
    Id id;
    unsigned flags;
  };
  const std::vector<Case> cases = {{plain("rsa"), 0},
      {plain("rsa"), GCERT_CMS_SIGN_PSS}, {plain("p256"), 0},
      {plain("p521"), 0},
      {load("mldsa/mldsa44.seed.pem", "mldsa/mldsa44-ca.der"), 0},
      {load("slhdsa/shake-128f.key.pem", "slhdsa/shake-128f-ca.der"), 0}};
  for (const Case & c : cases) {
    for (uint32_t hash : hashes) {
      SCOPED_TRACE(std::to_string(c.id.view.key) + " " + std::to_string(hash));
      const bool shake = hash == GSEC_RSA_SHAKE128 || hash == GSEC_RSA_SHAKE256;
      const bool narrow = hash == GSEC_RSA_SHA224 || hash == GSEC_RSA_SHA3_224;
      GCERT_CmsNewSigner s = signer_of(c.id);
      s.hash = hash;
      s.flags = c.flags;
      const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
      Bytes out;
      /* RSA signs with a SHAKE only as RSASSA-PSS-SHAKE, and no ML-DSA or
       * SLH-DSA key takes a digest under 256 bits. */
      if ((c.id.view.key == GCERT_X509_RSA && shake && c.flags == 0) ||
          (gcert_cms_pq_digest_min(c.id.view.key) != 0 && narrow)) {
        EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
        continue;
      }
      ASSERT_EQ(build(m, &out), GCERT_OK);
      const GCERT_CmsSignerReport r = verify(out);
      EXPECT_GOOD(r);
      EXPECT_EQ(r.hash, hash);
      EXPECT_EQ(r.pss, c.id.view.key == GCERT_X509_RSA &&
          (c.flags != 0 || shake) ? 1 : 0);
    }
  }
}

/* The certificate's hash follows the signer's digest where that is one of
 * SHA-2's three, and is the SHA-2 of its strength where not. */
TEST(CmsSign, TheSigningCertificateHash) {
  const Id id = plain("p256");
  const Bytes wide = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
      0x02, 0x03};
  const struct {
    uint32_t hash;
    ptrdiff_t named; /* how often id-sha512 stands in the message */
  } cases[] = {{GSEC_RSA_SHA224, 0}, {GSEC_RSA_SHA3_224, 0},
      {GSEC_RSA_SHA3_256, 0}, {GSEC_RSA_SHAKE128, 0}, {GSEC_RSA_SHA3_384, 1},
      {GSEC_RSA_SHA3_512, 1}, {GSEC_RSA_SHAKE256, 1}};
  for (const auto & c : cases) {
    SCOPED_TRACE(c.hash);
    GCERT_CmsNewSigner s = signer_of(id);
    s.hash = c.hash;
    const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
    Bytes out;
    ASSERT_EQ(build(m, &out), GCERT_OK);
    ptrdiff_t named = 0;
    for (auto at = out.begin();
         (at = std::search(at, out.end(), wide.begin(), wide.end())) != out.end();
         ++at) {
      named++;
    }
    EXPECT_EQ(named, c.named);
    EXPECT_GOOD(verify(out));
  }
}

TEST(CmsSignElsewhere, CallbackAndTwoPhases) {
  const Id id = plain("rsa");
  Elsewhere e = {id.key.get(), GCERT_SIG_RSA_PKCS1_SHA256, GCERT_OK, false, 0};
  GCERT_CmsNewSigner s = signer_of(id);
  s.key = nullptr;
  s.sign = sign_elsewhere;
  s.sign_context = &e;
  GCERT_CmsNewMessage m = message_of(kContent, &s, 1, true);
  const GCERT_CmsVerifyInput in = detached(kContent);
  Bytes out;
  ASSERT_EQ(build(m, &out), GCERT_OK);
  EXPECT_EQ(e.calls, 1u);
  EXPECT_GOOD(verify(out, &in));

  /* What the callback returns comes back, and a signature over something
   * else is not handed out. */
  e.fail = GCERT_ERR_IO;
  EXPECT_EQ(build(m, &out), GCERT_ERR_IO);
  e.fail = GCERT_OK;
  e.wrong = true;
  EXPECT_EQ(build(m, &out), GCERT_ERR_MISMATCH);

  /* Two phases. */
  s.sign = nullptr;
  s.sign_context = nullptr;
  s.has_signing_time = 1;
  s.signing_time = 1700000001;
  unsigned char * attributes = nullptr;
  size_t n = 0;
  unsigned char digest[64];
  size_t digest_len = 0;
  ASSERT_EQ(gcert_cms_signed_attributes(nullptr, &m.content, &s, &attributes, &n,
                digest, &digest_len), GCERT_OK);
  ASSERT_EQ(digest_len, 32u);
  unsigned char check[32];
  ASSERT_EQ(gsec_sha256(attributes, n, check), GSEC_OK);
  EXPECT_EQ(std::memcmp(check, digest, 32), 0);
  EXPECT_EQ(attributes[0], 0x31);
  Bytes signature(512);
  size_t signature_len = 0;
  ASSERT_EQ(gcert_key_sign_digest(id.key.get(), GCERT_SIG_RSA_PKCS1_SHA256, digest,
                digest_len, signature.data(), signature.size(), &signature_len), GCERT_OK);
  s.signature = signature.data();
  s.signature_len = signature_len;
  ASSERT_EQ(build(m, &out), GCERT_OK);
  EXPECT_GOOD(verify(out, &in));
  {
    Cms cms = parse(out);
    const GCERT_CmsSigner & p = gcert_cms_signed_data(cms.get())->signers[0];
    EXPECT_EQ(Bytes(p.signed_input, p.signed_input + p.signed_input_len),
        Bytes(attributes, attributes + n));
  }
  gcert_cms_encoding_free(nullptr, attributes);
  /* A changed signer no longer matches the signature. */
  s.signing_time++;
  EXPECT_EQ(build(m, &out), GCERT_ERR_MISMATCH);
}

TEST(CmsSign, ArgumentsThatAreRefused) {
  const Id rsa = plain("rsa");
  const Id ec = plain("p256");
  const Id ed = plain("ed25519");
  Bytes out;
  GCERT_CmsNewSigner s = signer_of(rsa);
  GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  EXPECT_EQ(build(m, &out), GCERT_OK);

  m.signer_count = 0;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  m.signer_count = 1;

  s.key = ec.key.get();
  EXPECT_EQ(build(m, &out), GCERT_ERR_MISMATCH);
  s.key = nullptr;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s = signer_of(rsa);
  s.signature = kContent.data();
  s.signature_len = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID); /* two sources */

  s = signer_of(rsa);
  s.hash = GSEC_RSA_SHA1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
  s.hash = GSEC_RSA_MD5;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
  s = signer_of(ed);
  s.hash = GSEC_RSA_SHA256;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
  s = signer_of(ec);
  s.flags = GCERT_CMS_SIGN_PSS;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s.flags = 0x80000000u;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);

  /* ML-DSA-87 takes no digest shorter than 512 bits. */
  const Id pq = load("mldsa/mldsa87.seed.pem", "mldsa/mldsa87-ca.der");
  s = signer_of(pq);
  s.hash = GSEC_RSA_SHA256;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);

  /* Attributes the library writes, a repeat, and a value that is not DER. */
  s = signer_of(ec);
  const Bytes kDigestType = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
  const Bytes kOther = {0x2a, 0x03};
  const Bytes value = octets(Bytes{1, 2});
  const Bytes not_der = open_tlv(0x30, Bytes{});
  GCERT_CmsNewAttribute a[2] = {
      {kDigestType.data(), kDigestType.size(), value.data(), value.size()},
      {kOther.data(), kOther.size(), value.data(), value.size()}};
  s.signed_attributes = a;
  s.signed_attribute_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s.signed_attributes = a + 1;
  EXPECT_EQ(build(m, &out), GCERT_OK);
  EXPECT_GOOD(verify(out));
  a[0] = a[1];
  s.signed_attributes = a;
  s.signed_attribute_count = 2;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s.signed_attribute_count = 1;
  a[0].value = not_der.data();
  a[0].value_len = not_der.size();
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s.signed_attributes = nullptr;
  s.signed_attribute_count = 0;
  s.unsigned_attributes = a; /* BER is taken where nothing is signed over it */
  s.unsigned_attribute_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_OK);
  EXPECT_GOOD(verify(out));
  a[0].value_len = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);

  /* A certificate that is not one. */
  s = signer_of(ec);
  const Bytes junk = text("junk");
  const GCERT_CmsValue bad[1] = {{junk.data(), junk.size()}};
  m.certificates = bad;
  m.certificate_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  m.certificate_count = 0;
  m.certificates = nullptr;
  s.certificate = junk.data();
  s.certificate_len = junk.size();
  EXPECT_NE(build(m, &out), GCERT_OK);

  /* A digest only stands for content that is left out. */
  s = signer_of(ec);
  unsigned char digest[32] = {};
  m = message_of(kContent, &s, 1);
  m.content.data = nullptr;
  m.content.data_len = 0;
  m.content.digest = digest;
  m.content.digest_len = 32;
  m.content.digest_hash = GSEC_RSA_SHA256;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  m.content.detached = 1;
  s.hash = GSEC_RSA_SHA512;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  /* Only the digest's own length is taken: one longer than any digest would
   * overrun what it is copied into. */
  s.hash = 0;
  const unsigned char longer[80] = {};
  m.content.digest = longer;
  for (size_t len : {31u, 33u, 65u, 80u}) {
    m.content.digest_len = len;
    EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID) << len;
  }
  m.content.digest = digest;
  m.content.digest_len = 32;
  EXPECT_EQ(build(m, &out), GCERT_OK);
  s = signer_of(ed);
  m.content.digest_hash = GSEC_RSA_SHA256;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
}

struct Failing {
  size_t left;
  size_t live;
};

void * failing_calloc(void * context, size_t n, size_t size) {
  Failing * f = static_cast<Failing *>(context);
  if (f->left == 0) {
    return nullptr;
  }
  f->left--;
  f->live++;
  return std::calloc(n, size);
}

void failing_free(void * context, void * p) {
  if (p != nullptr) {
    static_cast<Failing *>(context)->live--;
    std::free(p);
  }
}

TEST(CmsSign, EveryAllocationFailure) {
  const Id id = plain("p256");
  GCERT_CmsNewSigner s = signer_of(id);
  const Bytes type = {0x2a, 0x03};
  const Bytes value = octets(Bytes{1});
  GCERT_CmsNewAttribute a = {type.data(), type.size(), value.data(), value.size()};
  s.unsigned_attributes = &a;
  s.unsigned_attribute_count = 1;
  const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  Bytes signed_message;
  ASSERT_EQ(build(m, &signed_message), GCERT_OK);
  for (int which = 0; which < 3; which++) {
    bool done = false;
    for (size_t budget = 0; budget < 2000 && !done; budget++) {
      Failing f = {budget, 0};
      GCERT_Allocator allocator = {};
      allocator.ctx = &f;
      allocator.calloc_fn = failing_calloc;
      allocator.free_fn = failing_free;
      unsigned char * out = nullptr;
      size_t n = 0;
      GCERT_Result r = which == 0
          ? gcert_cms_sign(&allocator, &m, &out, &n)
          : which == 1
          ? gcert_cms_add_unsigned_attribute(&allocator, signed_message.data(),
                signed_message.size(), 0, &a, nullptr, &out, &n)
          : gcert_cms_signed_attributes(&allocator, &m.content, &s, &out, &n,
                nullptr, nullptr);
      if (r == GCERT_OK) {
        done = true;
        gcert_cms_encoding_free(&allocator, out);
      } else {
        ASSERT_EQ(r, GCERT_ERR_OOM) << which << " " << budget;
        ASSERT_EQ(out, nullptr);
      }
      ASSERT_EQ(f.live, 0u) << which << " " << budget;
    }
    EXPECT_TRUE(done) << which;
  }
}

/* ---- unsigned attributes and what is carried ---------------------------- */

const Bytes kOidTimestamp = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e};
const Bytes kOidArchival = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x2f, 0x01, 0x01, 0x08};

GCERT_Result add(const Bytes & message, size_t signer,
    const GCERT_CmsNewAttribute & a, Bytes * out) {
  unsigned char * p = nullptr;
  size_t n = 0;
  GCERT_Result r = gcert_cms_add_unsigned_attribute(nullptr, message.data(),
      message.size(), signer, &a, nullptr, &p, &n);
  if (r == GCERT_OK) {
    out->assign(p, p + n);
  }
  gcert_cms_encoding_free(nullptr, p);
  return r;
}

size_t timestamps(const GCERT_CmsSigner & s) {
  size_t cursor = 0;
  size_t n = 0;
  const GCERT_CmsAttribute * a = nullptr;
  while (gcert_cms_signature_timestamp_next(&s, &cursor, &a) == GCERT_OK) {
    EXPECT_EQ(a->value_count, 1u);
    n++;
  }
  return n;
}

TEST(CmsUnsigned, AddedAfterwards) {
  const Id rsa = plain("rsa");
  const Id ec = plain("p256");
  GCERT_CmsNewSigner s[2] = {signer_of(rsa), signer_of(ec)};
  Bytes message;
  ASSERT_EQ(build(message_of(kContent, s, 2), &message), GCERT_OK);

  const Bytes token = seq({integer(7)});
  const GCERT_CmsNewAttribute a = {kOidTimestamp.data(), kOidTimestamp.size(),
      token.data(), token.size()};
  Bytes once, twice;
  ASSERT_EQ(add(message, 0, a, &once), GCERT_OK);
  ASSERT_EQ(add(once, 0, a, &twice), GCERT_OK);
  Cms cms = parse(twice);
  const GCERT_CmsSignedData * d = gcert_cms_signed_data(cms.get());
  size_t found = 0;
  for (size_t i = 0; i < d->signer_count; i++) {
    EXPECT_EQ(d->signers[i].faults, 0u);
    EXPECT_GOOD(verify(twice, nullptr, i));
    found += timestamps(d->signers[i]);
  }
  /* Both went to the signer that was first then; the order of the two signers
   * may have changed in between, and then they went to one each. */
  EXPECT_EQ(found, 2u);

  EXPECT_EQ(add(message, 2, a, &once), GCERT_ERR_INVALID);
  const Bytes digest_type = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
  const GCERT_CmsNewAttribute managed = {digest_type.data(), digest_type.size(),
      token.data(), token.size()};
  EXPECT_EQ(add(message, 0, managed, &once), GCERT_ERR_INVALID);
  Bytes broken = message;
  broken.resize(broken.size() - 1);
  EXPECT_EQ(add(broken, 0, a, &once), GCERT_ERR_CORRUPT);
}

TEST(CmsUnsigned, AddedToABerMessageFromElsewhere) {
  for (const char * name : {"attached.ber", "two.ber", "two.der", "noattr.der"}) {
    SCOPED_TRACE(name);
    const Bytes message = read_file(std::string("cms/") + name);
    const Bytes token = seq({integer(7)});
    const GCERT_CmsNewAttribute a = {kOidTimestamp.data(), kOidTimestamp.size(),
        token.data(), token.size()};
    Bytes out;
    ASSERT_EQ(add(message, 0, a, &out), GCERT_OK);
    Cms before = parse(message);
    Cms after = parse(out);
    const GCERT_CmsSignedData * d = gcert_cms_signed_data(after.get());
    ASSERT_EQ(d->signer_count, gcert_cms_signed_data(before.get())->signer_count);
    const Bytes content = read_file("cms/message");
    const GCERT_CmsVerifyInput in = detached(content);
    size_t found = 0;
    for (size_t i = 0; i < d->signer_count; i++) {
      EXPECT_GOOD(verify(out, d->detached ? &in : nullptr, i));
      found += timestamps(d->signers[i]);
    }
    EXPECT_EQ(found, 1u);
    /* A DER message comes out DER: adding leaves no open length behind. */
    if (std::string(name).find(".der") != std::string::npos) {
      GCERT_Der v;
      EXPECT_EQ(gcert_der_tlv(out.data(), out.size(), &v), GCERT_OK);
      EXPECT_EQ(v.total_len, out.size());
    }
  }
}

TEST(CmsArchival, CarriedUnderTheSignature) {
  const Id id = plain("rsa");
  const Bytes crl = read_file("cms/crl.der");
  const Bytes ocsp = read_file("certs/rev-ocsp-good.der");
  const GCERT_CmsValue crls[2] = {{crl.data(), crl.size()}, {crl.data(), crl.size()}};
  const GCERT_CmsValue responses[1] = {{ocsp.data(), ocsp.size()}};
  unsigned char * value = nullptr;
  size_t n = 0;
  ASSERT_EQ(gcert_cms_revocation_archival(nullptr, crls, 2, responses, 1, &value, &n), GCERT_OK);
  const GCERT_CmsNewAttribute a = {kOidArchival.data(), kOidArchival.size(), value, n};
  GCERT_CmsNewSigner s = signer_of(id);
  s.signed_attributes = &a;
  s.signed_attribute_count = 1;
  Bytes out;
  ASSERT_EQ(build(message_of(kContent, &s, 1), &out), GCERT_OK);
  gcert_cms_encoding_free(nullptr, value);
  EXPECT_GOOD(verify(out));

  Cms cms = parse(out);
  const GCERT_CmsSigner & signer = gcert_cms_signed_data(cms.get())->signers[0];
  size_t cursor = 0;
  GCERT_CmsRevocation r;
  std::vector<std::pair<int, Bytes>> got;
  while (gcert_cms_archived_revocation_next(&signer, &cursor, &r) == GCERT_OK) {
    got.push_back({r.kind, Bytes(r.value, r.value + r.value_len)});
  }
  const std::vector<std::pair<int, Bytes>> want = {
      {GCERT_CMS_CRL, crl}, {GCERT_CMS_CRL, crl}, {GCERT_CMS_OCSP_RESPONSE, ocsp}};
  EXPECT_EQ(got, want);
  EXPECT_EQ(gcert_cms_archived_revocation_next(&signer, &cursor, &r), GCERT_ERR_FORMAT);
  EXPECT_EQ(gcert_cms_archived_revocation_next(nullptr, &cursor, &r), GCERT_ERR_INVALID);
}

/* ---- messages made here, one rule broken in each ------------------------ */

const Bytes kData = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01};
const Bytes kSignedData = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
const Bytes kContentType = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03};
const Bytes kMessageDigest = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
const Bytes kSigningCertificate = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c};
const Bytes kSigningCertificateV2 = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f};
const Bytes kProtection = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34};
const Bytes kSha1 = {0x2b, 0x0e, 0x03, 0x02, 0x1a};
const Bytes kSha256 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
const Bytes kSha512 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
const Bytes kSha3 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08};
const Bytes kRsaEncryption = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
const Bytes kSha256Rsa = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b};
const Bytes kSha512Rsa = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d};
const Bytes kNull = {0x05, 0x00};

Bytes algorithm(const Bytes & id, bool null = false) {
  return null ? seq({oid(id), kNull}) : seq({oid(id)});
}

Bytes attribute(const Bytes & type, const Bytes & value) {
  return seq({oid(type), set({value})});
}

Bytes sha(const Bytes & id, const Bytes & in) {
  Bytes out(id == kSha1 ? 20 : id == kSha512 ? 64 : 32);
  if (id == kSha1) {
    EXPECT_EQ(gsec_sha1(in.data(), in.size(), out.data()), GSEC_OK);
  } else if (id == kSha512) {
    EXPECT_EQ(gsec_sha512(in.data(), in.size(), out.data()), GSEC_OK);
  } else {
    EXPECT_EQ(gsec_sha256(in.data(), in.size(), out.data()), GSEC_OK);
  }
  return out;
}

/* An RSA signed message, every part of which can be replaced. */
struct Hand {
  Id id = plain("rsa");
  Bytes content = kContent;
  Bytes digest_algorithm = algorithm(kSha256);
  Bytes listed_algorithm;
  Bytes signature_algorithm = algorithm(kRsaEncryption, true);
  GCERT_SigScheme scheme = GCERT_SIG_RSA_PKCS1_SHA256;
  bool signed_attributes = true;
  bool sorted = true;
  Bytes digest_oid = kSha256;
  std::vector<Bytes> extra;
  Bytes content_type = kData; /* what the content-type attribute says */
  Bytes signature; /* made from the above unless set */
  std::vector<Bytes> certificates;
  Bytes sid;
  unsigned version = 1;
  /* Indefinite lengths from the ContentInfo down to the certificates. */
  bool indefinite = false;

  Bytes issuer_and_serial() const {
    Bytes serial(id.view.serial, id.view.serial + id.view.serial_len);
    if (serial.empty() || (serial[0] & 0x80) != 0) {
      serial.insert(serial.begin(), 0);
    }
    return seq({Bytes(id.view.issuer, id.view.issuer + id.view.issuer_len), tlv(0x02, serial)});
  }

  Bytes make() {
    Bytes attributes;
    Bytes to_sign = content;
    if (signed_attributes) {
      std::vector<Bytes> all = extra;
      all.push_back(attribute(kContentType, oid(content_type)));
      all.push_back(attribute(kMessageDigest, octets(sha(digest_oid, content))));
      if (sorted) {
        std::sort(all.begin(), all.end());
      } else {
        std::sort(all.rbegin(), all.rend());
      }
      Bytes joined;
      for (const Bytes & a : all) {
        joined.insert(joined.end(), a.begin(), a.end());
      }
      to_sign = tlv(0x31, joined);
      attributes = tlv(0xa0, joined);
    }
    Bytes sig = signature;
    if (sig.empty()) {
      sig.resize(8192);
      size_t n = 0;
      EXPECT_EQ(gcert_key_sign(id.key.get(), scheme, to_sign.data(), to_sign.size(),
                    sig.data(), sig.size(), &n), GCERT_OK);
      sig.resize(n);
    }
    Bytes certs;
    for (const Bytes & c : certificates.empty() ? std::vector<Bytes>{id.cert} : certificates) {
      certs.insert(certs.end(), c.begin(), c.end());
    }
    Bytes info = seq({integer(version), sid.empty() ? issuer_and_serial() : sid,
        digest_algorithm, attributes, signature_algorithm, octets(sig)});
    Bytes listed = listed_algorithm.empty() ? digest_algorithm : listed_algorithm;
    const auto wrap = [&](uint8_t tag, const Bytes & body) {
      return indefinite ? open_tlv(tag, body) : tlv(tag, body);
    };
    const Bytes signed_data = wrap(0x30, cat({integer(version), set({listed}),
        seq({oid(kData), ctx(0, {octets(content)})}), wrap(0xa0, certs), set({info})}));
    return wrap(0x30, cat({oid(kSignedData), wrap(0xa0, signed_data)}));
  }
};

void expect(const GCERT_CmsSignerReport & r, GCERT_CmsSignature signature, unsigned problems) {
  EXPECT_EQ(r.signature, signature);
  EXPECT_EQ(r.problems, problems);
}

TEST(CmsHand, TheBaselineVerifies) {
  Hand h;
  GCERT_CmsSignerReport r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.notes, 0u);
  EXPECT_EQ(r.weaknesses, 0u);
  h.signature_algorithm = algorithm(kSha256Rsa, true);
  EXPECT_GOOD(verify(h.make()));
  h.signature_algorithm = algorithm(kSha256Rsa);
  EXPECT_GOOD(verify(h.make()));
  h.digest_algorithm = algorithm(kSha256, true);
  EXPECT_GOOD(verify(h.make()));
}

TEST(CmsHand, AFaultFailsAGoodSignature) {
  Hand h;
  h.content_type = kSignedData; /* not the eContentType */
  const GCERT_CmsSignerReport r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_FAULTS);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);
}

TEST(CmsHand, ArchivalThatIsNotOne) {
  const Bytes good = ctx(0, {seq({seq({})})});
  for (const Bytes & value : {
           seq({good, integer(1)}),          /* a good item, then junk */
           seq({ctx(1, {seq({})}), good}),   /* out of order */
           seq({ctx(3, {seq({seq({})})})}), /* no such member */
           seq({ctx(0, {seq({integer(1)})})}), integer(1)}) {
    Hand h;
    h.extra = {attribute(kOidArchival, value)};
    Cms cms = parse(h.make());
    const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
    size_t cursor = 0;
    GCERT_CmsRevocation r;
    EXPECT_EQ(gcert_cms_archived_revocation_next(&s, &cursor, &r), GCERT_ERR_CORRUPT);
    EXPECT_EQ(cursor, 0u);
  }
  /* Twice over is not one either. */
  Hand h;
  h.extra = {attribute(kOidArchival, seq({good})),
      attribute(kOidArchival, seq({good}))};
  Cms cms = parse(h.make());
  const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
  size_t cursor = 0;
  GCERT_CmsRevocation r;
  EXPECT_EQ(gcert_cms_archived_revocation_next(&s, &cursor, &r), GCERT_ERR_CORRUPT);
}

/* Many items behind many other signed attributes: going through them is
 * linear in the two, not their product, and each comes out once, in order,
 * across the lists. */
TEST(CmsHand, GoingThroughALongArchival) {
  const size_t kItems = 60000;
  Bytes crls, responses;
  for (size_t i = 0; i < kItems; i++) {
    const Bytes item = seq({});
    crls.insert(crls.end(), item.begin(), item.end());
    responses.insert(responses.end(), item.begin(), item.end());
  }
  Hand h;
  for (unsigned i = 0; i < 8000; i++) {
    /* Types that sort before the archival one's, all different. */
    h.extra.push_back(attribute(Bytes{0x2a, 0x03,
        static_cast<uint8_t>(0x81 + (i >> 7)), static_cast<uint8_t>(i & 0x7f)},
        integer(1)));
  }
  h.extra.push_back(attribute(kOidArchival,
      seq({ctx(0, {tlv(0x30, crls)}), ctx(1, {tlv(0x30, responses)})})));
  const Bytes message = h.make();
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_cms_elements = UINT32_MAX;
  limits.max_cms_entries = UINT32_MAX;
  GCERT_Cms * raw = nullptr;
  ASSERT_EQ(gcert_cms_parse(nullptr, message.data(), message.size(), 0,
                &limits, &raw), GCERT_OK);
  Cms cms(raw);
  ASSERT_NE(cms, nullptr);
  const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
  const auto before = std::chrono::steady_clock::now();
  size_t cursor = 0, count[2] = {0, 0};
  const unsigned char * last = nullptr;
  GCERT_CmsRevocation r;
  GCERT_Result result;
  while ((result = gcert_cms_archived_revocation_next(&s, &cursor, &r)) ==
      GCERT_OK) {
    ASSERT_GT(r.value, last);
    last = r.value;
    count[r.kind == GCERT_CMS_OCSP_RESPONSE]++;
    if (std::chrono::steady_clock::now() - before > std::chrono::seconds(5)) {
      break;
    }
  }
  EXPECT_EQ(result, GCERT_ERR_FORMAT) << count[0] + count[1] << " read";
  EXPECT_EQ(count[0], kItems);
  EXPECT_EQ(count[1], kItems);
}

TEST(CmsHand, AlgorithmsThatDisagreeOrAreUnknown) {
  Hand h;
  h.signature_algorithm = algorithm(kSha512Rsa, true);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS,
      GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH);

  h = Hand();
  h.digest_algorithm = algorithm(Bytes{0x2a, 0x03, 0x05});
  GCERT_CmsSignerReport r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_UNSUPPORTED, GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
  EXPECT_EQ(r.hash, 0u);

  h = Hand();
  h.signature_algorithm = algorithm(Bytes{0x2a, 0x03, 0x04});
  r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_UNSUPPORTED, GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);

  /* Parameters that must be absent, or NULL, and are something else. */
  h = Hand();
  h.signature_algorithm = seq({oid(kRsaEncryption), integer(1)});
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);
  h = Hand();
  h.digest_algorithm = seq({oid(kSha256), integer(1)});
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED);

  /* An algorithm the key does not make. */
  h = Hand();
  h.signature_algorithm = algorithm(Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02});
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_KEY_MISMATCH);

  h = Hand();
  h.listed_algorithm = algorithm(kSha512);
  r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.notes, GCERT_CMS_NOTE_DIGEST_NOT_LISTED);
}

TEST(CmsHand, SignaturesThatAreNotOnes) {
  Hand h;
  h.signature = Bytes(256, 0);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_ZERO_SIGNATURE);
  h.signature = Bytes(1, 0);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_ZERO_SIGNATURE);
  h.signature = Bytes(255, 1);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_BAD_SIGNATURE);
}

TEST(CmsHand, AttributesOutOfOrder) {
  /* Signed as DER, sent unsorted: verifies, over signed_input. */
  Hand h;
  h.sorted = false;
  Bytes sent = h.make();
  /* h signed what it sent, which is not the DER: the second reading. */
  GCERT_CmsSignerReport r = verify(sent);
  EXPECT_GOOD(r);
  EXPECT_EQ(r.notes, GCERT_CMS_NOTE_SIGNED_AS_SENT);
  GCERT_CmsVerifyInput strict = {};
  strict.flags = GCERT_CMS_VERIFY_STRICT_DER;
  expect(verify(sent, &strict), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_BAD_SIGNATURE);

  /* The same attributes signed in DER order and then sent unsorted. */
  Hand sorted;
  const Bytes der = sorted.make();
  Cms cms = parse(der);
  const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
  h.signature = Bytes(s.signature, s.signature + s.signature_len);
  r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.notes, 0u);
  r = verify(h.make(), &strict);
  EXPECT_GOOD(r);
}

/* SigningCertificate and V2 with one ESSCertID. */
Bytes ess(const Bytes & certificate, const Bytes & hash, bool name_algorithm,
    const std::vector<Bytes> & more = {}) {
  Bytes id = name_algorithm
      ? seq({algorithm(hash), octets(sha(hash, certificate))})
      : seq({octets(sha(hash, certificate))});
  Bytes ids = id;
  for (const Bytes & m : more) {
    ids.insert(ids.end(), m.begin(), m.end());
  }
  return seq({tlv(0x30, ids)});
}

TEST(CmsHand, SigningCertificate) {
  Hand h;
  const Id other = plain("p256");

  h.extra = {attribute(kSigningCertificate, ess(h.id.cert, kSha1, false))};
  GCERT_CmsSignerReport r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.has_signing_certificate, 1);
  EXPECT_EQ(r.has_signing_certificate_v2, 0);

  h.extra = {attribute(kSigningCertificateV2, ess(h.id.cert, kSha256, false,
      {seq({octets(Bytes(32, 1))})}))};
  r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.has_signing_certificate_v2, 1);
  EXPECT_EQ(r.further_signing_certificates, 1u);

  h.extra = {attribute(kSigningCertificateV2, ess(h.id.cert, kSha512, true))};
  EXPECT_GOOD(verify(h.make()));

  h.extra = {attribute(kSigningCertificate, ess(other.cert, kSha1, false))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE);
  h.extra = {attribute(kSigningCertificateV2, ess(other.cert, kSha256, false))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE);
  /* Both present: both must be the signer's. */
  h.extra = {attribute(kSigningCertificate, ess(h.id.cert, kSha1, false)),
      attribute(kSigningCertificateV2, ess(other.cert, kSha256, false))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE);

  /* issuerSerial, when there, must be the certificate's. */
  const Bytes issuer(h.id.view.issuer, h.id.view.issuer + h.id.view.issuer_len);
  Bytes serial(h.id.view.serial, h.id.view.serial + h.id.view.serial_len);
  if ((serial[0] & 0x80) != 0) {
    serial.insert(serial.begin(), 0);
  }
  auto with_serial = [&](const Bytes & number) {
    return seq({seq({seq({octets(sha(kSha256, h.id.cert)),
        seq({seq({ctx(4, {issuer})}), tlv(0x02, number)})})})});
  };
  h.extra = {attribute(kSigningCertificateV2, with_serial(serial))};
  EXPECT_GOOD(verify(h.make()));
  serial.back() ^= 1;
  h.extra = {attribute(kSigningCertificateV2, with_serial(serial))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE);

  h.extra = {attribute(kSigningCertificateV2, seq({seq({})}))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS,
      GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_MALFORMED);
  h.extra = {attribute(kSigningCertificateV2,
      ess(h.id.cert, Bytes{0x2a, 0x03, 0x05}, true))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE_UNSUPPORTED);
}

Bytes name_of(const std::string & cn) {
  return seq({set({seq({oid(Bytes{0x55, 0x04, 0x03}), tlv(0x0c, text(cn))})})});
}

Bytes serial_of(const Id & id) {
  Bytes serial(id.view.serial, id.view.serial + id.view.serial_len);
  if (serial.empty() || (serial[0] & 0x80) != 0) {
    serial.insert(serial.begin(), 0);
  }
  return tlv(0x02, serial);
}

TEST(CmsHand, ASignerNamedByAnotherIssuer) {
  Hand h;
  h.sid = seq({name_of("somebody else"), serial_of(h.id)});
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_NOT_CHECKED,
      GCERT_CMS_PROBLEM_NO_CERTIFICATE);
}

/* The octet c8 behind a zero is 200; alone it is -56, which is no
 * certificate's serial number. */
TEST(CmsHand, ANegativeSerialNamesNoCertificate) {
  Hand h;
  const Bytes cert = read_file("cms/serialc8.der");
  GCERT_X509 view;
  ASSERT_EQ(gcert_x509_parse(cert.data(), cert.size(), &view), GCERT_OK);
  ASSERT_EQ(Bytes(view.serial, view.serial + view.serial_len), Bytes{0xc8});
  const Bytes issuer(view.issuer, view.issuer + view.issuer_len);
  h.certificates = {cert};
  h.sid = seq({issuer, tlv(0x02, Bytes{0x00, 0xc8})});
  GCERT_CmsSignerReport r = verify(h.make());
  EXPECT_NE(r.certificate, nullptr);
  h.sid = seq({issuer, tlv(0x02, Bytes{0xc8})});
  r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_NOT_CHECKED, GCERT_CMS_PROBLEM_NO_CERTIFICATE);
}

TEST(CmsHand, SigningCertificateOfAnotherIssuer) {
  /* The right hash and serial number under another issuer's name. */
  Hand h;
  h.extra = {attribute(kSigningCertificateV2,
      seq({seq({seq({octets(sha(kSha256, h.id.cert)),
          seq({seq({ctx(4, {name_of("somebody else")})}),
              serial_of(h.id)})})})}))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS,
      GCERT_CMS_PROBLEM_SIGNING_CERTIFICATE);
}

/* A signer's issuer may be written far longer than the names it equals: soft
 * hyphens count for nothing and a run of spaces for one (RFC 4518 2.2, 2.6.1).
 * Reading it once for each of many certificates that share it would cost their
 * product, whether or not each of those comparisons succeeds: a padded ASCII
 * value and a short one that is not ASCII are equal and longer than a value can
 * be prepared at. */
TEST(CmsHand, ALongIssuerAndManyCertificatesCostTheirSum) {
  std::string hyphens = "x";
  std::string spaces = "x";
  for (size_t i = 0; i < 500000; i++) {
    hyphens += "\xc2\xad";
    spaces += "  ";
  }
  Hand h;
  GCERT_X509 view;
  ASSERT_EQ(gcert_x509_parse(h.id.cert.data(), h.id.cert.size(), &view), GCERT_OK);
  const Bytes spki(view.spki, view.spki + view.spki_len);
  const Bytes algorithm_id = algorithm(kSha256Rsa, true);
  const Bytes validity =
      seq({tlv(0x17, text("200101000000Z")), tlv(0x17, text("400101000000Z"))});
  const std::pair<std::string, std::string> cases[] = {
      {hyphens, "x"}, {spaces, "x\xc2\xad"}};
  for (const auto & c : cases) {
    SCOPED_TRACE(c.second);
    h.certificates.clear();
    for (unsigned i = 0; i < 4000; i++) {
      const Bytes tbs = seq({integer(77), algorithm_id, name_of(c.second), validity,
          name_of(c.second), spki});
      h.certificates.push_back(seq({tbs, algorithm_id,
          tlv(0x03, Bytes{0, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)})}));
    }
    h.sid = seq({name_of(c.first), integer(77)});
    const Bytes message = h.make();
    Cms cms = parse(message);
    const auto start = std::chrono::steady_clock::now();
    GCERT_CmsSignerReport r;
    ASSERT_EQ(gcert_cms_verify_signer(cms.get(), 0, nullptr, &r), GCERT_OK);
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(20));
    /* All 4000 are the signer's, by that name. */
    EXPECT_EQ(r.problems & GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE,
        GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE);
  }
}

Bytes protection(const Bytes & digest, const Bytes & signature) {
  Bytes tagged = signature;
  tagged[0] = 0xa1;
  return seq({digest, tagged});
}

TEST(CmsHand, AlgorithmProtection) {
  Hand h;
  h.extra = {attribute(kProtection, protection(algorithm(kSha256), algorithm(kRsaEncryption, true)))};
  GCERT_CmsSignerReport r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.has_algorithm_protection, 1);
  /* NULL and absent parameters say the same. */
  h.extra = {attribute(kProtection, protection(algorithm(kSha256, true), algorithm(kRsaEncryption)))};
  EXPECT_GOOD(verify(h.make()));
  h.extra = {attribute(kProtection, protection(algorithm(kSha512), algorithm(kRsaEncryption, true)))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION);
  h.extra = {attribute(kProtection, protection(algorithm(kSha256), algorithm(kSha256Rsa, true)))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION);
  h.extra = {attribute(kProtection, seq({algorithm(kSha256)}))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_ALGORITHM_PROTECTION);
}

TEST(CmsHand, StrippedSignedAttributes) {
  /* A signature over signed attributes, offered as a signature without them
   * over content that is those attributes. */
  Hand h;
  const Bytes original = h.make();
  Cms cms = parse(original);
  const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
  Hand forged;
  forged.signed_attributes = false;
  forged.content = Bytes(s.signed_input, s.signed_input + s.signed_input_len);
  forged.signature = Bytes(s.signature, s.signature + s.signature_len);
  const GCERT_CmsSignerReport r = verify(forged.make());
  expect(r, GCERT_CMS_SIGNATURE_FAILS, GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
}

/* A definite length in one octet more than it needs: BER, not DER. */
Bytes long_form(uint8_t tag, const Bytes & body) {
  Bytes out = {tag, 0x82, static_cast<uint8_t>(body.size() >> 8),
      static_cast<uint8_t>(body.size())};
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

TEST(CmsHand, StrippedAttributesThatWereNotDer) {
  /* A signer that does not send DER signs what it sends, and that is what
   * stripping leaves as the content. */
  const Bytes kOther = {0x2a, 0x03};
  const Bytes value = set({octets(Bytes{1, 2, 3})});
  Bytes body = oid(kOther);
  body.insert(body.end(), value.begin(), value.end());
  Bytes constructed_string = octets(Bytes{1, 2});
  constructed_string = open_tlv(0x24, constructed_string);

  for (int variant = 0; variant < 4; variant++) {
    SCOPED_TRACE(variant);
    Hand h;
    switch (variant) {
      case 0:
        h.sorted = false;
        break;
      case 1:
        h.extra = {long_form(0x30, body)};
        break;
      case 2:
        h.extra = {open_tlv(0x30, body)};
        break;
      default:
        h.extra = {attribute(kOther, constructed_string)};
        break;
    }
    const Bytes original = h.make();
    Cms cms = parse(original);
    ASSERT_NE(cms, nullptr);
    const GCERT_CmsSigner & s = gcert_cms_signed_data(cms.get())->signers[0];
    GCERT_CmsSignerReport r = verify(original);
    EXPECT_GOOD(r);
    EXPECT_EQ(r.notes, GCERT_CMS_NOTE_SIGNED_AS_SENT);

    Hand forged;
    forged.signed_attributes = false;
    forged.content = Bytes(s.signed_received,
        s.signed_received + s.signed_received_len);
    forged.signature = Bytes(s.signature, s.signature + s.signature_len);
    r = verify(forged.make());
    expect(r, GCERT_CMS_SIGNATURE_FAILS,
        GCERT_CMS_PROBLEM_CONTENT_IS_ATTRIBUTES);
  }
}

TEST(CmsHand, ContentThatOnlyResemblesAttributes) {
  /* Each is signed directly as content and is not mistaken for attributes. */
  const Bytes type = attribute(kContentType, oid(kData));
  const Bytes digest = attribute(kMessageDigest, octets(Bytes(32, 1)));
  Bytes both = type;
  both.insert(both.end(), digest.begin(), digest.end());
  Bytes trailing = tlv(0x31, both);
  trailing.push_back(0);
  for (const Bytes & content : {tlv(0x30, both), tlv(0x31, type),
           tlv(0x31, digest), trailing, set({type, digest, integer(1)})}) {
    Hand h;
    h.signed_attributes = false;
    h.content = content;
    EXPECT_GOOD(verify(h.make()));
  }
}

TEST(CmsSign, WhatIsCarriedHasToBeWhatItIsGivenAs) {
  const Id ec = plain("p256");
  const Bytes crl = read_file("cms/crl.der");
  const Bytes ocsp = read_file("certs/rev-ocsp-good.der");
  /* One DER SEQUENCE and nothing that any of the three is. */
  const Bytes not_one = seq({integer(7)});
  const Bytes refused = seq({tlv(0x0a, Bytes{6})}); /* unauthorized */
  GCERT_CmsNewSigner s = signer_of(ec);
  Bytes out;
  for (const Bytes * junk : {&not_one, &crl, &ocsp, &ec.cert}) {
    const GCERT_CmsValue value[1] = {{junk->data(), junk->size()}};
    for (int slot = 0; slot < 3; slot++) {
      SCOPED_TRACE(slot);
      const bool right = junk == (slot == 0 ? &ec.cert : slot == 1 ? &crl : &ocsp);
      GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
      (slot == 0 ? m.certificates : slot == 1 ? m.crls : m.ocsp_responses) = value;
      (slot == 0 ? m.certificate_count : slot == 1 ? m.crl_count : m.ocsp_response_count) = 1;
      EXPECT_EQ(build(m, &out), right ? GCERT_OK : GCERT_ERR_INVALID);
      if (slot == 0) {
        continue;
      }
      unsigned char * archival = nullptr;
      size_t n = 0;
      EXPECT_EQ(gcert_cms_revocation_archival(nullptr, value, slot == 1 ? 1u : 0u,
                    value, slot == 2 ? 1u : 0u, &archival, &n),
          right ? GCERT_OK : GCERT_ERR_INVALID);
      gcert_cms_encoding_free(nullptr, archival);
    }
  }
  const GCERT_CmsValue value[1] = {{refused.data(), refused.size()}};
  GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  m.ocsp_responses = value;
  m.ocsp_response_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
}

TEST(CmsSign, AttributesOnTheWrongSide) {
  const Id ec = plain("p256");
  const Bytes kCounter = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06};
  const Bytes value = seq({seq({})});
  const GCERT_CmsNewAttribute counter = {
      kCounter.data(), kCounter.size(), value.data(), value.size()};
  const GCERT_CmsNewAttribute archival = {
      kOidArchival.data(), kOidArchival.size(), value.data(), value.size()};
  GCERT_CmsNewSigner s = signer_of(ec);
  const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  Bytes out, message;
  ASSERT_EQ(build(m, &message), GCERT_OK);
  auto add = [&](const GCERT_CmsNewAttribute & a) {
    unsigned char * data = nullptr;
    size_t n = 0;
    const GCERT_Result r = gcert_cms_add_unsigned_attribute(nullptr,
        message.data(), message.size(), 0, &a, nullptr, &data, &n);
    gcert_cms_encoding_free(nullptr, data);
    return r;
  };

  /* Signed only. */
  s.unsigned_attributes = &archival;
  s.unsigned_attribute_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  EXPECT_EQ(add(archival), GCERT_ERR_INVALID);
  s.unsigned_attributes = &counter;
  EXPECT_EQ(build(m, &out), GCERT_OK);
  EXPECT_EQ(add(counter), GCERT_OK);
  /* Unsigned only. */
  s = signer_of(ec);
  s.signed_attributes = &counter;
  s.signed_attribute_count = 1;
  EXPECT_EQ(build(m, &out), GCERT_ERR_INVALID);
  s.signed_attributes = &archival;
  EXPECT_EQ(build(m, &out), GCERT_OK);
}

TEST(CmsSign, MlDsaWithoutAttributesTakesSha512) {
  const Id pq = load("mldsa/mldsa44.seed.pem", "mldsa/mldsa44-ca.der");
  GCERT_CmsNewSigner s = signer_of(pq);
  s.flags = GCERT_CMS_SIGN_NO_ATTRIBUTES;
  const GCERT_CmsNewMessage m = message_of(kContent, &s, 1);
  Bytes out;
  for (uint32_t hash : {GSEC_RSA_SHA256, GSEC_RSA_SHA384}) {
    s.hash = hash;
    EXPECT_EQ(build(m, &out), GCERT_ERR_UNSUPPORTED);
  }
  s.hash = GSEC_RSA_SHA512;
  EXPECT_EQ(build(m, &out), GCERT_OK);
  s.hash = 0;
  EXPECT_EQ(build(m, &out), GCERT_OK);
}

/* A message nested past the default, read under a limit that allows it, takes
 * an unsigned attribute as any other does. Every length above the nest is
 * indefinite, so finding where each ends goes all the way down. */
TEST(CmsSign, AnAttributeAddedToADeeplyNestedMessage) {
  Bytes nest = seq({});
  for (int i = 0; i < 90; i++) {
    nest = open_tlv(0x30, nest);
  }
  Hand h;
  h.indefinite = true;
  /* [3] OtherCertificateFormat. */
  h.certificates = {h.id.cert,
      open_tlv(0xa3, cat({oid(Bytes{0x2a, 0x03}), nest}))};
  const Bytes message = h.make();
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  const Bytes value = seq({});
  const Bytes kOther = {0x2a, 0x04};
  const GCERT_CmsNewAttribute a = {
      kOther.data(), kOther.size(), value.data(), value.size()};
  unsigned char * data = nullptr;
  size_t n = 0;
  EXPECT_EQ(gcert_cms_add_unsigned_attribute(nullptr, message.data(),
                message.size(), 0, &a, &limits, &data, &n), GCERT_ERR_LIMIT);
  limits.max_cms_depth = 128;
  EXPECT_EQ(gcert_cms_add_unsigned_attribute(nullptr, message.data(),
                message.size(), 0, &a, &limits, &data, &n), GCERT_OK);
  gcert_cms_encoding_free(nullptr, data);
}

Bytes pss_algorithm(const Bytes & hash, const Bytes & mgf_hash, unsigned trailer) {
  const Bytes kPss = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a};
  const Bytes kMgf1 = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08};
  Bytes params = cat({ctx(0, {algorithm(hash)}),
      ctx(1, {seq({oid(kMgf1), algorithm(mgf_hash)})}), ctx(2, {integer(32)})});
  if (trailer != 0) {
    const Bytes field = ctx(3, {integer(trailer)});
    params.insert(params.end(), field.begin(), field.end());
  }
  return seq({oid(kPss), tlv(0x30, params)});
}

TEST(CmsHand, PssParameters) {
  Hand h;
  h.scheme = GCERT_SIG_RSA_PSS_SHA256;
  h.signature_algorithm = pss_algorithm(kSha256, kSha256, 0);
  EXPECT_GOOD(verify(h.make()));
  h.signature_algorithm = pss_algorithm(kSha256, kSha256, 1);
  EXPECT_GOOD(verify(h.make()));
  /* The mask generation function's digest is its own: the signature was made
   * with SHA-256 and is said to be with SHA-512. */
  h.signature_algorithm = pss_algorithm(kSha256, kSha512, 0);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS,
      GCERT_CMS_PROBLEM_BAD_SIGNATURE);
  h.signature_algorithm = pss_algorithm(kSha256, kSha256, 2);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);
}

/* Where NULL parameters may stand for none, and where a SHAKE may stand. */
TEST(CmsHand, TheOtherHashes) {
  const Bytes kSha224 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04};
  const Bytes kShake128 = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b};
  const Bytes kPssShake128 = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x1e};
  Hand h;
  /* SHA-224 as the older SHA-2s: the digestAlgorithm reads with NULL or
   * without. The hand-made attributes' digest is SHA-256, so only the reading
   * of the identifier is asked about. */
  for (bool null : {false, true}) {
    h.digest_algorithm = algorithm(kSha224, null);
    EXPECT_EQ(verify(h.make()).hash, GSEC_RSA_SHA224);
  }
  for (const Bytes & id : {kSha3, kShake128}) {
    h = Hand();
    h.digest_algorithm = algorithm(id);
    EXPECT_NE(verify(h.make()).hash, 0u);
    h.digest_algorithm = algorithm(id, true);
    GCERT_CmsSignerReport r = verify(h.make());
    expect(r, GCERT_CMS_SIGNATURE_UNSUPPORTED,
        GCERT_CMS_PROBLEM_DIGEST_UNSUPPORTED);
    EXPECT_EQ(r.hash, 0u);
  }

  /* A SHAKE under rsaEncryption is nothing that can be checked. */
  h = Hand();
  h.signed_attributes = false;
  h.digest_algorithm = algorithm(kShake128);
  GCERT_CmsSignerReport r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);

  /* RSASSA-PSS-SHAKE names its hash, and takes no parameters. */
  h = Hand();
  h.signature_algorithm = algorithm(kPssShake128);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_FAILS,
      GCERT_CMS_PROBLEM_ALGORITHM_MISMATCH);
  h.signature_algorithm = algorithm(kPssShake128, true);
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
      GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);

  /* RSASSA-PSS-params have no SHAKE, as hash or as mask. */
  for (const Bytes & both : {pss_algorithm(kShake128, kShake128, 0),
           pss_algorithm(kSha256, kShake128, 0)}) {
    h = Hand();
    h.scheme = GCERT_SIG_RSA_PSS_SHA256;
    h.signature_algorithm = both;
    expect(verify(h.make()), GCERT_CMS_SIGNATURE_UNSUPPORTED,
        GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);
  }
}

/* The RSA identifiers that name a hash, which neither this library nor
 * OpenSSL writes into a SignerInfo: each is checked under its own hash. The
 * SHA-3 ones take NULL parameters only (RFC 9688 3.1). */
TEST(CmsHand, RsaIdentifiersThatNameTheHash) {
  const struct {
    uint32_t hash;
    Bytes digest, signature;
    bool sha3;
  } cases[] = {
      {GSEC_RSA_SHA224, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04},
          {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0e}, false},
      {GSEC_RSA_SHA3_224, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07},
          {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0d}, true},
      {GSEC_RSA_SHA3_256, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08},
          {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0e}, true},
      {GSEC_RSA_SHA3_384, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09},
          {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x0f}, true},
      {GSEC_RSA_SHA3_512, {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a},
          {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x10}, true}};
  for (const auto & c : cases) {
    SCOPED_TRACE(c.hash);
    Hand h;
    h.signed_attributes = false;
    h.digest_algorithm = algorithm(c.digest);
    unsigned char digest[GCERT_DIGEST_MAX];
    ASSERT_EQ(gcert_digest(c.hash, h.content.data(), h.content.size(), digest),
        GCERT_OK);
    h.signature.resize(512);
    size_t n = 0;
    ASSERT_EQ(gcert_key_sign_hashed(h.id.key.get(), c.hash, 0, digest,
                  gcert_digest_len(c.hash), h.signature.data(),
                  h.signature.size(), &n), GCERT_OK);
    h.signature.resize(n);
    h.signature_algorithm = algorithm(c.signature, true);
    GCERT_CmsSignerReport r = verify(h.make());
    EXPECT_GOOD(r);
    EXPECT_EQ(r.hash, c.hash);
    h.signature_algorithm = algorithm(c.signature);
    r = verify(h.make());
    if (c.sha3) {
      expect(r, GCERT_CMS_SIGNATURE_UNSUPPORTED,
          GCERT_CMS_PROBLEM_ALGORITHM_UNSUPPORTED);
    }
    else {
      EXPECT_GOOD(r);
    }
  }
}

/* RFC 8692 4.2 also names keys by the PSS-SHAKE identifiers; those are not
 * read. */
TEST(CmsHand, AKeyUnderPssShakeIsNotRead) {
  const Id id = plain("rsa");
  const auto members = [](const Bytes & der) {
    const unsigned char * p = der.data();
    size_t left = der.size();
    GCERT_Der outer, inner;
    std::vector<Bytes> out;
    EXPECT_EQ(gcert_der_next(&p, &left, &outer), GCERT_OK);
    p = outer.value;
    left = outer.value_len;
    while (left != 0) {
      const unsigned char * from = p;
      if (gcert_der_next(&p, &left, &inner) != GCERT_OK) {
        ADD_FAILURE();
        break;
      }
      out.emplace_back(from, p);
    }
    return out;
  };
  const auto joined = [](const std::vector<Bytes> & parts) {
    Bytes body;
    for (const Bytes & part : parts) {
      body.insert(body.end(), part.begin(), part.end());
    }
    return tlv(0x30, body);
  };
  std::vector<Bytes> certificate = members(id.cert);
  std::vector<Bytes> tbs = members(certificate.at(0));
  std::vector<Bytes> spki = members(tbs.at(6));
  GCERT_X509 view;
  for (unsigned char last : {0x1e, 0x1f}) {
    spki.at(0) = seq({oid(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, last})});
    tbs.at(6) = joined(spki);
    certificate.at(0) = joined(tbs);
    const Bytes der = joined(certificate);
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &view),
        GCERT_ERR_UNSUPPORTED);
  }
}

TEST(CmsHand, ADigestTooShortForTheKey) {
  Hand h;
  h.id = load("mldsa/mldsa87.seed.pem", "mldsa/mldsa87-ca.der");
  h.signature_algorithm = algorithm(Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
      0x04, 0x03, 0x13});
  h.scheme = GCERT_SIG_MLDSA87;
  GCERT_CmsSignerReport r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.weaknesses, GCERT_CMS_WEAK_DIGEST_FOR_KEY);
  h.digest_algorithm = algorithm(kSha512);
  h.digest_oid = kSha512;
  r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.weaknesses, 0u);
}

TEST(CmsHand, FindingTheCertificate) {
  Hand h;
  const Id other = plain("p256");
  h.certificates = {other.cert};
  GCERT_CmsSignerReport r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_NOT_CHECKED, GCERT_CMS_PROBLEM_NO_CERTIFICATE);
  EXPECT_EQ(r.certificate, nullptr);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_INTACT);

  /* Given beside the message. */
  const GCERT_CmsValue pool[2] = {{h.id.cert.data(), h.id.cert.size()},
      {h.id.cert.data(), h.id.cert.size()}};
  GCERT_CmsVerifyInput in = {};
  in.certificates = pool;
  in.certificate_count = 2;
  EXPECT_GOOD(verify(h.make(), &in));
  in = {};
  in.signer_certificate = h.id.cert.data();
  in.signer_certificate_len = h.id.cert.size();
  EXPECT_GOOD(verify(h.make(), &in));
  in.signer_certificate = other.cert.data();
  in.signer_certificate_len = other.cert.size();
  expect(verify(h.make(), &in), GCERT_CMS_SIGNATURE_NOT_CHECKED,
      GCERT_CMS_PROBLEM_WRONG_CERTIFICATE);
  const Bytes junk = text("junk");
  in.signer_certificate = junk.data();
  in.signer_certificate_len = junk.size();
  r = verify(h.make(), &in);
  expect(r, GCERT_CMS_SIGNATURE_NOT_CHECKED, GCERT_CMS_PROBLEM_NO_CERTIFICATE);
  EXPECT_EQ(r.unreadable_certificates, 1u);
}

/* --- hierarchy for two certificates under one issuer and serial ---------- */

TEST(CmsHand, TwoCertificatesWithOneName) {
  /* The same issuer and serial number on two keys, as a careless or hostile CA
   * makes. */
  auto issue = [](const Id & subject) {
    GCERT_X509_Tbs tbs = {};
    const Bytes name = seq({set({seq({oid(Bytes{0x55, 0x04, 0x03}), tlv(0x0c, text("twin"))})})});
    const unsigned char serial[1] = {5};
    GCERT_KeyPublic pub;
    EXPECT_EQ(gcert_key_public(subject.key.get(), &pub), GCERT_OK);
    tbs.issuer = name.data();
    tbs.issuer_len = name.size();
    tbs.subject = name.data();
    tbs.subject_len = name.size();
    tbs.not_before = 0;
    tbs.not_after = 2000000000;
    tbs.serial = serial;
    tbs.serial_len = 1;
    tbs.subject_key = pub.kind;
    tbs.n = pub.n;
    tbs.n_len = pub.n_len;
    tbs.e = pub.e;
    tbs.e_len = pub.e_len;
    GCERT_X509_Signer signer = {};
    unsigned char seed[32];
    std::memset(seed, 9, sizeof seed);
    signer.key = GCERT_X509_ED25519;
    signer.d = seed;
    signer.d_len = sizeof seed;
    Bytes out(4096);
    size_t n = 0;
    EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n), GCERT_OK);
    out.resize(n);
    return out;
  };
  Id first = plain("rsa");
  const Bytes mine = issue(first);
  Bytes theirs = mine;
  theirs.back() ^= 1; /* another certificate, the same name and key */
  first.cert = mine;
  ASSERT_EQ(gcert_x509_parse(first.cert.data(), first.cert.size(), &first.view), GCERT_OK);

  Hand h;
  h.id = first;
  h.certificates = {mine, theirs};
  GCERT_CmsSignerReport r = verify(h.make());
  expect(r, GCERT_CMS_SIGNATURE_NOT_CHECKED, GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE);

  /* A signing certificate attribute says which. */
  h.extra = {attribute(kSigningCertificateV2, ess(theirs, kSha256, false))};
  r = verify(h.make());
  EXPECT_GOOD(r);
  EXPECT_EQ(r.notes, GCERT_CMS_NOTE_SEVERAL_CERTIFICATES);
  EXPECT_EQ(Bytes(r.certificate, r.certificate + r.certificate_len), theirs);

  /* The two versions name different ones: neither is the signer's. */
  h.extra = {attribute(kSigningCertificateV2, ess(theirs, kSha256, false)),
      attribute(kSigningCertificate, ess(mine, kSha1, false))};
  expect(verify(h.make()), GCERT_CMS_SIGNATURE_NOT_CHECKED,
      GCERT_CMS_PROBLEM_AMBIGUOUS_CERTIFICATE);
}

TEST(CmsHand, ThePickAmongCertificates) {
  const Bytes a = {1}, b = {2};
  GCERT_CmsPick pick = {};
  gcert_cms_pick_add(&pick, a.data(), a.size(), 1);
  gcert_cms_pick_add(&pick, a.data(), a.size(), 1); /* a copy */
  EXPECT_EQ(pick.several, 0);
  EXPECT_EQ(pick.several_chosen, 0);
  gcert_cms_pick_add(&pick, b.data(), b.size(), 0);
  EXPECT_EQ(pick.several, 1);
  EXPECT_EQ(pick.several_chosen, 0);
  EXPECT_EQ(pick.chosen, a.data());
  /* Two that the attributes endorse, which takes a digest collision: neither
   * is to be preferred. */
  gcert_cms_pick_add(&pick, b.data(), b.size(), 1);
  EXPECT_EQ(pick.several_chosen, 1);
}

/* The signer's certificate many times over, and a signing certificate list of
 * many entries: the list is read once, not once for each certificate. */
TEST(CmsHand, ManyCertificatesAndALongSigningCertificateList) {
  Hand h;
  const Bytes first = seq({octets(sha(kSha256, h.id.cert))});
  Bytes ids = first;
  for (size_t i = 0; i < 500000; i++) {
    ids.push_back(0x30);
    ids.push_back(0x00);
  }
  h.extra = {attribute(kSigningCertificateV2, seq({tlv(0x30, ids)}))};
  auto time_of = [&](size_t copies) {
    h.certificates.assign(copies, h.id.cert);
    Cms cms = parse(h.make());
    GCERT_CmsSignerReport r;
    const auto before = std::chrono::steady_clock::now();
    EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 0, nullptr, &r), GCERT_OK);
    const auto after = std::chrono::steady_clock::now();
    EXPECT_GOOD(r);
    EXPECT_EQ(r.further_signing_certificates, 500000u);
    return std::chrono::duration<double>(after - before).count();
  };
  const double one = time_of(1);
  const double many = time_of(4000);
  EXPECT_LT(many, 4 * one + 1.0) << "one " << one << " s, 4000 " << many;
}

/* ---- messages OpenSSL made ---------------------------------------------- */

TEST(CmsOpenSsl, EveryFixtureVerifies) {
  const Bytes content = read_file("cms/message");
  const struct {
    const char * name;
    bool detached;
    unsigned weak;
  } cases[] = {{"attached.der", false, 0}, {"attached.ber", false, 0},
      {"detached.der", true, 0}, {"keyid.der", true, 0}, {"two.der", false, 0},
      {"two.ber", false, 0}, {"noattr.der", true, 0}, {"cades.der", true, 0},
      {"pss.der", true, 0}, {"eddsa.der", false, 0}, {"tstinfo.der", false, 0},
      {"smime.der", true, GCERT_CMS_WEAK_DIGEST},
      {"rsa1024.der", false, GCERT_CMS_WEAK_DIGEST | GCERT_CMS_WEAK_RSA_KEY},
      {"md5.der", false, GCERT_CMS_WEAK_DIGEST | GCERT_CMS_WEAK_MD5},
      {"ecsha1.der", false, GCERT_CMS_WEAK_DIGEST}, {"mldsa.der", false, 0},
      {"slhsha2.der", false, 0}, {"slhshake.der", false, 0}};
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes message = read_file(std::string("cms/") + c.name);
    const GCERT_CmsVerifyInput in = detached(content);
    Cms cms = parse(message);
    const size_t signers = gcert_cms_signed_data(cms.get())->signer_count;
    ASSERT_GE(signers, 1u);
    for (size_t i = 0; i < signers; i++) {
      const GCERT_CmsSignerReport r = verify(message, c.detached ? &in : nullptr, i);
      EXPECT_GOOD(r);
      EXPECT_EQ(r.weaknesses, c.weak);
      EXPECT_EQ(r.notes, 0u);
    }
  }
  /* Without the certificate in it. */
  const Bytes message = read_file("cms/nocerts.der");
  const Bytes cert = read_file("cms/p256.der");
  GCERT_CmsVerifyInput in = detached(content);
  EXPECT_EQ(verify(message, &in).problems, GCERT_CMS_PROBLEM_NO_CERTIFICATE);
  in.signer_certificate = cert.data();
  in.signer_certificate_len = cert.size();
  EXPECT_GOOD(verify(message, &in));
}

TEST(CmsOpenSsl, NoSigners) {
  const Bytes bundle = read_file("cms/bundle.der");
  Cms cms = parse(bundle);
  GCERT_CmsSignerReport r;
  std::memset(&r, 0xaa, sizeof r);
  EXPECT_EQ(gcert_cms_verify_signer(cms.get(), 0, nullptr, &r), GCERT_ERR_FORMAT);
  EXPECT_EQ(r.signature, GCERT_CMS_SIGNATURE_NOT_CHECKED);
  EXPECT_EQ(r.integrity, GCERT_CMS_INTEGRITY_NOT_CHECKABLE);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
