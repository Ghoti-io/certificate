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
 * Reading CMS SignedData: messages OpenSSL made (tests/data/cms, see
 * tools/make-cms-fixtures.sh), whose signatures must verify over what the
 * parser says they cover; messages built here for what OpenSSL does not make;
 * and messages that are wrong.
 */

#include "test_helpers.h"

#include "../ber_build.h"

#include <ghoti.io/certificate/cms.h>
#include <ghoti.io/certificate/der.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha384.h>
#include <ghoti.io/security/sha512.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using namespace berbuild;

namespace {

Bytes read_file(const std::string & path) {
  std::ifstream in(gsectest::data_dir() + "/" + path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* The DER value with the constructed values of the outermost @p levels given
 * an indefinite length. */
Bytes indefinite(const unsigned char * p, size_t n, int levels) {
  GCERT_Der v;
  EXPECT_EQ(gcert_der_tlv(p, n, &v), GCERT_OK);
  if (levels == 0 || !v.constructed) {
    return Bytes(p, p + v.total_len);
  }
  Bytes content;
  for (size_t at = 0; at < v.value_len;) {
    GCERT_Der inner;
    EXPECT_EQ(gcert_der_tlv(v.value + at, v.value_len - at, &inner), GCERT_OK);
    Bytes part = indefinite(v.value + at, inner.total_len, levels - 1);
    content.insert(content.end(), part.begin(), part.end());
    at += inner.total_len;
  }
  return open_tlv(p[0], content);
}

/* A file of tests/data/cms. "detached.ber" is detached.der as a signer of
 * documents writes it, with indefinite lengths down to the SignerInfos:
 * OpenSSL's streaming puts the content in. */
Bytes fixture(const std::string & name) {
  if (name == "detached.ber") {
    const Bytes der = read_file("cms/detached.der");
    return indefinite(der.data(), der.size(), 4);
  }
  return read_file("cms/" + name);
}

Bytes bytes(const unsigned char * p, size_t n) {
  return p == nullptr ? Bytes() : Bytes(p, p + n);
}

struct Free {
  void operator()(GCERT_Cms * c) const { gcert_cms_free(c); }
};
typedef std::unique_ptr<GCERT_Cms, Free> Cms;

GCERT_Result parse(const Bytes & in, Cms * out, unsigned flags = 0,
    const GCERT_Limits * limits = nullptr,
    const GCERT_Allocator * allocator = nullptr) {
  GCERT_Cms * cms = reinterpret_cast<GCERT_Cms *>(1);
  GCERT_Result r = gcert_cms_parse(allocator, in.data(), in.size(), flags,
      limits, &cms);
  if (r != GCERT_OK) {
    EXPECT_EQ(cms, nullptr);
    cms = nullptr;
  }
  if (out != nullptr) {
    out->reset(cms);
  } else {
    gcert_cms_free(cms);
  }
  return r;
}

const GCERT_CmsSignedData * data_of(const Cms & cms) {
  return gcert_cms_signed_data(cms.get());
}

Bytes digest_of(size_t width, const Bytes & in) {
  Bytes out(width);
  if (width == 32) {
    EXPECT_EQ(gsec_sha256(in.data(), in.size(), out.data()), GSEC_OK);
  } else if (width == 48) {
    EXPECT_EQ(gsec_sha384(in.data(), in.size(), out.data()), GSEC_OK);
  } else {
    EXPECT_EQ(gsec_sha512(in.data(), in.size(), out.data()), GSEC_OK);
  }
  return out;
}

/* The certificate of the file, and whether this signer names it. */
struct Signer {
  Bytes der;
  GCERT_X509 cert;
  explicit Signer(const std::string & name) : der(fixture(name + ".der")) {
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &cert), GCERT_OK) << name;
  }
  bool named_by(const GCERT_CmsSigner & s) const {
    if (s.id_kind == GCERT_CMS_SIGNER_SUBJECT_KEY_ID) {
      return bytes(s.key_id, s.key_id_len) == bytes(cert.ski, cert.ski_len);
    }
    return gcert_x509_name_equal(s.issuer, s.issuer_len, cert.issuer,
               cert.issuer_len) == GCERT_OK &&
        bytes(s.serial, s.serial_len) == bytes(cert.serial, cert.serial_len);
  }
};

GCERT_Result verify(const Signer & who, GCERT_SigScheme scheme,
    const unsigned char * msg, size_t n, const GCERT_CmsSigner & s) {
  return gcert_x509_verify_signature_tls12(&who.cert, scheme, msg, n,
      s.signature, s.signature_len);
}

struct Expected {
  const char * file;
  bool detached;
  uint32_t version;
  struct {
    const char * name;
    GCERT_SigScheme scheme;
    size_t digest;
  } signers[2];
  size_t signer_count;
  size_t certificates;
};

/* Every signature OpenSSL made is checked over exactly the octets the parser
 * says it covers, and the message digest over the content it gives. */
TEST(CmsVectors, SignaturesVerifyOverWhatIsReported) {
  const Expected all[] = {
      {"attached.der", false, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32}}, 1, 2},
      {"attached.ber", false, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32}}, 1, 2},
      {"detached.der", true, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32}}, 1, 2},
      {"detached.ber", true, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32}}, 1, 2},
      {"keyid.der", true, 3, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA384, 48}}, 1, 2},
      {"two.der", false, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32},
          {"p256", GCERT_SIG_ECDSA_P256_SHA256, 32}}, 2, 3},
      {"two.ber", false, 1, {{"rsa", GCERT_SIG_RSA_PKCS1_SHA256, 32},
          {"p256", GCERT_SIG_ECDSA_P256_SHA256, 32}}, 2, 3},
      {"noattr.der", true, 1, {{"p256", GCERT_SIG_ECDSA_P256_SHA256, 32}}, 1, 2},
      {"cades.der", true, 1, {{"p256", GCERT_SIG_ECDSA_P521_SHA512, 64}}, 1, 2},
      {"pss.der", true, 1, {{"rsa", GCERT_SIG_RSA_PSS_SHA256, 32}}, 1, 2},
      {"eddsa.der", false, 1, {{"ed25519", GCERT_SIG_ED25519, 64}}, 1, 2},
      {"tstinfo.der", false, 3, {{"p256", GCERT_SIG_ECDSA_P256_SHA256, 32}}, 1, 2},
      {"nocerts.der", true, 1, {{"p256", GCERT_SIG_ECDSA_P256_SHA256, 32}}, 1, 1},
  };
  const Bytes message = fixture("message");

  for (const Expected & e : all) {
    SCOPED_TRACE(e.file);
    const Bytes in = fixture(e.file);
    Cms cms;
    ASSERT_EQ(parse(in, &cms), GCERT_OK);
    const GCERT_CmsSignedData * d = data_of(cms);
    EXPECT_EQ(d->encoded_len, in.size());
    EXPECT_EQ(d->version, e.version);
    EXPECT_EQ(d->version_expected, e.version);
    EXPECT_EQ(d->detached != 0, e.detached);
    EXPECT_EQ(d->content_not_octets, 0);
    if (!e.detached) {
      EXPECT_EQ(bytes(d->content, d->content_len), message);
    } else {
      EXPECT_EQ(d->content, nullptr);
    }
    EXPECT_EQ(d->certificate_count, e.certificates);
    for (size_t i = 0; i < d->certificate_count; i++) {
      GCERT_X509 cert;
      EXPECT_EQ(d->certificates[i].kind, GCERT_CMS_CERTIFICATE);
      EXPECT_EQ(gcert_x509_parse(d->certificates[i].encoding,
          d->certificates[i].encoding_len, &cert), GCERT_OK);
    }
    ASSERT_EQ(d->signer_count, e.signer_count);
    size_t matched = 0;
    for (size_t i = 0; i < d->signer_count; i++) {
      const GCERT_CmsSigner & s = d->signers[i];
      EXPECT_EQ(s.faults, 0u);
      EXPECT_EQ(s.understood, 1);
      /* signerInfos is a SET: the order is the producer's. */
      for (size_t k = 0; k < e.signer_count; k++) {
        const Signer who(e.signers[k].name);
        if (!who.named_by(s)) {
          continue;
        }
        matched++;
        if (s.signed_attribute_count == 0) {
          EXPECT_EQ(s.signed_input, nullptr);
          EXPECT_EQ(s.signed_received, nullptr);
          EXPECT_EQ(verify(who, e.signers[k].scheme, message.data(),
              message.size(), s), GCERT_OK);
          continue;
        }
        EXPECT_EQ(s.signed_attributes_der, 1);
        EXPECT_EQ(bytes(s.signed_input, s.signed_input_len),
            bytes(s.signed_received, s.signed_received_len));
        EXPECT_EQ(verify(who, e.signers[k].scheme, s.signed_input,
            s.signed_input_len, s), GCERT_OK);
        EXPECT_EQ(bytes(s.message_digest, s.message_digest_len),
            digest_of(e.signers[k].digest, message));
        EXPECT_EQ(bytes(s.content_type, s.content_type_len),
            bytes(d->content_type, d->content_type_len));
        EXPECT_EQ(s.has_signing_time, 1);
        EXPECT_GT(s.signing_time, 1700000000);
      }
    }
    EXPECT_EQ(matched, e.signer_count);
  }
}

TEST(CmsVectors, ReadsWhatCarriesOnlyCertificatesAndCrls) {
  const Bytes in = fixture("bundle.der");
  Cms cms;
  ASSERT_EQ(parse(in, &cms), GCERT_OK);
  const GCERT_CmsSignedData * d = data_of(cms);
  EXPECT_EQ(d->signer_count, 0u);
  EXPECT_EQ(d->detached, 1);
  ASSERT_EQ(d->certificate_count, 2u);
  ASSERT_EQ(d->revocation_count, 1u);
  EXPECT_EQ(d->revocations[0].kind, GCERT_CMS_CRL);
  EXPECT_EQ(bytes(d->revocations[0].value, d->revocations[0].value_len),
      fixture("crl.der"));
  EXPECT_EQ(d->revocations[0].format, nullptr);
}

TEST(CmsVectors, ReadsAPkcs7SmimeSignature) {
  Cms cms;
  ASSERT_EQ(parse(fixture("smime.der"), &cms), GCERT_OK);
  ASSERT_EQ(data_of(cms)->signer_count, 1u);
  EXPECT_EQ(data_of(cms)->signers[0].faults, 0u);
}

TEST(Cms, TheViewDoesNotPointIntoTheCallersBuffer) {
  Bytes in = fixture("attached.der");
  Cms cms;
  ASSERT_EQ(parse(in, &cms), GCERT_OK);
  std::fill(in.begin(), in.end(), 0);
  const GCERT_CmsSignedData * d = data_of(cms);
  EXPECT_EQ(bytes(d->content, d->content_len), fixture("message"));
}

TEST(Cms, ZeroPaddingIsAcceptedOnlyWhenAskedForAndOnlyZeros) {
  for (const char * name : {"detached.der", "detached.ber"}) {
    SCOPED_TRACE(name);
    const Bytes whole = fixture(name);
    Bytes padded = whole;
    padded.resize(whole.size() + 4096, 0);
    Cms cms;
    EXPECT_EQ(parse(padded, nullptr), GCERT_ERR_CORRUPT);
    ASSERT_EQ(parse(padded, &cms, GCERT_CMS_ZERO_PADDED), GCERT_OK);
    EXPECT_EQ(data_of(cms)->encoded_len, whole.size());
    for (size_t at : {whole.size(), whole.size() + 1, padded.size() - 1}) {
      Bytes dirty = padded;
      dirty[at] = 1;
      EXPECT_EQ(parse(dirty, nullptr, GCERT_CMS_ZERO_PADDED), GCERT_ERR_CORRUPT)
          << at;
    }
    /* A second message is not padding. */
    EXPECT_EQ(parse(cat({whole, whole}), nullptr, GCERT_CMS_ZERO_PADDED),
        GCERT_ERR_CORRUPT);
  }
  EXPECT_EQ(parse(Bytes(64, 0), nullptr, GCERT_CMS_ZERO_PADDED),
      GCERT_ERR_CORRUPT);
}

TEST(Cms, EveryTruncationIsRefused) {
  for (const char * name : {"detached.der", "detached.ber", "bundle.der"}) {
    const Bytes whole = fixture(name);
    for (size_t n = 0; n < whole.size(); n++) {
      /* A buffer of exactly n, so that a read past it is seen. */
      Bytes cut(whole.begin(), whole.begin() + n);
      ASSERT_EQ(parse(cut, nullptr), GCERT_ERR_CORRUPT) << name << " " << n;
    }
  }
}

/* What the view points at is all readable, whatever the message said. */
size_t touch(const GCERT_CmsSignedData * d) {
  size_t sum = 0;
  auto read = [&](const unsigned char * p, size_t n) {
    for (size_t i = 0; i < n; i++) {
      sum += p[i];
    }
  };
  read(d->content_type, d->content_type_len);
  read(d->content, d->content_len);
  for (size_t i = 0; i < d->certificate_count; i++) {
    read(d->certificates[i].encoding, d->certificates[i].encoding_len);
  }
  for (size_t i = 0; i < d->revocation_count; i++) {
    read(d->revocations[i].value, d->revocations[i].value_len);
  }
  for (size_t i = 0; i < d->signer_count; i++) {
    const GCERT_CmsSigner & s = d->signers[i];
    read(s.encoding, s.encoding_len);
    read(s.issuer, s.issuer_len);
    read(s.serial, s.serial_len);
    read(s.key_id, s.key_id_len);
    read(s.signature, s.signature_len);
    read(s.signed_input, s.signed_input_len);
    read(s.signed_received, s.signed_received_len);
    read(s.message_digest, s.message_digest_len);
    for (size_t k = 0; k < s.signed_attribute_count; k++) {
      for (size_t v = 0; v < s.signed_attributes[k].value_count; v++) {
        read(s.signed_attributes[k].values[v].encoding,
            s.signed_attributes[k].values[v].encoding_len);
      }
    }
  }
  return sum;
}

TEST(Cms, EveryChangedOctetIsSurvived) {
  for (const char * name : {"keyid.der", "noattr.der", "detached.ber"}) {
    const Bytes whole = fixture(name);
    size_t accepted = 0;
    for (size_t at = 0; at < whole.size(); at++) {
      for (unsigned char with : {0x01, 0x20, 0x80, 0xff}) {
        Bytes in = whole;
        in[at] ^= with;
        Cms cms;
        if (parse(in, &cms) == GCERT_OK) {
          accepted++;
          (void)touch(data_of(cms));
        }
      }
    }
    /* Many changes are inside a certificate or a signature. */
    EXPECT_GT(accepted, 100u) << name;
    EXPECT_LT(accepted, 4 * whole.size()) << name;
  }
}

/* The least value of a limit under which the message parses, which the one
 * below it must be refused by. */
void bound_is_exact(const Bytes & in, uint32_t GCERT_Limits::*field,
    uint32_t high) {
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  uint32_t low = 1;
  limits.*field = high;
  ASSERT_EQ(parse(in, nullptr, 0, &limits), GCERT_OK);
  while (low < high) {
    uint32_t middle = low + (high - low) / 2;
    limits.*field = middle;
    if (parse(in, nullptr, 0, &limits) == GCERT_OK) {
      high = middle;
    } else {
      low = middle + 1;
    }
  }
  ASSERT_GT(low, 1u);
  limits.*field = low - 1;
  EXPECT_EQ(parse(in, nullptr, 0, &limits), GCERT_ERR_LIMIT);
}

TEST(Cms, EveryLimitRefusesPastItsBound) {
  for (const char * name : {"two.der", "two.ber"}) {
    SCOPED_TRACE(name);
    const Bytes in = fixture(name);
    bound_is_exact(in, &GCERT_Limits::max_cms_bytes, 1u << 20);
    bound_is_exact(in, &GCERT_Limits::max_cms_depth, 64);
    bound_is_exact(in, &GCERT_Limits::max_cms_elements, 100000);
    bound_is_exact(in, &GCERT_Limits::max_cms_entries, 1000);
  }
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  EXPECT_EQ(limits.max_cms_bytes, GCERT_CMS_BYTES_DEFAULT);
  EXPECT_EQ(limits.max_cms_depth, GCERT_CMS_DEPTH_DEFAULT);
  EXPECT_EQ(limits.max_cms_elements, GCERT_CMS_ELEMENTS_DEFAULT);
  EXPECT_EQ(limits.max_cms_entries, GCERT_CMS_ENTRIES_DEFAULT);
  /* A zero means the default, and the bytes limit is the length given. */
  std::memset(&limits, 0, sizeof limits);
  EXPECT_EQ(parse(fixture("two.ber"), nullptr, 0, &limits), GCERT_OK);
}

/* ContentInfo of signed-data around the given SignedData contents. */
const Bytes kSignedDataOid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
const Bytes kDataOid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01};
const Bytes kTypeOid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03};
const Bytes kDigestOid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04};
const Bytes kTimeOid = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05};
const Bytes kSha256Oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};

Bytes content_info(const Bytes & signed_data) {
  return seq({oid(kSignedDataOid), ctx(0, {signed_data})});
}

Bytes sha256_alg() { return seq({oid(kSha256Oid)}); }

struct Parts {
  unsigned version = 1;
  Bytes encap = seq({oid(kDataOid), ctx(0, {octets({'h', 'i'})})});
  Bytes certificates;
  Bytes crls;
  std::vector<Bytes> signers;
  Bytes message() const {
    Bytes infos;
    for (const Bytes & s : signers) {
      infos = cat({infos, s});
    }
    return content_info(seq({integer(version), set({sha256_alg()}), encap,
        certificates, crls, tlv(0x31, infos)}));
  }
};

Bytes attribute(const Bytes & type, std::initializer_list<Bytes> values) {
  return seq({oid(type), set(values)});
}

Bytes issuer_and_serial(const Bytes & serial = integer(5)) {
  return seq({seq({}), serial});
}

Bytes signer(const Bytes & signed_attrs, unsigned version = 1,
    const Bytes & sid = issuer_and_serial(), const Bytes & unsigned_attrs = {}) {
  return seq({integer(version), sid, sha256_alg(), signed_attrs, sha256_alg(),
      octets({9, 9}), unsigned_attrs});
}

const Bytes kType = attribute(kTypeOid, {oid(kDataOid)});
const Bytes kDigest = attribute(kDigestOid, {octets({1, 2, 3})});
const Bytes kTime = attribute(kTimeOid,
    {tlv(0x17, {'2', '6', '0', '1', '0', '2', '0', '3', '0', '4', '0', '5', 'Z'})});

const std::vector<Bytes> kSequenceTypes = {
    {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c},
    {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f},
    {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x34}};

unsigned faults_of(const Bytes & signed_attrs, const Bytes & unsigned_attrs = {},
    const Bytes * encap = nullptr) {
  Parts p;
  if (encap != nullptr) {
    p.encap = *encap;
  }
  p.signers = {signer(signed_attrs, 1, issuer_and_serial(), unsigned_attrs)};
  Cms cms;
  EXPECT_EQ(parse(p.message(), &cms), GCERT_OK);
  return cms ? data_of(cms)->signers[0].faults : ~0u;
}

TEST(Cms, ReportsWhatTheSignedAttributesLack) {
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest})), 0u);
  EXPECT_EQ(faults_of(ctx(0, {kType, kTime, kDigest})), 0u);
  EXPECT_EQ(faults_of({}), 0u);
  EXPECT_EQ(faults_of(ctx(0, {kDigest})), GCERT_CMS_FAULT_NO_CONTENT_TYPE);
  EXPECT_EQ(faults_of(ctx(0, {kType})), GCERT_CMS_FAULT_NO_MESSAGE_DIGEST);
  EXPECT_EQ(faults_of(ctx(0, {kType, kType, kDigest})),
      GCERT_CMS_FAULT_REPEATED_ATTRIBUTE);
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, kDigest})),
      GCERT_CMS_FAULT_REPEATED_ATTRIBUTE);
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, kTime, kTime})),
      GCERT_CMS_FAULT_REPEATED_ATTRIBUTE);
  /* The same of RFC 5035's two and RFC 6211's, each of which may be there
   * once, signed, with one value that is a SEQUENCE. */
  for (const Bytes & type : kSequenceTypes) {
    const Bytes one = attribute(type, {seq({})});
    EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, one})), 0u);
    EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, one, one})),
        GCERT_CMS_FAULT_REPEATED_ATTRIBUTE);
    for (const Bytes & wrong : {attribute(type, {}),
             attribute(type, {seq({}), seq({})}),
             attribute(type, {integer(1)})}) {
      EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, wrong})),
          GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE);
    }
  }
  /* Both versions of the signing certificate may be there together. */
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest,
      attribute(kSequenceTypes[0], {seq({})}),
      attribute(kSequenceTypes[1], {seq({})})})), 0u);
  /* Every one of them is misplaced unsigned. */
  for (const Bytes & type : {kTypeOid, kDigestOid, kTimeOid, kSequenceTypes[0],
           kSequenceTypes[1], kSequenceTypes[2]}) {
    EXPECT_EQ(faults_of(ctx(0, {kType, kDigest}),
        ctx(1, {attribute(type, {seq({})})})),
        GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE);
  }
  for (const Bytes & wrong : {attribute(kDigestOid, {}),
           attribute(kDigestOid, {octets({1}), octets({2})}),
           attribute(kDigestOid, {integer(1)})}) {
    EXPECT_EQ(faults_of(ctx(0, {kType, wrong})),
        GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE);
  }
  EXPECT_EQ(faults_of(ctx(0, {attribute(kTypeOid, {integer(1)}), kDigest})),
      GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE);
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest,
      attribute(kTimeOid, {tlv(0x17, {'x'})})})),
      GCERT_CMS_FAULT_BAD_ATTRIBUTE_VALUE);
  EXPECT_EQ(faults_of(ctx(0, {attribute(kTypeOid, {oid(kSignedDataOid)}),
      kDigest})), GCERT_CMS_FAULT_CONTENT_TYPE_MISMATCH);
  const Bytes other = seq({oid(kSignedDataOid), ctx(0, {octets({1})})});
  EXPECT_EQ(faults_of({}, {}, &other), GCERT_CMS_FAULT_NO_SIGNED_ATTRIBUTES);
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest}), ctx(1, {kTime})),
      GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE);
  const Bytes counter = attribute(
      {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06}, {seq({})});
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest, counter})),
      GCERT_CMS_FAULT_MISPLACED_ATTRIBUTE);
  EXPECT_EQ(faults_of(ctx(0, {kType, kDigest}), ctx(1, {counter})), 0u);
}

/* A repeated attribute leaves no value to take by mistake. */
TEST(Cms, ARepeatedAttributeGivesNoValue) {
  const Bytes other = attribute(kDigestOid, {octets({4, 5, 6})});
  const Bytes time = attribute(kTimeOid,
      {tlv(0x17, {'2', '5', '0', '1', '0', '2', '0', '3', '0', '4', '0', '5', 'Z'})});
  for (const Bytes & attrs : {ctx(0, {kType, kType, kDigest, other, kTime, time}),
           ctx(0, {other, kDigest, kType, kType, time, kTime})}) {
    Parts p;
    p.signers = {signer(attrs)};
    Cms cms;
    ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
    const GCERT_CmsSigner & s = data_of(cms)->signers[0];
    EXPECT_EQ(s.faults, GCERT_CMS_FAULT_REPEATED_ATTRIBUTE);
    EXPECT_EQ(s.content_type, nullptr);
    EXPECT_EQ(s.message_digest, nullptr);
    EXPECT_EQ(s.has_signing_time, 0);
  }
}

TEST(Cms, TheVersionMustBeTheIdentifiers) {
  Parts p;
  p.signers = {signer({}, 1, tlv(0x80, {1})),
      signer({}, 3, issuer_and_serial()), signer({}, 3, tlv(0x80, {1})),
      signer({}, 1), signer({}, 4)};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner * s = data_of(cms)->signers;
  EXPECT_EQ(s[0].faults, GCERT_CMS_FAULT_VERSION_MISMATCH);
  EXPECT_EQ(s[1].faults, GCERT_CMS_FAULT_VERSION_MISMATCH);
  EXPECT_EQ(s[2].faults, 0u);
  EXPECT_EQ(s[3].faults, 0u);
  EXPECT_EQ(s[4].faults, GCERT_CMS_FAULT_VERSION_MISMATCH);
}

TEST(Cms, AnEmptyKeyIdentifierIsRefused) {
  for (const Bytes & sid : {tlv(0x80, {}), tlv(0xa0, {}),
           tlv(0xa0, octets({}))}) {
    Parts p;
    p.signers = {signer({}, 3, sid)};
    EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT);
  }
}

TEST(Cms, AlgorithmParametersAreGivenInDer) {
  Parts p;
  const Bytes alg = seq({oid(kSha256Oid), open_tlv(0x30, open_tlv(0x31,
      cat({integer(2), integer(1)})))});
  p.signers = {seq({integer(1), issuer_and_serial(), alg, alg, octets({1})})};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner & s = data_of(cms)->signers[0];
  const Bytes want = seq({set({integer(1), integer(2)})});
  EXPECT_EQ(bytes(s.digest_algorithm.parameters,
      s.digest_algorithm.parameters_len), want);
  EXPECT_EQ(bytes(s.signature_algorithm.parameters,
      s.signature_algorithm.parameters_len), want);
}

TEST(Cms, RefusesAMemberTooManyInEveryStructure) {
  const Bytes extra = tlv(0x05, {});
  Parts p;
  p.signers = {seq({integer(1), issuer_and_serial(),
      seq({oid(kSha256Oid), extra, extra}), sha256_alg(), octets({1})})};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "algorithm";
  p.signers = {signer(ctx(0, {seq({oid(kTypeOid), set({oid(kDataOid)}), extra}),
      kDigest}))};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "attribute";
  p.signers = {signer({}, 1, seq({seq({}), integer(5), extra}))};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "issuerAndSerial";
  p.signers.clear();
  p.crls = ctx(1, {ctx(1, {oid(kDataOid), integer(1), extra})});
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "revocation";
  p.crls.clear();
  const Bytes body = seq({integer(1), set({}), p.encap, set({})});
  ASSERT_EQ(parse(content_info(body), nullptr), GCERT_OK);
  EXPECT_EQ(parse(seq({oid(kSignedDataOid), ctx(0, {body, extra})}), nullptr),
      GCERT_ERR_CORRUPT) << "ContentInfo";
}

/* One budget for the members of every list of a message. */
TEST(Cms, TheListMembersAreCountedTogether) {
  Parts p;
  p.certificates = ctx(0, {seq({}), seq({}), seq({})});
  p.crls = ctx(1, {seq({}), seq({}), seq({})});
  p.signers = {signer({}), signer({}), signer({})};
  /* One digest algorithm, and three of each. */
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_cms_entries = 10;
  EXPECT_EQ(parse(p.message(), nullptr, 0, &limits), GCERT_OK);
  limits.max_cms_entries = 9;
  EXPECT_EQ(parse(p.message(), nullptr, 0, &limits), GCERT_ERR_LIMIT);
}

TEST(Cms, TheByteBoundIsExact) {
  const Bytes in = fixture("detached.der");
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_cms_bytes = (uint32_t)in.size();
  EXPECT_EQ(parse(in, nullptr, 0, &limits), GCERT_OK);
  limits.max_cms_bytes--;
  EXPECT_EQ(parse(in, nullptr, 0, &limits), GCERT_ERR_LIMIT);
}

/* The depth a caller asks for is clamped: the reader recurses to it. */
TEST(Cms, TheDepthHasAMaximumNoLimitRaises) {
  GCERT_Limits limits;
  gcert_limits_default(&limits);
  limits.max_cms_depth = UINT32_MAX;
  for (int nest : {100, 200}) {
    Bytes value = integer(1);
    for (int i = 0; i < nest; i++) {
      value = tlv(0x30, value);
    }
    Parts p;
    p.certificates = ctx(0, {value});
    EXPECT_EQ(parse(p.message(), nullptr, 0, &limits),
        nest < (int)GCERT_CMS_DEPTH_MAX ? GCERT_OK : GCERT_ERR_LIMIT) << nest;
  }
}

/* What is handed over unread is BER all the same. */
TEST(Cms, ZeroOctetsAreNoValueAnywhere) {
  const Bytes zeros = {0x30, 0x02, 0x00, 0x00};
  Parts p;
  p.certificates = ctx(0, {zeros});
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "certificate";
  p.certificates.clear();
  p.crls = ctx(1, {zeros});
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "CRL";
  p.crls.clear();
  p.signers = {seq({integer(0), zeros})};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "unknown signer";
  p.signers = {signer({}, 1, issuer_and_serial(),
      ctx(1, {attribute(kDataOid, {zeros})}))};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT) << "attribute value";
}

/* What a DER message cut short and filled out with zeros can lose: nothing but
 * the end of its last value, which here is the last signature. */
TEST(Cms, ACutDerMessageLosesOnlyTheTailOfItsLastValue) {
  for (const char * name : {"detached.der", "two.der", "keyid.der"}) {
    SCOPED_TRACE(name);
    const Bytes whole = fixture(name);
    Cms full;
    ASSERT_EQ(parse(whole, &full), GCERT_OK);
    const GCERT_CmsSignedData * d = data_of(full);
    const GCERT_CmsSigner & last = d->signers[d->signer_count - 1];
    size_t accepted = 0;
    for (size_t n = 1; n < whole.size(); n++) {
      Bytes cut(whole.begin(), whole.begin() + n);
      cut.resize(whole.size() + 16, 0);
      Cms cms;
      if (parse(cut, &cms, GCERT_CMS_ZERO_PADDED) != GCERT_OK) {
        continue;
      }
      accepted++;
      const GCERT_CmsSignedData * e = data_of(cms);
      /* Every octet that was lost and was not zero anyway is the last
       * signature's. */
      for (size_t i = n; i < whole.size(); i++) {
        if (whole[i] != 0) {
          ASSERT_GE(i, whole.size() - last.signature_len) << n;
        }
      }
      ASSERT_EQ(e->signer_count, d->signer_count);
      ASSERT_EQ(e->signers_not_understood, 0u);
      ASSERT_EQ(e->encoded_len, d->encoded_len);
    }
    EXPECT_GT(accepted, 0u);
  }
}

/* Where lengths are indefinite, the padding closes what was open and members
 * go missing: the hazard cms.h describes, which a verifier has to meet. */
TEST(Cms, ACutIndefiniteMessageCanLoseSigners) {
  const Bytes der = fixture("two.der");
  const Bytes whole = indefinite(der.data(), der.size(), 4);
  size_t fewest = 2;
  for (size_t n = 1; n < whole.size(); n++) {
    Bytes cut(whole.begin(), whole.begin() + n);
    cut.resize(whole.size() + 16, 0);
    Cms cms;
    if (parse(cut, &cms, GCERT_CMS_ZERO_PADDED) != GCERT_OK) {
      continue;
    }
    ASSERT_EQ(data_of(cms)->signers_not_understood, 0u) << n;
    fewest = std::min(fewest, data_of(cms)->signer_count);
  }
  EXPECT_EQ(fewest, 0u);
}

/* Every block is all zeros when it is given back. */
struct Wiping {
  std::vector<std::pair<void *, size_t>> held;
  size_t dirty = 0;
  size_t freed = 0;
  static void * calloc_fn(void * ctx, size_t n, size_t size) {
    void * p = std::calloc(n, size);
    static_cast<Wiping *>(ctx)->held.push_back({p, n * size});
    return p;
  }
  static void free_fn(void * ctx, void * p) {
    Wiping * w = static_cast<Wiping *>(ctx);
    for (auto it = w->held.begin(); p != nullptr && it != w->held.end(); ++it) {
      if (it->first == p) {
        const unsigned char * b = static_cast<const unsigned char *>(p);
        for (size_t i = 0; i < it->second; i++) {
          if (b[i] != 0) {
            w->dirty++;
            break;
          }
        }
        w->freed++;
        w->held.erase(it);
        break;
      }
    }
    std::free(p);
  }
};

TEST(Cms, EverythingIsWipedWhenItIsFreed) {
  Wiping state;
  GCERT_Allocator alloc = *gcert_allocator_default();
  alloc.ctx = &state;
  alloc.calloc_fn = Wiping::calloc_fn;
  alloc.free_fn = Wiping::free_fn;
  Cms cms;
  ASSERT_EQ(parse(fixture("two.ber"), &cms, 0, nullptr, &alloc), GCERT_OK);
  cms.reset();
  EXPECT_GT(state.freed, 3u);
  EXPECT_EQ(state.dirty, 0u);
  EXPECT_TRUE(state.held.empty());
}

TEST(Cms, ReadsTheSigningTime) {
  Parts p;
  p.signers = {signer(ctx(0, {kType, kDigest, kTime}))};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  EXPECT_EQ(data_of(cms)->signers[0].has_signing_time, 1);
  EXPECT_EQ(data_of(cms)->signers[0].signing_time, 1767323045);
}

TEST(Cms, AnUnsortedSetIsSortedForTheSignatureAndKeptAsItCame) {
  /* The digest attribute is the shorter, so DER puts it first. */
  Parts p;
  p.signers = {signer(ctx(0, {kType, kDigest}))};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner & s = data_of(cms)->signers[0];
  std::vector<Bytes> two = {kType, kDigest};
  std::sort(two.begin(), two.end());
  EXPECT_EQ(s.signed_attributes_der, 0);
  EXPECT_EQ(s.faults, 0u);
  EXPECT_EQ(bytes(s.signed_input, s.signed_input_len),
      set({two[0], two[1]}));
  EXPECT_EQ(bytes(s.signed_received, s.signed_received_len),
      set({kType, kDigest}));
  /* The attributes are listed as they came. */
  EXPECT_EQ(bytes(s.signed_attributes[0].type, s.signed_attributes[0].type_len),
      kTypeOid);
}

TEST(Cms, BerSignedAttributesAreRewrittenAsDer) {
  const Bytes digest_ber = seq({oid(kDigestOid),
      open_tlv(0x31, tlv(0x24, cat({octets({1}), octets({2, 3})})))});
  const Bytes type_ber = open_tlv(0x30, cat({oid(kTypeOid),
      set({oid(kDataOid)})}));
  Parts p;
  p.signers = {signer(open_tlv(0xa0, cat({type_ber, digest_ber})))};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner & s = data_of(cms)->signers[0];
  EXPECT_EQ(s.faults, 0u);
  EXPECT_EQ(s.signed_attributes_der, 0);
  std::vector<Bytes> two = {kType, kDigest};
  std::sort(two.begin(), two.end());
  EXPECT_EQ(bytes(s.signed_input, s.signed_input_len), set({two[0], two[1]}));
  EXPECT_EQ(bytes(s.signed_received, s.signed_received_len),
      set({type_ber, digest_ber}));
  EXPECT_EQ(bytes(s.message_digest, s.message_digest_len), (Bytes{1, 2, 3}));
  /* The value itself is as received. */
  EXPECT_EQ(bytes(s.signed_attributes[1].values[0].encoding,
      s.signed_attributes[1].values[0].encoding_len),
      tlv(0x24, cat({octets({1}), octets({2, 3})})));
}

/* A signer that signed its attributes in the order it sent them, unsorted:
 * the received form verifies and the DER form does not. */
TEST(Cms, BothFormsOfTheSignedAttributesCanBeVerified) {
  const Bytes pem = read_file("keys/p256.pk8.pem");
  GCERT_Key * key = nullptr;
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0,
      nullptr, &key), GCERT_OK);
  const Bytes cert_der = read_file("keys/p256.cert.der");
  GCERT_X509 cert;
  ASSERT_EQ(gcert_x509_parse(cert_der.data(), cert_der.size(), &cert), GCERT_OK);

  const Bytes sent = set({kType, kDigest});
  Bytes sig(GCERT_SIG_MAX);
  size_t n = 0;
  ASSERT_EQ(gcert_key_sign(key, GCERT_SIG_ECDSA_P256_SHA256, sent.data(),
      sent.size(), sig.data(), sig.size(), &n), GCERT_OK);
  sig.resize(n);
  gcert_key_free(key);

  Parts p;
  p.signers = {seq({integer(1), issuer_and_serial(), sha256_alg(),
      ctx(0, {kType, kDigest}), sha256_alg(), octets(sig)})};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner & s = data_of(cms)->signers[0];
  EXPECT_EQ(gcert_x509_verify_signature(&cert, GCERT_SIG_ECDSA_P256_SHA256,
      s.signed_received, s.signed_received_len, s.signature, s.signature_len),
      GCERT_OK);
  EXPECT_EQ(gcert_x509_verify_signature(&cert, GCERT_SIG_ECDSA_P256_SHA256,
      s.signed_input, s.signed_input_len, s.signature, s.signature_len),
      GCERT_ERR_MISMATCH);
}

TEST(Cms, ReadsEverySignerIdentifierForm) {
  Parts p;
  p.version = 3;
  p.signers = {
      signer({}, 1, issuer_and_serial(tlv(0x02, {0x00, 0x80}))),
      signer({}, 1, issuer_and_serial(tlv(0x02, {0x80}))),
      signer({}, 3, tlv(0x80, {7, 8, 9})),
      signer({}, 3, open_tlv(0xa0, cat({octets({7}), octets({8, 9})}))),
  };
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSigner * s = data_of(cms)->signers;
  EXPECT_EQ(s[0].id_kind, GCERT_CMS_SIGNER_ISSUER_AND_SERIAL);
  EXPECT_EQ(bytes(s[0].issuer, s[0].issuer_len), seq({}));
  EXPECT_EQ(bytes(s[0].serial, s[0].serial_len), Bytes{0x80});
  EXPECT_EQ(s[0].serial_negative, 0);
  EXPECT_EQ(bytes(s[1].serial, s[1].serial_len), (Bytes{0x00, 0x80}));
  EXPECT_EQ(s[1].serial_negative, 1);
  EXPECT_EQ(s[0].serial_negative, 0);
  for (int i : {2, 3}) {
    EXPECT_EQ(s[i].id_kind, GCERT_CMS_SIGNER_SUBJECT_KEY_ID);
    EXPECT_EQ(bytes(s[i].key_id, s[i].key_id_len), (Bytes{7, 8, 9}));
    EXPECT_EQ(s[i].issuer, nullptr);
  }
}

TEST(Cms, AnUnknownSignerVersionDoesNotHideTheOthers) {
  const Bytes strange = seq({integer(7), octets({1, 2, 3})});
  Parts p;
  p.signers = {strange, signer({}, 2), signer({})};
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSignedData * d = data_of(cms);
  ASSERT_EQ(d->signer_count, 3u);
  EXPECT_EQ(d->signers[0].understood, 0);
  EXPECT_EQ(d->signers[0].version, 7u);
  EXPECT_EQ(d->signers[0].id_kind, GCERT_CMS_SIGNER_ID_NONE);
  EXPECT_EQ(d->signers[0].signature, nullptr);
  EXPECT_EQ(bytes(d->signers[0].encoding, d->signers[0].encoding_len), strange);
  EXPECT_EQ(d->signers[1].understood, 1);
  EXPECT_EQ(d->signers[1].version, 2u);
  EXPECT_EQ(d->signers[1].faults, GCERT_CMS_FAULT_VERSION_MISMATCH);
  EXPECT_EQ(d->signers[2].understood, 1);
  EXPECT_EQ(d->signers_not_understood, 1u);
  /* A version this reads must have its layout. */
  p.signers = {seq({integer(1), octets({1, 2, 3})})};
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_CORRUPT);
}

TEST(Cms, ReadsEveryCertificateAndRevocationChoice) {
  const Bytes crl = seq({integer(1)});
  const Bytes ocsp = seq({tlv(0x0a, {0})});
  const Bytes ocsp_format = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02};
  const Bytes other_format = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x04};
  Parts p;
  p.version = 5;
  p.certificates = ctx(0, {seq({}), ctx(0, {}), ctx(1, {}), ctx(2, {}),
      ctx(3, {})});
  p.crls = ctx(1, {crl, ctx(1, {oid(ocsp_format), ocsp}),
      ctx(1, {oid(other_format), integer(4)})});
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  const GCERT_CmsSignedData * d = data_of(cms);
  EXPECT_EQ(d->version_expected, 5u);
  ASSERT_EQ(d->certificate_count, 5u);
  for (int i = 0; i < 5; i++) {
    EXPECT_EQ((int)d->certificates[i].kind, i);
  }
  ASSERT_EQ(d->revocation_count, 3u);
  EXPECT_EQ(d->revocations[0].kind, GCERT_CMS_CRL);
  EXPECT_EQ(bytes(d->revocations[0].value, d->revocations[0].value_len), crl);
  EXPECT_EQ(d->revocations[1].kind, GCERT_CMS_OCSP_RESPONSE);
  EXPECT_EQ(bytes(d->revocations[1].value, d->revocations[1].value_len), ocsp);
  EXPECT_EQ(d->revocations[2].kind, GCERT_CMS_OTHER_REVOCATION);
  EXPECT_EQ(bytes(d->revocations[2].format, d->revocations[2].format_len),
      other_format);
}

TEST(Cms, ExpectsTheVersionRfc5652Gives) {
  auto expected = [](const Parts & p) {
    Cms cms;
    EXPECT_EQ(parse(p.message(), &cms), GCERT_OK);
    return cms ? data_of(cms)->version_expected : 0u;
  };
  Parts p;
  EXPECT_EQ(expected(p), 1u);
  p.certificates = ctx(0, {ctx(2, {})});
  EXPECT_EQ(expected(p), 4u);
  p.certificates = ctx(0, {ctx(1, {})});
  EXPECT_EQ(expected(p), 3u);
  p.certificates.clear();
  p.signers = {signer({}, 3, tlv(0x80, {1}))};
  EXPECT_EQ(expected(p), 3u);
  p.signers.clear();
  p.encap = seq({oid(kSignedDataOid)});
  EXPECT_EQ(expected(p), 3u);
}

TEST(Cms, ReadsContentAsPkcs7WroteIt) {
  Parts p;
  p.encap = seq({oid(kSignedDataOid), ctx(0, {seq({integer(3)})})});
  Cms cms;
  ASSERT_EQ(parse(p.message(), &cms), GCERT_OK);
  EXPECT_EQ(data_of(cms)->content_not_octets, 1);
  EXPECT_EQ(bytes(data_of(cms)->content, data_of(cms)->content_len),
      integer(3));
  p.encap = seq({oid(kSignedDataOid), ctx(0, {open_tlv(0x30, integer(3))})});
  EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_UNSUPPORTED);
}

TEST(Cms, RefusesVersionsAndContentTypesItDoesNotRead) {
  for (unsigned version : {0u, 2u, 6u, 127u}) {
    Parts p;
    p.version = version;
    EXPECT_EQ(parse(p.message(), nullptr), GCERT_ERR_UNSUPPORTED) << version;
  }
  EXPECT_EQ(parse(seq({oid(kDataOid), ctx(0, {octets({1})})}), nullptr),
      GCERT_ERR_FORMAT);
}

TEST(Cms, RefusesWhatIsNotSignedData) {
  Parts good;
  good.signers = {signer(ctx(0, {kType, kDigest}))};
  ASSERT_EQ(parse(good.message(), nullptr), GCERT_OK);
  const Bytes body = cat({integer(1), set({sha256_alg()}), good.encap});
  const std::pair<const char *, Bytes> bad[] = {
      {"not a sequence", set({oid(kSignedDataOid), ctx(0, {seq({})})})},
      {"no content", seq({oid(kSignedDataOid)})},
      {"content not tagged", seq({oid(kSignedDataOid), seq({})})},
      {"a third member", seq({oid(kSignedDataOid), ctx(0, {seq({})}), seq({})})},
      {"a bad type", seq({oid({0x80, 0x01}), ctx(0, {seq({})})})},
      {"no signerInfos", content_info(seq({body}))},
      {"signerInfos not a set", content_info(seq({body, seq({})}))},
      {"after signerInfos", content_info(seq({body, set({}), set({})}))},
      {"crls before certificates",
          content_info(seq({body, ctx(1, {}), ctx(0, {}), set({})}))},
      {"a certificate that is primitive",
          content_info(seq({body, ctx(0, {integer(1)}), set({})}))},
      {"an unknown certificate choice",
          content_info(seq({body, ctx(0, {ctx(4, {})}), set({})}))},
      {"an unknown revocation choice",
          content_info(seq({body, ctx(1, {ctx(0, {})}), set({})}))},
      {"eContent twice", content_info(seq({integer(1), set({}),
          seq({oid(kDataOid), ctx(0, {octets({1}), octets({2})})}), set({})}))},
      {"version with a sign",
          content_info(seq({tlv(0x02, {0xff}), set({}), good.encap, set({})}))},
      {"a signer that is no sequence",
          content_info(seq({body, set({integer(1)})}))},
      {"empty signed attributes", content_info(seq({body,
          set({signer(ctx(0, {}))})}))},
      {"an attribute with no values set", content_info(seq({body,
          set({signer(ctx(0, {seq({oid(kTypeOid)})}))})}))},
      {"after unsignedAttrs", content_info(seq({body,
          set({signer({}, 1, issuer_and_serial(), cat({ctx(1, {kTime}),
              integer(1)}))})}))},
      {"a serial with a needless octet", content_info(seq({body,
          set({signer({}, 1, issuer_and_serial(tlv(0x02, {0, 1})))})}))},
  };
  for (const auto & c : bad) {
    EXPECT_EQ(parse(c.second, nullptr), GCERT_ERR_CORRUPT) << c.first;
  }
}

TEST(Cms, RefusesBadArguments) {
  const Bytes in = fixture("detached.der");
  GCERT_Cms * cms = reinterpret_cast<GCERT_Cms *>(1);
  EXPECT_EQ(gcert_cms_parse(nullptr, in.data(), in.size(), 2u, nullptr, &cms),
      GCERT_ERR_INVALID);
  EXPECT_EQ(cms, nullptr);
  EXPECT_EQ(gcert_cms_parse(nullptr, nullptr, 1, 0, nullptr, &cms),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_cms_parse(nullptr, in.data(), in.size(), 0, nullptr, nullptr),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_cms_parse(nullptr, nullptr, 0, 0, nullptr, &cms),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_cms_signed_data(nullptr), nullptr);
  gcert_cms_free(nullptr);
}

/* An allocator that fails one allocation, and counts what it holds. */
struct Failing {
  size_t calls = 0;
  size_t fail_at;
  long held = 0;
  static void * calloc_fn(void * ctx, size_t n, size_t size) {
    Failing * f = static_cast<Failing *>(ctx);
    if (f->calls++ == f->fail_at) {
      return nullptr;
    }
    f->held++;
    return std::calloc(n, size);
  }
  static void free_fn(void * ctx, void * p) {
    if (p != nullptr) {
      static_cast<Failing *>(ctx)->held--;
    }
    std::free(p);
  }
};

TEST(Cms, EveryFailedAllocationIsReportedAndLeaksNothing) {
  Parts unsorted;
  unsorted.signers = {signer(ctx(0, {kType, kDigest}), 1, issuer_and_serial(),
      ctx(1, {attribute(kTypeOid, {integer(1)})}))};
  std::vector<Bytes> all = {fixture("two.ber"), fixture("bundle.der"),
      unsorted.message()};
  for (const Bytes & in : all) {
    size_t fail_at = 0;
    for (;; fail_at++) {
      Failing state;
      state.fail_at = fail_at;
      GCERT_Allocator alloc = *gcert_allocator_default();
      alloc.ctx = &state;
      alloc.calloc_fn = Failing::calloc_fn;
      alloc.free_fn = Failing::free_fn;
      Cms cms;
      GCERT_Result r = parse(in, &cms, 0, nullptr, &alloc);
      cms.reset();
      ASSERT_EQ(state.held, 0) << fail_at;
      if (r == GCERT_OK) {
        break;
      }
      ASSERT_EQ(r, GCERT_ERR_OOM) << fail_at;
    }
    EXPECT_GT(fail_at, 3u);
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
