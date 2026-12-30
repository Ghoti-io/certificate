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
 * RFC 3161. The queries and responses of tests/data/tsp are OpenSSL's
 * (tools/make-tsp-fixtures.py). Tokens with one thing wrong are signed here,
 * with the same authority key, over a TSTInfo written here.
 */

#include "test_helpers.h"

#include "../ber_build.h"

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/tsp.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/rsa.h>
#include <ghoti.io/security/sha256.h>

#include <algorithm>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using namespace berbuild;

namespace {

Bytes read_file(const std::string & name) {
  std::ifstream in(gsectest::data_dir() + "/tsp/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes text(const std::string & s) { return Bytes(s.begin(), s.end()); }

Bytes bytes(const unsigned char * p, size_t n) {
  return p == nullptr ? Bytes() : Bytes(p, p + n);
}

Bytes sha256(const Bytes & in) {
  Bytes out(32);
  EXPECT_EQ(gsec_sha256(in.data(), in.size(), out.data()), GSEC_OK);
  return out;
}

struct Free {
  void operator()(GCERT_TspToken * t) const { gcert_tsp_token_free(t); }
};
typedef std::unique_ptr<GCERT_TspToken, Free> Token;

GCERT_Result parse_token(const Bytes & in, Token * out, unsigned flags = 0,
    const GCERT_Allocator * allocator = nullptr) {
  GCERT_TspToken * token = reinterpret_cast<GCERT_TspToken *>(1);
  GCERT_Result r = gcert_tsp_token_parse(allocator, in.data(), in.size(), flags,
      nullptr, &token);
  if (r != GCERT_OK) {
    EXPECT_EQ(token, nullptr);
    token = nullptr;
  }
  out->reset(token);
  return r;
}

Token token_of(const Bytes & in) {
  Token t;
  EXPECT_EQ(parse_token(in, &t), GCERT_OK);
  return t;
}

/* The token of a response file, out of the response. */
Bytes response_token(const std::string & name) {
  const Bytes tsr = read_file(name + ".tsr");
  GCERT_TspResponse r;
  EXPECT_EQ(gcert_tsp_response_parse(tsr.data(), tsr.size(), &r), GCERT_OK) << name;
  EXPECT_EQ(r.status, GCERT_TSP_GRANTED) << name;
  return bytes(r.token, r.token_len);
}

GCERT_TspVerifyInput against(const Bytes & request) {
  GCERT_TspVerifyInput in = {};
  in.request = request.data();
  in.request_len = request.size();
  return in;
}

GCERT_TspReport verify(const Token & t, const GCERT_TspVerifyInput * input) {
  GCERT_TspReport report;
  std::memset(&report, 0xaa, sizeof report);
  EXPECT_EQ(gcert_tsp_token_verify(t.get(), input, &report), GCERT_OK);
  return report;
}

/* ---- requests ----------------------------------------------------------- */

struct Request {
  Bytes digest, nonce, policy;
  GCERT_TspNewRequest in = {};
  Request() : digest(sha256(text("data"))), nonce{0x9a, 1, 2, 3, 4, 5, 6, 7} {
    in.hash = GSEC_RSA_SHA256;
    in.digest = digest.data();
    in.digest_len = digest.size();
  }
  Request & with_nonce() {
    in.nonce = nonce.data();
    in.nonce_len = nonce.size();
    return *this;
  }
  Request & with_policy(const Bytes & p) {
    policy = p;
    in.policy = policy.data();
    in.policy_len = policy.size();
    return *this;
  }
  GCERT_Result build(Bytes * out) const {
    out->assign(GCERT_TSP_REQUEST_MAX, 0);
    size_t len = 0;
    GCERT_Result r = gcert_tsp_request_build(&in, out->data(), out->size(), &len);
    out->resize(r == GCERT_OK ? len : 0);
    return r;
  }
  Bytes built() const {
    Bytes out;
    EXPECT_EQ(build(&out), GCERT_OK);
    return out;
  }
};

const Bytes kSha256Oid = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
const Bytes kPolicy1 = {0x2a, 0x03, 0x04, 0x01};
const Bytes kPolicy2 = {0x2a, 0x03, 0x04, 0x02};

TEST(TspRequest, BytesAreTheOnesWritten) {
  Request r;
  r.with_nonce().with_policy(kPolicy1);
  r.in.cert_req = 1;
  /* The nonce's high bit is set, so it takes a leading zero. */
  const Bytes expected = seq({integer(1),
      seq({seq({oid(kSha256Oid)}), octets(r.digest)}), oid(kPolicy1),
      tlv(0x02, cat({Bytes{0}, r.nonce})), tlv(0x01, Bytes{0xff})});
  EXPECT_EQ(r.built(), expected);

  Request bare;
  EXPECT_EQ(bare.built(),
      seq({integer(1), seq({seq({oid(kSha256Oid)}), octets(bare.digest)})}));
}

TEST(TspRequest, ParseReadsBackWhatWasBuilt) {
  Request r;
  r.with_nonce().with_policy(kPolicy2);
  r.in.cert_req = 1;
  const Bytes der = r.built();
  GCERT_TspRequest v;
  ASSERT_EQ(gcert_tsp_request_parse(der.data(), der.size(), &v), GCERT_OK);
  EXPECT_EQ(v.hash, (uint32_t)GSEC_RSA_SHA256);
  EXPECT_EQ(bytes(v.digest, v.digest_len), r.digest);
  EXPECT_EQ(bytes(v.nonce, v.nonce_len), r.nonce);
  EXPECT_EQ(bytes(v.policy, v.policy_len), kPolicy2);
  EXPECT_EQ(v.cert_req, 1);
}

TEST(TspRequest, OpenSslsQueryReads) {
  const Bytes tsq = read_file("cert.tsq");
  GCERT_TspRequest v;
  ASSERT_EQ(gcert_tsp_request_parse(tsq.data(), tsq.size(), &v), GCERT_OK);
  EXPECT_EQ(v.hash, (uint32_t)GSEC_RSA_SHA256);
  EXPECT_EQ(bytes(v.digest, v.digest_len), sha256(read_file("message")));
  EXPECT_NE(v.nonce, nullptr);
  EXPECT_EQ(v.cert_req, 1);
  EXPECT_EQ(v.policy, nullptr);
}

TEST(TspRequest, Refusals) {
  Bytes out;
  Request r;
  r.in.hash = GSEC_RSA_SHA1;
  r.in.digest_len = 20;
  EXPECT_EQ(r.build(&out), GCERT_ERR_INVALID);
  r.in.hash = GSEC_RSA_MD5;
  r.in.digest_len = 16;
  EXPECT_EQ(r.build(&out), GCERT_ERR_INVALID);
  r.in.hash = GSEC_RSA_SHA256;
  r.in.digest_len = 31;
  EXPECT_EQ(r.build(&out), GCERT_ERR_INVALID);
  r = Request();
  r.in.digest = r.digest.data();
  r.with_policy(Bytes{0x80});
  EXPECT_EQ(r.build(&out), GCERT_ERR_INVALID);
  r = Request();
  r.in.digest = r.digest.data();
  r.with_nonce();
  r.in.nonce_len = 0;
  EXPECT_EQ(r.build(&out), GCERT_ERR_INVALID);

  Request whole;
  whole.with_nonce();
  const Bytes der = whole.built();
  unsigned char small[GCERT_TSP_REQUEST_MAX] = {0x5a};
  size_t len = 7;
  EXPECT_EQ(gcert_tsp_request_build(&whole.in, small, der.size() - 1, &len),
      GCERT_ERR_LIMIT);
  EXPECT_EQ(small[0], 0x5a);

  /* Every proper prefix, and a byte more, is not a request. */
  GCERT_TspRequest v;
  for (size_t n = 0; n < der.size(); n++) {
    EXPECT_NE(gcert_tsp_request_parse(der.data(), n, &v), GCERT_OK) << n;
  }
  Bytes more = der;
  more.push_back(0);
  EXPECT_EQ(gcert_tsp_request_parse(more.data(), more.size(), &v), GCERT_ERR_CORRUPT);

  const Bytes imprint = seq({seq({oid(kSha256Oid)}), octets(whole.digest)});
  auto refused = [&](const Bytes & in) {
    return gcert_tsp_request_parse(in.data(), in.size(), &v);
  };
  EXPECT_EQ(refused(seq({integer(2), imprint})), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(refused(seq({integer(1), imprint, tlv(0x02, Bytes{0x80})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(refused(seq({integer(1), imprint, tlv(0x01, Bytes{0xff}), integer(3)})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(refused(seq({integer(1), imprint, seq({})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(refused(seq({integer(1),
      seq({seq({oid(kSha256Oid)}), octets(Bytes(20, 1))})})), GCERT_ERR_CORRUPT);
}

/* ---- responses ---------------------------------------------------------- */

GCERT_Result parse_response(const Bytes & in, GCERT_TspResponse * out) {
  return gcert_tsp_response_parse(in.data(), in.size(), out);
}

Bytes bits(unsigned bit) {
  Bytes out(2 + bit / 8, 0);
  out[0] = (unsigned char)(7 - bit % 8);
  out[1 + bit / 8] = (unsigned char)(0x80 >> (bit % 8));
  return tlv(0x03, out);
}

TEST(TspResponse, OpenSslsRefusals) {
  GCERT_TspResponse r;
  Bytes tsr = read_file("badalg.tsr");
  ASSERT_EQ(parse_response(tsr, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_TSP_REJECTION);
  EXPECT_EQ(r.fail_info, GCERT_TSP_FAIL_BAD_ALG);
  EXPECT_EQ(r.token, nullptr);
  EXPECT_NE(r.status_text, nullptr);
  tsr = read_file("badpolicy.tsr");
  ASSERT_EQ(parse_response(tsr, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_TSP_REJECTION);
  EXPECT_EQ(r.fail_info, GCERT_TSP_FAIL_UNACCEPTED_POLICY);
}

TEST(TspResponse, StatusRules) {
  GCERT_TspResponse r;
  const Bytes token = seq({oid(Bytes{0x2a})});
  const Bytes words = seq({tlv(0x0c, text("no")), tlv(0x0c, text("more"))});
  /* The views point into the bytes, which are kept. */
  const Bytes refusal = seq({seq({integer(2), words, bits(25)})});
  ASSERT_EQ(parse_response(refusal, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_TSP_REJECTION);
  EXPECT_EQ(r.fail_info, GCERT_TSP_FAIL_SYSTEM_FAILURE);
  EXPECT_EQ(bytes(r.status_text, r.status_text_len), text("no"));
  const Bytes granted = seq({seq({integer(1)}), token});
  ASSERT_EQ(parse_response(granted, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_TSP_GRANTED_WITH_MODS);
  EXPECT_EQ(bytes(r.token, r.token_len), token);
  for (unsigned status = 2; status <= 5; status++) {
    EXPECT_EQ(parse_response(seq({seq({integer(status)})}), &r), GCERT_OK);
    EXPECT_EQ(parse_response(seq({seq({integer(status)}), token}), &r), GCERT_ERR_CORRUPT);
  }
  EXPECT_EQ(parse_response(seq({seq({integer(0)})}), &r), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse_response(seq({seq({integer(6)})}), &r), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(parse_response(seq({seq({integer(2), bits(1)})}), &r), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(parse_response(seq({seq({integer(2), bits(40)})}), &r), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(parse_response(seq({seq({integer(2), bits(2), words})}), &r), GCERT_ERR_CORRUPT);
  Bytes more = seq({seq({integer(2)})});
  more.push_back(0);
  EXPECT_EQ(parse_response(more, &r), GCERT_ERR_CORRUPT);
  EXPECT_EQ(r.status, GCERT_TSP_GRANTED);
  EXPECT_EQ(parse_response(Bytes(), &r), GCERT_ERR_CORRUPT);
}

/* ---- OpenSSL's tokens ---------------------------------------------------- */

TEST(TspVerify, TokenWithTheCertificate) {
  const Bytes tsq = read_file("cert.tsq");
  const Token t = token_of(response_token("cert"));
  ASSERT_NE(t, nullptr);
  const GCERT_TspInfo * info = gcert_tsp_token_info(t.get());
  EXPECT_EQ(bytes(info->policy, info->policy_len), kPolicy1);
  EXPECT_EQ(info->hash, (uint32_t)GSEC_RSA_SHA256);
  EXPECT_EQ(bytes(info->imprint, info->imprint_len), sha256(read_file("message")));
  EXPECT_EQ(info->has_accuracy, 1);
  EXPECT_EQ(info->accuracy_seconds, 1u);
  EXPECT_EQ(info->accuracy_millis, 500u);
  EXPECT_EQ(info->accuracy_micros, 100u);
  EXPECT_EQ(info->ordering, 0);
  EXPECT_NE(info->nonce, nullptr);
  EXPECT_NE(info->tsa, nullptr);
  EXPECT_GT(info->gen_time, (int64_t)1780000000);

  const Bytes message = read_file("message");
  GCERT_TspVerifyInput in = against(tsq);
  in.data = message.data();
  in.data_len = message.size();
  const GCERT_TspReport r = verify(t, &in);
  EXPECT_EQ(r.problems, 0u);
  EXPECT_EQ(r.weaknesses, 0u);
  EXPECT_EQ(r.notes, 0u);
  EXPECT_EQ(bytes(r.signer.certificate, r.signer.certificate_len), read_file("tsa.der"));
  EXPECT_EQ(gcert_cms_signed_data(gcert_tsp_token_cms(t.get()))->certificate_count, 1u);
}

TEST(TspVerify, TokenWithoutTheCertificate) {
  const Bytes tsq = read_file("nocert.tsq");
  const Token t = token_of(response_token("nocert"));
  ASSERT_NE(t, nullptr);
  GCERT_TspVerifyInput in = against(tsq);
  GCERT_TspReport r = verify(t, &in);
  EXPECT_EQ(r.problems, GCERT_TSP_PROBLEM_SIGNATURE);
  EXPECT_EQ(r.signer.certificate, nullptr);
  const Bytes tsa = read_file("tsa.der");
  in.signer_certificate = tsa.data();
  in.signer_certificate_len = tsa.size();
  r = verify(t, &in);
  EXPECT_EQ(r.problems, 0u);
  /* The same token as the answer to a request that asked for it. */
  Request asked;
  asked.digest = sha256(read_file("message"));
  asked.in.digest = asked.digest.data();
  asked.in.cert_req = 1;
  const Bytes der = asked.built();
  in.request = der.data();
  in.request_len = der.size();
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT);
}

TEST(TspVerify, OlderAttributeOtherPolicyNoNonce) {
  const Bytes tsq = read_file("essv1.tsq");
  const Token t = token_of(response_token("essv1"));
  ASSERT_NE(t, nullptr);
  const GCERT_TspInfo * info = gcert_tsp_token_info(t.get());
  EXPECT_EQ(info->hash, (uint32_t)GSEC_RSA_SHA512);
  EXPECT_EQ(info->nonce, nullptr);
  EXPECT_EQ(bytes(info->policy, info->policy_len), kPolicy2);
  const GCERT_TspVerifyInput in = against(tsq);
  const GCERT_TspReport r = verify(t, &in);
  EXPECT_EQ(r.problems, 0u);
  EXPECT_EQ(r.signer.has_signing_certificate, 1);
  EXPECT_EQ(r.signer.has_signing_certificate_v2, 0);
}

/* SHA-1 is a problem unless asked for, in the imprint or in the signature;
 * MD5 is one whatever is asked. */
TEST(TspVerify, WeakAlgorithms) {
  const struct {
    const char * name;
    unsigned imprint;
    unsigned signer;
    bool may_be_allowed;
  } cases[] = {
    {"sha1", GCERT_TSP_WEAK_IMPRINT, 0, true},
    {"sha1signed", 0, GCERT_CMS_WEAK_DIGEST, true},
    {"md5imprint", GCERT_TSP_WEAK_IMPRINT, 0, false},
    {"md5signed", 0, GCERT_CMS_WEAK_DIGEST | GCERT_CMS_WEAK_MD5, false},
  };
  for (const auto & c : cases) {
    SCOPED_TRACE(c.name);
    const Bytes tsq = read_file(std::string(c.name) + ".tsq");
    const Token t = token_of(response_token(c.name));
    ASSERT_NE(t, nullptr);
    GCERT_TspVerifyInput in = against(tsq);
    for (int allow : {0, 1}) {
      in.allow_sha1 = allow;
      const GCERT_TspReport r = verify(t, &in);
      EXPECT_EQ(r.problems,
          allow != 0 && c.may_be_allowed ? 0u : GCERT_TSP_PROBLEM_WEAK_ALGORITHM);
      EXPECT_EQ(r.weaknesses, c.imprint);
      EXPECT_EQ(r.signer.weaknesses, c.signer);
    }
  }
}

TEST(TspVerify, WrongImprintNonceAndPolicy) {
  const Token t = token_of(response_token("cert"));
  ASSERT_NE(t, nullptr);
  const GCERT_TspInfo * info = gcert_tsp_token_info(t.get());
  const Bytes digest = sha256(read_file("message"));
  const Bytes nonce = bytes(info->nonce, info->nonce_len);
  auto report = [&](const Bytes & d, const Bytes & n, const Bytes & policy) {
    Request r;
    r.digest = d;
    r.nonce = n;
    r.in.digest = r.digest.data();
    if (!n.empty()) {
      r.with_nonce();
    }
    if (!policy.empty()) {
      r.with_policy(policy);
    }
    r.in.cert_req = 1;
    const Bytes der = r.built();
    const GCERT_TspVerifyInput in = against(der);
    return verify(t, &in).problems;
  };
  Bytes other = digest;
  other[31] ^= 1;
  Bytes other_nonce = nonce;
  other_nonce.back() ^= 1;
  EXPECT_EQ(report(digest, nonce, kPolicy1), 0u);
  EXPECT_EQ(report(digest, Bytes(), Bytes()), 0u);
  EXPECT_EQ(report(other, nonce, Bytes()), GCERT_TSP_PROBLEM_IMPRINT);
  EXPECT_EQ(report(digest, other_nonce, Bytes()), GCERT_TSP_PROBLEM_NONCE);
  EXPECT_EQ(report(digest, nonce, kPolicy2), GCERT_TSP_PROBLEM_POLICY);

  GCERT_TspVerifyInput in = {};
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED);
  EXPECT_EQ(verify(t, nullptr).problems, GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED);
  in.digest = digest.data();
  in.digest_len = digest.size();
  in.digest_hash = GSEC_RSA_SHA256;
  EXPECT_EQ(verify(t, &in).problems, 0u);
  in.digest = other.data();
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_IMPRINT);
  in.digest = digest.data();
  in.digest_hash = GSEC_RSA_SHA3_256;
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_IMPRINT);
  const Bytes changed = text("What was not here.\n");
  in = {};
  in.data = changed.data();
  in.data_len = changed.size();
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_IMPRINT);
  /* A request without a nonce accepts a token with one; the reverse not. */
  const Token none = token_of(response_token("essv1"));
  Request r;
  r.with_nonce();
  const Bytes der = r.built();
  const GCERT_TspVerifyInput asked = against(der);
  EXPECT_NE(verify(none, &asked).problems & GCERT_TSP_PROBLEM_NONCE, 0u);

  GCERT_TspReport report_out;
  in = {};
  in.digest = digest.data();
  in.digest_len = 31;
  in.digest_hash = GSEC_RSA_SHA256;
  EXPECT_EQ(gcert_tsp_token_verify(t.get(), &in, &report_out), GCERT_ERR_INVALID);
  EXPECT_NE(report_out.problems, 0u);
}

/* ---- tokens of our own --------------------------------------------------- */

const Bytes kTstInfo = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04};
const Bytes kData = {'s', 't', 'a', 'm', 'p', 'e', 'd'};

Bytes generalized(const std::string & s) { return tlv(0x18, text(s)); }

/* A TSTInfo over kData; the members may be replaced. */
struct Tst {
  Bytes version = integer(1);
  Bytes policy = oid(kPolicy1);
  Bytes imprint = seq({seq({oid(kSha256Oid)}), octets(sha256(kData))});
  Bytes serial = integer(5);
  Bytes time = generalized("20270101000000Z");
  Bytes rest;
  Bytes der() const { return seq({version, policy, imprint, serial, time, rest}); }
};

struct Authority {
  std::shared_ptr<GCERT_Key> key;
  Bytes cert;
  explicit Authority(const std::string & name = "tsa") : cert(read_file(name + ".der")) {
    const Bytes pem = read_file("tsa.key.pem");
    GCERT_Key * k = nullptr;
    EXPECT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0,
                  nullptr, &k), GCERT_OK);
    key = std::shared_ptr<GCERT_Key>(k, gcert_key_free);
  }
  Bytes sign(const Bytes & content, unsigned flags = 0,
      const Bytes & type = kTstInfo, size_t signers = 1) const {
    const Authority second("san");
    GCERT_CmsNewSigner s[2] = {};
    for (size_t i = 0; i < 2; i++) {
      const Authority & who = i == 0 ? *this : second;
      s[i].certificate = who.cert.data();
      s[i].certificate_len = who.cert.size();
      s[i].key = who.key.get();
      s[i].flags = flags;
    }
    GCERT_CmsNewMessage m = {};
    m.content.type = type.data();
    m.content.type_len = type.size();
    m.content.data = content.data();
    m.content.data_len = content.size();
    m.signers = s;
    m.signer_count = signers;
    unsigned char * p = nullptr;
    size_t n = 0;
    EXPECT_EQ(gcert_cms_sign(nullptr, &m, &p, &n), GCERT_OK);
    const Bytes out = bytes(p, n);
    gcert_cms_encoding_free(nullptr, p);
    return out;
  }

 private:
  Authority(const Authority &) = delete;
};

unsigned problems(const Bytes & token) {
  const Token t = token_of(token);
  if (t == nullptr) {
    return ~0u;
  }
  GCERT_TspVerifyInput in = {};
  in.data = kData.data();
  in.data_len = kData.size();
  return verify(t, &in).problems;
}

TEST(TspToken, OurOwnVerifies) {
  EXPECT_EQ(problems(Authority().sign(Tst().der())), 0u);
  EXPECT_EQ(problems(Authority("san").sign(Tst().der())), 0u);
}

TEST(TspToken, CertificateRules) {
  const Bytes tst = Tst().der();
  for (const char * name : {"noeku", "loose", "broad", "unknown", "server"}) {
    EXPECT_EQ(problems(Authority(name).sign(tst)), GCERT_TSP_PROBLEM_KEY_PURPOSE) << name;
  }
  EXPECT_EQ(problems(Authority("keyuse").sign(tst)), GCERT_TSP_PROBLEM_KEY_USAGE);
  Tst early;
  early.time = generalized("19990101000000Z");
  EXPECT_EQ(problems(Authority().sign(early.der())), GCERT_TSP_PROBLEM_GEN_TIME);
  early.time = generalized("20990101000000Z");
  EXPECT_EQ(problems(Authority().sign(early.der())), GCERT_TSP_PROBLEM_GEN_TIME);
  EXPECT_EQ(problems(Authority().sign(tst, GCERT_CMS_SIGN_NO_SIGNING_CERTIFICATE)),
      GCERT_TSP_PROBLEM_NO_SIGNING_CERTIFICATE);
}

TEST(TspToken, TsaName) {
  const Authority san("san");
  GCERT_X509 cert;
  ASSERT_EQ(gcert_x509_parse(san.cert.data(), san.cert.size(), &cert), GCERT_OK);
  Tst named;
  named.rest = ctx(0, {ctx(4, {bytes(cert.subject, cert.subject_len)})});
  EXPECT_EQ(problems(san.sign(named.der())), 0u);
  named.rest = ctx(0, {tlv(0x86, text("urn:example:tsa"))});
  EXPECT_EQ(problems(san.sign(named.der())), 0u);
  EXPECT_EQ(problems(Authority().sign(named.der())), GCERT_TSP_PROBLEM_TSA_NAME);
  named.rest = ctx(0, {tlv(0x86, text("urn:example:other"))});
  EXPECT_EQ(problems(san.sign(named.der())), GCERT_TSP_PROBLEM_TSA_NAME);
  named.rest = ctx(0, {ctx(4, {seq({})})});
  EXPECT_EQ(problems(san.sign(named.der())), GCERT_TSP_PROBLEM_TSA_NAME);
}

/* The tsa field and an entry are the same choice or they do not match. */
TEST(TspToken, TsaNameOfAnotherChoice) {
  Tst named;
  named.rest = ctx(0, {tlv(0x82, text("urn:example:tsa"))});
  EXPECT_EQ(problems(Authority("san").sign(named.der())), GCERT_TSP_PROBLEM_TSA_NAME);
}

/* A certificate with these GeneralNames and the fixture authority's key. Its
 * own signature is nothing: the token's verification does not ask. */
Bytes with_names(const std::vector<Bytes> & names) {
  const Bytes tsa = read_file("tsa.der");
  GCERT_X509 x;
  EXPECT_EQ(gcert_x509_parse(tsa.data(), tsa.size(), &x), GCERT_OK);
  Bytes all;
  for (const Bytes & n : names) {
    all.insert(all.end(), n.begin(), n.end());
  }
  const Bytes algorithm = seq({oid({0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02})});
  const Bytes name = bytes(x.subject, x.subject_len);
  const Bytes validity = seq({tlv(0x17, text("200101000000Z")), tlv(0x17, text("400101000000Z"))});
  const Bytes extensions = seq({seq({oid({0x55, 0x1d, 0x11}), octets(tlv(0x30, all))})});
  const Bytes tbs = seq({ctx(0, {integer(2)}), integer(77), algorithm, name, validity, name,
      bytes(x.spki, x.spki_len), ctx(3, {extensions})});
  const Bytes cert = seq({tbs, algorithm, tlv(0x03, cat({Bytes{0}, seq({integer(1), integer(1)})}))});
  GCERT_X509 built;
  EXPECT_EQ(gcert_x509_parse(cert.data(), cert.size(), &built), GCERT_OK);
  return cert;
}

/* The tsa field may name a subjectAltName directoryName other than the first,
 * spelled as RFC 5280 7.1 holds equal. */
TEST(TspToken, TsaNamedByALaterDirectoryName) {
  auto named = [](const char * value, unsigned char type) {
    return ctx(4, {seq({tlv(0x31, seq({oid({0x55, 0x04, 0x03}), tlv(type, text(value))}))})});
  };
  Authority two;
  two.cert = with_names({named("Some other name", 0x0c), named("Stamps Inc", 0x0c)});
  auto unnamed = [&](const Bytes & tsa) {
    Tst t;
    t.rest = ctx(0, {tsa});
    return problems(two.sign(t.der())) & GCERT_TSP_PROBLEM_TSA_NAME;
  };
  EXPECT_EQ(unnamed(named("stamps inc", 0x13)), 0u);
  EXPECT_NE(unnamed(named("Nobody", 0x0c)), 0u);
}

/* A long tsa field beside very many directoryName entries costs one reading of
 * each, not one of the field for every entry (100,000 and 16,000 took a
 * minute). */
TEST(TspToken, ALongTsaNameAndManyEntriesCostTheirSum) {
  Authority wide;
  wide.cert = with_names(std::vector<Bytes>(15000, ctx(4, {seq({})})));
  const Bytes rdn = tlv(0x31, seq({oid({0x55, 0x04, 0x03}), tlv(0x0c, text("a"))}));
  Bytes rdns;
  for (size_t i = 0; i < 100000; i++) {
    rdns.insert(rdns.end(), rdn.begin(), rdn.end());
  }
  Tst named;
  named.rest = ctx(0, {ctx(4, {tlv(0x30, rdns)})});
  const Bytes token = wide.sign(named.der());
  const auto start = std::chrono::steady_clock::now();
  EXPECT_NE(problems(token) & GCERT_TSP_PROBLEM_TSA_NAME, 0u);
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(20));
}

/* A request without certReq, answered with certificates all the same; and one
 * with it, answered with none when none is to be had. */
TEST(TspVerify, CertificatesAskedAndSent) {
  const Bytes digest = sha256(read_file("message"));
  Request r;
  r.digest = digest;
  r.in.digest = r.digest.data();
  const Bytes unasked = r.built();
  const Token with = token_of(response_token("cert"));
  GCERT_TspVerifyInput in = against(unasked);
  EXPECT_EQ(verify(with, &in).notes, GCERT_TSP_NOTE_CERTIFICATES_NOT_ASKED);
  r.in.cert_req = 1;
  const Bytes asked = r.built();
  const Token without = token_of(response_token("nocert"));
  in = against(asked);
  EXPECT_EQ(verify(without, &in).problems,
      GCERT_TSP_PROBLEM_SIGNATURE | GCERT_TSP_PROBLEM_CERTIFICATE_NOT_SENT);
}

/* The request's algorithm is compared, and not only the digest's octets; an
 * algorithm not computed here leaves the data unchecked, whatever else
 * agrees. */
TEST(TspVerify, ImprintAlgorithms) {
  const Bytes sha3 = oid({0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08});
  const Bytes unknown = oid({0x2a, 0x03, 0x09});
  const Authority tsa;
  const Token t = token_of(tsa.sign(Tst().der()));
  ASSERT_NE(t, nullptr);
  const Bytes other = seq({integer(1), seq({seq({sha3}), octets(sha256(kData))})});
  GCERT_TspVerifyInput in = against(other);
  EXPECT_EQ(verify(t, &in).problems, GCERT_TSP_PROBLEM_IMPRINT);

  Tst odd;
  odd.imprint = seq({seq({unknown}), octets(sha256(kData))});
  const Token u = token_of(tsa.sign(odd.der()));
  ASSERT_NE(u, nullptr);
  const Bytes same = seq({integer(1), seq({seq({unknown}), octets(sha256(kData))})});
  in = against(same);
  in.data = kData.data();
  in.data_len = kData.size();
  EXPECT_EQ(verify(u, &in).problems, GCERT_TSP_PROBLEM_IMPRINT_UNCHECKED);
}

/* The TSTInfo is the content of an OCTET STRING and nothing else. */
TEST(TspToken, ContentThatIsNotOctetsIsRefused) {
  const Bytes type = oid(kTstInfo);
  const Bytes signed_data = oid({0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02});
  auto message = [&](const Bytes & content) {
    return seq({signed_data, ctx(0, {seq({integer(3), tlv(0x31, Bytes()),
        seq({type, ctx(0, {content})}), tlv(0x31, Bytes())})})});
  };
  Token t;
  EXPECT_EQ(parse_token(message(octets(Tst().der())), &t), GCERT_OK);
  EXPECT_EQ(parse_token(message(Tst().der()), &t), GCERT_ERR_CORRUPT);
  /* Not even when what it holds is a TSTInfo. */
  EXPECT_EQ(parse_token(message(seq({Tst().der()})), &t), GCERT_ERR_CORRUPT);
}

TEST(TspToken, ExtensionsSignersAndSignature) {
  Tst ext;
  const Bytes one = {0x2a, 0x05};
  const Authority tsa;
  /* [1] IMPLICIT: the Extensions' own tag is replaced. */
  ext.rest = tlv(0xa1, seq({oid(one), octets(Bytes{5, 0})}));
  EXPECT_EQ(problems(tsa.sign(ext.der())), 0u);
  ext.rest = tlv(0xa1, seq({oid(one), tlv(0x01, Bytes{0xff}), octets(Bytes{5, 0})}));
  EXPECT_EQ(problems(tsa.sign(ext.der())), GCERT_TSP_PROBLEM_CRITICAL_EXTENSION);
  EXPECT_NE(problems(tsa.sign(Tst().der(), 0, kTstInfo, 2)) & GCERT_TSP_PROBLEM_SIGNERS, 0u);

  Bytes token = tsa.sign(Tst().der());
  token.back() ^= 1;
  EXPECT_EQ(problems(token), GCERT_TSP_PROBLEM_SIGNATURE);
  /* The content changed after signing: a later time. */
  token = tsa.sign(Tst().der());
  const Bytes when = text("20270101000000Z");
  auto at = std::search(token.begin(), token.end(), when.begin(), when.end());
  ASSERT_NE(at, token.end());
  at[3] = '8';
  EXPECT_EQ(problems(token), GCERT_TSP_PROBLEM_SIGNATURE);
}

GCERT_Result read_tst(const Tst & tst, GCERT_TspInfo * info = nullptr) {
  Token t;
  const GCERT_Result r = parse_token(Authority().sign(tst.der()), &t);
  if (info != nullptr && t != nullptr) {
    *info = *gcert_tsp_token_info(t.get());
  }
  return r;
}

TEST(TspToken, TstInfoRules) {
  GCERT_TspInfo info;
  Tst t;
  t.time = generalized("20270101000000.000123456789Z");
  t.rest = cat({seq({tlv(0x81, Bytes{0x03, 0xe7})}), tlv(0x01, Bytes{0xff}),
      tlv(0x02, Bytes{0x00, 0x80})});
  ASSERT_EQ(read_tst(t, &info), GCERT_OK);
  EXPECT_EQ(info.gen_time, (int64_t)1798761600);
  EXPECT_EQ(info.gen_time_nanos, 123456u);
  EXPECT_EQ(info.accuracy_micros, 999u);
  EXPECT_EQ(info.accuracy_millis, 0u);
  EXPECT_EQ(info.ordering, 1);
  EXPECT_EQ(info.nonce_len, 1u);

  for (const char * when : {"20270101000000.10Z", "20270101000000.Z",
           "20270101000000,5Z", "202701010000Z", "20270101000000",
           "20270101000000+0100", "20271301000000Z", "20270101000000.5aZ"}) {
    Tst bad;
    bad.time = generalized(when);
    EXPECT_EQ(read_tst(bad), GCERT_ERR_CORRUPT) << when;
  }
  auto with_rest = [](const Bytes & rest) {
    Tst bad;
    bad.rest = rest;
    return read_tst(bad);
  };
  EXPECT_EQ(with_rest(seq({tlv(0x80, Bytes{0})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(seq({tlv(0x80, Bytes{0x03, 0xe8})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(seq({tlv(0x81, Bytes{1}), tlv(0x80, Bytes{1})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(cat({integer(1), tlv(0x01, Bytes{0xff})})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(cat({integer(1), integer(1)})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(tlv(0x02, Bytes{0xff})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(tlv(0xa1, Bytes())), GCERT_ERR_CORRUPT);
  EXPECT_EQ(with_rest(tlv(0x04, Bytes{1})), GCERT_ERR_CORRUPT);
  Tst bad;
  bad.version = integer(2);
  EXPECT_EQ(read_tst(bad), GCERT_ERR_UNSUPPORTED);
  bad = Tst();
  bad.serial = tlv(0x02, Bytes{0xff});
  EXPECT_EQ(read_tst(bad), GCERT_ERR_CORRUPT);
  bad = Tst();
  bad.imprint = seq({seq({oid(kSha256Oid)}), octets(Bytes(20, 7))});
  EXPECT_EQ(read_tst(bad), GCERT_ERR_CORRUPT);

  Token none;
  EXPECT_EQ(parse_token(Authority().sign(Tst().der(), 0, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}), &none),
      GCERT_ERR_FORMAT);
}

TEST(TspToken, PdfPaddingNeedsTheFlag) {
  Bytes token = response_token("cert");
  token.resize(token.size() + 100, 0);
  Token t;
  EXPECT_EQ(parse_token(token, &t), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse_token(token, &t, GCERT_CMS_ZERO_PADDED), GCERT_OK);
}

/* ---- signature time-stamps ---------------------------------------------- */

TEST(TspSignature, TokenIsTiedToItsSignature) {
  const Authority tsa;
  const Bytes content = text("a signed thing");
  auto message = [&](const Bytes & what) {
    return tsa.sign(what, 0, {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01});
  };
  auto parsed = [](const Bytes & in) {
    GCERT_Cms * cms = nullptr;
    EXPECT_EQ(gcert_cms_parse(nullptr, in.data(), in.size(), 0, nullptr, &cms), GCERT_OK);
    return std::shared_ptr<GCERT_Cms>(cms, gcert_cms_free);
  };
  const Bytes first = message(content);
  const std::shared_ptr<GCERT_Cms> cms = parsed(first);
  const GCERT_CmsSigner * signer = &gcert_cms_signed_data(cms.get())->signers[0];
  Tst tst;
  tst.imprint = seq({seq({oid(kSha256Oid)}),
      octets(sha256(bytes(signer->signature, signer->signature_len)))});
  const Bytes token = tsa.sign(tst.der());

  const Bytes type = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e};
  const GCERT_CmsNewAttribute attribute = {type.data(), type.size(), token.data(), token.size()};
  unsigned char * p = nullptr;
  size_t n = 0;
  ASSERT_EQ(gcert_cms_add_unsigned_attribute(nullptr, first.data(), first.size(), 0,
                &attribute, nullptr, &p, &n), GCERT_OK);
  const Bytes stamped = bytes(p, n);
  gcert_cms_encoding_free(nullptr, p);

  const std::shared_ptr<GCERT_Cms> with = parsed(stamped);
  const GCERT_CmsSigner * s = &gcert_cms_signed_data(with.get())->signers[0];
  size_t cursor = 0;
  const GCERT_CmsAttribute * found = nullptr;
  ASSERT_EQ(gcert_cms_signature_timestamp_next(s, &cursor, &found), GCERT_OK);
  ASSERT_GE(found->value_count, 1u);
  const Token t = token_of(bytes(found->values[0].encoding, found->values[0].encoding_len));
  ASSERT_NE(t, nullptr);
  GCERT_TspReport report;
  ASSERT_EQ(gcert_tsp_token_verify_signature(t.get(), s, nullptr, &report), GCERT_OK);
  EXPECT_EQ(report.problems, 0u);

  /* The same token on another signature. */
  const std::shared_ptr<GCERT_Cms> other = parsed(message(text("another thing")));
  ASSERT_EQ(gcert_tsp_token_verify_signature(t.get(),
                &gcert_cms_signed_data(other.get())->signers[0], nullptr, &report),
      GCERT_OK);
  EXPECT_EQ(report.problems, GCERT_TSP_PROBLEM_IMPRINT);

  GCERT_TspVerifyInput in = {};
  in.data = content.data();
  in.data_len = content.size();
  EXPECT_EQ(gcert_tsp_token_verify_signature(t.get(), s, &in, &report), GCERT_ERR_INVALID);
  EXPECT_NE(report.problems, 0u);
}

/* ---- memory -------------------------------------------------------------- */

struct Failing {
  int budget;
  int live;
};

void * failing_malloc(void * context, size_t n) {
  Failing * f = static_cast<Failing *>(context);
  if (f->budget-- <= 0) {
    return nullptr;
  }
  f->live++;
  return std::malloc(n);
}
void * failing_calloc(void * context, size_t a, size_t b) {
  void * p = failing_malloc(context, a * b);
  if (p != nullptr) {
    std::memset(p, 0, a * b);
  }
  return p;
}
void * failing_realloc(void * context, void * old, size_t n) {
  Failing * f = static_cast<Failing *>(context);
  if (old == nullptr) {
    return failing_malloc(context, n);
  }
  return f->budget-- <= 0 ? nullptr : std::realloc(old, n);
}
void failing_free(void * context, void * p) {
  if (p != nullptr) {
    static_cast<Failing *>(context)->live--;
  }
  std::free(p);
}

TEST(TspMemory, EveryAllocationMayFail) {
  const Bytes token = response_token("cert");
  for (int budget = 0;; budget++) {
    ASSERT_LT(budget, 1000);
    Failing f = {budget, 0};
    const GCERT_Allocator allocator = {
        &f, failing_malloc, failing_calloc, failing_realloc, failing_free};
    Token t;
    const GCERT_Result r = parse_token(token, &t, 0, &allocator);
    t.reset();
    ASSERT_EQ(f.live, 0) << budget;
    if (r == GCERT_OK) {
      EXPECT_GT(budget, 1);
      break;
    }
    ASSERT_EQ(r, GCERT_ERR_OOM) << budget;
  }
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
