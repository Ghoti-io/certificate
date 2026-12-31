/**
 * @file
 *
 * What revocation.h decides, against real CRLs and OCSP responses that
 * OpenSSL wrote (tools/make-revocation-fixtures.sh): revoked, good, from the
 * wrong issuer, signed with the wrong key, stale, not yet valid, a delegated
 * responder, and the decision when there is no usable answer at all.
 *
 * The instant each case evaluates at is read from the parsed CRL or response,
 * so the fixtures do not expire.
 *
 * Then RFC 6960 in full, against responses built here (tests/ocsp_build.h)
 * because OpenSSL will not write most of them on request: the signer chosen
 * by the ResponderID, delegated responders in `certs`, their own revocation,
 * local responders, every CertID hash, duplicate and conflicting entries, the
 * limits, the nonce, and the reason.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"
#include "crl_build.h"

#include "../../src/revocation/revocation_int.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes load(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

struct Fx {
  Bytes ca_der = load("rev-ca.der");
  Bytes other_der = load("rev-other-ca.der");
  Bytes good_der = load("rev-good.der");
  Bytes revoked_der = load("rev-revoked.der");
  Bytes responder_der = load("rev-responder.der");
  Bytes plain_der = load("rev-plain-responder.der");
  Bytes foreign_der = load("rev-foreign-responder.der");
  Bytes unknown_der = load("rev-unknown.der");
  Bytes crl_der = load("rev-ca.crl");
  GCERT_X509 ca, other, good, revoked, responder, plain, foreign, unknown;
  GCERT_Crl crl;
  Fx() {
    EXPECT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(other_der.data(), other_der.size(), &other), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(good_der.data(), good_der.size(), &good), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(revoked_der.data(), revoked_der.size(), &revoked), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(responder_der.data(), responder_der.size(), &responder),
        GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(plain_der.data(), plain_der.size(), &plain), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(foreign_der.data(), foreign_der.size(), &foreign), GCERT_OK);
    EXPECT_EQ(gcert_x509_parse(unknown_der.data(), unknown_der.size(), &unknown), GCERT_OK);
    EXPECT_EQ(gcert_crl_parse(crl_der.data(), crl_der.size(), nullptr, &crl), GCERT_OK);
  }
};

struct Resp {
  Bytes der;
  GCERT_Ocsp ocsp;
  explicit Resp(const char * name) : der(load(name)) {
    EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK) << name;
  }
};

GCERT_Revocation crl_check(const Fx & f, const GCERT_Crl & crl, const GCERT_X509 & issuer,
    const GCERT_X509 & cert, int64_t now, const GCERT_RevocationPolicy * p = nullptr) {
  GCERT_Revocation r;
  GCERT_CrlCandidate one = {&crl, nullptr};
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = p;
  EXPECT_EQ(gcert_crl_check(&cert, &issuer, &one, 1, &opt, now, &r), GCERT_OK);
  (void)f;
  return r;
}

GCERT_Revocation ocsp_check(const Resp & r, const GCERT_X509 & issuer,
    const GCERT_X509 * responder, const GCERT_X509 & cert, int64_t now,
    const GCERT_RevocationPolicy * p = nullptr, const GCERT_Crl * responder_crl = nullptr) {
  GCERT_Revocation out;
  GCERT_OcspOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.policy = p;
  opt.responder = responder;
  const GCERT_Crl * crls[1] = {responder_crl};
  if (responder_crl != nullptr) {
    opt.responder_crls = crls;
    opt.responder_crl_count = 1;
  }
  EXPECT_EQ(gcert_ocsp_check(&r.ocsp, &issuer, &cert, now, &opt, &out), GCERT_OK);
  return out;
}

} /* namespace */

/* --- CRL ------------------------------------------------------------------ */

TEST(RevocationCrl, RevokedAndGood) {
  Fx f;
  int64_t now = f.crl.this_update + 3600;
  GCERT_Revocation r = crl_check(f, f.crl, f.ca, f.revoked, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NONE);
  ASSERT_TRUE(f.crl.next_set);
  EXPECT_EQ(r.this_update, f.crl.this_update);
  EXPECT_EQ(r.next_update, f.crl.next_update);
  EXPECT_EQ(r.expires, f.crl.next_update + GCERT_REVOCATION_SKEW_DEFAULT);
  EXPECT_EQ(r.signer, GCERT_OCSP_SIGNER_NONE);
  r = crl_check(f, f.crl, f.ca, f.good, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NONE);
  EXPECT_EQ(r.this_update, f.crl.this_update);
  EXPECT_EQ(r.next_update, f.crl.next_update);
  EXPECT_EQ(r.expires, f.crl.next_update + GCERT_REVOCATION_SKEW_DEFAULT);
}

TEST(RevocationCrl, FromTheWrongIssuer) {
  Fx f;
  int64_t now = f.crl.this_update + 3600;
  /* A CA with the same name and another key: the names agree, so this is
   * found out by the signature, not by the name. */
  GCERT_Revocation r = crl_check(f, f.crl, f.other, f.revoked, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* A certificate this issuer did not issue is refused by name. */
  auto p256 = load("p256-ca.der");
  GCERT_X509 stranger;
  ASSERT_EQ(gcert_x509_parse(p256.data(), p256.size(), &stranger), GCERT_OK);
  r = crl_check(f, f.crl, stranger, f.revoked, now);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_WRONG_ISSUER);
  /* And a list that names a different issuer than the one asked about. */
  GCERT_X509 renamed = f.ca;
  GCERT_X509 leaf_of_stranger = f.revoked;
  leaf_of_stranger.issuer = stranger.subject;
  leaf_of_stranger.issuer_len = stranger.subject_len;
  r = crl_check(f, f.crl, stranger, leaf_of_stranger, now);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_WRONG_ISSUER);
  (void)renamed;
}

TEST(RevocationCrl, ATamperedListIsNotEvidence) {
  Fx f;
  Bytes bad = f.crl_der;
  bad[bad.size() - 2] ^= 0x01;  /* inside the RSA signature */
  GCERT_Crl crl;
  ASSERT_EQ(gcert_crl_parse(bad.data(), bad.size(), nullptr, &crl), GCERT_OK);
  GCERT_Revocation r = crl_check(f, crl, f.ca, f.revoked, crl.this_update + 3600);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* ...which is the whole point: an unsigned "not revoked" would otherwise
   * pass for the revoked certificate. */
}

TEST(RevocationCrl, IssuerThatMayNotSign) {
  Fx f;
  int64_t now = f.crl.this_update + 3600;
  GCERT_X509 no_crl_sign = f.ca;
  no_crl_sign.key_usage_set = 1;
  no_crl_sign.key_usage = GCERT_X509_KU_KEY_CERT_SIGN;
  EXPECT_EQ(crl_check(f, f.crl, no_crl_sign, f.revoked, now).reason,
      GCERT_REVOCATION_CANNOT_SIGN);
  GCERT_X509 can = f.ca;
  can.key_usage_set = 1;
  can.key_usage = GCERT_X509_KU_KEY_CERT_SIGN | GCERT_X509_KU_CRL_SIGN;
  EXPECT_EQ(crl_check(f, f.crl, can, f.revoked, now).status, GCERT_REVOCATION_REVOKED);
  GCERT_X509 not_ca = f.ca;
  not_ca.basic_constraints = 1;
  not_ca.ca = 0;
  not_ca.key_usage_set = 0;
  EXPECT_EQ(crl_check(f, f.crl, not_ca, f.revoked, now).reason,
      GCERT_REVOCATION_CANNOT_SIGN);
  not_ca.key_usage_set = 1;
  not_ca.key_usage = GCERT_X509_KU_DIGITAL_SIGNATURE;
  EXPECT_EQ(crl_check(f, f.crl, not_ca, f.revoked, now).reason,
      GCERT_REVOCATION_CANNOT_SIGN);
  not_ca.key_usage |= GCERT_X509_KU_CRL_SIGN;   /* enough by itself */
  EXPECT_EQ(crl_check(f, f.crl, not_ca, f.revoked, now).status, GCERT_REVOCATION_REVOKED);
}

TEST(RevocationCrl, FreshnessAtTheEdges) {
  Fx f;
  ASSERT_TRUE(f.crl.next_set);
  const int64_t skew = GCERT_REVOCATION_SKEW_DEFAULT;
  /* thisUpdate: skew seconds ahead is tolerated, one more is not, whether or
   * not the list names the certificate. */
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.revoked, f.crl.this_update - skew).status,
      GCERT_REVOCATION_REVOKED);
  GCERT_Revocation r = crl_check(f, f.crl, f.ca, f.revoked, f.crl.this_update - skew - 1);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NOT_YET_VALID);
  /* The list was read, so its times are reported. */
  EXPECT_EQ(r.this_update, f.crl.this_update);
  EXPECT_EQ(r.next_update, f.crl.next_update);
  /* nextUpdate: skew seconds past is tolerated, one more is stale. */
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.good, f.crl.next_update + skew).status,
      GCERT_REVOCATION_GOOD);
  r = crl_check(f, f.crl, f.ca, f.good, f.crl.next_update + skew + 1);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(r.stale, 0);
  EXPECT_EQ(r.this_update, f.crl.this_update);
  EXPECT_EQ(r.next_update, f.crl.next_update);
  EXPECT_EQ(r.expires, f.crl.next_update + skew);
  /* The certificate the list names is revoked on either side of the edge;
   * past it the result says that the list is stale. */
  for (int64_t past : {int64_t{0}, int64_t{1}, 3650 * int64_t{86400}}) {
    r = crl_check(f, f.crl, f.ca, f.revoked, f.crl.next_update + skew + past);
    EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED) << past;
    EXPECT_EQ(r.stale, past != 0) << past;
    EXPECT_EQ(r.expires, f.crl.next_update + skew) << past;
  }

  /* The skew is the policy's, and 0 means the default. */
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.clock_skew = 1;
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.good, f.crl.next_update + 1, &p).status,
      GCERT_REVOCATION_GOOD);
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.good, f.crl.next_update + 2, &p).reason,
      GCERT_REVOCATION_STALE);
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.revoked, f.crl.next_update + 1, &p).stale, 0);
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.revoked, f.crl.next_update + 2, &p).stale, 1);
  std::memset(&p, 0, sizeof p);
  EXPECT_EQ(crl_check(f, f.crl, f.ca, f.good, f.crl.next_update + skew, &p).status,
      GCERT_REVOCATION_GOOD);
}

TEST(RevocationCrl, NoNextUpdateUsesTheAgeLimit) {
  Fx f;
  GCERT_Crl crl = f.crl;
  crl.next_set = 0;
  const int64_t age = GCERT_REVOCATION_MAX_AGE_DEFAULT;
  GCERT_Revocation r = crl_check(f, crl, f.ca, f.revoked, crl.this_update + age);
  EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(r.this_update, crl.this_update);
  EXPECT_EQ(r.next_update, 0);
  EXPECT_EQ(r.expires, crl.this_update + age);
  EXPECT_EQ(r.stale, 0);
  EXPECT_EQ(crl_check(f, crl, f.ca, f.revoked, crl.this_update + age + 1).stale, 1);
  EXPECT_EQ(crl_check(f, crl, f.ca, f.good, crl.this_update + age).status,
      GCERT_REVOCATION_GOOD);
  EXPECT_EQ(crl_check(f, crl, f.ca, f.good, crl.this_update + age + 1).reason,
      GCERT_REVOCATION_STALE);
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.max_age = 60;
  EXPECT_EQ(crl_check(f, crl, f.ca, f.good, crl.this_update + 61, &p).reason,
      GCERT_REVOCATION_STALE);
}

TEST(RevocationCrl, OutOfMemoryRefusesUnderSoftFail) {
  Fx f;
  struct Fail {
    size_t calls = 0;
    size_t at = 0;
  } state;
  GCERT_Allocator a;
  a.ctx = &state;
  a.malloc_fn = [](void * ctx, size_t n) -> void * {
    auto * c = static_cast<Fail *>(ctx);
    return ++c->calls == c->at ? nullptr : std::malloc(n == 0 ? 1 : n);
  };
  a.calloc_fn = [](void * ctx, size_t m, size_t n) -> void * {
    auto * c = static_cast<Fail *>(ctx);
    return ++c->calls == c->at ? nullptr : std::calloc(m == 0 ? 1 : m, n == 0 ? 1 : n);
  };
  a.realloc_fn = [](void * ctx, void * old, size_t n) -> void * {
    auto * c = static_cast<Fail *>(ctx);
    return ++c->calls == c->at ? nullptr : std::realloc(old, n == 0 ? 1 : n);
  };
  a.free_fn = [](void *, void * q) { std::free(q); };
  GCERT_RevocationPolicy soft;
  gcert_revocation_policy_default(&soft);
  soft.soft_fail = 1;
  GCERT_CrlCandidate one = {&f.crl, nullptr};
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.alloc = &a;
  GCERT_Revocation r;
  ASSERT_EQ(gcert_crl_check(&f.good, &f.ca, &one, 1, &opt, f.crl.this_update + 1, &r),
      GCERT_OK);
  ASSERT_EQ(r.status, GCERT_REVOCATION_GOOD);
  const size_t calls = state.calls;
  ASSERT_GE(calls, 1u);
  for (size_t at = 1; at <= calls; at++) {
    state.calls = 0;
    state.at = at;
    ASSERT_EQ(gcert_crl_check(&f.good, &f.ca, &one, 1, &opt, f.crl.this_update + 1, &r),
        GCERT_ERR_OOM) << at;
    EXPECT_EQ(r.reason, GCERT_REVOCATION_LIMIT) << at;
    EXPECT_EQ(gcert_revocation_verdict(&r, 1, &soft), GCERT_ERR_MISMATCH) << at;
  }
}

TEST(RevocationCrl, Arguments) {
  Fx f;
  GCERT_Revocation r;
  GCERT_CrlCandidate one = {&f.crl, nullptr};
  GCERT_CrlCandidate empty = {nullptr, nullptr};
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, &one, 1, nullptr, 0, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, nullptr, 1, nullptr, 0, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);  /* never left unset */
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, &empty, 1, nullptr, 0, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_check(&f.revoked, nullptr, &one, 1, nullptr, 0, &r), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_crl_check(nullptr, &f.ca, &one, 1, nullptr, 0, &r), GCERT_ERR_INVALID);
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.pool_count = 1;
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, &one, 1, &opt, 0, &r), GCERT_ERR_INVALID);
  std::memset(&opt, 0, sizeof opt);
  opt.anchor_len = 1;
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, &one, 1, &opt, 0, &r), GCERT_ERR_INVALID);
  /* No candidates is no list in scope, not an error. */
  EXPECT_EQ(gcert_crl_check(&f.revoked, &f.ca, nullptr, 0, nullptr, 0, &r), GCERT_OK);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_SCOPE);
  /* The policy's defaults into nothing do nothing. */
  gcert_revocation_policy_default(nullptr);
}

/* --- OCSP ------------------------------------------------------------------ */

TEST(RevocationOcsp, GoodRevokedAndTheSha1CertId) {
  Fx f;
  Resp good("rev-ocsp-good.der");
  Resp revoked("rev-ocsp-revoked.der");
  Resp sha1("rev-ocsp-good-sha1.der");
  int64_t now = good.ocsp.produced_at + 60;
  GCERT_Revocation r = ocsp_check(good, f.ca, nullptr, f.good, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  r = ocsp_check(revoked, f.ca, nullptr, f.revoked, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_REVOKED);
  EXPECT_GT(r.revoked_at, 0);
  r = ocsp_check(sha1, f.ca, nullptr, f.good, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
}

TEST(RevocationOcsp, AnotherCertificateIsNotThisAnswer) {
  Fx f;
  Resp good("rev-ocsp-good.der");
  GCERT_Revocation r = ocsp_check(good, f.ca, nullptr, f.revoked, good.ocsp.produced_at + 60);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_UNKNOWN_CERT);
}

TEST(RevocationOcsp, SignedByTheWrongKey) {
  Fx f;
  Resp forged("rev-ocsp-other-signed.der");
  GCERT_Revocation r = ocsp_check(forged, f.ca, nullptr, f.good, forged.ocsp.produced_at + 60);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* Handing it the other CA as the responder does not rescue it: the real
   * CA did not sign that certificate, so it is not a delegate, and the
   * ResponderID (the shared name) still picks the real CA, whose key did not
   * sign the response. */
  r = ocsp_check(forged, f.ca, &f.other, f.good, forged.ocsp.produced_at + 60);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_BAD_SIGNATURE);
}

TEST(RevocationOcsp, ADelegatedResponder) {
  Fx f;
  Resp delegated("rev-ocsp-delegated.der");
  int64_t now = delegated.ocsp.produced_at + 60;
  /* Without the responder's certificate - this response was made with
   * -resp_no_certs - nothing the ResponderID names is at hand. */
  EXPECT_EQ(ocsp_check(delegated, f.ca, nullptr, f.good, now).reason,
      GCERT_REVOCATION_RESPONDER);
  /* With it, the responder qualifies; it has no nocheck, so without a CRL
   * that covers it the answer is a fetch away from usable... */
  GCERT_Revocation r = ocsp_check(delegated, f.ca, &f.responder, f.good, now);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  EXPECT_EQ(r.responder, f.responder_der.data());
  EXPECT_EQ(r.responder_len, f.responder_der.size());
  /* ...and the CA's CRL, which does not list it, makes it good. */
  r = ocsp_check(delegated, f.ca, &f.responder, f.good, now, nullptr, &f.crl);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(r.signer, GCERT_OCSP_SIGNER_DELEGATED);
  EXPECT_EQ(r.responder, nullptr);
  /* A certificate the CA signed but not for OCSP signing is not a responder. */
  Resp plain("rev-ocsp-plain-delegate.der");
  EXPECT_EQ(ocsp_check(plain, f.ca, &f.plain, f.good, plain.ocsp.produced_at + 60, nullptr,
      &f.crl).reason, GCERT_REVOCATION_RESPONDER);
  /* An authorised responder that is no longer in force, beyond the skew, is
   * not one; within the skew it still is. */
  const int64_t skew = GCERT_REVOCATION_SKEW_DEFAULT;
  GCERT_X509 old = f.responder;
  old.not_after = now - skew - 1;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &old, f.good, now, nullptr, &f.crl).reason,
      GCERT_REVOCATION_RESPONDER);
  old.not_after = now - skew;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &old, f.good, now, nullptr, &f.crl).status,
      GCERT_REVOCATION_GOOD);
  GCERT_X509 future = f.responder;
  future.not_before = now + skew + 1;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &future, f.good, now, nullptr, &f.crl).reason,
      GCERT_REVOCATION_RESPONDER);
  future.not_before = now + skew;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &future, f.good, now, nullptr, &f.crl).status,
      GCERT_REVOCATION_GOOD);
  /* One that carries an extendedKeyUsage naming anything but OCSP signing. */
  GCERT_X509 wrong_eku = f.responder;
  wrong_eku.eku = GCERT_X509_EKU_SERVER_AUTH;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &wrong_eku, f.good, now, nullptr, &f.crl).reason,
      GCERT_REVOCATION_RESPONDER);
  /* anyExtendedKeyUsage is not OCSP signing either. */
  GCERT_X509 any = f.responder;
  any.eku = GCERT_X509_EKU_ANY;
  EXPECT_EQ(ocsp_check(delegated, f.ca, &any, f.good, now, nullptr, &f.crl).reason,
      GCERT_REVOCATION_RESPONDER);
}

TEST(RevocationOcsp, OpenSslResponsesForTheNewRules) {
  /* OpenSSL's own encodings of what RFC 6960 adds: the responder carried in
   * `certs`, a nocheck responder, a SHA-384 CertID, and its 16-octet nonce. */
  Fx f;
  Resp in_certs("rev-ocsp-delegated-certs.der");
  Resp nocheck("rev-ocsp-nocheck.der");
  Resp sha384("rev-ocsp-good-sha384.der");
  Resp plain("rev-ocsp-good-no-nonce.der");
  int64_t now = in_certs.ocsp.produced_at + 60;
  GCERT_Revocation r = ocsp_check(in_certs, f.ca, nullptr, f.good, now, nullptr, &f.crl);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(r.signer, GCERT_OCSP_SIGNER_DELEGATED);
  r = ocsp_check(in_certs, f.ca, nullptr, f.good, now);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  ASSERT_NE(r.responder, nullptr);
  GCERT_X509 named;
  ASSERT_EQ(gcert_x509_parse(r.responder, r.responder_len, &named), GCERT_OK);
  EXPECT_EQ(gcert_x509_name_equal(named.subject, named.subject_len, f.responder.subject,
      f.responder.subject_len), GCERT_OK);
  r = ocsp_check(nocheck, f.ca, nullptr, f.good, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(r.signer, GCERT_OCSP_SIGNER_DELEGATED);
  r = ocsp_check(sha384, f.ca, nullptr, f.good, now);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(r.signer, GCERT_OCSP_SIGNER_ISSUER);

  /* The nonce OpenSSL echoed: 16 octets, read and compared. */
  const unsigned char * n = nullptr;
  size_t n_len = 0;
  ASSERT_EQ(gcert_ocsp_nonce(&sha384.ocsp, &n, &n_len), GCERT_OK);
  EXPECT_EQ(n_len, 16u);
  EXPECT_EQ(gcert_ocsp_nonce(&plain.ocsp, &n, &n_len), GCERT_ERR_FORMAT);
  ASSERT_EQ(gcert_ocsp_nonce(&sha384.ocsp, &n, &n_len), GCERT_OK);
  Bytes echoed(n, n + n_len);
  GCERT_OcspOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.nonce = echoed.data();
  opt.nonce_len = echoed.size();
  ASSERT_EQ(gcert_ocsp_check(&sha384.ocsp, &f.ca, &f.good, now, &opt, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  echoed[0] ^= 1;
  ASSERT_EQ(gcert_ocsp_check(&sha384.ocsp, &f.ca, &f.good, now, &opt, &r), GCERT_OK);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NONCE);
  /* A response with none falls back to its times, unless the policy says. */
  ASSERT_EQ(gcert_ocsp_check(&plain.ocsp, &f.ca, &f.good, now, &opt, &r), GCERT_OK);
  EXPECT_EQ(r.status, GCERT_REVOCATION_GOOD);
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.require_nonce = 1;
  opt.policy = &p;
  ASSERT_EQ(gcert_ocsp_check(&plain.ocsp, &f.ca, &f.good, now, &opt, &r), GCERT_OK);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_NONCE);
}

TEST(RevocationOcsp, UnknownIsNotGood) {
  Fx f;
  Resp unknown("rev-ocsp-unknown.der");
  GCERT_Revocation r = ocsp_check(unknown, f.ca, nullptr, f.unknown,
      unknown.ocsp.produced_at + 60);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_UNKNOWN_CERT);
  /* So a hard-fail policy refuses a certificate its own CA's responder
   * has never heard of. */
  EXPECT_EQ(gcert_revocation_verdict(&r, 1, nullptr), GCERT_ERR_MISMATCH);
}

TEST(RevocationOcsp, AResponderTheIssuerDidNotSign) {
  Fx f;
  Resp foreign("rev-ocsp-foreign.der");
  /* It carries id-kp-OCSPSigning and its own signature is good, but another
   * CA's key signed it. */
  GCERT_Revocation r = ocsp_check(foreign, f.ca, &f.foreign, f.good,
      foreign.ocsp.produced_at + 60);
  EXPECT_EQ(r.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(r.reason, GCERT_REVOCATION_RESPONDER);
}

TEST(RevocationOcsp, FreshnessAtTheEdges) {
  Fx f;
  Resp good("rev-ocsp-good.der");
  GCERT_Ocsp_Single single;
  /* Read the response's own thisUpdate and nextUpdate. */
  unsigned char name[32];
  unsigned char key[32];
  ASSERT_EQ(gsec_sha256(f.ca.subject, f.ca.subject_len, name), GSEC_OK);
  ASSERT_EQ(gsec_sha256(f.ca.key_bits, f.ca.key_bits_len, key), GSEC_OK);
  ASSERT_EQ(gcert_ocsp_status(&good.ocsp, GSEC_HMAC_SHA256, name, 32, key, 32,
      f.good.serial, f.good.serial_len, &single), GCERT_OK);
  ASSERT_TRUE(single.have_next_update);
  const int64_t skew = GCERT_REVOCATION_SKEW_DEFAULT;
  EXPECT_EQ(ocsp_check(good, f.ca, nullptr, f.good, single.this_update - skew).status,
      GCERT_REVOCATION_GOOD);
  EXPECT_EQ(ocsp_check(good, f.ca, nullptr, f.good, single.this_update - skew - 1).reason,
      GCERT_REVOCATION_NOT_YET_VALID);
  EXPECT_EQ(ocsp_check(good, f.ca, nullptr, f.good, single.next_update + skew).status,
      GCERT_REVOCATION_GOOD);
  EXPECT_EQ(ocsp_check(good, f.ca, nullptr, f.good, single.next_update + skew + 1).reason,
      GCERT_REVOCATION_STALE);
}

TEST(RevocationOcsp, IssuerThatMayNotSign) {
  Fx f;
  Resp good("rev-ocsp-good.der");
  int64_t now = good.ocsp.produced_at + 60;
  /* The CA signing the response directly does not need cRLSign. */
  GCERT_X509 no_crl_sign = f.ca;
  no_crl_sign.key_usage_set = 1;
  no_crl_sign.key_usage = GCERT_X509_KU_KEY_CERT_SIGN;
  EXPECT_EQ(ocsp_check(good, no_crl_sign, nullptr, f.good, now).status, GCERT_REVOCATION_GOOD);
  GCERT_X509 not_ca = f.ca;
  not_ca.basic_constraints = 1;
  not_ca.ca = 0;
  EXPECT_EQ(ocsp_check(good, not_ca, nullptr, f.good, now).reason, GCERT_REVOCATION_CANNOT_SIGN);
  EXPECT_EQ(ocsp_check(good, f.ca, nullptr, f.good, now).status, GCERT_REVOCATION_GOOD);
}

TEST(RevocationOcsp, ACertificateFromAnotherIssuer) {
  Fx f;
  Resp good("rev-ocsp-good.der");
  auto p256 = load("p256-ca.der");
  GCERT_X509 stranger;
  ASSERT_EQ(gcert_x509_parse(p256.data(), p256.size(), &stranger), GCERT_OK);
  EXPECT_EQ(ocsp_check(good, stranger, nullptr, f.good, good.ocsp.produced_at + 60).reason,
      GCERT_REVOCATION_WRONG_ISSUER);
}

/* --- RFC 6960 in full, on responses built here --------------------------- */

namespace {

using ocspb::Cert;
using pki::kDay;
using pki::kNow;

const int64_t kSkew = GCERT_REVOCATION_SKEW_DEFAULT;

/* Ed25519 keys, each its own tag. */
struct Keys {
  pki::Key ca = pki::key(0x21);
  pki::Key leaf = pki::key(0x22);
  pki::Key responder = pki::key(0x23);
  pki::Key impostor = pki::key(0x24);
  pki::Key local = pki::key(0x25);
  pki::Key other_ca = pki::key(0x26);
};

/* A responder certificate issued under "ocsp-ca". */
Bytes responder_cert(const Keys & k, bool eku, bool nocheck, const pki::Key & signer,
    unsigned serial, int64_t not_after = kNow + 30 * kDay) {
  pki::Spec s;
  s.subject = "responder";
  s.issuer = "ocsp-ca";
  s.subject_key = k.responder;
  s.signer = signer;
  s.serial = serial;
  s.not_after = not_after;
  if (eku) {
    s.extensions = ocspb::eku_extension({ocspb::kOidOcspSigning});
  }
  if (nocheck) {
    Bytes n = ocspb::nocheck_extension();
    s.extensions.insert(s.extensions.end(), n.begin(), n.end());
  }
  return pki::issue(s);
}

struct World {
  Keys k;
  Cert ca{pki::root("ocsp-ca", k.ca)};
  Cert other_ca{pki::root("other-ca", k.other_ca)};
  Cert leaf{pki::signed_by("leaf", k.leaf, "ocsp-ca", k.ca, false)};
  /* The delegated responders: with nocheck, without it, without the EKU,
   * and one that names the CA but was signed by another key. */
  Cert nocheck{responder_cert(k, true, true, k.ca, 0x51)};
  Cert checked{responder_cert(k, true, false, k.ca, 0x52)};
  Cert no_eku{responder_cert(k, false, true, k.ca, 0x53)};
  Cert impostor{responder_cert(k, true, true, k.impostor, 0x54)};
  /* A locally trusted responder: self-issued, no EKU, nothing to do with
   * the CA. */
  Cert local{pki::root("local-responder", k.local)};

  /* A response about the leaf, signed by the CA, named byName. */
  ocspb::Response by_ca(uint32_t hash = GSEC_HMAC_SHA1) const {
    ocspb::Response r;
    r.responder_id = ocspb::by_subject(ca.x);
    r.signer = k.ca;
    r.singles.push_back(ocspb::single_for(ca.x, leaf.x, hash));
    return r;
  }
  /* The same, signed by the responder key, with @p cert in `certs`. */
  ocspb::Response by_responder(const Cert & cert) const {
    ocspb::Response r = by_ca();
    r.responder_id = ocspb::by_subject(cert.x);
    r.signer = k.responder;
    r.certs.push_back(cert.der);
    return r;
  }
};

struct Built {
  Bytes der;
  GCERT_Ocsp ocsp;
  explicit Built(const ocspb::Response & r) : der(ocspb::build(r)) {
    EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  }
};

GCERT_Revocation check(const World & w, const ocspb::Response & resp,
    const GCERT_OcspOptions * opt = nullptr, int64_t now = kNow,
    GCERT_Result want = GCERT_OK) {
  Built b(resp);
  GCERT_Revocation out;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, now, opt, &out), want);
  /* The view must not outlive the bytes; the caller looks only at fields
   * that are not pointers into them, except responder, checked by value. */
  if (out.responder != nullptr) {
    out.responder = nullptr;
    out.responder_len = 0;
  }
  return out;
}

GCERT_OcspOptions options() {
  GCERT_OcspOptions o;
  std::memset(&o, 0, sizeof o);
  return o;
}

} /* namespace */

TEST(Ocsp6960, IssuerSignedByNameAndByKey) {
  World w;
  ocspb::Response r = w.by_ca();
  GCERT_Revocation out = check(w, r);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_ISSUER);
  EXPECT_EQ(out.reason_code, GCERT_REVOCATION_NO_REASON);
  EXPECT_EQ(out.this_update, kNow - 3600);
  EXPECT_EQ(out.next_update, kNow + kDay);
  EXPECT_EQ(out.expires, kNow + kDay + kSkew);
  r.responder_id = ocspb::by_key(w.ca.x);
  out = check(w, r);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_ISSUER);
  /* Without nextUpdate, it expires at the age limit. */
  r.singles[0].has_next = false;
  out = check(w, r);
  EXPECT_EQ(out.next_update, 0);
  EXPECT_EQ(out.expires, kNow - 3600 + GCERT_REVOCATION_MAX_AGE_DEFAULT);
}

TEST(Ocsp6960, AResponderIdThatNamesSomeoneElse) {
  /* Signed by the issuer's key, but the ResponderID names another party: a
   * signer the ResponderID does not name is never tried. */
  World w;
  ocspb::Response r = w.by_ca();
  r.responder_id = ocspb::by_name(pki::name("someone else"));
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_RESPONDER);
  r.responder_id = ocspb::by_key(w.leaf.x);
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_RESPONDER);
  /* The control: the issuer's own name. */
  r.responder_id = ocspb::by_subject(w.ca.x);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, ADelegatedResponderInCerts) {
  World w;
  GCERT_Revocation out = check(w, w.by_responder(w.nocheck));
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_DELEGATED);
  /* byKey finds it as well. */
  ocspb::Response r = w.by_responder(w.nocheck);
  r.responder_id = ocspb::by_key(w.nocheck.x);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
  /* Without `certs`, and not handed in, there is no one to check it with. */
  r.certs.clear();
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_RESPONDER);
  /* Handed in, it is found without `certs`. */
  GCERT_OcspOptions opt = options();
  opt.responder = &w.nocheck.x;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, ResponderQualifications) {
  World w;
  /* No id-kp-OCSPSigning. */
  EXPECT_EQ(check(w, w.by_responder(w.no_eku)).reason, GCERT_REVOCATION_RESPONDER);
  /* The CA's name, another key. */
  EXPECT_EQ(check(w, w.by_responder(w.impostor)).reason, GCERT_REVOCATION_RESPONDER);
  /* Expired by less than the skew, and by more. */
  Cert recent{responder_cert(w.k, true, true, w.k.ca, 0x55, kNow - kSkew + 10)};
  Cert expired{responder_cert(w.k, true, true, w.k.ca, 0x56, kNow - kSkew - 10)};
  EXPECT_EQ(check(w, w.by_responder(recent)).status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(check(w, w.by_responder(expired)).reason, GCERT_REVOCATION_RESPONDER);
  /* Qualified, and the response signed by another key: a signature failure,
   * not a responder one. */
  ocspb::Response r = w.by_responder(w.nocheck);
  r.signer = w.k.impostor;
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_BAD_SIGNATURE);
  /* keyUsage, when present, must allow digitalSignature (RFC 5280 4.2.1.3). */
  auto with_ku = [&](unsigned char unused, unsigned char bits, unsigned serial) {
    pki::Spec s;
    s.subject = "responder";
    s.issuer = "ocsp-ca";
    s.subject_key = w.k.responder;
    s.signer = w.k.ca;
    s.serial = serial;
    s.extensions = ocspb::eku_extension({ocspb::kOidOcspSigning});
    Bytes n = ocspb::nocheck_extension();
    s.extensions.insert(s.extensions.end(), n.begin(), n.end());
    Bytes ku{0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04,
        0x03, 0x02, unused, bits};
    s.extensions.insert(s.extensions.end(), ku.begin(), ku.end());
    return pki::issue(s);
  };
  Cert signs{with_ku(7, 0x80, 0x57)};        /* digitalSignature */
  Cert enciphers{with_ku(5, 0x20, 0x58)};    /* keyEncipherment only */
  ASSERT_TRUE(signs.x.key_usage_set);
  EXPECT_EQ(check(w, w.by_responder(signs)).status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(check(w, w.by_responder(enciphers)).reason, GCERT_REVOCATION_RESPONDER);
  /* A clock at the far end of the range is out of every responder's
   * validity, not an overflow into it. */
  EXPECT_EQ(check(w, w.by_responder(w.nocheck), nullptr, INT64_MIN).reason,
      GCERT_REVOCATION_RESPONDER);
  EXPECT_EQ(check(w, w.by_responder(w.nocheck), nullptr, INT64_MAX).reason,
      GCERT_REVOCATION_RESPONDER);
  /* A non-responder first in `certs` does not stop the real one after it. */
  r = w.by_responder(w.nocheck);
  r.certs.insert(r.certs.begin(), w.no_eku.der);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, TheResponderOwnRevocation) {
  World w;
  Bytes ca_name(w.ca.x.subject, w.ca.x.subject + w.ca.x.subject_len);
  Bytes serial(w.checked.x.serial, w.checked.x.serial + w.checked.x.serial_len);
  Bytes listing = ocspb::crl(ca_name, w.k.ca, {serial});
  Bytes clean = ocspb::crl(ca_name, w.k.ca, {Bytes{0x7f}});
  Bytes foreign = ocspb::crl(ca_name, w.k.impostor, {});
  GCERT_Crl listing_crl, clean_crl, foreign_crl;
  ASSERT_EQ(gcert_crl_parse(listing.data(), listing.size(), nullptr, &listing_crl), GCERT_OK);
  ASSERT_EQ(gcert_crl_parse(clean.data(), clean.size(), nullptr, &clean_crl), GCERT_OK);
  ASSERT_EQ(gcert_crl_parse(foreign.data(), foreign.size(), nullptr, &foreign_crl), GCERT_OK);

  /* No nocheck and no CRL: a fetch away from usable, and which certificate. */
  ocspb::Response r = w.by_responder(w.checked);
  Built b(r);
  GCERT_Revocation out;
  ASSERT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, nullptr, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  ASSERT_NE(out.responder, nullptr);
  EXPECT_EQ(Bytes(out.responder, out.responder + out.responder_len), w.checked.der);
  EXPECT_EQ(out.this_update, kNow - 3600);
  EXPECT_EQ(out.next_update, kNow + kDay);
  EXPECT_EQ(out.expires, kNow + kDay + kSkew);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_DELEGATED);

  const GCERT_Crl * one[1];
  GCERT_OcspOptions opt = options();
  opt.responder_crls = one;
  opt.responder_crl_count = 1;
  one[0] = &clean_crl;
  out = check(w, r, &opt);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.expires, kNow + kDay + kSkew);
  /* The answer is only as good as the CRL that vouched for its responder:
   * a list that expires first brings the result's expiry with it. */
  Bytes short_list = ocspb::crl(ca_name, w.k.ca, {Bytes{0x7f}}, kNow - 3600, kNow + 600);
  GCERT_Crl short_crl;
  ASSERT_EQ(gcert_crl_parse(short_list.data(), short_list.size(), nullptr, &short_crl), GCERT_OK);
  one[0] = &short_crl;
  out = check(w, r, &opt);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.next_update, kNow + kDay);
  EXPECT_EQ(out.expires, kNow + 600 + kSkew);
  /* Revoked on the list: which responder, so it is not mistaken for "no
   * candidate qualified". */
  one[0] = &listing_crl;
  {
    Built listed(r);
    ASSERT_EQ(gcert_ocsp_check(&listed.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out), GCERT_OK);
    EXPECT_EQ(out.reason, GCERT_REVOCATION_RESPONDER);
    ASSERT_NE(out.responder, nullptr);
    EXPECT_EQ(Bytes(out.responder, out.responder + out.responder_len), w.checked.der);
  }
  /* No candidate at all leaves it unset. */
  {
    ocspb::Response nobody = w.by_ca();
    nobody.responder_id = ocspb::by_name(pki::name("someone else"));
    Built none(nobody);
    ASSERT_EQ(gcert_ocsp_check(&none.ocsp, &w.ca.x, &w.leaf.x, kNow, nullptr, &out), GCERT_OK);
    EXPECT_EQ(out.reason, GCERT_REVOCATION_RESPONDER);
    EXPECT_EQ(out.responder, nullptr);
  }
  /* Revoked on a list that has expired since: revoked all the same. */
  {
    Bytes old = ocspb::crl(ca_name, w.k.ca, {serial}, kNow - 3 * kDay, kNow - 2 * kDay);
    Bytes old_clean = ocspb::crl(ca_name, w.k.ca, {Bytes{0x7f}}, kNow - 3 * kDay,
        kNow - 2 * kDay);
    GCERT_Crl old_crl, old_clean_crl;
    ASSERT_EQ(gcert_crl_parse(old.data(), old.size(), nullptr, &old_crl), GCERT_OK);
    ASSERT_EQ(gcert_crl_parse(old_clean.data(), old_clean.size(), nullptr, &old_clean_crl),
        GCERT_OK);
    one[0] = &old_crl;
    EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER);
    one[0] = &old_clean_crl;
    EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  }
  /* A CRL that cannot be used for it decides nothing. */
  one[0] = &foreign_crl;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER_UNCHECKED);
  /* Revoked on any usable list wins over good on another. */
  const GCERT_Crl * two[2] = {&clean_crl, &listing_crl};
  opt.responder_crls = two;
  opt.responder_crl_count = 2;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER);
  /* A response that is unusable for its own reasons says so, not "fetch". */
  opt = options();
  r.singles[0].next_update = kNow - kSkew - 1;
  r.singles[0].this_update = kNow - kDay;
  out = check(w, r, &opt);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_STALE);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_DELEGATED);
  EXPECT_EQ(out.this_update, kNow - kDay);
  EXPECT_EQ(out.next_update, kNow - kSkew - 1);
  EXPECT_EQ(out.expires, kNow - 1);
  /* A revocation from an unchecked responder stands: believing it can only
   * refuse, so soft fail must not turn it into "fetch and see". */
  r = w.by_responder(w.checked);
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].reason = 1;
  out = check(w, r, &opt);
  EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(out.reason_code, 1);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_DELEGATED);
  /* nocheck needs none of it. */
  EXPECT_EQ(check(w, w.by_responder(w.nocheck)).status, GCERT_REVOCATION_GOOD);
}

/* A delegated responder's own CRL check takes the allocator it is given:
 * a path check hands down its caller's (GCERT_RevocationCheck::alloc),
 * which is where its working memory comes from. The candidate list made
 * from GCERT_OcspOptions::responder_crls, and the CRL check's own memory,
 * came from the default allocator whatever the caller passed. Every
 * allocation is counted, each in turn fails with OOM and nothing left
 * allocated, and the answer is the one given with no allocator. */
TEST(Ocsp6960, TheResponderOwnCrlCheckUsesTheGivenAllocator) {
  World w;
  Bytes ca_name(w.ca.x.subject, w.ca.x.subject + w.ca.x.subject_len);
  Bytes clean = ocspb::crl(ca_name, w.k.ca, {Bytes{0x7f}});
  GCERT_Crl clean_crl;
  ASSERT_EQ(gcert_crl_parse(clean.data(), clean.size(), nullptr, &clean_crl), GCERT_OK);
  const GCERT_Crl * one[1] = {&clean_crl};
  GCERT_OcspOptions opt = options();
  opt.responder_crls = one;
  opt.responder_crl_count = 1;
  Built b(w.by_responder(w.checked));
  struct Count {
    size_t calls = 0, fail_at = 0, live = 0;
  };
  GCERT_Allocator a;
  a.malloc_fn = [](void * ctx, size_t n) -> void * {
    auto * c = static_cast<Count *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * q = std::malloc(n == 0 ? 1 : n);
    c->live += q != nullptr;
    return q;
  };
  a.calloc_fn = [](void * ctx, size_t m, size_t n) -> void * {
    auto * c = static_cast<Count *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * q = std::calloc(m == 0 ? 1 : m, n == 0 ? 1 : n);
    c->live += q != nullptr;
    return q;
  };
  a.realloc_fn = [](void * ctx, void * old, size_t n) -> void * {
    auto * c = static_cast<Count *>(ctx);
    if (++c->calls == c->fail_at) return nullptr;
    void * q = std::realloc(old, n == 0 ? 1 : n);
    c->live += q != nullptr && old == nullptr;
    return q;
  };
  a.free_fn = [](void * ctx, void * q) {
    auto * c = static_cast<Count *>(ctx);
    c->live -= q != nullptr;
    std::free(q);
  };

  GCERT_Revocation plain;
  ASSERT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &plain), GCERT_OK);
  ASSERT_EQ(plain.status, GCERT_REVOCATION_GOOD);
  Count c;
  a.ctx = &c;
  GCERT_Revocation out;
  ASSERT_EQ(gcert_ocsp_check_hook(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, nullptr, 0, nullptr,
      &a, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.expires, plain.expires);
  const size_t calls = c.calls;
  EXPECT_GE(calls, 2u) << "the candidate list and the CRL check's own memory";
  EXPECT_EQ(c.live, 0u);
  for (size_t at = 1; at <= calls; at++) {
    Count f;
    f.fail_at = at;
    a.ctx = &f;
    EXPECT_EQ(gcert_ocsp_check_hook(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, nullptr, 0, nullptr,
        &a, &out), GCERT_ERR_OOM) << at;
    EXPECT_NE(out.status, GCERT_REVOCATION_GOOD) << at;
    EXPECT_EQ(f.live, 0u) << at;
  }
}

TEST(Ocsp6960, TheResponderOnADelta) {
  /* The complete list says nothing about the responder; a delta to it
   * revokes it. One check over every list sees both. */
  World w;
  Bytes ca_name(w.ca.x.subject, w.ca.x.subject + w.ca.x.subject_len);
  crlb::Crl base;
  base.issuer = ca_name;
  base.signer = w.k.ca;
  base.extensions = {crlb::number_ext(5)};
  crlb::Crl delta = base;
  delta.extensions = {crlb::number_ext(6), crlb::delta_ext(5)};
  crlb::Entry e;
  e.serial.assign(w.checked.x.serial, w.checked.x.serial + w.checked.x.serial_len);
  e.reason = 1;
  delta.entries = {e};
  Bytes base_der = crlb::build(base);
  Bytes delta_der = crlb::build(delta);
  GCERT_Crl base_crl, delta_crl;
  ASSERT_EQ(gcert_crl_parse(base_der.data(), base_der.size(), nullptr, &base_crl), GCERT_OK);
  ASSERT_EQ(gcert_crl_parse(delta_der.data(), delta_der.size(), nullptr, &delta_crl), GCERT_OK);
  ocspb::Response r = w.by_responder(w.checked);
  GCERT_OcspOptions opt = options();
  const GCERT_Crl * one[1] = {&base_crl};
  opt.responder_crls = one;
  opt.responder_crl_count = 1;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD) << "the complete list alone";
  const GCERT_Crl * both[2] = {&base_crl, &delta_crl};
  const GCERT_Crl * reversed[2] = {&delta_crl, &base_crl};
  for (const GCERT_Crl ** lists : {both, reversed}) {
    opt.responder_crls = lists;
    opt.responder_crl_count = 2;
    EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER);
  }
}

TEST(Ocsp6960, LocalResponders) {
  World w;
  ocspb::Response r = w.by_ca();
  r.responder_id = ocspb::by_subject(w.local.x);
  r.signer = w.k.local;
  GCERT_OcspLocalResponder lr = {&w.local.x, &w.ca.x};
  GCERT_OcspOptions opt = options();
  opt.local_responders = &lr;
  opt.local_count = 1;
  GCERT_Revocation out = check(w, r, &opt);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_LOCAL);
  /* For every CA. */
  lr.for_ca = nullptr;
  EXPECT_EQ(check(w, r, &opt).signer, GCERT_OCSP_SIGNER_LOCAL);
  /* For another CA only. */
  lr.for_ca = &w.other_ca.x;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_RESPONDER);
  /* Not configured at all. */
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_RESPONDER);
  /* byKey matches a local responder too. */
  lr.for_ca = &w.ca.x;
  r.responder_id = ocspb::by_key(w.local.x);
  EXPECT_EQ(check(w, r, &opt).signer, GCERT_OCSP_SIGNER_LOCAL);
}

TEST(Ocsp6960, ALocalResponderTheResponderIdDoesNotName) {
  /* A local responder is a candidate only when the ResponderID names it
   * (RFC 6960 4.2.2.2); one it does not name, or one without a key to hash
   * for a byKey ResponderID, is passed over, and the issuer still signs. */
  World w;
  GCERT_OcspLocalResponder lr = {&w.local.x, &w.ca.x};
  GCERT_OcspOptions opt = options();
  opt.local_responders = &lr;
  opt.local_count = 1;
  for (bool by_key : {false, true}) {
    ocspb::Response r = w.by_ca();
    if (by_key) {
      r.responder_id = ocspb::by_key(w.ca.x);
    }
    GCERT_Revocation alone = check(w, r);
    EXPECT_EQ(alone.status, GCERT_REVOCATION_GOOD) << by_key;
    EXPECT_EQ(alone.signer, GCERT_OCSP_SIGNER_ISSUER) << by_key;
    lr.responder = &w.local.x;
    GCERT_Revocation out = check(w, r, &opt);
    EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD) << by_key;
    EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_ISSUER) << by_key;
    EXPECT_EQ(out.expires, alone.expires) << by_key;
    /* A certificate the caller filled in without a key: never named byKey. */
    GCERT_X509 keyless;
    std::memset(&keyless, 0, sizeof keyless);
    lr.responder = &keyless;
    out = check(w, r, &opt);
    EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD) << by_key;
    EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_ISSUER) << by_key;
  }
}

TEST(Ocsp6960, AResponderCrlThatIsNoList) {
  /* The delegated responder's own status is checked against
   * GCERT_OcspOptions::responder_crls, which must be parsed lists: a
   * GCERT_Crl gcert_crl_parse never filled is refused, not read. */
  World w;
  GCERT_Crl blank;
  std::memset(&blank, 0, sizeof blank);
  const GCERT_Crl * one[1] = {&blank};
  GCERT_OcspOptions opt = options();
  opt.responder_crls = one;
  opt.responder_crl_count = 1;
  GCERT_Revocation out = check(w, w.by_responder(w.checked), &opt, kNow, GCERT_ERR_INVALID);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_MALFORMED);
  /* A responder with nocheck is never checked, so the list is never read. */
  EXPECT_EQ(check(w, w.by_responder(w.nocheck), &opt).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, EveryCertIdHash) {
  World w;
  for (uint32_t hash : {GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,
           GSEC_HMAC_SHA512}) {
    EXPECT_EQ(check(w, w.by_ca(hash)).status, GCERT_REVOCATION_GOOD) << hash;
  }
  /* Revoked under SHA-384 is revoked, not unknown. */
  ocspb::Response r = w.by_ca(GSEC_HMAC_SHA384);
  r.singles[0].status = GCERT_OCSP_REVOKED;
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_REVOKED);
}

TEST(Ocsp6960, DuplicateEntries) {
  World w;
  ocspb::Response r = w.by_ca();
  ocspb::Single second = r.singles[0];
  second.next_update = kNow + 3600;
  r.singles.push_back(second);
  /* Agreeing: one answer, the earliest nextUpdate. */
  GCERT_Revocation out = check(w, r);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  EXPECT_EQ(out.next_update, kNow + 3600);
  /* Good then revoked, and revoked then good. */
  r.singles[1].status = GCERT_OCSP_REVOKED;
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_CONFLICT);
  std::swap(r.singles[0], r.singles[1]);
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_CONFLICT);
  /* Revoked twice with different reasons, or different times. */
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[1].status = GCERT_OCSP_REVOKED;
  r.singles[0].reason = 1;
  r.singles[1].reason = 4;
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_CONFLICT);
  r.singles[1].reason = 1;
  out = check(w, r);
  EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(out.reason_code, 1);
  r.singles[1].revoked_at -= 1;
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_CONFLICT);
  /* Across hashes: good under SHA-1, revoked under SHA-512. */
  r = w.by_ca();
  ocspb::Single other = ocspb::single_for(w.ca.x, w.leaf.x, GSEC_HMAC_SHA512);
  other.status = GCERT_OCSP_REVOKED;
  r.singles.push_back(other);
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_CONFLICT);
  /* Agreeing entries whose merge ends before it begins: each is ordered,
   * but the latest thisUpdate is after the earliest nextUpdate. */
  r = w.by_ca();
  r.singles[0].this_update = kNow - 7200;
  r.singles[0].next_update = kNow - 3700;
  second = r.singles[0];
  second.this_update = kNow - 3600;
  second.next_update = kNow + kDay;
  r.singles.push_back(second);
  out = check(w, r);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_CONFLICT);
  EXPECT_EQ(out.this_update, 0);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_NONE);
  /* An entry for another certificate is not a duplicate. */
  r = w.by_ca();
  other = r.singles[0];
  other.serial = Bytes{0x7e};
  other.status = GCERT_OCSP_REVOKED;
  r.singles.push_back(other);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, AnUnknownAnswerIsReported) {
  /* The entry was found and read: its times and signer are reported, though
   * unknown is not usable. */
  World w;
  ocspb::Response r = w.by_ca();
  r.singles[0].status = GCERT_OCSP_UNKNOWN;
  GCERT_Revocation out = check(w, r);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_UNKNOWN_CERT);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_ISSUER);
  EXPECT_EQ(out.this_update, kNow - 3600);
  EXPECT_EQ(out.next_update, kNow + kDay);
  /* No entry at all: nothing to report. */
  r.singles[0].serial = Bytes{0x7e};
  out = check(w, r);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_UNKNOWN_CERT);
  EXPECT_EQ(out.signer, GCERT_OCSP_SIGNER_NONE);
  EXPECT_EQ(out.this_update, 0);
}

TEST(Ocsp6960, AnotherCertificatesEntryIsParsedStrictly) {
  /* A good entry for the leaf, then a malformed one for another certificate
   * (CRLReason 7 is unused): the response is malformed, whichever is asked. */
  World w;
  ocspb::Response r = w.by_ca();
  ocspb::Single other = r.singles[0];
  other.serial = Bytes{0x7e};
  other.status = GCERT_OCSP_REVOKED;
  other.reason_raw = Bytes{0x0a, 0x01, 0x07};
  r.singles.push_back(other);
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_MALFORMED);
  Built b(r);
  GCERT_Ocsp_Single one;
  const ocspb::Single & leaf = r.singles[0];
  EXPECT_EQ(gcert_ocsp_status(&b.ocsp, GSEC_HMAC_SHA1, leaf.name_hash.data(),
      leaf.name_hash.size(), leaf.key_hash.data(), leaf.key_hash.size(), leaf.serial.data(),
      leaf.serial.size(), &one), GCERT_ERR_CORRUPT);
  /* The control: well-formed, the leaf's entry is answered. */
  r.singles[1].reason_raw.clear();
  r.singles[1].reason = 1;
  Built fine(r);
  EXPECT_EQ(gcert_ocsp_status(&fine.ocsp, GSEC_HMAC_SHA1, leaf.name_hash.data(),
      leaf.name_hash.size(), leaf.key_hash.data(), leaf.key_hash.size(), leaf.serial.data(),
      leaf.serial.size(), &one), GCERT_OK);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, TheLimits) {
  World w;
  ocspb::Response r = w.by_ca();
  ocspb::Single filler = r.singles[0];
  filler.serial = Bytes{0x7e};
  while (r.singles.size() < GCERT_OCSP_SINGLES_DEFAULT) {
    r.singles.push_back(filler);
  }
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
  r.singles.push_back(filler);
  GCERT_Revocation out = check(w, r, nullptr, kNow, GCERT_ERR_LIMIT);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_LIMIT);
  /* The caller's limit, either way. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_ocsp_singles = 300;
  GCERT_OcspOptions opt = options();
  opt.limits = &lim;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
  lim.max_ocsp_singles = 2;
  r = w.by_ca();
  r.singles.push_back(filler);
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
  r.singles.push_back(filler);
  EXPECT_EQ(check(w, r, &opt, kNow, GCERT_ERR_LIMIT).reason, GCERT_REVOCATION_LIMIT);

  /* certs: four are read, five are refused, here and by the walk. */
  r = w.by_responder(w.nocheck);
  while (r.certs.size() < GCERT_OCSP_CERTS_DEFAULT) {
    r.certs.insert(r.certs.begin(), w.no_eku.der);
  }
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
  r.certs.insert(r.certs.begin(), w.no_eku.der);
  EXPECT_EQ(check(w, r, nullptr, kNow, GCERT_ERR_LIMIT).reason, GCERT_REVOCATION_LIMIT);
  Built b(r);
  size_t cursor = 0;
  const unsigned char * der = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_ocsp_cert_next(&b.ocsp, &cursor, &der, &len), GCERT_ERR_LIMIT);
  EXPECT_EQ(der, nullptr);
  lim.max_ocsp_certs = 5;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, TheNonce) {
  World w;
  Bytes sent(32, 0xa5);
  ocspb::Response r = w.by_ca();
  r.extensions.push_back(ocspb::nonce_extension(sent));
  GCERT_OcspOptions opt = options();
  opt.nonce = sent.data();
  opt.nonce_len = sent.size();
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
  Bytes other = sent;
  other[31] ^= 1;
  opt.nonce = other.data();
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_NONCE);
  /* A prefix is not the nonce. */
  opt.nonce = sent.data();
  opt.nonce_len = 31;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_NONCE);
  opt.nonce_len = 32;
  /* Without a nonce of the caller's, the response's is not compared. */
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
  /* No nonce in the response: by its times, unless the policy requires one. */
  r.extensions.clear();
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.require_nonce = 1;
  opt.policy = &p;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_NONCE);
  /* require_nonce asks nothing of a response checked without a nonce: a
   * staple could not have echoed one. */
  GCERT_OcspOptions staple = options();
  staple.policy = &p;
  EXPECT_EQ(check(w, r, &staple).status, GCERT_REVOCATION_GOOD);
  /* Malformed: empty, 33 octets, and not an OCTET STRING. */
  for (const Bytes & value : {ocspb::nonce_extension(Bytes()),
           ocspb::nonce_extension(Bytes(33, 1)),
           pki::extension(ocspb::kOidNonce, false, Bytes(16, 0x42))}) {
    r = w.by_ca();
    r.extensions.push_back(value);
    EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_MALFORMED);
    Built b(r);
    const unsigned char * n = nullptr;
    size_t n_len = 0;
    EXPECT_EQ(gcert_ocsp_nonce(&b.ocsp, &n, &n_len), GCERT_ERR_CORRUPT);
  }
  /* 1 and 32 octets are the bounds that are allowed. */
  for (size_t n : {size_t(1), size_t(32)}) {
    r = w.by_ca();
    r.extensions.push_back(ocspb::nonce_extension(Bytes(n, 7)));
    EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD) << n;
  }
  /* Two nonce extensions are a malformed response. */
  r = w.by_ca();
  r.extensions.push_back(ocspb::nonce_extension(sent));
  r.extensions.push_back(ocspb::nonce_extension(sent));
  Bytes twice = ocspb::build(r);
  GCERT_Ocsp ocsp;
  EXPECT_EQ(gcert_ocsp_parse(twice.data(), twice.size(), &ocsp), GCERT_ERR_CORRUPT);
}

TEST(Ocsp6960, RequireNextUpdate) {
  World w;
  ocspb::Response r = w.by_ca();
  r.singles[0].has_next = false;
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  GCERT_OcspOptions opt = options();
  opt.policy = &p;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
  p.require_next_update = 1;
  EXPECT_EQ(check(w, r, &opt).reason, GCERT_REVOCATION_STALE);
  r.singles[0].has_next = true;
  EXPECT_EQ(check(w, r, &opt).status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, TheReason) {
  World w;
  ocspb::Response r = w.by_ca();
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].reason = 1;  /* keyCompromise */
  GCERT_Revocation out = check(w, r);
  EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(out.reason_code, 1);
  EXPECT_EQ(out.revoked_at, kNow - kDay);
  r.singles[0].reason = -1;
  EXPECT_EQ(check(w, r).reason_code, GCERT_REVOCATION_NO_REASON);
  for (int code : {0, 6, 8, 10}) {
    r.singles[0].reason = code;
    EXPECT_EQ(check(w, r).reason_code, code);
  }
  /* 7 is unused in RFC 5280, 11 is past the end, and a two-octet or
   * non-ENUMERATED encoding is not DER of a CRLReason. */
  for (const Bytes & raw : {Bytes{0x0a, 0x01, 0x07}, Bytes{0x0a, 0x01, 0x0b},
           Bytes{0x0a, 0x02, 0x00, 0x01}, Bytes{0x02, 0x01, 0x01},
           Bytes{0x0a, 0x01, 0x01, 0x05, 0x00}}) {
    r.singles[0].reason_raw = raw;
    EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_MALFORMED);
  }
}

TEST(Ocsp6960, AStaleAnswerRevokesOnlyForAStatedPermanentReason) {
  World w;
  ocspb::Response r = w.by_ca();
  r.singles[0].status = GCERT_OCSP_REVOKED;
  r.singles[0].this_update = kNow - 3 * kDay;
  r.singles[0].next_update = kNow - 2 * kDay;
  /* No reason may hide a hold: a responder need not send one (RFC 6960
   * 4.2.1), and answers a certificate never issued with a hold (2.2).
   * unspecified (0) says no more than that. */
  for (int code : {-1, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10}) {
    r.singles[0].reason = code;
    GCERT_Revocation out = check(w, r);
    if (code <= 0 || code == 6 || code == 8) {
      EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE) << code;
      EXPECT_EQ(out.reason, GCERT_REVOCATION_STALE) << code;
      EXPECT_EQ(out.stale, 0) << code;
    } else {
      EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED) << code;
      EXPECT_EQ(out.reason, GCERT_REVOCATION_NONE) << code;
      EXPECT_EQ(out.reason_code, code);
      EXPECT_EQ(out.stale, 1) << code;
      EXPECT_EQ(out.revoked_at, kNow - kDay) << code;
      EXPECT_EQ(out.expires, kNow - 2 * kDay + kSkew) << code;
    }
  }
  r.singles[0].reason = 1;
  /* Every other rule holds: not yet valid, a bad signature, a critical
   * extension not understood, another certificate, a responder without the
   * right to answer, a responder certificate that has expired: nothing says
   * here that the answer was known before. */
  ocspb::Response x = r;
  x.singles[0].this_update = kNow + kDay;
  x.singles[0].next_update = kNow + 2 * kDay;
  EXPECT_EQ(check(w, x).reason, GCERT_REVOCATION_NOT_YET_VALID);
  x = r;
  x.signer = w.k.impostor;
  EXPECT_EQ(check(w, x).reason, GCERT_REVOCATION_BAD_SIGNATURE);
  x = r;
  x.singles[0].extensions.push_back(
      pki::extension(Bytes{0x2a, 0x03, 0x04}, true, Bytes{0x05, 0x00}));
  EXPECT_EQ(check(w, x).reason, GCERT_REVOCATION_MALFORMED);
  x = r;
  x.singles[0].serial = Bytes{0x7e};
  EXPECT_EQ(check(w, x).reason, GCERT_REVOCATION_UNKNOWN_CERT);
  auto from = [&](const Cert & responder) {
    ocspb::Response d = w.by_responder(responder);
    d.singles = r.singles;
    return check(w, d);
  };
  EXPECT_EQ(from(w.nocheck).stale, 1);
  EXPECT_EQ(from(w.checked).status, GCERT_REVOCATION_REVOKED) << "unchecked can only refuse";
  EXPECT_EQ(from(w.no_eku).reason, GCERT_REVOCATION_RESPONDER);
  auto until = [&](int64_t not_after) {
    return from(Cert{responder_cert(w.k, true, true, w.k.ca, 0x55, not_after)});
  };
  EXPECT_EQ(until(kNow - kSkew).status, GCERT_REVOCATION_REVOKED);
  EXPECT_EQ(until(kNow - kSkew - 1).reason, GCERT_REVOCATION_RESPONDER);
  /* Good and unknown answers expire. */
  for (auto status : {GCERT_OCSP_GOOD, GCERT_OCSP_UNKNOWN}) {
    x = r;
    x.singles[0].status = status;
    x.singles[0].reason = -1;
    EXPECT_EQ(check(w, x).status, GCERT_REVOCATION_UNUSABLE);
  }
  /* An answer without nextUpdate that the policy does not take as fresh. */
  GCERT_RevocationPolicy p;
  gcert_revocation_policy_default(&p);
  p.require_next_update = 1;
  GCERT_OcspOptions opt = options();
  opt.policy = &p;
  x = w.by_ca();
  x.singles[0].status = GCERT_OCSP_REVOKED;
  x.singles[0].has_next = false;
  x.singles[0].reason = -1;
  EXPECT_EQ(check(w, x, &opt).reason, GCERT_REVOCATION_STALE);
  /* It stopped counting when it was issued, and says so. */
  EXPECT_EQ(check(w, x, &opt).expires, x.singles[0].this_update);
  x.singles[0].reason = 1;
  EXPECT_EQ(check(w, x, &opt).stale, 1);
  EXPECT_EQ(check(w, x, &opt).expires, x.singles[0].this_update);
  /* Issued ahead of this clock, within the skew: not after the check. */
  x.singles[0].this_update = kNow + 60;
  EXPECT_EQ(check(w, x, &opt).stale, 1);
  EXPECT_EQ(check(w, x, &opt).expires, kNow);
}

TEST(Ocsp6960, CriticalSingleExtensionOnlyOnTheAnswer) {
  World w;
  Bytes unknown = pki::extension(Bytes{0x2a, 0x03, 0x04}, true, Bytes{0x05, 0x00});
  ocspb::Response r = w.by_ca();
  ocspb::Single other = r.singles[0];
  other.serial = Bytes{0x7e};
  other.extensions.push_back(unknown);
  r.singles.push_back(other);
  EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD);
  r.singles[0].extensions.push_back(unknown);
  EXPECT_EQ(check(w, r).reason, GCERT_REVOCATION_MALFORMED);
}

TEST(Ocsp6960, Arguments) {
  World w;
  Built b(w.by_ca());
  GCERT_Revocation out;
  GCERT_OcspOptions opt = options();
  opt.local_count = 1;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  opt = options();
  opt.responder_crl_count = 1;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  opt = options();
  unsigned char n[33] = {0};
  opt.nonce = n;
  opt.nonce_len = 33;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  opt.nonce_len = 0;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  opt = options();
  opt.nonce_len = 4;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  GCERT_OcspLocalResponder empty = {nullptr, nullptr};
  opt = options();
  opt.local_responders = &empty;
  opt.local_count = 1;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  /* A responder CRL that is not there. */
  const GCERT_Crl * no_crl[1] = {nullptr};
  opt = options();
  opt.responder_crls = no_crl;
  opt.responder_crl_count = 1;
  out.status = GCERT_REVOCATION_GOOD;
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, &opt, &out),
      GCERT_ERR_INVALID);
  EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(out.reason, GCERT_REVOCATION_MALFORMED);
  EXPECT_EQ(gcert_ocsp_check(nullptr, &w.ca.x, &w.leaf.x, kNow, nullptr, &out),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, nullptr, &w.leaf.x, kNow, nullptr, &out),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, nullptr, kNow, nullptr, &out),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, nullptr, nullptr),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &w.leaf.x, kNow, nullptr, &out), GCERT_OK);
  EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
}

TEST(Ocsp6960, ARequestBuiltHereIsAnswered) {
  /* The round trip without a responder: the CertID this library asks with
   * is the one it finds, under every hash, so a responder that echoes it
   * answers in a form the check reads. */
  World w;
  for (uint32_t hash : {0u, GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,
           GSEC_HMAC_SHA512}) {
    unsigned char req[GCERT_OCSP_REQUEST_MAX];
    size_t len = 0;
    ASSERT_EQ(gcert_ocsp_request_build(&w.leaf.x, &w.ca.x, hash, nullptr, 0, req,
        sizeof req, &len), GCERT_OK);
    /* OCSPRequest > TBSRequest > requestList > Request > CertID */
    GCERT_Der d;
    const unsigned char * p = req;
    size_t left = len;
    for (int depth = 0; depth < 5; depth++) {
      ASSERT_EQ(gcert_der_tlv(p, left, &d), GCERT_OK);
      p = d.value;
      left = d.value_len;
    }
    ocspb::Single s;
    const unsigned char * q = d.value;
    size_t qleft = d.value_len;
    GCERT_Der alg, name, key, serial;
    ASSERT_EQ(gcert_der_tlv(q, qleft, &alg), GCERT_OK);
    q += alg.total_len;
    qleft -= alg.total_len;
    ASSERT_EQ(gcert_der_tlv(q, qleft, &name), GCERT_OK);
    q += name.total_len;
    qleft -= name.total_len;
    ASSERT_EQ(gcert_der_tlv(q, qleft, &key), GCERT_OK);
    q += key.total_len;
    qleft -= key.total_len;
    ASSERT_EQ(gcert_der_tlv(q, qleft, &serial), GCERT_OK);
    s.hash = hash == 0 ? GSEC_HMAC_SHA1 : hash;
    s.name_hash = Bytes(name.value, name.value + name.value_len);
    s.key_hash = Bytes(key.value, key.value + key.value_len);
    s.serial = Bytes(serial.value, serial.value + serial.value_len);
    ocspb::Response r = w.by_ca();
    r.singles[0] = s;
    EXPECT_EQ(check(w, r).status, GCERT_REVOCATION_GOOD) << hash;
  }
}

/* --- The decision ---------------------------------------------------------- */

GCERT_Revocation evidence(GCERT_RevocationStatus status, GCERT_RevocationReason reason) {
  GCERT_Revocation r;
  std::memset(&r, 0, sizeof r);
  r.status = status;
  r.reason = reason;
  r.reason_code = GCERT_REVOCATION_NO_REASON;
  return r;
}

TEST(RevocationVerdict, TheDecisionIsMadeInOnePlace) {
  GCERT_Revocation good = evidence(GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE);
  GCERT_Revocation revoked = evidence(GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE);
  GCERT_Revocation stale = evidence(GCERT_REVOCATION_UNUSABLE, GCERT_REVOCATION_STALE);
  GCERT_RevocationPolicy hard;
  GCERT_RevocationPolicy soft;
  gcert_revocation_policy_default(&hard);
  gcert_revocation_policy_default(&soft);
  soft.soft_fail = 1;

  EXPECT_EQ(gcert_revocation_verdict(&good, 1, &hard), GCERT_OK);
  EXPECT_EQ(gcert_revocation_verdict(&revoked, 1, &hard), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_revocation_verdict(&revoked, 1, &soft), GCERT_ERR_MISMATCH);

  /* Nothing usable: the policy decides. */
  EXPECT_EQ(gcert_revocation_verdict(&stale, 1, &hard), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_revocation_verdict(&stale, 1, &soft), GCERT_OK);
  EXPECT_EQ(gcert_revocation_verdict(nullptr, 0, &hard), GCERT_ERR_MISMATCH);
  EXPECT_EQ(gcert_revocation_verdict(nullptr, 0, &soft), GCERT_OK);
  EXPECT_EQ(gcert_revocation_verdict(nullptr, 0, nullptr), GCERT_ERR_MISMATCH);  /* hard by default */

  /* Several pieces: unusable never outvotes good, and nothing outvotes revoked. */
  GCERT_Revocation mix[3] = {stale, good, stale};
  EXPECT_EQ(gcert_revocation_verdict(mix, 3, &hard), GCERT_OK);
  GCERT_Revocation worse[3] = {good, stale, revoked};
  EXPECT_EQ(gcert_revocation_verdict(worse, 3, &soft), GCERT_ERR_MISMATCH);
  GCERT_Revocation rev_first[2] = {revoked, good};
  EXPECT_EQ(gcert_revocation_verdict(rev_first, 2, &soft), GCERT_ERR_MISMATCH);

  EXPECT_EQ(gcert_revocation_verdict(nullptr, 1, &hard), GCERT_ERR_INVALID);
}

/* A stale revocation is always a permanent one, and no conforming issuer or
 * responder says good after it: neither the order of the answers nor their
 * times, nor who gave them, makes a difference. */
TEST(RevocationVerdict, NoGoodAnswerOutweighsARevocation) {
  for (int stale = 0; stale < 2; stale++) {
    for (int64_t later : {-1, 0, 1}) {
      for (int locals = 0; locals < 4; locals++) {
        GCERT_Revocation revoked = evidence(GCERT_REVOCATION_REVOKED, GCERT_REVOCATION_NONE);
        GCERT_Revocation good = evidence(GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE);
        revoked.stale = stale;
        revoked.permanent = stale;
        revoked.this_update = 1000;
        good.this_update = 1000 + later;
        good.signer = locals & 1 ? GCERT_OCSP_SIGNER_LOCAL : GCERT_OCSP_SIGNER_ISSUER;
        revoked.signer = locals & 2 ? GCERT_OCSP_SIGNER_LOCAL : GCERT_OCSP_SIGNER_ISSUER;
        GCERT_Revocation both[2] = {revoked, good};
        GCERT_Revocation turned[2] = {good, revoked};
        SCOPED_TRACE(::testing::Message() << stale << " " << later << " " << locals);
        EXPECT_EQ(gcert_revocation_verdict(both, 2, nullptr), GCERT_ERR_MISMATCH);
        EXPECT_EQ(gcert_revocation_verdict(turned, 2, nullptr), GCERT_ERR_MISMATCH);
      }
    }
  }
}

TEST(RevocationVerdict, FixturesEndToEnd) {
  /* The CRL and the OCSP response agree about both certificates, and the
   * verdict over the pair is what a TLS client would act on. */
  Fx f;
  Resp good("rev-ocsp-good.der");
  Resp revoked("rev-ocsp-revoked.der");
  int64_t now = f.crl.this_update + 3600;
  GCERT_Revocation for_good[2];
  GCERT_Revocation for_revoked[2];
  for_good[0] = crl_check(f, f.crl, f.ca, f.good, now);
  for_good[1] = ocsp_check(good, f.ca, nullptr, f.good, now);
  for_revoked[0] = crl_check(f, f.crl, f.ca, f.revoked, now);
  for_revoked[1] = ocsp_check(revoked, f.ca, nullptr, f.revoked, now);
  EXPECT_EQ(gcert_revocation_verdict(for_good, 2, nullptr), GCERT_OK);
  EXPECT_EQ(gcert_revocation_verdict(for_revoked, 2, nullptr), GCERT_ERR_MISMATCH);
  /* An hour after the CRL's nextUpdate and the OCSP window both closed, the
   * same pair is stale, and the default refuses. */
  int64_t late = f.crl.next_update + 365 * 86400;
  for_good[0] = crl_check(f, f.crl, f.ca, f.good, late);
  for_good[1] = ocsp_check(good, f.ca, nullptr, f.good, late);
  EXPECT_EQ(for_good[0].status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(for_good[1].status, GCERT_REVOCATION_UNUSABLE);
  EXPECT_EQ(gcert_revocation_verdict(for_good, 2, nullptr), GCERT_ERR_MISMATCH);
  /* Soft fail lets the good one through and still refuses the revoked one:
   * the list that names it says so past its date, and a later good answer
   * does not take that back. */
  GCERT_RevocationPolicy soft;
  gcert_revocation_policy_default(&soft);
  soft.soft_fail = 1;
  EXPECT_EQ(gcert_revocation_verdict(for_good, 2, &soft), GCERT_OK);
  for_revoked[0] = crl_check(f, f.crl, f.ca, f.revoked, late);
  EXPECT_EQ(for_revoked[0].stale, 1);
  EXPECT_EQ(gcert_revocation_verdict(for_revoked, 1, &soft), GCERT_ERR_MISMATCH);
  for_revoked[1] = evidence(GCERT_REVOCATION_GOOD, GCERT_REVOCATION_NONE);
  for_revoked[1].this_update = late;
  EXPECT_EQ(gcert_revocation_verdict(for_revoked, 2, &soft), GCERT_ERR_MISMATCH);
}

/* A delegated responder does not call good the certificate whose key it signs
 * with; that certificate revoked, or a configured responder, is another
 * matter. */
TEST(Ocsp6960, ADelegatedResponderDoesNotCallItsOwnKeyGood) {
  World w;
  for (const Cert * signer : {&w.nocheck, &w.checked}) {
    ocspb::Response r = w.by_responder(*signer);
    r.singles[0] = ocspb::single_for(w.ca.x, signer->x);
    Built b(r);
    GCERT_Revocation out;
    ASSERT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &signer->x, kNow, nullptr, &out), GCERT_OK);
    EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
    EXPECT_EQ(out.reason, GCERT_REVOCATION_OWN_KEY);
    EXPECT_EQ(out.responder, nullptr);
    /* A stale one is refused as stale. */
    ocspb::Response old = r;
    old.singles[0].this_update = kNow - 7200;
    old.singles[0].next_update = kNow - 3600;
    Built stale(old);
    ASSERT_EQ(gcert_ocsp_check(&stale.ocsp, &w.ca.x, &signer->x, kNow, nullptr, &out), GCERT_OK);
    EXPECT_EQ(out.status, GCERT_REVOCATION_UNUSABLE);
    EXPECT_EQ(out.reason, GCERT_REVOCATION_STALE);
    r.singles[0].status = GCERT_OCSP_REVOKED;
    Built revoked(r);
    ASSERT_EQ(gcert_ocsp_check(&revoked.ocsp, &w.ca.x, &signer->x, kNow, nullptr, &out), GCERT_OK);
    EXPECT_EQ(out.status, GCERT_REVOCATION_REVOKED);
    GCERT_OcspLocalResponder local = {&signer->x, nullptr};
    GCERT_OcspOptions opt = options();
    opt.local_responders = &local;
    opt.local_count = 1;
    ASSERT_EQ(gcert_ocsp_check(&b.ocsp, &w.ca.x, &signer->x, kNow, &opt, &out), GCERT_OK);
    EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
