/**
 * @file
 *
 * A basic OCSP response: the happy path, and every way it has to fail.
 *
 * This file used to hold one test and no negative assertion at all, which
 * the audit found by mutating the CertID serial comparison so that every
 * serial matched - reporting one certificate's revocation status for another
 * - and watching `make test` pass. It is the function a caller asks "is this
 * certificate revoked", so the answers it must refuse to give are the point.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "ocsp_build.h"

#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

std::vector<unsigned char> load(const char * name) {
  std::ifstream in(gsectest::data_dir() + "/certs/" + name, std::ios::binary);
  EXPECT_TRUE(in.good()) << name;
  return std::vector<unsigned char>(std::istreambuf_iterator<char>(in),
      std::istreambuf_iterator<char>());
}

const unsigned char kSerial[] = {
  0x1d, 0xf0, 0x17, 0x04, 0x5e, 0xa3, 0x08, 0x80, 0x5b, 0x21,
  0x9a, 0x09, 0x22, 0xc6, 0xe6, 0xb4, 0x83, 0xc3, 0x15, 0x50
};

const int64_t kRevokedAt = 1767225600;

/* The two hashes a CertID is keyed by: the issuer's subject name, and its
 * public key as the uncompressed point. */
struct Id {
  unsigned char name[GSEC_SHA1_DIGEST_LEN];
  unsigned char key[GSEC_SHA1_DIGEST_LEN];
};

Id id_of(const GCERT_X509 & ca) {
  Id id;
  unsigned char point[1u + 64u];
  EXPECT_EQ(gsec_sha1(ca.subject, ca.subject_len, id.name), GSEC_OK);
  point[0] = 0x04;
  EXPECT_EQ(ca.point_len, 64u);
  std::memcpy(point + 1, ca.point, ca.point_len);
  EXPECT_EQ(gsec_sha1(point, sizeof point, id.key), GSEC_OK);
  return id;
}

GCERT_Result status_of(const GCERT_Ocsp & ocsp, const Id & id,
    const unsigned char * serial, size_t serial_len,
    GCERT_Ocsp_Single * out) {
  return gcert_ocsp_status(&ocsp, GSEC_HMAC_SHA1, id.name, sizeof id.name,
      id.key, sizeof id.key, serial, serial_len, out);
}

} /* namespace */

TEST(Ocsp, LeafIsRevoked) {
  auto ocsp_der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  EXPECT_EQ(gcert_ocsp_signed_by(&ocsp, &ca), GCERT_OK);
  Id id = id_of(ca);
  ASSERT_EQ(status_of(ocsp, id, kSerial, sizeof kSerial, &single), GCERT_OK);
  EXPECT_EQ(single.status, GCERT_OCSP_REVOKED);
  EXPECT_EQ(single.revoked_at, kRevokedAt);
}

TEST(Ocsp, FreshnessIsVisible) {
  /* The response says when it was produced and what instant it describes.
   * Without these a caller cannot tell a current answer from one replayed
   * out of a capture, which is the cheapest attack on revocation there is. */
  auto ocsp_der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  EXPECT_GT(ocsp.produced_at, 1700000000);
  Id id = id_of(ca);
  ASSERT_EQ(status_of(ocsp, id, kSerial, sizeof kSerial, &single), GCERT_OK);
  EXPECT_GT(single.this_update, 1700000000);
  EXPECT_LE(single.this_update, ocsp.produced_at);
  if (single.have_next_update) {
    EXPECT_GE(single.next_update, single.this_update);
  }
}

TEST(Ocsp, AnotherSerialIsNotThisAnswer) {
  /* The mutation that survived: every serial matching. One byte of the
   * serial changed must be GCERT_ERR_MISMATCH and not a status. */
  auto ocsp_der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  Id id = id_of(ca);

  for (size_t i = 0; i < sizeof kSerial; i++) {
    unsigned char other[sizeof kSerial];
    std::memcpy(other, kSerial, sizeof other);
    other[i] = static_cast<unsigned char>(other[i] ^ 0x01u);
    EXPECT_EQ(status_of(ocsp, id, other, sizeof other, &single),
        GCERT_ERR_MISMATCH) << "serial byte " << i;
  }
  /* A shorter and a longer serial are different serials, not prefixes. */
  EXPECT_EQ(status_of(ocsp, id, kSerial, sizeof kSerial - 1u, &single),
      GCERT_ERR_MISMATCH);
  unsigned char longer[sizeof kSerial + 1u] = {0};
  std::memcpy(longer, kSerial, sizeof kSerial);
  EXPECT_EQ(status_of(ocsp, id, longer, sizeof longer, &single),
      GCERT_ERR_MISMATCH);
}

TEST(Ocsp, AnotherIssuerIsNotThisAnswer) {
  auto ocsp_der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);

  Id bad_name = id_of(ca);
  bad_name.name[0] = static_cast<unsigned char>(bad_name.name[0] ^ 0x01u);
  EXPECT_EQ(status_of(ocsp, bad_name, kSerial, sizeof kSerial, &single),
      GCERT_ERR_MISMATCH);

  Id bad_key = id_of(ca);
  bad_key.key[19] = static_cast<unsigned char>(bad_key.key[19] ^ 0x80u);
  EXPECT_EQ(status_of(ocsp, bad_key, kSerial, sizeof kSerial, &single),
      GCERT_ERR_MISMATCH);
}

TEST(Ocsp, WrongIssuerDoesNotVerify) {
  auto ocsp_der = load("leaf.ocsp");
  auto other_der = load("p256-ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 other;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(other_der.data(), other_der.size(), &other),
      GCERT_OK);
  EXPECT_EQ(gcert_ocsp_signed_by(&ocsp, &other), GCERT_ERR_MISMATCH);
}

TEST(Ocsp, TamperedSignatureDoesNotVerify) {
  auto ca_der = load("ca.der");
  GCERT_X509 ca;
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);

  /* Flip one bit inside the signed body. Parsing may still succeed - the
   * bytes stay a valid encoding - but the signature must not. Only the signed
   * body: a response also carries the responder's certificates, which the
   * signature does not cover and which gcert_ocsp_signed_by does not read,
   * because the issuer is the caller's. Flipping a byte out there and
   * expecting a failure would be asserting something untrue. */
  auto base = load("leaf.ocsp");
  GCERT_Ocsp pristine;
  ASSERT_EQ(gcert_ocsp_parse(base.data(), base.size(), &pristine), GCERT_OK);
  size_t tbs_at = static_cast<size_t>(pristine.tbs - base.data());
  ASSERT_LT(tbs_at, base.size());
  ASSERT_LE(tbs_at + pristine.tbs_len, base.size());

  int checked = 0;
  for (size_t i = tbs_at; i < tbs_at + pristine.tbs_len; i += 17) {
    auto bytes = base;
    bytes[i] = static_cast<unsigned char>(bytes[i] ^ 0x01u);
    GCERT_Ocsp ocsp;
    if (gcert_ocsp_parse(bytes.data(), bytes.size(), &ocsp) != GCERT_OK) {
      continue;
    }
    GCERT_Result r = gcert_ocsp_signed_by(&ocsp, &ca);
    EXPECT_NE(r, GCERT_OK) << "byte " << i << " was flipped and it verified";
    checked++;
  }
  EXPECT_GT(checked, 4) << "too few flipped responses parsed for this to mean "
                           "anything";

  /* Not a flip inside the signature: this response is ECDSA, and an ECDSA
   * signature is copied into GCERT_Ocsp::ecdsa_raw rather than left in the
   * caller's buffer, so the parse result does not say where in the input it
   * was. The sweep above is what covers tampering. */
}

TEST(Ocsp, ArgumentsAreChecked) {
  auto ocsp_der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  Id id = id_of(ca);

  EXPECT_EQ(gcert_ocsp_status(nullptr, GSEC_HMAC_SHA1, id.name, sizeof id.name,
      id.key, sizeof id.key, kSerial, sizeof kSerial, &single),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_status(&ocsp, GSEC_HMAC_SHA1, id.name, sizeof id.name,
      id.key, sizeof id.key, kSerial, sizeof kSerial, nullptr),
      GCERT_ERR_INVALID);
  /* A digest id that is not one of the four, and a length that is not the
   * digest's, are both the caller's mistake rather than a lookup miss. */
  EXPECT_EQ(gcert_ocsp_status(&ocsp, 0xffffu, id.name, sizeof id.name, id.key,
      sizeof id.key, kSerial, sizeof kSerial, &single), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_status(&ocsp, GSEC_HMAC_SHA1, id.name,
      sizeof id.name - 1u, id.key, sizeof id.key, kSerial, sizeof kSerial,
      &single), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_signed_by(nullptr, &ca), GCERT_ERR_INVALID);
}

/* A signature is whole octets. One unused bit over a signature that ends in a
 * 0 bit is well-formed DER of the same bytes, and is refused. */
TEST(Ocsp, ASignatureDeclaringUnusedBitsIsRefused) {
  ocspb::Response r;
  r.responder_id = ocspb::by_name(pki::name("ca"));
  ocspb::Single s;
  s.name_hash = pki::Bytes(20, 0x11);
  s.key_hash = pki::Bytes(20, 0x22);
  s.serial = pki::Bytes{0x01};
  r.singles = {s};
  pki::Bytes der;
  for (int tries = 0; tries < 64; tries++, r.produced_at--) {
    der = ocspb::build(r);
    if ((der.back() & 1u) == 0) {
      break;
    }
  }
  ASSERT_EQ(der.back() & 1u, 0u);
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  /* No `certs`, so the signature's 64 octets end the response. */
  ASSERT_EQ(der[der.size() - 65u], 0u);
  der[der.size() - 65u] = 1;
  EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_ERR_CORRUPT);
}

TEST(Ocsp, TruncationIsRefused) {
  auto base = load("leaf.ocsp");
  for (size_t n = 1; n < base.size(); n += 11) {
    GCERT_Ocsp ocsp;
    EXPECT_NE(gcert_ocsp_parse(base.data(), n, &ocsp), GCERT_OK)
        << "accepted a response truncated to " << n;
  }
  GCERT_Ocsp ocsp;
  EXPECT_NE(gcert_ocsp_parse(base.data(), 0, &ocsp), GCERT_OK);
}

TEST(Ocsp, CriticalSingleExtensionIsRefused) {
  /* A critical extension the parser does not understand must refuse the
   * answer, not be read past. `skip_extensions` was applied to
   * responseExtensions at parse time and never to a SingleResponse's own, so
   * the entry actually being answered could carry one and be answered anyway -
   * the same shape as accepting a critical extendedKeyUsage and evaluating
   * none of it.
   *
   * The fixture is leaf.ocsp with a critical 1.2.3.4.5 spliced into the first
   * SingleResponse by tools/make-ocsp-ext.py. Its signature no longer covers
   * the modified body, which does not matter here: gcert_ocsp_status does not
   * check signatures, and tampering is covered by the sweep above. */
  auto ocsp_der = load("ocsp-critical-single-ext.der");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  GCERT_Ocsp_Single single;
  ASSERT_EQ(gcert_ocsp_parse(ocsp_der.data(), ocsp_der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  Id id = id_of(ca);
  EXPECT_EQ(status_of(ocsp, id, kSerial, sizeof kSerial, &single),
      GCERT_ERR_UNSUPPORTED);

  /* The control: the same response without the extension answers. Otherwise
   * this test would pass on any response the parser happened to refuse. */
  auto plain = load("leaf.ocsp");
  GCERT_Ocsp ok;
  ASSERT_EQ(gcert_ocsp_parse(plain.data(), plain.size(), &ok), GCERT_OK);
  EXPECT_EQ(status_of(ok, id, kSerial, sizeof kSerial, &single), GCERT_OK);
}

/* --- What the response carries besides its entries ------------------------ */

namespace {

struct Pair {
  pki::Key ca_key = pki::key(0x31);
  ocspb::Cert ca{pki::root("req-ca", ca_key)};
  ocspb::Cert leaf{[] {
    pki::Spec s;
    s.subject = "req-leaf";
    s.issuer = "req-ca";
    s.subject_key = pki::key(0x32);
    s.signer = pki::key(0x31);
    s.serial = 0x8123;  /* high bit set: the INTEGER needs a leading zero */
    return pki::issue(s);
  }()};
};

}  // namespace

TEST(OcspFields, ResponderIdBothForms) {
  Pair p;
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  r.singles.push_back(ocspb::single_for(p.ca.x, p.leaf.x));
  Bytes der = ocspb::build(r);
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  uint32_t kind = 0;
  const unsigned char * v = nullptr;
  size_t len = 0;
  ASSERT_EQ(gcert_ocsp_responder_id(&ocsp, &kind, &v, &len), GCERT_OK);
  EXPECT_EQ(kind, GCERT_OCSP_BY_NAME);
  EXPECT_EQ(Bytes(v, v + len), Bytes(p.ca.x.subject, p.ca.x.subject + p.ca.x.subject_len));
  r.responder_id = ocspb::by_key(p.ca.x);
  der = ocspb::build(r);
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_ocsp_responder_id(&ocsp, &kind, &v, &len), GCERT_OK);
  EXPECT_EQ(kind, GCERT_OCSP_BY_KEY);
  EXPECT_EQ(Bytes(v, v + len), ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.key_bits,
      p.ca.x.key_bits_len));
  /* A key hash that is not 20 octets, a name that is not a Name, and a tag
   * that is neither form. */
  for (const Bytes & bad : {pki::tlv(0xa2, pki::tlv(0x04, Bytes(19, 1))),
           pki::tlv(0xa1, pki::tlv(0x04, Bytes(3, 1))),
           pki::tlv(0xa3, pki::tlv(0x04, Bytes(20, 1)))}) {
    r.responder_id = bad;
    der = ocspb::build(r);
    EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_ERR_CORRUPT);
  }
  GCERT_Ocsp empty;
  std::memset(&empty, 0, sizeof empty);
  EXPECT_EQ(gcert_ocsp_responder_id(&empty, &kind, &v, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_responder_id(nullptr, &kind, &v, &len), GCERT_ERR_INVALID);
}

TEST(OcspFields, TheFixtureNamesItsResponder) {
  /* OpenSSL writes byName by default. */
  auto der = load("leaf.ocsp");
  auto ca_der = load("ca.der");
  GCERT_Ocsp ocsp;
  GCERT_X509 ca;
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  ASSERT_EQ(gcert_x509_parse(ca_der.data(), ca_der.size(), &ca), GCERT_OK);
  uint32_t kind = 0;
  const unsigned char * v = nullptr;
  size_t len = 0;
  ASSERT_EQ(gcert_ocsp_responder_id(&ocsp, &kind, &v, &len), GCERT_OK);
  EXPECT_EQ(kind, GCERT_OCSP_BY_NAME);
  EXPECT_EQ(gcert_x509_name_equal(v, len, ca.subject, ca.subject_len), GCERT_OK);
}

TEST(OcspFields, TheCertsWalk) {
  Pair p;
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  r.singles.push_back(ocspb::single_for(p.ca.x, p.leaf.x));
  /* Absent, and present but empty: both end at once. */
  for (bool field : {false, true}) {
    r.certs_field = field;
    Bytes der = ocspb::build(r);
    GCERT_Ocsp ocsp;
    ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
    size_t cursor = 0;
    const unsigned char * c = nullptr;
    size_t len = 0;
    EXPECT_EQ(gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len), GCERT_ERR_FORMAT);
    EXPECT_EQ(ocsp.certs == nullptr, !field);
  }
  r.certs = {p.ca.der, p.leaf.der};
  Bytes der = ocspb::build(r);
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  size_t cursor = 0;
  const unsigned char * c = nullptr;
  size_t len = 0;
  std::vector<Bytes> seen;
  GCERT_Result res;
  while ((res = gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len)) == GCERT_OK) {
    seen.push_back(Bytes(c, c + len));
  }
  EXPECT_EQ(res, GCERT_ERR_FORMAT);
  ASSERT_EQ(seen.size(), 2u);
  EXPECT_EQ(seen[0], p.ca.der);
  EXPECT_EQ(seen[1], p.leaf.der);
  /* A cursor past the end is corrupt, and leaves the outputs alone. */
  cursor = ocsp.certs_len + 1;
  c = nullptr;
  EXPECT_EQ(gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len), GCERT_ERR_CORRUPT);
  EXPECT_EQ(c, nullptr);
  /* An entry that is not a SEQUENCE spoils the walk from the start. */
  r.certs = {p.ca.der, Bytes{0x04, 0x00}};
  der = ocspb::build(r);
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  cursor = 0;
  EXPECT_EQ(gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len), GCERT_ERR_CORRUPT);
  EXPECT_EQ(cursor, 0u);
  EXPECT_EQ(gcert_ocsp_cert_next(nullptr, &cursor, &c, &len), GCERT_ERR_INVALID);
}

/* --- Malformed responses, one field at a time -------------------------------- */

namespace {

using pki::cat;
using pki::tlv;

const Bytes kOidBasic{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01};
const Bytes kEdAlg = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));

/* The OCSPResponse around @p response_bytes, the [0]'s contents. */
Bytes ocsp_response(const Bytes & response_bytes) {
  return tlv(0x30, cat({Bytes{0x0a, 0x01, 0x00}, tlv(0xa0, response_bytes)}));
}

/* An OCSPResponse whose BasicOCSPResponse holds exactly @p basic_body. */
Bytes with_basic(const Bytes & basic_body) {
  return ocsp_response(tlv(0x30, cat({tlv(0x06, kOidBasic), tlv(0x04, tlv(0x30, basic_body))})));
}

/* A BasicOCSPResponse's three parts, tbsResponseData holding @p data and
 * signed by the Pair's CA. The parse does not check the signature; signing
 * keeps each refusal below about the one field changed. */
struct Basic {
  Bytes tbs;
  Bytes alg = kEdAlg;
  Bytes sig;
};

Basic basic_of(const Bytes & data) {
  Basic b;
  b.tbs = tlv(0x30, data);
  unsigned char s[64];
  EXPECT_EQ(gsec_ed25519_sign(pki::key(0x31).seed, b.tbs.data(), b.tbs.size(), s), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), s, s + 64);
  b.sig = tlv(0x03, bits);
  return b;
}

Bytes with_data(const Bytes & data) {
  Basic b = basic_of(data);
  return with_basic(cat({b.tbs, b.alg, b.sig}));
}

/* The Pair's ResponseData fields, so that each case is ocspb::build's
 * response for the leaf with one field changed. */
struct Fields {
  Bytes rid;
  Bytes produced = pki::gen_time(pki::kNow - 60);
  Bytes cert_id;      /* the leaf's, under SHA-1 */
  Bytes this_update = pki::gen_time(pki::kNow - 3600);
  Bytes next_update = tlv(0xa0, pki::gen_time(pki::kNow + pki::kDay));
  Bytes name_hash;
  Bytes key_hash;

  explicit Fields(const Pair & p) {
    rid = ocspb::by_subject(p.ca.x);
    name_hash = ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.subject, p.ca.x.subject_len);
    key_hash = ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.key_bits, p.ca.x.key_bits_len);
    cert_id = id(ocspb::hash_alg(GSEC_HMAC_SHA1), ocspb::integer(Bytes{0x81, 0x23}));
  }
  Bytes id(const Bytes & alg, const Bytes & serial) const {
    return tlv(0x30, cat({alg, tlv(0x04, name_hash), tlv(0x04, key_hash), serial}));
  }
  /* A SingleResponse: CertID, certStatus good, thisUpdate, nextUpdate. */
  Bytes single() const { return tlv(0x30, cat({cert_id, Bytes{0x80, 0x00}, this_update,
      next_update})); }
  /* ResponseData with @p singles as the responses' contents. */
  Bytes data(const Bytes & singles) const {
    return cat({rid, produced, tlv(0x30, singles)});
  }
  Bytes response(const Bytes & singles) const { return with_data(data(singles)); }
};

/* The leaf's status, asked under SHA-1 as its CertID is written. */
GCERT_Result ask(const Fields & f, const Bytes & der, GCERT_Ocsp_Single * out,
    const Bytes & serial = Bytes{0x81, 0x23}) {
  GCERT_Ocsp ocsp;
  GCERT_Result r = gcert_ocsp_parse(der.data(), der.size(), &ocsp);
  EXPECT_EQ(r, GCERT_OK) << "the parse, which does not read the entries";
  if (r != GCERT_OK) {
    return r;
  }
  return gcert_ocsp_status(&ocsp, GSEC_HMAC_SHA1, f.name_hash.data(), f.name_hash.size(),
      f.key_hash.data(), f.key_hash.size(), serial.data(), serial.size(), out);
}

GCERT_Result parse(const Bytes & der) {
  GCERT_Ocsp ocsp;
  return gcert_ocsp_parse(der.data(), der.size(), &ocsp);
}

}  // namespace

TEST(OcspMalformed, TheControl) {
  /* The responses below are this one, written by hand, with one field
   * changed. It must read as ocspb::build's does. */
  Pair p;
  Fields f(p);
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  r.singles.push_back(ocspb::single_for(p.ca.x, p.leaf.x));
  EXPECT_EQ(f.response(f.single()), ocspb::build(r));
  GCERT_Ocsp_Single s;
  ASSERT_EQ(ask(f, f.response(f.single()), &s), GCERT_OK);
  EXPECT_EQ(s.status, GCERT_OCSP_GOOD);
}

TEST(OcspMalformed, Arguments) {
  Pair p;
  Fields f(p);
  Bytes der = f.response(f.single());
  GCERT_Ocsp ocsp;
  EXPECT_EQ(gcert_ocsp_parse(der.data(), der.size(), nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_parse(nullptr, 5, &ocsp), GCERT_ERR_INVALID);
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  const unsigned char * v = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_ocsp_nonce(&ocsp, &v, &len), GCERT_ERR_FORMAT) << "the control: no nonce";
  EXPECT_EQ(gcert_ocsp_nonce(nullptr, &v, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_nonce(&ocsp, nullptr, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_nonce(&ocsp, &v, nullptr), GCERT_ERR_INVALID);
}

TEST(OcspMalformed, TheOcspResponseWrapper) {
  /* RFC 6960 4.2.1: a responseStatus other than successful carries no
   * responseBytes and so no answer. */
  EXPECT_EQ(parse(Bytes{0x30, 0x03, 0x0a, 0x01, 0x03}), GCERT_ERR_UNSUPPORTED) << "tryLater";
  EXPECT_EQ(parse(Bytes{0x30, 0x03, 0x0a, 0x01, 0x01}), GCERT_ERR_UNSUPPORTED)
      << "malformedRequest";
  /* ResponseBytes ::= SEQUENCE { responseType OID, response OCTET STRING },
   * the one SEQUENCE in the [0]. */
  EXPECT_EQ(parse(ocsp_response(Bytes{0x04, 0x00})), GCERT_ERR_CORRUPT) << "not a SEQUENCE";
  EXPECT_EQ(parse(ocsp_response(Bytes{0x30, 0x00})), GCERT_ERR_CORRUPT) << "no responseType";
  EXPECT_EQ(parse(ocsp_response(tlv(0x30, cat({tlv(0x06, kOidBasic), Bytes{0x02, 0x01,
      0x00}})))), GCERT_ERR_CORRUPT) << "a response that is an INTEGER";
  EXPECT_EQ(parse(ocsp_response(tlv(0x30, cat({tlv(0x06, kOidBasic), Bytes{0x04, 0x02, 0x04,
      0x00}})))), GCERT_ERR_CORRUPT) << "a response that holds no SEQUENCE";
  /* Only id-pkix-ocsp-basic is a response type this library reads. */
  Pair p;
  Fields f(p);
  Basic b = basic_of(f.data(f.single()));
  Bytes basic = tlv(0x30, cat({b.tbs, b.alg, b.sig}));
  EXPECT_EQ(parse(ocsp_response(tlv(0x30, cat({tlv(0x06, Bytes{0x2a, 0x03, 0x04}),
      tlv(0x04, basic)})))), GCERT_ERR_UNSUPPORTED) << "1.2.3.4";
}

TEST(OcspMalformed, TheBasicResponse) {
  /* RFC 6960 4.2.1: BasicOCSPResponse ::= SEQUENCE { tbsResponseData,
   * signatureAlgorithm, signature BIT STRING, certs [0] EXPLICIT SEQUENCE OF
   * Certificate OPTIONAL }. */
  Pair p;
  Fields f(p);
  Basic b = basic_of(f.data(f.single()));
  ASSERT_EQ(parse(with_basic(cat({b.tbs, b.alg, b.sig}))), GCERT_OK);
  EXPECT_EQ(parse(with_basic(b.tbs)), GCERT_ERR_CORRUPT) << "no signatureAlgorithm";
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg}))), GCERT_ERR_CORRUPT) << "no signature";
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg, b.sig, Bytes{0x04, 0x00}}))),
      GCERT_ERR_CORRUPT) << "an OCTET STRING where certs is";
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg, b.sig, tlv(0xa0, Bytes{0x30, 0x00}),
      Bytes{0x05, 0x00}}))), GCERT_ERR_CORRUPT) << "an element after certs";
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg, b.sig, Bytes{0xa0, 0x00}}))),
      GCERT_ERR_CORRUPT) << "an empty certs [0]";
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg, b.sig, Bytes{0xa0, 0x02, 0x04, 0x00}}))),
      GCERT_ERR_CORRUPT) << "certs [0] holding no SEQUENCE";
  /* The signature's algorithm and encoding. */
  EXPECT_EQ(parse(with_basic(cat({b.tbs, tlv(0x30, tlv(0x06, Bytes{0x2a, 0x03, 0x04})),
      b.sig}))), GCERT_ERR_UNSUPPORTED) << "an algorithm nobody knows";
  Bytes octets{0x00};
  octets.insert(octets.end(), 64, 0x11);
  EXPECT_EQ(parse(with_basic(cat({b.tbs, b.alg, tlv(0x04, octets)}))), GCERT_ERR_CORRUPT)
      << "a signature that is an OCTET STRING";
  const Bytes ecdsa_sha256 = tlv(0x30, tlv(0x06,
      Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}));
  EXPECT_EQ(parse(with_basic(cat({b.tbs, ecdsa_sha256, Bytes{0x03, 0x03, 0x00, 0x01, 0x02}}))),
      GCERT_ERR_CORRUPT) << "an ECDSA signature that is not an ECDSA-Sig-Value";
}

TEST(OcspMalformed, TheResponseData) {
  /* RFC 6960 4.2.1: ResponseData ::= SEQUENCE { version [0] EXPLICIT
   * DEFAULT v1, responderID, producedAt, responses, responseExtensions [1]
   * EXPLICIT OPTIONAL }. */
  Pair p;
  Fields f(p);
  const Bytes responses = tlv(0x30, f.single());
  EXPECT_EQ(parse(with_data(Bytes{})), GCERT_ERR_CORRUPT) << "empty";
  EXPECT_EQ(parse(with_data(f.rid)), GCERT_ERR_CORRUPT) << "no producedAt";
  EXPECT_EQ(parse(with_data(cat({f.rid, f.produced}))), GCERT_ERR_CORRUPT) << "no responses";
  EXPECT_EQ(parse(with_data(cat({f.rid, f.produced, Bytes{0x04, 0x00}}))), GCERT_ERR_CORRUPT)
      << "responses not a SEQUENCE";
  EXPECT_EQ(parse(with_data(cat({f.rid, f.produced, responses, Bytes{0xa2, 0x00}}))),
      GCERT_ERR_CORRUPT) << "a [2] after responses";
  EXPECT_EQ(parse(with_data(cat({f.rid, f.produced, responses, tlv(0xa1, Bytes{0x30, 0x00}),
      Bytes{0x05, 0x00}}))), GCERT_ERR_CORRUPT) << "an element after responseExtensions";
  /* An explicit version: DER leaves the DEFAULT out, but v1 written out is
   * read as v1, as an explicit certificate version is; anything else is
   * refused. */
  GCERT_Ocsp_Single s;
  Bytes v1{0xa0, 0x03, 0x02, 0x01, 0x00};
  ASSERT_EQ(ask(f, with_data(cat({v1, f.data(f.single())})), &s), GCERT_OK);
  EXPECT_EQ(s.status, GCERT_OCSP_GOOD);
  EXPECT_EQ(parse(with_data(cat({Bytes{0xa0, 0x03, 0x02, 0x01, 0x01}, f.data(f.single())}))),
      GCERT_ERR_CORRUPT) << "version 2";
  EXPECT_EQ(parse(with_data(cat({Bytes{0xa0, 0x04, 0x02, 0x01, 0x00, 0x00},
      f.data(f.single())}))), GCERT_ERR_CORRUPT) << "a byte after the version";
  EXPECT_EQ(parse(with_data(v1)), GCERT_ERR_CORRUPT) << "a version and nothing else";
  /* ResponderID: one Name or one KeyHash in its tag, nothing after. */
  Bytes key = tlv(0x04, ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.key_bits, p.ca.x.key_bits_len));
  Fields by_key(p);
  by_key.rid = tlv(0xa2, key);
  ASSERT_EQ(parse(by_key.response(f.single())), GCERT_OK);
  by_key.rid = Bytes{0xa2, 0x00};
  EXPECT_EQ(parse(by_key.response(f.single())), GCERT_ERR_CORRUPT) << "an empty byKey";
  by_key.rid = tlv(0xa2, cat({key, Bytes{0x00}}));
  EXPECT_EQ(parse(by_key.response(f.single())), GCERT_ERR_CORRUPT) << "a byte after the hash";
}

TEST(OcspMalformed, TheExtensions) {
  /* RFC 6960 4.4 and RFC 5280 4.1: Extensions, one SEQUENCE of Extension
   * SEQUENCEs, in responseExtensions [1] and in singleExtensions [1]. */
  Pair p;
  Fields f(p);
  const Bytes responses = tlv(0x30, f.single());
  const Bytes nonce = ocspb::nonce_extension(Bytes(16, 0x5a));
  const Bytes oid = tlv(0x06, ocspb::kOidNonce);
  auto with_exts = [&](const Bytes & wrapped) {
    return parse(with_data(cat({f.rid, f.produced, responses, tlv(0xa1, wrapped)})));
  };
  ASSERT_EQ(with_exts(tlv(0x30, nonce)), GCERT_OK);
  EXPECT_EQ(with_exts(Bytes{0x04, 0x00}), GCERT_ERR_CORRUPT) << "not a SEQUENCE";
  EXPECT_EQ(with_exts(cat({tlv(0x30, nonce), Bytes{0x00}})), GCERT_ERR_CORRUPT)
      << "a byte after the SEQUENCE";
  EXPECT_EQ(with_exts(tlv(0x30, tlv(0x30, oid))), GCERT_ERR_CORRUPT) << "an extnID alone";
  EXPECT_EQ(with_exts(tlv(0x30, tlv(0x30, cat({oid, Bytes{0x01, 0x01, 0xff}})))),
      GCERT_ERR_CORRUPT) << "critical, and no extnValue";
  /* The same shape as the answered entry's singleExtensions: the parse does
   * not read entries, so the status is what refuses it. */
  GCERT_Ocsp_Single s;
  Bytes entry = tlv(0x30, cat({f.cert_id, Bytes{0x80, 0x00}, f.this_update, f.next_update,
      tlv(0xa1, tlv(0x30, nonce))}));
  ASSERT_EQ(ask(f, f.response(entry), &s), GCERT_OK);
  entry = tlv(0x30, cat({f.cert_id, Bytes{0x80, 0x00}, f.this_update, f.next_update,
      tlv(0xa1, Bytes{0x04, 0x00})}));
  EXPECT_EQ(ask(f, f.response(entry), &s), GCERT_ERR_CORRUPT);
}

TEST(OcspMalformed, TheCertId) {
  /* RFC 6960 4.1.1: CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash
   * OCTET STRING, issuerKeyHash OCTET STRING, serialNumber INTEGER }. */
  Pair p;
  Fields f(p);
  GCERT_Ocsp_Single s;
  const Bytes alg = ocspb::hash_alg(GSEC_HMAC_SHA1);
  const Bytes name = tlv(0x04, f.name_hash);
  const Bytes key = tlv(0x04, f.key_hash);
  const Bytes serial = ocspb::integer(Bytes{0x81, 0x23});
  auto entry = [&](const Bytes & cert_id) {
    return f.response(tlv(0x30, cat({cert_id, Bytes{0x80, 0x00}, f.this_update})));
  };
  ASSERT_EQ(ask(f, entry(tlv(0x30, cat({alg, name, key, serial}))), &s), GCERT_OK);
  EXPECT_EQ(ask(f, f.response(Bytes{0x04, 0x00}), &s), GCERT_ERR_CORRUPT)
      << "an entry that is not a SEQUENCE";
  EXPECT_EQ(ask(f, f.response(Bytes{0x30, 0x00}), &s), GCERT_ERR_CORRUPT) << "an empty entry";
  EXPECT_EQ(ask(f, entry(Bytes{0x30, 0x00}), &s), GCERT_ERR_CORRUPT) << "an empty CertID";
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, Bytes{0x02, 0x01, 0x01}}))), &s),
      GCERT_ERR_CORRUPT) << "an INTEGER for issuerNameHash";
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, name}))), &s), GCERT_ERR_CORRUPT)
      << "no issuerKeyHash";
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, name, key}))), &s), GCERT_ERR_CORRUPT)
      << "no serialNumber";
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, name, key, Bytes{0x04, 0x01, 0x01}}))), &s),
      GCERT_ERR_CORRUPT) << "an OCTET STRING serialNumber";
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, name, key, serial, Bytes{0x05, 0x00}}))), &s),
      GCERT_ERR_CORRUPT) << "a field after serialNumber";
  /* A well-formed CertID this library cannot have made for any certificate
   * (a hash it does not know, parameters other than NULL, a negative serial)
   * is read for its shape and matches nothing. */
  const Bytes sha1_oid = tlv(0x06, Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a});
  const Bytes md5_oid = tlv(0x06, Bytes{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05});
  for (const Bytes & odd : {Bytes{0x05, 0x00}, Bytes{0x30, 0x00},
           tlv(0x30, cat({sha1_oid, Bytes{0x02, 0x01, 0x00}})),
           tlv(0x30, cat({md5_oid, Bytes{0x05, 0x00}}))}) {
    EXPECT_EQ(ask(f, entry(tlv(0x30, cat({odd, name, key, serial}))), &s), GCERT_ERR_MISMATCH);
  }
  /* The SHA-1 OID without its NULL is the same algorithm. */
  ASSERT_EQ(ask(f, entry(tlv(0x30, cat({tlv(0x30, sha1_oid), name, key, serial}))), &s),
      GCERT_OK);
  EXPECT_EQ(ask(f, entry(tlv(0x30, cat({alg, name, key, Bytes{0x02, 0x01, 0x80}}))), &s,
      Bytes{0x80}), GCERT_ERR_MISMATCH) << "a negative serial";
}

TEST(OcspMalformed, TheSingleResponse) {
  /* RFC 6960 4.2.1: SingleResponse ::= SEQUENCE { certID, certStatus,
   * thisUpdate, nextUpdate [0] EXPLICIT OPTIONAL, singleExtensions [1]
   * EXPLICIT OPTIONAL }, certStatus being good [0] IMPLICIT NULL, revoked
   * [1] IMPLICIT RevokedInfo or unknown [2] IMPLICIT NULL. */
  Pair p;
  Fields f(p);
  GCERT_Ocsp_Single s;
  const Bytes good{0x80, 0x00};
  auto entry = [&](const Bytes & after_id) {
    return f.response(tlv(0x30, cat({f.cert_id, after_id})));
  };
  ASSERT_EQ(ask(f, entry(cat({good, f.this_update})), &s), GCERT_OK);
  EXPECT_EQ(ask(f, entry(Bytes{}), &s), GCERT_ERR_CORRUPT) << "no certStatus";
  for (const Bytes & status : {Bytes{0x05, 0x00}, Bytes{0x80, 0x01, 0x00}, Bytes{0xa0, 0x00},
           Bytes{0x83, 0x00}}) {
    EXPECT_EQ(ask(f, entry(cat({status, f.this_update})), &s), GCERT_ERR_CORRUPT)
        << int(status[0]);
  }
  /* RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
   * revocationReason [0] EXPLICIT CRLReason OPTIONAL }. */
  const Bytes when = pki::gen_time(pki::kNow - pki::kDay);
  ASSERT_EQ(ask(f, entry(cat({tlv(0xa1, when), f.this_update})), &s), GCERT_OK);
  EXPECT_EQ(s.status, GCERT_OCSP_REVOKED);
  EXPECT_EQ(ask(f, entry(cat({Bytes{0xa1, 0x00}, f.this_update})), &s), GCERT_ERR_CORRUPT)
      << "no revocationTime";
  EXPECT_EQ(ask(f, entry(cat({tlv(0xa1, Bytes{0x02, 0x01, 0x00}), f.this_update})), &s),
      GCERT_ERR_CORRUPT) << "a revocationTime that is an INTEGER";
  EXPECT_EQ(ask(f, entry(cat({tlv(0xa1, cat({when, Bytes{0x0a, 0x01, 0x01}})),
      f.this_update})), &s), GCERT_ERR_CORRUPT) << "a reason without its [0]";
  /* The times. */
  EXPECT_EQ(ask(f, entry(good), &s), GCERT_ERR_CORRUPT) << "no thisUpdate";
  EXPECT_EQ(ask(f, entry(cat({good, Bytes{0x02, 0x01, 0x00}})), &s), GCERT_ERR_CORRUPT)
      << "a thisUpdate that is an INTEGER";
  EXPECT_EQ(ask(f, entry(cat({good, f.this_update, Bytes{0x30}})), &s), GCERT_ERR_CORRUPT)
      << "a lone tag after thisUpdate";
  EXPECT_EQ(ask(f, entry(cat({good, f.this_update, Bytes{0xa0, 0x03, 0x02, 0x01, 0x00}})), &s),
      GCERT_ERR_CORRUPT) << "a nextUpdate that is an INTEGER";
  EXPECT_EQ(ask(f, entry(cat({good, f.this_update, f.next_update, Bytes{0x30}})), &s),
      GCERT_ERR_CORRUPT) << "a lone tag after nextUpdate";
  EXPECT_EQ(ask(f, entry(cat({good, f.this_update, f.next_update, Bytes{0xa2, 0x00}})), &s),
      GCERT_ERR_CORRUPT) << "a [2] after the times";
  /* RFC 6960 4.2.2.1: nextUpdate is the time at or before which newer
   * information will be available, so it is never before thisUpdate. */
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  ocspb::Single back = ocspb::single_for(p.ca.x, p.leaf.x);
  back.next_update = back.this_update - 1;
  r.singles = {back};
  EXPECT_EQ(ask(f, ocspb::build(r), &s), GCERT_ERR_CORRUPT);
  back.next_update = back.this_update;
  r.singles = {back};
  EXPECT_EQ(ask(f, ocspb::build(r), &s), GCERT_OK);
}

TEST(OcspFields, SerialsCompareAsNumbers) {
  /* A serial given with a leading zero octet, as an INTEGER's contents
   * carry it before a high bit, is the same number. */
  Pair p;
  Fields f(p);
  GCERT_Ocsp_Single s;
  Bytes der = f.response(f.single());
  ASSERT_EQ(ask(f, der, &s, Bytes{0x00, 0x81, 0x23}), GCERT_OK);
  EXPECT_EQ(s.status, GCERT_OCSP_GOOD);
  EXPECT_EQ(ask(f, der, &s, Bytes{0x00, 0x00, 0x81, 0x23}), GCERT_OK);
  EXPECT_EQ(ask(f, der, &s, Bytes{0x00, 0x81, 0x24}), GCERT_ERR_MISMATCH);
  /* Serial zero, INTEGER 02 01 00, whose magnitude is the one octet 00. */
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  ocspb::Single zero = ocspb::single_for(p.ca.x, p.leaf.x);
  zero.serial = Bytes{0x00};
  zero.status = GCERT_OCSP_REVOKED;
  r.singles = {zero};
  der = ocspb::build(r);
  ASSERT_EQ(ask(f, der, &s, Bytes{0x00}), GCERT_OK);
  EXPECT_EQ(s.status, GCERT_OCSP_REVOKED);
  EXPECT_EQ(ask(f, der, &s, Bytes{0x01}), GCERT_ERR_MISMATCH);
}

TEST(OcspFields, TheWiderHashes) {
  /* RFC 6960 4.1.1 lets the CertID be hashed with any algorithm; this
   * library answers SHA-384 and SHA-512 ones by their own digest lengths. */
  Pair p;
  for (uint32_t hash : {uint32_t(GSEC_HMAC_SHA384), uint32_t(GSEC_HMAC_SHA512)}) {
    ocspb::Response r;
    r.signer = p.ca_key;
    r.responder_id = ocspb::by_subject(p.ca.x);
    r.singles.push_back(ocspb::single_for(p.ca.x, p.leaf.x, hash));
    r.singles.back().status = GCERT_OCSP_REVOKED;
    Bytes der = ocspb::build(r);
    GCERT_Ocsp ocsp;
    ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
    Bytes name = ocspb::digest(hash, p.ca.x.subject, p.ca.x.subject_len);
    Bytes key = ocspb::digest(hash, p.ca.x.key_bits, p.ca.x.key_bits_len);
    EXPECT_EQ(name.size(), hash == GSEC_HMAC_SHA384 ? 48u : 64u);
    GCERT_Ocsp_Single s;
    ASSERT_EQ(gcert_ocsp_status(&ocsp, hash, name.data(), name.size(), key.data(), key.size(),
        p.leaf.x.serial, p.leaf.x.serial_len, &s), GCERT_OK) << hash;
    EXPECT_EQ(s.status, GCERT_OCSP_REVOKED);
    /* A SHA-256 length under the wider hash is the caller's mistake. */
    EXPECT_EQ(gcert_ocsp_status(&ocsp, hash, name.data(), 32, key.data(), 32,
        p.leaf.x.serial, p.leaf.x.serial_len, &s), GCERT_ERR_INVALID) << hash;
  }
}

TEST(OcspFields, ACursorInsideACertificate) {
  /* gcert_ocsp_cert_next checks the whole field when the cursor is 0; a
   * caller's cursor that is not where an element starts is refused, and the
   * outputs are left alone. */
  Pair p;
  ocspb::Response r;
  r.signer = p.ca_key;
  r.responder_id = ocspb::by_subject(p.ca.x);
  r.singles.push_back(ocspb::single_for(p.ca.x, p.leaf.x));
  r.certs = {p.ca.der, p.leaf.der};
  Bytes der = ocspb::build(r);
  GCERT_Ocsp ocsp;
  ASSERT_EQ(gcert_ocsp_parse(der.data(), der.size(), &ocsp), GCERT_OK);
  size_t cursor = 1;
  const unsigned char * c = nullptr;
  size_t len = 7;
  EXPECT_EQ(gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len), GCERT_ERR_CORRUPT);
  EXPECT_EQ(c, nullptr);
  EXPECT_EQ(len, 7u);
  EXPECT_EQ(cursor, 1u);
  /* The control: the boundary after the first certificate reads the second. */
  cursor = p.ca.der.size();
  ASSERT_EQ(gcert_ocsp_cert_next(&ocsp, &cursor, &c, &len), GCERT_OK);
  EXPECT_EQ(Bytes(c, c + len), p.leaf.der);
}

/* --- Building a request ----------------------------------------------------- */

namespace {

/* The parts of an OCSPRequest this library writes, read back strictly. */
struct Request {
  Bytes alg_oid;
  Bytes name_hash;
  Bytes key_hash;
  Bytes serial;          /* the INTEGER's contents */
  bool has_extensions = false;
  Bytes nonce;
  int requests = 0;
};

GCERT_Der take(const unsigned char *& p, size_t & left) {
  GCERT_Der d;
  EXPECT_EQ(gcert_der_tlv(p, left, &d), GCERT_OK);
  p += d.total_len;
  left -= d.total_len;
  return d;
}

Request read_request(const Bytes & der) {
  Request out;
  const unsigned char * p = der.data();
  size_t left = der.size();
  GCERT_Der req = take(p, left);
  EXPECT_EQ(left, 0u);
  EXPECT_EQ(req.number, 16u);
  p = req.value;
  left = req.value_len;
  GCERT_Der tbs = take(p, left);
  EXPECT_EQ(left, 0u) << "a signature was written";
  p = tbs.value;
  left = tbs.value_len;
  GCERT_Der list = take(p, left);
  EXPECT_EQ(list.number, 16u) << "a version or requestorName was written";
  if (left != 0) {
    GCERT_Der ext = take(p, left);
    EXPECT_EQ(left, 0u);
    EXPECT_EQ(ext.tag_class, GCERT_DER_CONTEXT);
    EXPECT_EQ(ext.number, 2u);
    out.has_extensions = true;
    const unsigned char * e = ext.value;
    size_t eleft = ext.value_len;
    GCERT_Der exts = take(e, eleft);
    e = exts.value;
    eleft = exts.value_len;
    GCERT_Der one = take(e, eleft);
    EXPECT_EQ(eleft, 0u) << "an extension besides the nonce";
    e = one.value;
    eleft = one.value_len;
    GCERT_Der oid = take(e, eleft);
    EXPECT_EQ(Bytes(oid.value, oid.value + oid.value_len), ocspb::kOidNonce);
    GCERT_Der value = take(e, eleft);
    EXPECT_EQ(eleft, 0u) << "the nonce is marked critical";
    const unsigned char * v = value.value;
    size_t vleft = value.value_len;
    GCERT_Der inner = take(v, vleft);
    EXPECT_EQ(vleft, 0u);
    EXPECT_EQ(inner.number, 4u);
    out.nonce = Bytes(inner.value, inner.value + inner.value_len);
  }
  p = list.value;
  left = list.value_len;
  while (left != 0) {
    GCERT_Der one = take(p, left);
    out.requests++;
    const unsigned char * r = one.value;
    size_t rleft = one.value_len;
    GCERT_Der id = take(r, rleft);
    EXPECT_EQ(rleft, 0u) << "singleRequestExtensions were written";
    const unsigned char * q = id.value;
    size_t qleft = id.value_len;
    GCERT_Der alg = take(q, qleft);
    const unsigned char * a = alg.value;
    size_t aleft = alg.value_len;
    GCERT_Der oid = take(a, aleft);
    out.alg_oid = Bytes(oid.value, oid.value + oid.value_len);
    GCERT_Der name = take(q, qleft);
    GCERT_Der key = take(q, qleft);
    GCERT_Der serial = take(q, qleft);
    EXPECT_EQ(qleft, 0u);
    out.name_hash = Bytes(name.value, name.value + name.value_len);
    out.key_hash = Bytes(key.value, key.value + key.value_len);
    out.serial = Bytes(serial.value, serial.value + serial.value_len);
  }
  return out;
}

Bytes build_request(const Pair & p, uint32_t hash, const Bytes * nonce,
    GCERT_Result want = GCERT_OK) {
  Bytes out(GCERT_OCSP_REQUEST_MAX);
  size_t len = 0;
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, hash,
      nonce != nullptr ? nonce->data() : nullptr, nonce != nullptr ? nonce->size() : 0,
      out.data(), out.size(), &len), want);
  out.resize(want == GCERT_OK ? len : 0);
  return out;
}

}  // namespace

TEST(OcspRequest, Sha1WithoutANonceByDefault) {
  Pair p;
  Request r = read_request(build_request(p, 0, nullptr));
  EXPECT_EQ(r.requests, 1);
  EXPECT_EQ(r.alg_oid, (Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a}));
  EXPECT_EQ(r.name_hash, ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.subject, p.ca.x.subject_len));
  EXPECT_EQ(r.key_hash, ocspb::digest(GSEC_HMAC_SHA1, p.ca.x.key_bits, p.ca.x.key_bits_len));
  EXPECT_EQ(r.serial, (Bytes{0x00, 0x81, 0x23}));
  /* RFC 5019 2.1: no requestExtensions unless a nonce was asked for. */
  EXPECT_FALSE(r.has_extensions);
  EXPECT_EQ(build_request(p, GSEC_HMAC_SHA1, nullptr), build_request(p, 0, nullptr));
}

TEST(OcspRequest, EveryHashAndANonce) {
  Pair p;
  const Bytes oids[4] = {
    Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a},
    Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01},
    Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02},
    Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03},
  };
  const uint32_t hashes[4] = {GSEC_HMAC_SHA1, GSEC_HMAC_SHA256, GSEC_HMAC_SHA384,
      GSEC_HMAC_SHA512};
  Bytes nonce(GCERT_OCSP_NONCE_LEN);
  ASSERT_EQ(gcert_ocsp_nonce_generate(nonce.data()), GCERT_OK);
  for (int i = 0; i < 4; i++) {
    Request r = read_request(build_request(p, hashes[i], &nonce));
    EXPECT_EQ(r.alg_oid, oids[i]);
    EXPECT_EQ(r.name_hash, ocspb::digest(hashes[i], p.ca.x.subject, p.ca.x.subject_len));
    EXPECT_EQ(r.key_hash, ocspb::digest(hashes[i], p.ca.x.key_bits, p.ca.x.key_bits_len));
    EXPECT_TRUE(r.has_extensions);
    EXPECT_EQ(r.nonce, nonce);
  }
  /* Two nonces drawn are not the same nonce. */
  Bytes again(GCERT_OCSP_NONCE_LEN);
  ASSERT_EQ(gcert_ocsp_nonce_generate(again.data()), GCERT_OK);
  EXPECT_NE(again, nonce);
  EXPECT_EQ(gcert_ocsp_nonce_generate(nullptr), GCERT_ERR_INVALID);
}

TEST(OcspRequest, Refusals) {
  Pair p;
  /* RFC 8954 2.1: 32 octets, never 31 or 33, and never empty. */
  for (size_t n : {size_t(0), size_t(1), size_t(31), size_t(33)}) {
    Bytes nonce(n, 1);
    Bytes out(GCERT_OCSP_REQUEST_MAX);
    size_t len = 0;
    unsigned char one = 0;
    EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, 0,
        n == 0 ? &one : nonce.data(), n, out.data(), out.size(), &len),
        GCERT_ERR_INVALID) << n;
  }
  Bytes out(GCERT_OCSP_REQUEST_MAX);
  size_t len = 0;
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, 0, nullptr, 32, out.data(),
      out.size(), &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, 99, nullptr, 0, out.data(),
      out.size(), &len), GCERT_ERR_INVALID);
  /* A serial the parser could never have produced: none, or over 20 octets
   * (RFC 5280 4.1.2.2). */
  {
    GCERT_X509 odd = p.leaf.x;
    unsigned char serial[21];
    std::memset(serial, 0x11, sizeof serial);
    odd.serial = serial;
    odd.serial_len = 0;
    EXPECT_EQ(gcert_ocsp_request_build(&odd, &p.ca.x, 0, nullptr, 0, out.data(),
        out.size(), &len), GCERT_ERR_INVALID);
    odd.serial_len = 21;
    EXPECT_EQ(gcert_ocsp_request_build(&odd, &p.ca.x, 0, nullptr, 0, out.data(),
        out.size(), &len), GCERT_ERR_INVALID);
    odd.serial_len = 20;
    EXPECT_EQ(gcert_ocsp_request_build(&odd, &p.ca.x, 0, nullptr, 0, out.data(),
        out.size(), &len), GCERT_OK);
  }
  /* Not the issuer of this certificate. */
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.leaf.x, 0, nullptr, 0, out.data(),
      out.size(), &len), GCERT_ERR_MISMATCH);
  /* Too small, by one: refused, nothing written. */
  Bytes full = build_request(p, 0, nullptr);
  Bytes small(full.size() - 1, 0xee);
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, 0, nullptr, 0, small.data(),
      small.size(), &len), GCERT_ERR_LIMIT);
  EXPECT_EQ(small, Bytes(full.size() - 1, 0xee));
  Bytes exact(full.size());
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, &p.ca.x, 0, nullptr, 0, exact.data(),
      exact.size(), &len), GCERT_OK);
  EXPECT_EQ(exact, full);
  EXPECT_EQ(gcert_ocsp_request_build(nullptr, &p.ca.x, 0, nullptr, 0, out.data(),
      out.size(), &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_request_build(&p.leaf.x, nullptr, 0, nullptr, 0, out.data(),
      out.size(), &len), GCERT_ERR_INVALID);
}

TEST(OcspRequest, ASerialWithLeadingZeros) {
  /* GCERT_X509 is a public struct, so a caller may hand a serial with zero
   * octets in front, as a fixed-width field pads it. The request names the
   * number: RFC 5280 4.1.2.2's INTEGER, minimally encoded (X.690 8.3.2). */
  Pair p;
  Bytes plain = build_request(p, 0, nullptr);
  GCERT_X509 padded = p.leaf.x;
  Bytes serial{0x00, 0x00};
  serial.insert(serial.end(), p.leaf.x.serial, p.leaf.x.serial + p.leaf.x.serial_len);
  padded.serial = serial.data();
  padded.serial_len = serial.size();
  Bytes out(GCERT_OCSP_REQUEST_MAX);
  size_t len = 0;
  ASSERT_EQ(gcert_ocsp_request_build(&padded, &p.ca.x, 0, nullptr, 0, out.data(), out.size(),
      &len), GCERT_OK);
  out.resize(len);
  EXPECT_EQ(out, plain);
  /* Serial zero keeps its one octet: INTEGER 02 01 00. */
  const unsigned char zeros[] = {0x00, 0x00, 0x00};
  for (size_t n : {size_t(1), size_t(3)}) {
    GCERT_X509 zero = p.leaf.x;
    zero.serial = zeros;
    zero.serial_len = n;
    Bytes z(GCERT_OCSP_REQUEST_MAX);
    ASSERT_EQ(gcert_ocsp_request_build(&zero, &p.ca.x, 0, nullptr, 0, z.data(), z.size(), &len),
        GCERT_OK) << n;
    z.resize(len);
    EXPECT_EQ(read_request(z).serial, Bytes{0x00}) << n;
  }
}

TEST(OcspRequest, TheGetUrl) {
  /* FB FF FE is "+//+" in standard base64 and "-__-" in base64url; FB F0 is
   * "+/A=" with its padding. */
  const unsigned char req[] = {0xfb, 0xff, 0xfe, 0xfb, 0xf0};
  char out[128];
  size_t len = 0;
  ASSERT_EQ(gcert_ocsp_request_url("http://o.example", 16, req, sizeof req, out,
      sizeof out, &len), GCERT_OK);
  EXPECT_EQ(std::string(out, len), "http://o.example/%2B%2F%2F%2B%2B%2FA%3D");
  ASSERT_EQ(gcert_ocsp_request_url("http://o.example/", 17, req, sizeof req, out,
      sizeof out, &len), GCERT_OK);
  EXPECT_EQ(std::string(out, len), "http://o.example/%2B%2F%2F%2B%2B%2FA%3D");
  /* Two padding characters, and a group that needs no escaping. */
  const unsigned char two[] = {0x00, 0x10, 0x83, 0xff};
  ASSERT_EQ(gcert_ocsp_request_url("u", 1, two, sizeof two, out, sizeof out, &len),
      GCERT_OK);
  EXPECT_EQ(std::string(out, len), "u/ABCD%2Fw%3D%3D");
  /* Exactly enough room, and one short. */
  std::string want = "u/ABCD%2Fw%3D%3D";
  ASSERT_EQ(gcert_ocsp_request_url("u", 1, two, sizeof two, out, want.size(), &len),
      GCERT_OK);
  std::memset(out, 'x', sizeof out);
  EXPECT_EQ(gcert_ocsp_request_url("u", 1, two, sizeof two, out, want.size() - 1, &len),
      GCERT_ERR_LIMIT);
  EXPECT_EQ(out[0], 'x');
  EXPECT_EQ(gcert_ocsp_request_url("", 0, two, sizeof two, out, sizeof out, &len),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_request_url("u", 1, two, 0, out, sizeof out, &len),
      GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_ocsp_request_url(nullptr, 1, two, sizeof two, out, sizeof out, &len),
      GCERT_ERR_INVALID);
  /* No buffer with room claimed is the caller's mistake; no buffer and no
   * room is refused as too small, with nothing written. */
  EXPECT_EQ(gcert_ocsp_request_url("u", 1, two, sizeof two, nullptr, 5, &len),
      GCERT_ERR_INVALID);
  len = 99;
  EXPECT_EQ(gcert_ocsp_request_url("u", 1, two, sizeof two, nullptr, 0, &len),
      GCERT_ERR_LIMIT);
  EXPECT_EQ(len, 99u);
}

TEST(OcspRequest, TheGetUrlOfARealRequest) {
  /* Decoded back by hand: percent-decoding then base64 gives the request. */
  Pair p;
  Bytes nonce(GCERT_OCSP_NONCE_LEN, 0xfb);
  Bytes req = build_request(p, GSEC_HMAC_SHA256, &nonce);
  char out[1024];
  size_t len = 0;
  ASSERT_EQ(gcert_ocsp_request_url("http://ocsp.example/a", 21, req.data(), req.size(),
      out, sizeof out, &len), GCERT_OK);
  std::string url(out, len);
  ASSERT_EQ(url.compare(0, 22, "http://ocsp.example/a/"), 0);
  std::string b64;
  for (size_t i = 22; i < url.size(); i++) {
    if (url[i] == '%') {
      std::string hex = url.substr(i + 1, 2);
      b64.push_back(hex == "2B" ? '+' : hex == "2F" ? '/' : hex == "3D" ? '=' : '?');
      i += 2;
    } else {
      ASSERT_TRUE(std::isalnum(static_cast<unsigned char>(url[i]))) << url[i];
      b64.push_back(url[i]);
    }
  }
  std::string pem = "-----BEGIN X-----\n" + b64 + "\n-----END X-----\n";
  Bytes back(1024);
  size_t back_len = 0;
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), back.data(), back.size(), &back_len,
      nullptr, 0), GCERT_OK);
  back.resize(back_len);
  EXPECT_EQ(back, req);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
