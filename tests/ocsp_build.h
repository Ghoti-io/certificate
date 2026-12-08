/**
 * @file
 *
 * Build and sign a BasicOCSPResponse for the tests, with Ed25519 keys from
 * pki.h, and with control over everything OpenSSL will not do on request:
 * the ResponderID, the `certs` field, each SingleResponse's CertID hash,
 * status, times and reason, duplicates and conflicts, the nonce, and any
 * extension. Test-only; never installed.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GCERT_TEST_OCSP_BUILD_H
#define GHOTI_IO_GCERT_TEST_OCSP_BUILD_H

#include "pki.h"

#include <string>
#include <vector>

namespace ocspb {

using pki::Bytes;
using pki::cat;
using pki::tlv;

const Bytes kOidNonce{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02};
const Bytes kOidNocheck{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05};
const Bytes kOidEku{0x55, 0x1d, 0x25};
const Bytes kOidOcspSigning{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09};
const Bytes kOidServerAuth{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};

/** extendedKeyUsage naming @p purposes (OIDs). */
inline Bytes eku_extension(const std::vector<Bytes> & purposes) {
  Bytes body;
  for (const Bytes & p : purposes) {
    Bytes o = tlv(0x06, p);
    body.insert(body.end(), o.begin(), o.end());
  }
  return pki::extension(kOidEku, false, tlv(0x30, body));
}

/** id-pkix-ocsp-nocheck, whose value is NULL. */
inline Bytes nocheck_extension() {
  return pki::extension(kOidNocheck, false, Bytes{0x05, 0x00});
}

/** The nonce extension: extnValue holds an OCTET STRING of @p nonce. */
inline Bytes nonce_extension(const Bytes & nonce, bool critical = false) {
  return pki::extension(kOidNonce, critical, tlv(0x04, nonce));
}

/** A parsed certificate that owns its bytes. Not copyable: the view points
 *  into @p der. */
struct Cert {
  Bytes der;
  GCERT_X509 x;
  explicit Cert(const Bytes & d) : der(d) {
    EXPECT_EQ(gcert_x509_parse(der.data(), der.size(), &x), GCERT_OK);
  }
  Cert(const Cert &) = delete;
  Cert & operator=(const Cert &) = delete;
};

inline Bytes digest(uint32_t hash, const unsigned char * p, size_t n) {
  unsigned char out[64];
  size_t len = 0;
  switch (hash) {
    case GSEC_HMAC_SHA1:
      EXPECT_EQ(gsec_sha1(p, n, out), GSEC_OK);
      len = 20;
      break;
    case GSEC_HMAC_SHA256:
      EXPECT_EQ(gsec_sha256(p, n, out), GSEC_OK);
      len = 32;
      break;
    case GSEC_HMAC_SHA384:
      EXPECT_EQ(gsec_sha384(p, n, out), GSEC_OK);
      len = 48;
      break;
    default:
      EXPECT_EQ(gsec_sha512(p, n, out), GSEC_OK);
      len = 64;
      break;
  }
  return Bytes(out, out + len);
}

/** ResponderID byName: [1] EXPLICIT Name. */
inline Bytes by_name(const Bytes & name) {
  return tlv(0xa1, name);
}

/** ResponderID byKey: [2] EXPLICIT the SHA-1 of @p cert's key bits. */
inline Bytes by_key(const GCERT_X509 & cert) {
  return tlv(0xa2, tlv(0x04, digest(GSEC_HMAC_SHA1, cert.key_bits, cert.key_bits_len)));
}

/** ResponderID byName for @p cert's subject. */
inline Bytes by_subject(const GCERT_X509 & cert) {
  return by_name(Bytes(cert.subject, cert.subject + cert.subject_len));
}

struct Single {
  uint32_t hash = GSEC_HMAC_SHA1;
  Bytes name_hash;
  Bytes key_hash;
  Bytes serial;                /* magnitude */
  unsigned status = GCERT_OCSP_GOOD;
  int64_t this_update = pki::kNow - 3600;
  bool has_next = true;
  int64_t next_update = pki::kNow + pki::kDay;
  int64_t revoked_at = pki::kNow - pki::kDay;
  int reason = -1;             /* -1: no revocationReason */
  Bytes reason_raw;            /* when not empty: the [0]'s contents, verbatim */
  std::vector<Bytes> extensions;  /* singleExtensions, whole Extension TLVs */
};

/** An entry for @p cert, CertID under @p hash over @p issuer's subject and
 *  key bits. */
inline Single single_for(const GCERT_X509 & issuer, const GCERT_X509 & cert,
    uint32_t hash = GSEC_HMAC_SHA1) {
  Single s;
  s.hash = hash;
  s.name_hash = digest(hash, issuer.subject, issuer.subject_len);
  s.key_hash = digest(hash, issuer.key_bits, issuer.key_bits_len);
  s.serial = Bytes(cert.serial, cert.serial + cert.serial_len);
  return s;
}

inline Bytes hash_alg(uint32_t hash) {
  Bytes oid;
  switch (hash) {
    case GSEC_HMAC_SHA1:
      oid = Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a};
      break;
    case GSEC_HMAC_SHA256:
      oid = Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
      break;
    case GSEC_HMAC_SHA384:
      oid = Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02};
      break;
    default:
      oid = Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
      break;
  }
  return tlv(0x30, cat({tlv(0x06, oid), Bytes{0x05, 0x00}}));
}

inline Bytes integer(const Bytes & magnitude) {
  Bytes v = magnitude;
  if (v.empty() || (v[0] & 0x80u) != 0) {
    v.insert(v.begin(), 0x00);
  }
  return tlv(0x02, v);
}

inline Bytes extensions(const std::vector<Bytes> & exts) {
  Bytes body;
  for (const Bytes & e : exts) {
    body.insert(body.end(), e.begin(), e.end());
  }
  return tlv(0x30, body);
}

inline Bytes single(const Single & s) {
  Bytes cert_id = tlv(0x30, cat({hash_alg(s.hash), tlv(0x04, s.name_hash),
      tlv(0x04, s.key_hash), integer(s.serial)}));
  Bytes status;
  if (s.status == GCERT_OCSP_GOOD) {
    status = Bytes{0x80, 0x00};
  } else if (s.status == GCERT_OCSP_UNKNOWN) {
    status = Bytes{0x82, 0x00};
  } else {
    Bytes info = pki::gen_time(s.revoked_at);
    if (!s.reason_raw.empty()) {
      Bytes r = tlv(0xa0, s.reason_raw);
      info.insert(info.end(), r.begin(), r.end());
    } else if (s.reason >= 0) {
      Bytes r = tlv(0xa0, tlv(0x0a, Bytes{static_cast<unsigned char>(s.reason)}));
      info.insert(info.end(), r.begin(), r.end());
    }
    status = tlv(0xa1, info);
  }
  Bytes body = cat({cert_id, status, pki::gen_time(s.this_update)});
  if (s.has_next) {
    Bytes n = tlv(0xa0, pki::gen_time(s.next_update));
    body.insert(body.end(), n.begin(), n.end());
  }
  if (!s.extensions.empty()) {
    Bytes e = tlv(0xa1, extensions(s.extensions));
    body.insert(body.end(), e.begin(), e.end());
  }
  return tlv(0x30, body);
}

struct Response {
  Bytes responder_id;                   /* whole ResponderID, by_name or by_key */
  int64_t produced_at = pki::kNow - 60;
  std::vector<Single> singles;
  std::vector<Bytes> extensions;        /* responseExtensions, whole Extension TLVs */
  bool certs_field = false;             /* write `certs`, even empty */
  std::vector<Bytes> certs;             /* certificates, DER */
  pki::Key signer = pki::key(2);
};

/** The OCSPResponse, signed with @p r.signer over the ResponseData. */
inline Bytes build(const Response & r) {
  Bytes singles;
  for (const Single & s : r.singles) {
    Bytes one = single(s);
    singles.insert(singles.end(), one.begin(), one.end());
  }
  Bytes data = cat({r.responder_id, pki::gen_time(r.produced_at), tlv(0x30, singles)});
  if (!r.extensions.empty()) {
    Bytes e = tlv(0xa1, extensions(r.extensions));
    data.insert(data.end(), e.begin(), e.end());
  }
  Bytes tbs = tlv(0x30, data);
  unsigned char sig[64];
  EXPECT_EQ(gsec_ed25519_sign(r.signer.seed, tbs.data(), tbs.size(), sig), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig, sig + 64);
  const Bytes alg = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));
  Bytes basic_body = cat({tbs, alg, tlv(0x03, bits)});
  if (r.certs_field || !r.certs.empty()) {
    Bytes list;
    for (const Bytes & c : r.certs) {
      list.insert(list.end(), c.begin(), c.end());
    }
    Bytes f = tlv(0xa0, tlv(0x30, list));
    basic_body.insert(basic_body.end(), f.begin(), f.end());
  }
  Bytes basic = tlv(0x30, basic_body);
  Bytes response_bytes = tlv(0x30, cat({
      tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01}),
      tlv(0x04, basic)}));
  return tlv(0x30, cat({Bytes{0x0a, 0x01, 0x00}, tlv(0xa0, response_bytes)}));
}

/** A CRL from @p issuer_name, signed with @p signer (Ed25519), listing
 *  @p serials (magnitudes), revoked a day before kNow. */
inline Bytes crl(const Bytes & issuer_name, const pki::Key & signer,
    const std::vector<Bytes> & serials, int64_t this_update = pki::kNow - 3600,
    int64_t next_update = pki::kNow + pki::kDay) {
  const Bytes alg = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));
  Bytes body = cat({Bytes{0x02, 0x01, 0x01}, alg, issuer_name, pki::utc_time(this_update),
      pki::utc_time(next_update)});
  if (!serials.empty()) {
    Bytes list;
    for (const Bytes & serial : serials) {
      Bytes entry = tlv(0x30, cat({integer(serial), pki::utc_time(pki::kNow - pki::kDay)}));
      list.insert(list.end(), entry.begin(), entry.end());
    }
    Bytes l = tlv(0x30, list);
    body.insert(body.end(), l.begin(), l.end());
  }
  Bytes tbs = tlv(0x30, body);
  unsigned char sig[64];
  EXPECT_EQ(gsec_ed25519_sign(signer.seed, tbs.data(), tbs.size(), sig), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig, sig + 64);
  return tlv(0x30, cat({tbs, alg, tlv(0x03, bits)}));
}

} /* namespace ocspb */

#endif /* GHOTI_IO_GCERT_TEST_OCSP_BUILD_H */
