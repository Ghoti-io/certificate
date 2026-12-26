/**
 * @file
 *
 * Build small certificate hierarchies for the tests, in memory, with
 * gcert_x509_issue and Ed25519 keys (fast, and no fixture to expire).
 *
 * A certificate is described by a Spec and issued by another key. The
 * validity defaults to a window that contains kNow.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GCERT_TEST_PKI_H
#define GHOTI_IO_GCERT_TEST_PKI_H

#include "test_helpers.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace pki {

typedef std::vector<unsigned char> Bytes;

const int64_t kNow = 1700000000;          /* 2023-11-14 */
const int64_t kDay = 86400;

/** An Ed25519 key, or with @p kind an ECDSA key on P-256 or P-384. */
struct Key {
  unsigned char seed[48];
  unsigned char pub[96];
  uint32_t kind = GCERT_X509_ED25519;
  size_t seed_len() const { return kind == GCERT_X509_P384 ? 48u : 32u; }
  size_t pub_len() const {
    return kind == GCERT_X509_P384 ? 96u : kind == GCERT_X509_P256 ? 64u : 32u;
  }
};

inline Key key(unsigned char tag) {
  Key k;
  std::memset(k.seed, tag, sizeof k.seed);
  EXPECT_EQ(gsec_ed25519_public(k.seed, k.pub), GSEC_OK);
  return k;
}

/** An ECDSA key: @p kind is ::GCERT_X509_P256 or ::GCERT_X509_P384, and the
 *  scalar is @p tag repeated, which is below either order for a tag under
 *  0xff. */
inline Key ec_key(uint32_t kind, unsigned char tag) {
  Key k;
  k.kind = kind;
  std::memset(k.seed, tag, sizeof k.seed);
  EXPECT_EQ(kind == GCERT_X509_P256 ? gsec_ecdsa_p256_public(k.seed, k.pub)
                                    : gsec_ecdsa_p384_public(k.seed, k.pub), GSEC_OK);
  return k;
}

inline void len(Bytes & out, size_t n) {
  if (n < 128) {
    out.push_back(static_cast<unsigned char>(n));
    return;
  }
  /* DER: the shortest long form, as many bytes as the length needs. */
  unsigned char b[sizeof(size_t)];
  size_t k = 0;
  for (size_t m = n; m != 0; m >>= 8) {
    b[k++] = static_cast<unsigned char>(m);
  }
  out.push_back(static_cast<unsigned char>(0x80 | k));
  while (k != 0) {
    out.push_back(b[--k]);
  }
}

inline Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  len(out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

/** The AlgorithmIdentifier of a signature @p k makes: Ed25519, or ECDSA with
 *  the hash that matches the curve. */
inline Bytes sig_alg(const Key & k) {
  if (k.kind == GCERT_X509_ED25519) {
    return tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));
  }
  return tlv(0x30, tlv(0x06, Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
      static_cast<unsigned char>(k.kind == GCERT_X509_P256 ? 0x02 : 0x03)}));
}

/** @p k's signature over @p tbs, as the BIT STRING that carries it. */
inline Bytes sig_bits(const Key & k, const Bytes & tbs) {
  Bytes bits{0x00};
  unsigned char sig[96];
  if (k.kind == GCERT_X509_ED25519) {
    EXPECT_EQ(gsec_ed25519_sign(k.seed, tbs.data(), tbs.size(), sig), GSEC_OK);
    bits.insert(bits.end(), sig, sig + 64);
  } else {
    const size_t half = k.seed_len();
    EXPECT_EQ(half == 32 ? gsec_ecdsa_p256_sign(k.seed, tbs.data(), tbs.size(), sig)
                         : gsec_ecdsa_p384_sign(k.seed, tbs.data(), tbs.size(), sig), GSEC_OK);
    Bytes body;
    for (const unsigned char * part : {sig, sig + half}) {
      size_t skip = 0;
      while (skip + 1 < half && part[skip] == 0) {
        skip++;
      }
      Bytes v(part + skip, part + half);
      if ((v[0] & 0x80) != 0) {
        v.insert(v.begin(), 0x00);
      }
      Bytes one = tlv(0x02, v);
      body.insert(body.end(), one.begin(), one.end());
    }
    Bytes seq = tlv(0x30, body);
    bits.insert(bits.end(), seq.begin(), seq.end());
  }
  return tlv(0x03, bits);
}

/** @p k's SubjectPublicKeyInfo. */
inline Bytes spki(const Key & k) {
  Bytes alg = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));
  Bytes pub{0x00};
  if (k.kind != GCERT_X509_ED25519) {
    const Bytes curve = k.kind == GCERT_X509_P256
        ? Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
        : Bytes{0x2b, 0x81, 0x04, 0x00, 0x22};
    Bytes body = tlv(0x06, Bytes{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01});
    Bytes c = tlv(0x06, curve);
    body.insert(body.end(), c.begin(), c.end());
    alg = tlv(0x30, body);
    pub.push_back(0x04);
  }
  pub.insert(pub.end(), k.pub, k.pub + k.pub_len());
  Bytes bits = tlv(0x03, pub);
  alg.insert(alg.end(), bits.begin(), bits.end());
  return tlv(0x30, alg);
}

/** Name ::= one RDN holding commonName. */
inline Bytes name(const std::string & cn) {
  Bytes atv{0x06, 0x03, 0x55, 0x04, 0x03};
  Bytes text(cn.begin(), cn.end());
  Bytes val = tlv(0x0c, text);
  atv.insert(atv.end(), val.begin(), val.end());
  return tlv(0x30, tlv(0x31, tlv(0x30, atv)));
}

struct Spec {
  std::string subject = "leaf";
  std::string issuer = "ca";
  Key subject_key = key(1);
  Key signer = key(2);
  bool ca = false;
  int path_len = -1;
  int64_t not_before = kNow - 30 * kDay;
  int64_t not_after = kNow + 30 * kDay;
  unsigned serial = 1;
  std::string dns;
  std::string uri;
  std::string email;
  Bytes ip;
  Bytes ski;
  Bytes aki;
  /** Whole Extension TLVs, appended verbatim by gcert_x509_issue. */
  Bytes extensions;
};

inline Bytes issue(const Spec & s) {
  Bytes subject = name(s.subject);
  Bytes issuer = name(s.issuer);
  unsigned char serial[2] = {static_cast<unsigned char>(s.serial >> 8),
      static_cast<unsigned char>(s.serial)};
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = issuer.data();
  tbs.issuer_len = issuer.size();
  tbs.subject = subject.data();
  tbs.subject_len = subject.size();
  tbs.not_before = s.not_before;
  tbs.not_after = s.not_after;
  tbs.serial = serial;
  tbs.serial_len = 2;
  tbs.subject_key = s.subject_key.kind;
  tbs.point = s.subject_key.pub;
  tbs.point_len = s.subject_key.pub_len();
  tbs.ca = s.ca;
  tbs.path_len_set = s.path_len >= 0;
  tbs.path_len = s.path_len >= 0 ? static_cast<uint32_t>(s.path_len) : 0;
  tbs.dns = s.dns.data();
  tbs.dns_len = s.dns.size();
  tbs.uri = s.uri.data();
  tbs.uri_len = s.uri.size();
  tbs.email = s.email.data();
  tbs.email_len = s.email.size();
  tbs.ip = s.ip.data();
  tbs.ip_len = s.ip.size();
  tbs.ski = s.ski.data();
  tbs.ski_len = s.ski.size();
  tbs.aki = s.aki.data();
  tbs.aki_len = s.aki.size();
  tbs.extensions = s.extensions.data();
  tbs.extensions_len = s.extensions.size();
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = s.signer.kind;
  signer.d = s.signer.seed;
  signer.d_len = s.signer.seed_len();
  Bytes out(2048);
  size_t n = 0;
  EXPECT_EQ(gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

/** A self-signed CA called @p cn with key @p k. */
inline Bytes root(const std::string & cn, const Key & k, unsigned char id = 0) {
  Spec s;
  s.subject = cn;
  s.issuer = cn;
  s.subject_key = k;
  s.signer = k;
  s.ca = true;
  if (id != 0) {
    s.ski = Bytes(4, id);
  }
  return issue(s);
}

/** @p cn, a CA or a leaf, signed by @p issuer_cn with @p signer. */
inline Bytes signed_by(const std::string & cn, const Key & k,
    const std::string & issuer_cn, const Key & signer, bool ca,
    unsigned char ski = 0, unsigned char aki = 0) {
  Spec s;
  s.subject = cn;
  s.issuer = issuer_cn;
  s.subject_key = k;
  s.signer = signer;
  s.ca = ca;
  if (ski != 0) {
    s.ski = Bytes(4, ski);
  }
  if (aki != 0) {
    s.aki = Bytes(4, aki);
  }
  return issue(s);
}

/* --- Hand-built certificates ---------------------------------------------
 * gcert_x509_issue writes a fixed set of extensions. Name constraints and a
 * subjectAltName directoryName need certificates it cannot make, so these
 * build the TBSCertificate directly, with any names and extensions, and sign
 * it with Ed25519. */

inline Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

const Bytes kOidC{0x55, 0x04, 0x06};
const Bytes kOidO{0x55, 0x04, 0x0a};
const Bytes kOidOU{0x55, 0x04, 0x0b};
const Bytes kOidCN{0x55, 0x04, 0x03};
/** PKCS #9 emailAddress. */
const Bytes kOidEmail{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01};

/** One AttributeTypeAndValue; @p tag is the string type (0x0c UTF8String,
 *  0x13 PrintableString, 0x1e BMPString, ...), @p value its raw contents. */
struct Atv {
  Bytes oid;
  unsigned char tag;
  Bytes value;
};

inline Atv utf8(const Bytes & oid, const std::string & v) {
  return Atv{oid, 0x0c, Bytes(v.begin(), v.end())};
}

inline Atv printable(const Bytes & oid, const std::string & v) {
  return Atv{oid, 0x13, Bytes(v.begin(), v.end())};
}

inline Atv ia5(const Bytes & oid, const std::string & v) {
  return Atv{oid, 0x16, Bytes(v.begin(), v.end())};
}

/** A Name from RDNs, each a list of attributes. No RDNs is the empty name.
 *  A multi-valued RDN's attributes are put in DER order, which the parser
 *  requires of every SET OF. */
inline Bytes dn(const std::vector<std::vector<Atv>> & rdns) {
  Bytes body;
  for (const auto & rdn : rdns) {
    std::vector<Bytes> atvs;
    for (const Atv & a : rdn) {
      atvs.push_back(tlv(0x30, cat({tlv(0x06, a.oid), tlv(a.tag, a.value)})));
    }
    std::sort(atvs.begin(), atvs.end());
    Bytes set;
    for (const Bytes & one : atvs) {
      set.insert(set.end(), one.begin(), one.end());
    }
    Bytes r = tlv(0x31, set);
    body.insert(body.end(), r.begin(), r.end());
  }
  return tlv(0x30, body);
}

/** Extension ::= SEQUENCE { extnID, critical, extnValue }. */
inline Bytes extension(const Bytes & oid, bool critical, const Bytes & value) {
  Bytes body = tlv(0x06, oid);
  if (critical) {
    body.insert(body.end(), {0x01, 0x01, 0xff});
  }
  Bytes v = tlv(0x04, value);
  body.insert(body.end(), v.begin(), v.end());
  return tlv(0x30, body);
}

/** basicConstraints, critical, cA TRUE. */
inline Bytes ca_extension() {
  return extension(Bytes{0x55, 0x1d, 0x13}, true, tlv(0x30, Bytes{0x01, 0x01, 0xff}));
}

/** basicConstraints with cA false, critical. */
inline Bytes not_ca_extension() {
  return extension(Bytes{0x55, 0x1d, 0x13}, true, tlv(0x30, Bytes{}));
}

/** GeneralName directoryName: [4] EXPLICIT Name. */
inline Bytes gn_dir(const Bytes & name) {
  return tlv(0xa4, name);
}

/** GeneralName dNSName: [2] IMPLICIT IA5String. */
inline Bytes gn_dns(const std::string & host) {
  return tlv(0x82, Bytes(host.begin(), host.end()));
}

/** GeneralName rfc822Name: [1] IMPLICIT IA5String. */
inline Bytes gn_email(const std::string & mailbox) {
  return tlv(0x81, Bytes(mailbox.begin(), mailbox.end()));
}

/** GeneralName uniformResourceIdentifier: [6] IMPLICIT IA5String. */
inline Bytes gn_uri(const std::string & uri) {
  return tlv(0x86, Bytes(uri.begin(), uri.end()));
}

/** GeneralName iPAddress: [7] IMPLICIT OCTET STRING (an address, or an
 *  address and mask in a constraint). */
inline Bytes gn_ip(const Bytes & octets) {
  return tlv(0x87, octets);
}

/** GeneralName registeredID: [8] IMPLICIT OBJECT IDENTIFIER. */
inline Bytes gn_rid(const Bytes & oid) {
  return tlv(0x88, oid);
}

/** GeneralName otherName: [0] { type-id, [0] EXPLICIT value }. */
inline Bytes gn_other(const Bytes & oid, const Bytes & value) {
  return tlv(0xa0, cat({tlv(0x06, oid), tlv(0xa0, value)}));
}

/** An SmtpUTF8Mailbox otherName (RFC 9598) holding @p mailbox, UTF-8. */
inline Bytes gn_smtputf8(const std::string & mailbox) {
  return gn_other(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09},
      tlv(0x0c, Bytes(mailbox.begin(), mailbox.end())));
}

/** subjectAltName holding @p names (GeneralName encodings). */
inline Bytes san_extension(const std::vector<Bytes> & names) {
  Bytes body;
  for (const Bytes & n : names) {
    body.insert(body.end(), n.begin(), n.end());
  }
  return extension(Bytes{0x55, 0x1d, 0x11}, false, tlv(0x30, body));
}

/** nameConstraints, critical, with GeneralName bases for each list; an empty
 *  list is left out. */
inline Bytes nc_extension(const std::vector<Bytes> & permitted,
    const std::vector<Bytes> & excluded) {
  auto subtrees = [](unsigned char tag, const std::vector<Bytes> & bases) {
    Bytes body;
    for (const Bytes & b : bases) {
      Bytes t = tlv(0x30, b);
      body.insert(body.end(), t.begin(), t.end());
    }
    return tlv(tag, body);
  };
  Bytes body;
  if (!permitted.empty()) {
    Bytes p = subtrees(0xa0, permitted);
    body.insert(body.end(), p.begin(), p.end());
  }
  if (!excluded.empty()) {
    Bytes e = subtrees(0xa1, excluded);
    body.insert(body.end(), e.begin(), e.end());
  }
  return extension(Bytes{0x55, 0x1d, 0x1e}, true, tlv(0x30, body));
}

/** The civil date and time of @p t: year, month, day, hour, minute, second. */
inline void civil(int64_t t, int64_t f[6]) {
  /* Floor division, so an instant before 1970 is the day it falls in. */
  int64_t days = t / 86400 - (t % 86400 < 0 ? 1 : 0);
  int64_t secs = t - days * 86400;
  /* Civil date from days since 1970-01-01 (Howard Hinnant's algorithm). */
  int64_t z = days + 719468;
  int64_t era = z / 146097;
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = yoe + era * 400;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  int64_t d = doy - (153 * mp + 2) / 5 + 1;
  int64_t m = mp < 10 ? mp + 3 : mp - 9;
  y += m <= 2;
  f[0] = y;
  f[1] = m;
  f[2] = d;
  f[3] = secs / 3600;
  f[4] = secs / 60 % 60;
  f[5] = secs % 60;
}

/** A UTCTime for @p t, which must fall in 1950 to 2049, the years UTCTime
 *  can name (RFC 5280 4.1.2.5.1). The digits are written one at a time:
 *  under GCC 16 with -O1 and ASan, a snprintf of the six fields was a
 *  -Wformat-truncation error, because the compiler cannot bound them, and
 *  the ASan build of every test that includes this file failed. */
inline Bytes utc_time(int64_t t) {
  int64_t f[6];
  civil(t, f);
  if (f[0] < 1950 || f[0] > 2049) {
    ADD_FAILURE() << "utc_time: " << t << " is outside UTCTime's 1950 to 2049";
    return Bytes();
  }
  Bytes text;
  for (int64_t field : {f[0] % 100, f[1], f[2], f[3], f[4], f[5]}) {
    text.push_back(static_cast<unsigned char>('0' + field / 10));
    text.push_back(static_cast<unsigned char>('0' + field % 10));
  }
  text.push_back('Z');
  return tlv(0x17, text);
}

/** A GeneralizedTime for @p t (YYYYMMDDHHMMSSZ, as RFC 5280 4.1.2.5.2 and
 *  RFC 6960 write it), years 1 to 9999. */
inline Bytes gen_time(int64_t t) {
  int64_t f[6];
  civil(t, f);
  if (f[0] < 1 || f[0] > 9999) {
    ADD_FAILURE() << "gen_time: " << t << " is outside 1 to 9999";
    return Bytes();
  }
  Bytes text;
  for (int64_t field : {f[0] / 100, f[0] % 100, f[1], f[2], f[3], f[4], f[5]}) {
    text.push_back(static_cast<unsigned char>('0' + field / 10));
    text.push_back(static_cast<unsigned char>('0' + field % 10));
  }
  text.push_back('Z');
  return tlv(0x18, text);
}

/** A certificate with exactly these names and extensions, signed by
 *  @p signer. */
inline Bytes raw_cert(const Bytes & subject, const Bytes & issuer, const Key & subject_key,
    const Key & signer, const std::vector<Bytes> & extensions, unsigned serial = 7,
    int64_t not_before = kNow - 30 * kDay, int64_t not_after = kNow + 30 * kDay) {
  /* One serial byte, 1 to 127: a DER INTEGER with no padding to get wrong. */
  const Bytes alg = sig_alg(signer);
  const Bytes subject_spki = spki(subject_key);
  Bytes exts;
  for (const Bytes & e : extensions) {
    exts.insert(exts.end(), e.begin(), e.end());
  }
  Bytes tbs_body = cat({
      tlv(0xa0, tlv(0x02, Bytes{0x02})),
      tlv(0x02, Bytes{static_cast<unsigned char>(serial & 0x7f)}),
      alg, issuer,
      tlv(0x30, cat({utc_time(not_before), utc_time(not_after)})),
      subject, subject_spki});
  if (!exts.empty()) {
    Bytes e = tlv(0xa3, tlv(0x30, exts));
    tbs_body.insert(tbs_body.end(), e.begin(), e.end());
  }
  Bytes tbs = tlv(0x30, tbs_body);
  return tlv(0x30, cat({tbs, alg, sig_bits(signer, tbs)}));
}

} /* namespace pki */

#endif /* GHOTI_IO_GCERT_TEST_PKI_H */
