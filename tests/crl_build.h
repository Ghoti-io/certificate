/**
 * @file
 *
 * Build and sign a CertificateList for the tests, with Ed25519 keys from
 * pki.h, and with control over everything a CA tool will not do on request:
 * every CRL extension (authorityKeyIdentifier, cRLNumber, the issuing
 * distribution point field by field, deltaCRLIndicator, freshestCRL,
 * authorityInfoAccess, anything unknown, critical or not), every entry
 * extension (reasonCode, invalidityDate, certificateIssuer), raw serials,
 * and lists of any size. Also the cRLDistributionPoints extension of a
 * certificate. Test-only; never installed.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GCERT_TEST_CRL_BUILD_H
#define GHOTI_IO_GCERT_TEST_CRL_BUILD_H

#include "pki.h"

#include <string>
#include <vector>

namespace crlb {

using pki::Bytes;
using pki::cat;
using pki::tlv;

/* ReasonFlags bits (RFC 5280 4.2.1.13). */
const unsigned kKeyCompromise = 1u << 1;
const unsigned kCaCompromise = 1u << 2;
const unsigned kAffiliationChanged = 1u << 3;
const unsigned kSuperseded = 1u << 4;
const unsigned kCessation = 1u << 5;
const unsigned kHold = 1u << 6;
const unsigned kPrivilegeWithdrawn = 1u << 7;
const unsigned kAaCompromise = 1u << 8;
const unsigned kAllReasons = 0x1feu;

/** A DER INTEGER for the non-negative @p v. */
inline Bytes integer(uint64_t v) {
  Bytes mag;
  do {
    mag.insert(mag.begin(), static_cast<unsigned char>(v));
    v >>= 8;
  } while (v != 0);
  if (mag[0] & 0x80) {
    mag.insert(mag.begin(), 0x00);
  }
  return tlv(0x02, mag);
}

/** ReasonFlags as a BIT STRING's contents, DER: trailing zero bits dropped. */
inline Bytes reason_bits(unsigned flags) {
  int top = -1;
  for (int i = 0; i < 9; i++) {
    if (flags & (1u << i)) {
      top = i;
    }
  }
  if (top < 0) {
    return Bytes{0x00};
  }
  size_t nbytes = static_cast<size_t>(top / 8 + 1);
  Bytes out(1 + nbytes, 0);
  for (int i = 0; i <= top; i++) {
    if (flags & (1u << i)) {
      out[1 + static_cast<size_t>(i / 8)] |= static_cast<unsigned char>(0x80u >> (i % 8));
    }
  }
  out[0] = static_cast<unsigned char>(7 - top % 8);
  return out;
}

/** GeneralNames' contents: the GeneralName TLVs, concatenated. */
inline Bytes names(const std::vector<Bytes> & gns) {
  Bytes out;
  for (const Bytes & g : gns) {
    out.insert(out.end(), g.begin(), g.end());
  }
  return out;
}

/** A DistributionPoint or an issuingDistributionPoint's name. */
struct DpName {
  /** 0 none, 1 fullName, 2 nameRelativeToCRLIssuer. */
  int kind = 0;
  /** GeneralNames contents for fullName; one RDN's contents (the
   *  AttributeTypeAndValue SEQUENCEs) for a relative name. */
  Bytes value;
};

inline DpName full(const std::vector<Bytes> & gns) {
  DpName n;
  n.kind = 1;
  n.value = names(gns);
  return n;
}

/** nameRelativeToCRLIssuer holding one commonName. */
inline DpName relative_cn(const std::string & cn) {
  Bytes atv{0x06, 0x03, 0x55, 0x04, 0x03};
  Bytes v = tlv(0x0c, Bytes(cn.begin(), cn.end()));
  atv.insert(atv.end(), v.begin(), v.end());
  DpName n;
  n.kind = 2;
  n.value = tlv(0x30, atv);
  return n;
}

/** [0] DistributionPointName, the CHOICE explicitly tagged. */
inline Bytes dp_name(const DpName & n) {
  if (n.kind == 1) {
    return tlv(0xa0, tlv(0xa0, n.value));
  }
  return tlv(0xa0, tlv(0xa1, n.value));
}

/** One DistributionPoint of a certificate's cRLDistributionPoints. */
struct Dp {
  DpName name;
  bool reasons_set = false;
  unsigned reasons = 0;
  /** cRLIssuer's GeneralNames contents; empty for absent. */
  Bytes crl_issuer;
};

inline Bytes dist_point(const Dp & d) {
  Bytes body;
  if (d.name.kind != 0) {
    Bytes n = dp_name(d.name);
    body.insert(body.end(), n.begin(), n.end());
  }
  if (d.reasons_set) {
    Bytes r = tlv(0x81, reason_bits(d.reasons));
    body.insert(body.end(), r.begin(), r.end());
  }
  if (!d.crl_issuer.empty()) {
    Bytes c = tlv(0xa2, d.crl_issuer);
    body.insert(body.end(), c.begin(), c.end());
  }
  return tlv(0x30, body);
}

inline Bytes dp_list(const std::vector<Dp> & dps) {
  Bytes body;
  for (const Dp & d : dps) {
    Bytes b = dist_point(d);
    body.insert(body.end(), b.begin(), b.end());
  }
  return tlv(0x30, body);
}

/** A certificate's cRLDistributionPoints extension. */
inline Bytes cdp_extension(const std::vector<Dp> & dps, bool critical = false) {
  return pki::extension(Bytes{0x55, 0x1d, 0x1f}, critical, dp_list(dps));
}

/** keyUsage with exactly @p bits (bit 0 digitalSignature ... bit 8). */
inline Bytes ku_extension(unsigned bits) {
  return pki::extension(Bytes{0x55, 0x1d, 0x0f}, true, tlv(0x03, reason_bits(bits)));
}
const unsigned kKuKeyCertSign = 1u << 5;
const unsigned kKuCrlSign = 1u << 6;
const unsigned kKuDigitalSignature = 1u << 0;

/** subjectKeyIdentifier. */
inline Bytes ski_extension(const Bytes & id) {
  return pki::extension(Bytes{0x55, 0x1d, 0x0e}, false, tlv(0x04, id));
}

/* --- CRL extensions ------------------------------------------------------ */

inline Bytes number_ext(uint64_t n, bool critical = false) {
  return pki::extension(Bytes{0x55, 0x1d, 0x14}, critical, integer(n));
}

inline Bytes delta_ext(uint64_t base) {
  return pki::extension(Bytes{0x55, 0x1d, 0x1b}, true, integer(base));
}

inline Bytes aki_ext(const Bytes & keyid) {
  return pki::extension(Bytes{0x55, 0x1d, 0x23}, false, tlv(0x30, tlv(0x80, keyid)));
}

/** The issuingDistributionPoint's fields. */
struct Idp {
  DpName name;
  bool only_user = false;
  bool only_ca = false;
  bool some_reasons_set = false;
  unsigned some_reasons = 0;
  bool indirect = false;
  bool only_attr = false;
};

inline Bytes idp_value(const Idp & i) {
  Bytes body;
  auto add = [&body](const Bytes & b) { body.insert(body.end(), b.begin(), b.end()); };
  if (i.name.kind != 0) {
    add(dp_name(i.name));
  }
  if (i.only_user) {
    add(Bytes{0x81, 0x01, 0xff});
  }
  if (i.only_ca) {
    add(Bytes{0x82, 0x01, 0xff});
  }
  if (i.some_reasons_set) {
    add(tlv(0x83, reason_bits(i.some_reasons)));
  }
  if (i.indirect) {
    add(Bytes{0x84, 0x01, 0xff});
  }
  if (i.only_attr) {
    add(Bytes{0x85, 0x01, 0xff});
  }
  return tlv(0x30, body);
}

inline Bytes idp_ext(const Idp & i, bool critical = true) {
  return pki::extension(Bytes{0x55, 0x1d, 0x1c}, critical, idp_value(i));
}

inline Bytes freshest_ext(const std::vector<Dp> & dps) {
  return pki::extension(Bytes{0x55, 0x1d, 0x2e}, false, dp_list(dps));
}

/** authorityInfoAccess with one caIssuers URI. */
inline Bytes aia_ext(const std::string & uri) {
  Bytes ad = tlv(0x30, cat({tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02}),
      pki::gn_uri(uri)}));
  return pki::extension(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01}, false,
      tlv(0x30, ad));
}

/** An extension nobody knows. */
inline Bytes unknown_ext(bool critical, unsigned char id = 0x01) {
  return pki::extension(Bytes{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, id}, critical,
      Bytes{0x05, 0x00});
}

/* --- Entries --------------------------------------------------------------- */

struct Entry {
  /** The serial INTEGER's contents, exactly as written (a negative or a
   *  padded one is possible). */
  Bytes serial;
  int64_t revoked = pki::kNow - pki::kDay;
  /** reasonCode, or -1 for none. */
  int reason = -1;
  /** invalidityDate, or 0 for none. */
  int64_t invalidity = 0;
  /** certificateIssuer's GeneralNames contents; empty for none. */
  Bytes cert_issuer;
  /** Whole Extension TLVs appended after the ones above. */
  std::vector<Bytes> extra;
};

/** An entry for the non-negative serial @p v. */
inline Entry entry(uint64_t v, int reason = -1) {
  Entry e;
  Bytes i = integer(v);
  e.serial.assign(i.begin() + 2, i.end());
  e.reason = reason;
  return e;
}

inline Bytes entry_der(const Entry & e) {
  Bytes body = cat({tlv(0x02, e.serial), pki::utc_time(e.revoked)});
  Bytes exts;
  auto add = [&exts](const Bytes & b) { exts.insert(exts.end(), b.begin(), b.end()); };
  if (e.reason >= 0) {
    add(pki::extension(Bytes{0x55, 0x1d, 0x15}, false,
        Bytes{0x0a, 0x01, static_cast<unsigned char>(e.reason)}));
  }
  if (e.invalidity != 0) {
    add(pki::extension(Bytes{0x55, 0x1d, 0x18}, false, pki::gen_time(e.invalidity)));
  }
  if (!e.cert_issuer.empty()) {
    add(pki::extension(Bytes{0x55, 0x1d, 0x1d}, true, tlv(0x30, e.cert_issuer)));
  }
  for (const Bytes & x : e.extra) {
    add(x);
  }
  if (!exts.empty()) {
    Bytes w = tlv(0x30, exts);
    body.insert(body.end(), w.begin(), w.end());
  }
  return tlv(0x30, body);
}

/* --- The list -------------------------------------------------------------- */

struct Crl {
  Bytes issuer = pki::name("ca");
  pki::Key signer = pki::key(2);
  int64_t this_update = pki::kNow - 3600;
  /** nextUpdate, or 0 for none. */
  int64_t next_update = pki::kNow + pki::kDay;
  std::vector<Entry> entries;
  /** Whole Extension TLVs, in order. */
  std::vector<Bytes> extensions;
  /** Leave the version out, making a v1 list. */
  bool v1 = false;
};

inline Bytes build(const Crl & c) {
  const Bytes alg = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));
  Bytes body = cat({c.v1 ? Bytes{} : Bytes{0x02, 0x01, 0x01}, alg, c.issuer,
      pki::utc_time(c.this_update)});
  if (c.next_update != 0) {
    Bytes n = pki::utc_time(c.next_update);
    body.insert(body.end(), n.begin(), n.end());
  }
  if (!c.entries.empty()) {
    Bytes list;
    for (const Entry & e : c.entries) {
      Bytes d = entry_der(e);
      list.insert(list.end(), d.begin(), d.end());
    }
    Bytes l = tlv(0x30, list);
    body.insert(body.end(), l.begin(), l.end());
  }
  if (!c.extensions.empty()) {
    Bytes exts;
    for (const Bytes & x : c.extensions) {
      exts.insert(exts.end(), x.begin(), x.end());
    }
    Bytes w = tlv(0xa0, tlv(0x30, exts));
    body.insert(body.end(), w.begin(), w.end());
  }
  Bytes tbs = tlv(0x30, body);
  unsigned char sig[64];
  EXPECT_EQ(gsec_ed25519_sign(c.signer.seed, tbs.data(), tbs.size(), sig), GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig, sig + 64);
  return tlv(0x30, cat({tbs, alg, tlv(0x03, bits)}));
}

} /* namespace crlb */

#endif /* GHOTI_IO_GCERT_TEST_CRL_BUILD_H */
