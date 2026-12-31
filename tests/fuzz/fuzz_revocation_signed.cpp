/**
 * @file
 *
 * libFuzzer harness for gcert_revocation_check_path with evidence that always
 * passes its signature check. The input is a mode byte and then the TBS bytes
 * of a CRL (a TBSCertList) or of an OCSP response (a ResponseData); the
 * harness wraps them and signs them with the fixed Ed25519 key of the leaf's
 * issuer, so a mutation reaches every check after the signature instead of
 * dying at it.
 *
 * In OCSP mode, bit 1 of the first byte has the response signed by a
 * delegated responder ("fuzz-resp", which the response carries) instead, so
 * the responder's checks and its own revocation are reached too.
 *
 * Properties, for each input:
 * - the verdict and every outcome are the same for every order of the
 *   evidence (the signed answer, a fixed good answer of the other kind, and
 *   an unparseable one), on the two-certificate path and on a
 *   three-certificate one (fuzz-root above fuzz-ca);
 * - adding a revoked answer (a CRL from the same issuer listing the leaf)
 *   never turns a refused path into an accepted one, under hard and under
 *   soft fail, and never leaves it CHECKED, unless the signed answer is a
 *   complete list issued after it, which may drop the entry;
 * - every value in the result is a documented one;
 * - the store accepts or refuses the signed answer with a documented result,
 *   and a check through the store agrees with one through a fetch on whether
 *   the leaf is revoked;
 * - what a check stores from its fetched answers (with a nonce the answer
 *   does not echo, in OCSP mode) never decides a later check differently:
 *   a store-only check that finds the leaf good or revoked agrees with the
 *   check that stored it.
 * An allocation failure inside a check ends that input's comparisons.
 *
 * The mode is the low bit of the first byte (0 CRL, 1 OCSP), or fixed by
 * GCERT_FUZZ_MODE=crl or =ocsp, so each can be run on its own. With
 * GCERT_FUZZ_SEEDS=<dir> it writes a seed for each mode there and exits.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <ghoti.io/certificate/crl.h>
#include <ghoti.io/certificate/ocsp.h>
#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/security/ed25519.h>
#include <ghoti.io/security/sha1.h>

namespace {

typedef std::vector<unsigned char> Bytes;

const int64_t kNow = 1700000000;

void trap_unless(bool ok) {
  if (!ok) {
    __builtin_trap();
  }
}

void put_len(Bytes & out, size_t n) {
  if (n < 0x80) {
    out.push_back(static_cast<unsigned char>(n));
  } else if (n < 0x100) {
    out.push_back(0x81);
    out.push_back(static_cast<unsigned char>(n));
  } else if (n < 0x10000) {
    out.push_back(0x82);
    out.push_back(static_cast<unsigned char>(n >> 8));
    out.push_back(static_cast<unsigned char>(n));
  } else {
    out.push_back(0x83);
    out.push_back(static_cast<unsigned char>(n >> 16));
    out.push_back(static_cast<unsigned char>(n >> 8));
    out.push_back(static_cast<unsigned char>(n));
  }
}

Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  put_len(out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

Bytes name(const char * cn) {
  Bytes v(cn, cn + std::strlen(cn));
  return tlv(0x30, tlv(0x31, tlv(0x30, cat({tlv(0x06, Bytes{0x55, 0x04, 0x03}),
      tlv(0x0c, v)}))));
}

/* YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ for @p t, by civil-from-days. */
Bytes time_of(int64_t t, bool general) {
  int64_t days = t / 86400;
  int64_t secs = t % 86400;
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
  char buf[32];
  if (general) {
    std::snprintf(buf, sizeof buf, "%04d%02d%02d%02d%02d%02dZ", (int)y, (int)m, (int)d,
        (int)(secs / 3600), (int)(secs / 60 % 60), (int)(secs % 60));
  } else {
    std::snprintf(buf, sizeof buf, "%02d%02d%02d%02d%02d%02dZ", (int)(y % 100), (int)m, (int)d,
        (int)(secs / 3600), (int)(secs / 60 % 60), (int)(secs % 60));
  }
  return tlv(general ? 0x18 : 0x17, Bytes(buf, buf + std::strlen(buf)));
}

const Bytes kEd25519 = tlv(0x30, tlv(0x06, Bytes{0x2b, 0x65, 0x70}));

/* The fixed hierarchy: "fuzz-root" above "fuzz-ca" (the anchor of the
 * two-certificate path, and the issuer of every answer) and "fuzz-leaf",
 * serial 2, with an AIA OCSP URL and a CDP; and "fuzz-resp", ca's delegated
 * OCSP responder, serial 3, with a CDP. */
struct Keys {
  unsigned char ca_seed[32];
  unsigned char ca_pub[32];
  unsigned char root_seed[32];
  unsigned char resp_seed[32];
  Bytes ca_der;
  Bytes leaf_der;
  Bytes root_der;
  Bytes resp_der;
  GCERT_X509 ca;
  GCERT_X509 leaf;
  GCERT_X509 root;
  Bytes root_crl;      /* a complete list from fuzz-root: fuzz-ca not on it */
  Bytes good_crl;      /* a complete list from fuzz-ca, the leaf not on it */
  Bytes revoking_crl;  /* the same, listing the leaf */
  Bytes good_ocsp;     /* a response from fuzz-ca: the leaf good */
};

Bytes sign_with(const unsigned char * seed, const Bytes & tbs) {
  unsigned char sig[64];
  trap_unless(gsec_ed25519_sign(seed, tbs.data(), tbs.size(), sig) == GSEC_OK);
  Bytes bits{0x00};
  bits.insert(bits.end(), sig, sig + 64);
  return cat({tbs, kEd25519, tlv(0x03, bits)});
}

Bytes sign(const Keys & k, const Bytes & tbs) {
  return sign_with(k.ca_seed, tbs);
}

Bytes signed_crl(const Keys & k, const Bytes & tbs) {
  return tlv(0x30, sign(k, tbs));
}

/* @p delegated: signed by fuzz-resp, which the response carries. */
Bytes signed_basic(const Keys & k, const Bytes & tbs, bool delegated) {
  return delegated
      ? tlv(0x30, cat({sign_with(k.resp_seed, tbs), tlv(0xa0, tlv(0x30, k.resp_der))}))
      : tlv(0x30, sign(k, tbs));
}

Bytes signed_ocsp(const Keys & k, const Bytes & tbs, bool delegated = false) {
  Bytes basic = signed_basic(k, tbs, delegated);
  Bytes rb = tlv(0x30, cat({tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01}),
      tlv(0x04, basic)}));
  return tlv(0x30, cat({Bytes{0x0a, 0x01, 0x00}, tlv(0xa0, rb)}));
}

Bytes crl_tbs(bool revoke_leaf, const char * issuer = "fuzz-ca") {
  Bytes body = cat({Bytes{0x02, 0x01, 0x01}, kEd25519, name(issuer),
      time_of(kNow - 3600, false), time_of(kNow + 86400, false)});
  if (revoke_leaf) {
    Bytes entry = tlv(0x30, cat({Bytes{0x02, 0x01, 0x02}, time_of(kNow - 86400, false)}));
    Bytes l = tlv(0x30, entry);
    body.insert(body.end(), l.begin(), l.end());
  }
  return tlv(0x30, body);
}

Bytes ocsp_tbs(const Keys & k, const char * responder = "fuzz-ca") {
  unsigned char nh[20];
  unsigned char kh[20];
  trap_unless(gsec_sha1(k.ca.subject, k.ca.subject_len, nh) == GSEC_OK);
  trap_unless(gsec_sha1(k.ca.key_bits, k.ca.key_bits_len, kh) == GSEC_OK);
  Bytes cert_id = tlv(0x30, cat({tlv(0x30, cat({tlv(0x06, Bytes{0x2b, 0x0e, 0x03, 0x02, 0x1a}),
      Bytes{0x05, 0x00}})), tlv(0x04, Bytes(nh, nh + 20)), tlv(0x04, Bytes(kh, kh + 20)),
      Bytes{0x02, 0x01, 0x02}}));
  Bytes single = tlv(0x30, cat({cert_id, Bytes{0x80, 0x00}, time_of(kNow - 3600, true),
      tlv(0xa0, time_of(kNow + 86400, true))}));
  return tlv(0x30, cat({tlv(0xa1, name(responder)), time_of(kNow - 60, true),
      tlv(0x30, single)}));
}

bool issue(const Bytes & subject, const Bytes & issuer, const unsigned char * pub,
    const unsigned char * signer_seed, bool ca, unsigned char serial, const Bytes & exts,
    Bytes & out) {
  GCERT_X509_Tbs tbs;
  std::memset(&tbs, 0, sizeof tbs);
  tbs.issuer = issuer.data();
  tbs.issuer_len = issuer.size();
  tbs.subject = subject.data();
  tbs.subject_len = subject.size();
  tbs.not_before = 1600000000;
  tbs.not_after = 1900000000;
  tbs.serial = &serial;
  tbs.serial_len = 1;
  tbs.subject_key = GCERT_X509_ED25519;
  tbs.point = pub;
  tbs.point_len = 32;
  tbs.ca = ca;
  tbs.extensions = exts.empty() ? nullptr : exts.data();
  tbs.extensions_len = exts.size();
  GCERT_X509_Signer signer;
  std::memset(&signer, 0, sizeof signer);
  signer.key = GCERT_X509_ED25519;
  signer.d = signer_seed;
  signer.d_len = 32;
  out.assign(2048, 0);
  size_t n = 0;
  if (gcert_x509_issue(&tbs, &signer, out.data(), out.size(), &n) != GCERT_OK) {
    return false;
  }
  out.resize(n);
  return true;
}

Bytes extension(const Bytes & oid, const Bytes & value) {
  return tlv(0x30, cat({tlv(0x06, oid), tlv(0x04, value)}));
}

const Keys & keys() {
  static Keys k;
  static bool made = false;
  if (made) {
    return k;
  }
  unsigned char leaf_seed[32];
  unsigned char leaf_pub[32];
  unsigned char root_pub[32];
  unsigned char resp_pub[32];
  std::memset(k.ca_seed, 0x41, sizeof k.ca_seed);
  std::memset(leaf_seed, 0x42, sizeof leaf_seed);
  std::memset(k.root_seed, 0x43, sizeof k.root_seed);
  std::memset(k.resp_seed, 0x44, sizeof k.resp_seed);
  trap_unless(gsec_ed25519_public(k.ca_seed, k.ca_pub) == GSEC_OK);
  trap_unless(gsec_ed25519_public(leaf_seed, leaf_pub) == GSEC_OK);
  trap_unless(gsec_ed25519_public(k.root_seed, root_pub) == GSEC_OK);
  trap_unless(gsec_ed25519_public(k.resp_seed, resp_pub) == GSEC_OK);
  Bytes ocsp_url{'h', 't', 't', 'p', ':', '/', '/', 'o', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
  Bytes crl_url{'h', 't', 't', 'p', ':', '/', '/', 'c', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
  Bytes aia = extension(Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01},
      tlv(0x30, tlv(0x30, cat({tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01}),
          tlv(0x86, ocsp_url)}))));
  Bytes cdp = extension(Bytes{0x55, 0x1d, 0x1f},
      tlv(0x30, tlv(0x30, tlv(0xa0, tlv(0xa0, tlv(0x86, crl_url))))));
  Bytes eku = extension(Bytes{0x55, 0x1d, 0x25},
      tlv(0x30, tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09})));
  trap_unless(issue(name("fuzz-root"), name("fuzz-root"), root_pub, k.root_seed, true, 1,
      Bytes(), k.root_der));
  trap_unless(issue(name("fuzz-ca"), name("fuzz-root"), k.ca_pub, k.root_seed, true, 4, Bytes(),
      k.ca_der));
  trap_unless(issue(name("fuzz-resp"), name("fuzz-ca"), resp_pub, k.ca_seed, false, 3,
      cat({eku, cdp}), k.resp_der));
  trap_unless(issue(name("fuzz-leaf"), name("fuzz-ca"), leaf_pub, k.ca_seed, false, 2,
      cat({aia, cdp}), k.leaf_der));
  trap_unless(gcert_x509_parse(k.ca_der.data(), k.ca_der.size(), &k.ca) == GCERT_OK);
  trap_unless(gcert_x509_parse(k.leaf_der.data(), k.leaf_der.size(), &k.leaf) == GCERT_OK);
  trap_unless(gcert_x509_parse(k.root_der.data(), k.root_der.size(), &k.root) == GCERT_OK);
  k.root_crl = tlv(0x30, sign_with(k.root_seed, crl_tbs(false, "fuzz-root")));
  k.good_crl = signed_crl(k, crl_tbs(false));
  k.revoking_crl = signed_crl(k, crl_tbs(true));
  k.good_ocsp = signed_ocsp(k, ocsp_tbs(k));
  made = true;
  return k;
}

struct Item {
  unsigned kind;
  Bytes der;
  size_t position = 0;
  Bytes nonce;
};

struct Outcome {
  int status, reason, source, reason_code, bad_staple, staple_reason, stale, delta_only, unread;
  int64_t revoked_at, invalidity, expires;
  Bytes responder;
  bool operator==(const Outcome & o) const {
    return status == o.status && reason == o.reason && source == o.source &&
        reason_code == o.reason_code && bad_staple == o.bad_staple &&
        staple_reason == o.staple_reason && stale == o.stale && delta_only == o.delta_only &&
        unread == o.unread &&
        revoked_at == o.revoked_at &&
        invalidity == o.invalidity && expires == o.expires && responder == o.responder;
  }
};

struct Seen {
  bool oom = false;               /* the check ran out of memory: nothing to compare */
  GCERT_PathVerdict verdict = GCERT_PATH_UNCHECKED_HARD;
  std::vector<Outcome> outcomes;
  bool operator==(const Seen & o) const {
    return verdict == o.verdict && outcomes == o.outcomes;
  }
};

/* @p a and @p b agree, unless either ran out of memory. */
bool agree(const Seen & a, const Seen & b) {
  return a.oom || b.oom || a == b;
}

bool refused(GCERT_PathVerdict v) {
  return v == GCERT_PATH_REVOKED || v == GCERT_PATH_BAD_STAPLE ||
      v == GCERT_PATH_UNCHECKED_HARD || v == GCERT_PATH_UNREAD_REVOCATION;
}

/* Every value in @p r is a documented one. */
void documented(const GCERT_RevocationResult & r, size_t n) {
  trap_unless(r.verdict >= GCERT_PATH_CHECKED && r.verdict <= GCERT_PATH_UNREAD_REVOCATION);
  trap_unless(r.outcome_count == n && r.outcomes != nullptr);
  trap_unless(r.target_count <= 3 * (n - 1));
  trap_unless((r.targets == nullptr) == (r.target_count == 0));
  for (size_t i = 0; i < n; i++) {
    const GCERT_RevocationOutcome & o = r.outcomes[i];
    trap_unless(o.status >= GCERT_OUTCOME_UNCHECKED && o.status <= GCERT_OUTCOME_NOT_CHECKED);
    trap_unless((o.status == GCERT_OUTCOME_NOT_CHECKED) == (i == n - 1));
    trap_unless(o.source >= GCERT_SOURCE_NONE && o.source <= GCERT_SOURCE_EVIDENCE);
    trap_unless(o.reason >= GCERT_REVOCATION_NONE && o.reason <= GCERT_REVOCATION_UNPROVEN);
    trap_unless(o.bad_staple == 0 || o.bad_staple == 1);
    if (o.status == GCERT_OUTCOME_GOOD || o.status == GCERT_OUTCOME_REVOKED) {
      trap_unless(o.reason == GCERT_REVOCATION_NONE && o.source != GCERT_SOURCE_NONE);
    }
    if (o.status == GCERT_OUTCOME_REVOKED) {
      trap_unless(o.reason_code >= -1 && o.reason_code <= 10 && o.reason_code != 7);
    }
    /* Stale evidence only ever revokes, and for good. */
    trap_unless(o.stale == 0 || (o.stale == 1 && o.status == GCERT_OUTCOME_REVOKED &&
        o.reason_code != 6 && o.reason_code != 8 && o.expires <= kNow));
    /* And so does a delta alone. */
    trap_unless(o.delta_only == 0 || (o.delta_only == 1 && o.status == GCERT_OUTCOME_REVOKED &&
        o.reason_code != 6 && o.reason_code != 8));
    trap_unless(o.unread >= GCERT_UNREAD_NONE && o.unread <= GCERT_UNREAD_REVOCATION);
    trap_unless(o.unread != GCERT_UNREAD_REVOCATION || o.status != GCERT_OUTCOME_GOOD);
    if (o.status == GCERT_OUTCOME_BAD_STAPLE) {
      trap_unless(o.bad_staple == 1);
    }
    trap_unless((o.responder == nullptr) == (o.responder_len == 0));
  }
  for (size_t t = 0; t < r.target_count; t++) {
    const GCERT_RevocationTarget & g = r.targets[t];
    trap_unless(g.position < n - 1 && (g.depth == 0 || g.depth == 1));
    trap_unless(g.cert != nullptr && g.cert_len != 0);
    trap_unless(g.depth == 0 || (g.request == nullptr && g.nonce == nullptr));
    trap_unless((g.urls == nullptr) == (g.url_count == 0));
    for (size_t u = 0; u < g.url_count; u++) {
      trap_unless(g.urls[u].kind >= GCERT_URL_OCSP && g.urls[u].kind <= GCERT_URL_DELTA_CRL);
      trap_unless(g.urls[u].fetchable == 0 || g.urls[u].fetchable == 1);
      trap_unless(g.depth == 0 || g.urls[u].kind == GCERT_URL_CRL);
    }
  }
  trap_unless(r.checks <= GCERT_REVOCATION_CHECKS_DEFAULT);
}

Seen run(const std::vector<Item> & items, bool soft, GCERT_RevocationStore * store,
    const Item * staple_item, bool three = false) {
  const Keys & k = keys();
  GCERT_X509 path[3] = {k.leaf, k.ca, k.root};
  size_t n = three ? 3 : 2;
  std::vector<GCERT_RevocationAnswer> fetched;
  GCERT_RevocationAnswer staple;
  std::memset(&staple, 0, sizeof staple);
  bool have_staple = staple_item != nullptr;
  if (have_staple) {
    staple.kind = GCERT_EVIDENCE_OCSP;
    staple.der = staple_item->der.data();
    staple.len = staple_item->der.size();
  }
  for (const Item & it : items) {
    GCERT_RevocationAnswer a;
    std::memset(&a, 0, sizeof a);
    a.position = it.position;
    a.kind = it.kind;
    a.der = it.der.empty() ? nullptr : it.der.data();
    a.len = it.der.size();
    a.nonce = it.nonce.empty() ? nullptr : it.nonce.data();
    a.nonce_len = it.nonce.size();
    fetched.push_back(a);
  }
  GCERT_RevocationPolicy policy;
  gcert_revocation_policy_default(&policy);
  policy.soft_fail = soft ? 1 : 0;
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = path;
  in.path_len = n;
  in.staples = have_staple ? &staple : nullptr;
  in.staple_count = have_staple ? 1 : 0;
  in.fetched = fetched.empty() ? nullptr : fetched.data();
  in.fetched_count = fetched.size();
  in.store = store;
  in.policy = &policy;
  GCERT_RevocationResult * out = nullptr;
  GCERT_Result r = gcert_revocation_check_path(&in, kNow, &out);
  if (r == GCERT_ERR_OOM) {
    /* Not a property failure: the harness's own allocations are bounded. */
    Seen none;
    none.oom = true;
    return none;
  }
  trap_unless(r == GCERT_OK && out != nullptr);
  documented(*out, n);
  Seen s;
  s.verdict = out->verdict;
  for (size_t i = 0; i < out->outcome_count; i++) {
    const GCERT_RevocationOutcome & o = out->outcomes[i];
    Outcome c;
    c.status = o.status;
    c.reason = o.reason;
    c.source = o.source;
    c.reason_code = o.reason_code;
    c.bad_staple = o.bad_staple;
    c.staple_reason = o.staple_reason;
    c.stale = o.stale;
    c.delta_only = o.delta_only;
    c.unread = o.unread;
    c.revoked_at = o.revoked_at;
    c.invalidity = o.invalidity_date;
    c.expires = o.expires;
    if (o.responder != nullptr) {
      c.responder.assign(o.responder, o.responder + o.responder_len);
    }
    s.outcomes.push_back(c);
  }
  gcert_revocation_result_free(out);
  return s;
}

/* The same evidence asked about the instant @p at, as travels with a document:
 * no staple, store or position. */
Seen run_past(const std::vector<Item> & items, int64_t at, bool after_at, bool three = false) {
  const Keys & k = keys();
  GCERT_X509 path[3] = {k.leaf, k.ca, k.root};
  size_t n = three ? 3 : 2;
  std::vector<GCERT_RevocationEvidence> evidence;
  for (const Item & it : items) {
    evidence.push_back({it.kind, it.der.empty() ? nullptr : it.der.data(), it.der.size(), 0});
  }
  GCERT_RevocationCheck in;
  std::memset(&in, 0, sizeof in);
  in.path = path;
  in.path_len = n;
  in.at = at;
  in.evidence_after_at = after_at ? 1 : 0;
  in.evidence = evidence.empty() ? nullptr : evidence.data();
  in.evidence_count = evidence.size();
  GCERT_RevocationResult * out = nullptr;
  GCERT_Result r = gcert_revocation_check_path(&in, kNow, &out);
  if (r == GCERT_ERR_OOM) {
    Seen none;
    none.oom = true;
    return none;
  }
  trap_unless(r == GCERT_OK && out != nullptr);
  documented(*out, n);
  size_t unchecked = 0;
  for (size_t i = 0; i + 1 < n; i++) {
    unchecked += out->outcomes[i].status == GCERT_OUTCOME_UNCHECKED;
  }
  trap_unless(out->unused_count == unchecked * evidence.size());
  for (size_t i = 0; i < out->unused_count; i++) {
    const GCERT_RevocationUnused & u = out->unused[i];
    trap_unless(u.position < n - 1 && u.evidence < evidence.size());
    trap_unless(u.reason >= GCERT_REVOCATION_NONE && u.reason <= GCERT_REVOCATION_UNPROVEN);
  }
  for (size_t t = 0; t < out->target_count; t++) {
    trap_unless(out->targets[t].nonce == nullptr);
  }
  Seen s;
  s.verdict = out->verdict;
  for (size_t i = 0; i < out->outcome_count; i++) {
    const GCERT_RevocationOutcome & o = out->outcomes[i];
    Outcome c = {o.status, o.reason, o.source, o.reason_code, o.bad_staple, o.staple_reason,
        o.stale, o.delta_only, o.unread, o.revoked_at, o.invalidity_date, o.expires, Bytes()};
    if (o.responder != nullptr) {
      c.responder.assign(o.responder, o.responder + o.responder_len);
    }
    s.outcomes.push_back(c);
  }
  gcert_revocation_result_free(out);
  return s;
}

int forced_mode() {
  static int mode = -2;
  if (mode == -2) {
    const char * m = std::getenv("GCERT_FUZZ_MODE");
    mode = m == nullptr ? -1 : std::strcmp(m, "ocsp") == 0 ? 1 : std::strcmp(m, "crl") == 0 ? 0 : -1;
  }
  return mode;
}

void write_seed(const char * dir, const char * file, unsigned char mode, const Bytes & tbs) {
  std::string path = std::string(dir) + "/" + file;
  FILE * f = std::fopen(path.c_str(), "wb");
  trap_unless(f != nullptr);
  trap_unless(std::fwrite(&mode, 1, 1, f) == 1);
  trap_unless(std::fwrite(tbs.data(), 1, tbs.size(), f) == tbs.size());
  trap_unless(std::fclose(f) == 0);
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  const char * dir = std::getenv("GCERT_FUZZ_SEEDS");
  if (dir != nullptr) {
    const Keys & k = keys();
    write_seed(dir, "crl-good.seed", 0, crl_tbs(false));
    write_seed(dir, "crl-revoked.seed", 0, crl_tbs(true));
    write_seed(dir, "ocsp-good.seed", 1, ocsp_tbs(k));
    write_seed(dir, "ocsp-delegated.seed", 3, ocsp_tbs(k, "fuzz-resp"));
    std::exit(0);
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const Keys & k = keys();
  if (size < 1 || size > 16384) {
    return 0;
  }
  int mode = forced_mode() >= 0 ? forced_mode() : (data[0] & 1);
  bool delegated = mode == 1 && (data[0] & 2) != 0;
  Bytes tbs(data + 1, data + size);
  Item signed_item;
  Item other;
  if (mode == 0) {
    signed_item = Item{GCERT_EVIDENCE_CRL, signed_crl(k, tbs)};
    other = Item{GCERT_EVIDENCE_OCSP, k.good_ocsp};
  } else {
    signed_item = Item{GCERT_EVIDENCE_OCSP, signed_ocsp(k, tbs, delegated)};
    other = Item{GCERT_EVIDENCE_CRL, k.good_crl};
  }
  Item junk{static_cast<unsigned>(mode == 0 ? GCERT_EVIDENCE_CRL : GCERT_EVIDENCE_OCSP),
      Bytes{0x30, 0x00}};
  Item revoking{GCERT_EVIDENCE_CRL, k.revoking_crl};
  Item root_list{GCERT_EVIDENCE_CRL, k.root_crl};
  root_list.position = 1;

  /* Order: all six orders of three answers; and in OCSP mode the same with
   * the signed answer as the staple instead, beside the other two in both
   * orders. */
  std::vector<Item> base = {signed_item, other, junk};
  static const int orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1},
      {2, 1, 0}};
  for (bool staple : {false, true}) {
    if (staple && mode == 0) {
      continue;
    }
    Seen first;
    for (int o = 0; o < 6; o++) {
      std::vector<Item> items = {base[orders[o][0]], base[orders[o][1]], base[orders[o][2]]};
      if (staple) {
        if (o > 1) {
          break;
        }
        items = o == 0 ? std::vector<Item>{other, junk} : std::vector<Item>{junk, other};
      }
      Seen s = run(items, false, nullptr, staple ? &signed_item : nullptr);
      if (o == 0) {
        first = s;
      } else {
        trap_unless(agree(s, first));
      }
    }
  }
  /* The three-certificate path: fuzz-ca checked by root's list. */
  {
    Seen a = run({signed_item, root_list, junk}, false, nullptr, nullptr, true);
    Seen b = run({junk, root_list, signed_item}, false, nullptr, nullptr, true);
    trap_unless(agree(a, b));
  }

  /* A revoked answer never accepts. A complete list issued after the revoking one takes
   * its place (RFC 5280 6.3), and need not list the leaf. */
  GCERT_Crl signed_crl_view;
  const bool later = mode == 0 &&
      gcert_crl_parse(signed_item.der.data(), signed_item.der.size(), nullptr,
          &signed_crl_view) == GCERT_OK &&
      !signed_crl_view.delta && signed_crl_view.this_update > kNow - 3600;
  for (bool soft : {false, true}) {
    Seen before = run({signed_item}, soft, nullptr, nullptr);
    Seen after = run({signed_item, revoking}, soft, nullptr, nullptr);
    Seen after_rev = run({revoking, signed_item}, soft, nullptr, nullptr);
    if (before.oom || after.oom || after_rev.oom) {
      continue;
    }
    trap_unless(after == after_rev);
    if (later) {
      continue;
    }
    trap_unless(after.verdict != GCERT_PATH_CHECKED);
    if (refused(before.verdict)) {
      trap_unless(refused(after.verdict));
    }
  }

  /* A past instant: before the fixed answers were issued, and after. */
  for (const int64_t at : {kNow - 7200, kNow - 1800}) {
    for (const bool after_at : {false, true}) {
      Seen a = run_past({signed_item, other, junk, root_list}, at, after_at, true);
      Seen b = run_past({root_list, junk, other, signed_item}, at, after_at, true);
      trap_unless(agree(a, b));
      /* The revoking list's entry is a day old, before either instant, and
       * gives no reason, so nothing lifts it. */
      Seen c = run_past({signed_item, revoking}, at, after_at);
      trap_unless(c.oom || c.outcomes[0].status == GCERT_OUTCOME_REVOKED);
      /* What the signed item alone states revoked, a hold aside, stays so
       * beside an answer that calls the certificate good. */
      Seen alone = run_past({signed_item}, at, after_at);
      if (!alone.oom && alone.outcomes[0].status == GCERT_OUTCOME_REVOKED &&
          alone.outcomes[0].reason_code != 6) {
        Seen beside = run_past({other, signed_item}, at, after_at);
        trap_unless(beside.oom || beside.outcomes[0].status == GCERT_OUTCOME_REVOKED);
      }
    }
  }

  /* A BasicOCSPResponse alone says what the response around it says. */
  if (mode == 1) {
    Item bare{GCERT_EVIDENCE_OCSP, signed_basic(k, tbs, delegated)};
    Seen a = run_past({signed_item, root_list}, kNow - 7200, false, true);
    Seen b = run_past({bare, root_list}, kNow - 7200, false, true);
    trap_unless(agree(a, b));
  }

  /* Through the store. */
  {
    GCERT_RevocationStore * store = nullptr;
    trap_unless(gcert_revstore_new(nullptr, nullptr, &store) == GCERT_OK);
    int stored = -1;
    GCERT_Result r = mode == 0
        ? gcert_revstore_add_crl(store, signed_item.der.data(), signed_item.der.size(),
              GCERT_STORE_LOADED, kNow, &stored)
        : gcert_revstore_add_ocsp(store, signed_item.der.data(), signed_item.der.size(),
              GCERT_STORE_LOADED, kNow, &stored);
    trap_unless(r == GCERT_OK || r == GCERT_ERR_CORRUPT || r == GCERT_ERR_LIMIT ||
        r == GCERT_ERR_UNSUPPORTED || r == GCERT_ERR_INVALID);
    trap_unless(stored == 0 || stored == 1);
    trap_unless(r == GCERT_OK || stored == 0);
    Seen via_store = run({}, false, store, nullptr);
    Seen via_fetch = run({signed_item}, false, nullptr, nullptr);
    if (via_store.oom || via_fetch.oom) {
      /* nothing to compare */
    } else if (stored == 1) {
      /* The store keeps what a check could use; it answers revoked exactly
       * when the fetched copy does. */
      trap_unless((via_store.outcomes[0].status == GCERT_OUTCOME_REVOKED) ==
          (via_fetch.outcomes[0].status == GCERT_OUTCOME_REVOKED));
    } else {
      trap_unless(via_store.outcomes[0].status == GCERT_OUTCOME_UNCHECKED);
    }
    gcert_revstore_free(store);
  }

  /* Fetched answers through a store: what the check keeps never decides a
   * later, store-only check differently. In OCSP mode the answer was fetched
   * with a nonce it does not echo, so it is refused and must not be kept. */
  {
    GCERT_RevocationStore * store = nullptr;
    trap_unless(gcert_revstore_new(nullptr, nullptr, &store) == GCERT_OK);
    Item fetched = signed_item;
    if (mode == 1) {
      fetched.nonce = Bytes(16, 0x5a);
    }
    Seen first = run({fetched, junk, root_list}, false, store, nullptr, true);
    Seen later = run({}, false, store, nullptr, true);
    if (!first.oom && !later.oom) {
      for (size_t i = 0; i < 2; i++) {
        int st = later.outcomes[i].status;
        if (st == GCERT_OUTCOME_GOOD || st == GCERT_OUTCOME_REVOKED) {
          trap_unless(st == first.outcomes[i].status);
        }
      }
    }
    gcert_revstore_free(store);
  }
  return 0;
}
