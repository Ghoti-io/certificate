/**
 * @file
 *
 * Certificate policies: the four extensions' profile checks (RFC 5280
 * 4.2.1.4, 4.2.1.5, 4.2.1.11, 4.2.1.14) in gcert_x509_parse, and section
 * 6.1's valid_policy_tree in gcert_x509_path_policy and
 * gcert_chain_build_policy.
 *
 * Paths are root -> CA1 -> ... -> leaf, built by hand (pki.h) because
 * gcert_x509_issue writes none of the policy extensions. The root carries no
 * policy extension unless a test says so: the anchor is not part of the
 * policy path. The policies are NIST PKITS's test OIDs,
 * 2.16.840.1.101.3.2.1.48.n.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "pki.h"

#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

using pki::Bytes;
using pki::cat;
using pki::dn;
using pki::kOidCN;
using pki::tlv;
using pki::utf8;

const Bytes kAny{0x55, 0x1d, 0x20, 0x00};
const Bytes kOidCp{0x55, 0x1d, 0x20};
const Bytes kOidPm{0x55, 0x1d, 0x21};
const Bytes kOidPc{0x55, 0x1d, 0x24};
const Bytes kOidIap{0x55, 0x1d, 0x36};
const Bytes kQtCps{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01};
const Bytes kQtUnotice{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02};

/** NIST-test-policy-n. Above 127 the last arc takes two bytes. */
Bytes P(unsigned n) {
  Bytes b{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30};
  if (n < 128) {
    b.push_back(static_cast<unsigned char>(n));
  } else {
    b.push_back(static_cast<unsigned char>(0x80 | (n >> 7)));
    b.push_back(static_cast<unsigned char>(n & 0x7f));
  }
  return b;
}

/** PolicyInformation, optionally with a policyQualifiers SEQUENCE body. */
Bytes info(const Bytes & oid, const Bytes & quals = {}, bool with_quals = false) {
  Bytes body = tlv(0x06, oid);
  if (with_quals) {
    Bytes q = tlv(0x30, quals);
    body.insert(body.end(), q.begin(), q.end());
  }
  return tlv(0x30, body);
}

Bytes seq_of(const std::vector<Bytes> & items) {
  Bytes body;
  for (const Bytes & i : items) {
    body.insert(body.end(), i.begin(), i.end());
  }
  return tlv(0x30, body);
}

/** certificatePolicies naming @p oids, non-critical. */
Bytes cp(const std::vector<Bytes> & oids, bool critical = false) {
  std::vector<Bytes> infos;
  for (const Bytes & o : oids) {
    infos.push_back(info(o));
  }
  return pki::extension(kOidCp, critical, seq_of(infos));
}

Bytes cp_raw(const Bytes & value) {
  return pki::extension(kOidCp, false, value);
}

/** policyMappings from (issuer, subject) pairs. */
Bytes pm(const std::vector<std::pair<Bytes, Bytes>> & pairs, bool critical = true) {
  std::vector<Bytes> items;
  for (const auto & p : pairs) {
    items.push_back(tlv(0x30, cat({tlv(0x06, p.first), tlv(0x06, p.second)})));
  }
  return pki::extension(kOidPm, critical, seq_of(items));
}

/** policyConstraints; a negative argument leaves that field out. */
Bytes pc(int require, int inhibit, bool critical = true) {
  Bytes body;
  if (require >= 0) {
    Bytes f = tlv(0x80, Bytes{static_cast<unsigned char>(require)});
    body.insert(body.end(), f.begin(), f.end());
  }
  if (inhibit >= 0) {
    Bytes f = tlv(0x81, Bytes{static_cast<unsigned char>(inhibit)});
    body.insert(body.end(), f.begin(), f.end());
  }
  return pki::extension(kOidPc, critical, tlv(0x30, body));
}

Bytes iap(unsigned skip, bool critical = true) {
  return pki::extension(kOidIap, critical, tlv(0x02, Bytes{static_cast<unsigned char>(skip)}));
}

Bytes name(const std::string & cn) {
  return dn({{utf8(kOidCN, cn)}});
}

/** One certificate in a path: its subject, extensions, and whether it is a
 *  CA. The issuer is the certificate above it. */
struct Cert {
  std::string subject;
  std::vector<Bytes> ext;
  bool ca = true;
};

/** A path built from the top: root, then each Cert in order, the last the
 *  leaf. A Cert whose subject repeats the one above is self-issued (it gets
 *  a key of its own, so it is not self-signed). */
struct Path {
  Bytes root;
  std::vector<Bytes> mids;
  Bytes leaf;
  std::vector<const void *> ptrs;
  std::vector<size_t> lens;

  explicit Path(const std::vector<Cert> & certs, const std::vector<Bytes> & root_ext = {}) {
    const pki::Key root_key = pki::key(0x40);
    std::vector<Bytes> rext{pki::ca_extension()};
    rext.insert(rext.end(), root_ext.begin(), root_ext.end());
    root = pki::raw_cert(name("Policy Root"), name("Policy Root"), root_key, root_key, rext);
    std::string above = "Policy Root";
    pki::Key above_key = root_key;
    for (size_t i = 0; i < certs.size(); i++) {
      const pki::Key k = pki::key(static_cast<unsigned char>(0x41 + i));
      std::vector<Bytes> ext;
      if (certs[i].ca) {
        ext.push_back(pki::ca_extension());
      }
      ext.insert(ext.end(), certs[i].ext.begin(), certs[i].ext.end());
      Bytes c = pki::raw_cert(name(certs[i].subject), name(above), k, above_key, ext,
          static_cast<unsigned>(i + 2));
      if (i + 1 == certs.size()) {
        leaf = c;
      } else {
        mids.push_back(c);
      }
      above = certs[i].subject;
      above_key = k;
    }
    for (const Bytes & m : mids) {
      ptrs.push_back(m.data());
      lens.push_back(m.size());
    }
  }

  GCERT_Result check(const GCERT_PolicyInputs * in = nullptr, GCERT_PolicySet * out = nullptr,
      const GCERT_Limits * limits = nullptr, const GCERT_Allocator * alloc = nullptr) const {
    return gcert_x509_path_policy(leaf.data(), leaf.size(),
        mids.empty() ? nullptr : ptrs.data(), mids.empty() ? nullptr : lens.data(),
        mids.size(), root.data(), root.size(), pki::kNow, 0, in, limits, alloc, out);
  }

  GCERT_Result plain() const {
    return gcert_x509_path(leaf.data(), leaf.size(), mids.empty() ? nullptr : ptrs.data(),
        mids.empty() ? nullptr : lens.data(), mids.size(), root.data(), root.size(),
        pki::kNow, 0);
  }
};

/** Inputs that own their OIDs. */
struct Inputs {
  std::vector<Bytes> oids;
  std::vector<const unsigned char *> ptrs;
  std::vector<size_t> lens;
  GCERT_PolicyInputs in{};

  explicit Inputs(const std::vector<Bytes> & set = {}, bool explicit_policy = false,
      bool inhibit_map = false, bool inhibit_any = false) : oids(set) {
    for (const Bytes & o : oids) {
      ptrs.push_back(o.data());
      lens.push_back(o.size());
    }
    in.initial_policies = ptrs.empty() ? nullptr : ptrs.data();
    in.initial_policy_lens = lens.empty() ? nullptr : lens.data();
    in.initial_policy_count = oids.size();
    in.initial_explicit_policy = explicit_policy;
    in.initial_policy_mapping_inhibit = inhibit_map;
    in.initial_any_policy_inhibit = inhibit_any;
  }
};

std::set<Bytes> policies_of(const GCERT_PolicySet & s) {
  std::set<Bytes> out;
  size_t cursor = 0;
  const unsigned char * oid = nullptr;
  size_t len = 0;
  while (gcert_policy_set_next(&s, &cursor, &oid, &len) == GCERT_OK) {
    EXPECT_TRUE(out.insert(Bytes(oid, oid + len)).second) << "a policy reported twice";
  }
  EXPECT_EQ(out.size(), s.count);
  return out;
}

GCERT_Result parse(const std::vector<Bytes> & ext, GCERT_X509 * out) {
  static Bytes keep;
  const pki::Key k = pki::key(0x30);
  keep = pki::raw_cert(name("x"), name("x"), k, k, ext);
  return gcert_x509_parse(keep.data(), keep.size(), out);
}

GCERT_Result parse(const std::vector<Bytes> & ext) {
  GCERT_X509 x;
  return parse(ext, &x);
}

}  // namespace

/* --- The extensions, as the parser reads them --------------------------- */

TEST(PolicyParse, CertificatePoliciesKeepsTheValue) {
  GCERT_X509 x;
  ASSERT_EQ(parse({cp({P(1), kAny})}, &x), GCERT_OK);
  ASSERT_NE(x.policies, nullptr);
  EXPECT_EQ(x.policies[0], 0x30);
  ASSERT_EQ(parse({}, &x), GCERT_OK);
  EXPECT_EQ(x.policies, nullptr);
  EXPECT_EQ(x.policies_len, 0u);
}

TEST(PolicyParse, CertificatePoliciesShape) {
  EXPECT_EQ(parse({cp_raw(tlv(0x30, {}))}), GCERT_ERR_CORRUPT) << "SIZE (1..MAX)";
  EXPECT_EQ(parse({cp_raw(tlv(0x31, info(P(1))))}), GCERT_ERR_CORRUPT) << "a SET";
  EXPECT_EQ(parse({cp_raw(seq_of({tlv(0x30, {})}))}), GCERT_ERR_CORRUPT) << "no OID";
  EXPECT_EQ(parse({cp_raw(seq_of({tlv(0x30, tlv(0x04, P(1)))}))}), GCERT_ERR_CORRUPT)
      << "not an OID";
  EXPECT_EQ(parse({cp_raw(seq_of({tlv(0x30, tlv(0x06, Bytes{0x80, 0x01}))}))}),
      GCERT_ERR_CORRUPT) << "a malformed OID";
  EXPECT_EQ(parse({cp_raw(seq_of({tlv(0x30, cat({tlv(0x06, P(1)), tlv(0x30, {}),
      tlv(0x05, {})}))}))}), GCERT_ERR_CORRUPT) << "something after the qualifiers";
  EXPECT_EQ(parse({cp_raw(seq_of({info(P(1), {}, true)}))}), GCERT_ERR_CORRUPT)
      << "an empty policyQualifiers";
  EXPECT_EQ(parse({cp({P(1)}), cp({P(2)})}), GCERT_ERR_CORRUPT) << "the extension twice";
  EXPECT_EQ(parse({cp({P(1)}, true)}), GCERT_OK) << "critical is fine";
}

TEST(PolicyParse, QualifiersAreCheckedForShapeOnly) {
  auto qual = [](const Bytes & id, const Bytes & value) {
    return tlv(0x30, cat({tlv(0x06, id), value}));
  };
  auto with = [](const Bytes & q) { return cp_raw(seq_of({info(P(1), q, true)})); };
  const Bytes ia5 = tlv(0x16, Bytes{'h', 't', 't', 'p', ':', '/', '/', 'x'});
  EXPECT_EQ(parse({with(qual(kQtCps, ia5))}), GCERT_OK);
  EXPECT_EQ(parse({with(qual(kQtCps, tlv(0x0c, Bytes{'x'})))}), GCERT_ERR_CORRUPT)
      << "a CPS pointer is an IA5String";
  /* UserNotice: noticeRef and explicitText, either, both or neither. */
  const Bytes text = tlv(0x0c, Bytes{'h', 'i'});
  const Bytes ref = tlv(0x30, cat({tlv(0x16, Bytes{'o'}), tlv(0x30, tlv(0x02, Bytes{1}))}));
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, cat({ref, text}))))}), GCERT_OK);
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, ref)))}), GCERT_OK);
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, text)))}), GCERT_OK);
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, {})))}), GCERT_OK);
  for (unsigned char tag : {0x16, 0x1a, 0x1e, 0x0c}) {
    EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, tlv(tag, Bytes{0, 'x'}))))}), GCERT_OK)
        << "DisplayText tag " << int(tag);
  }
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, tlv(0x13, Bytes{'x'}))))}),
      GCERT_ERR_CORRUPT) << "PrintableString is not a DisplayText";
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, cat({text, ref}))))}), GCERT_ERR_CORRUPT)
      << "noticeRef after explicitText";
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, cat({text, text}))))}), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, tlv(0x30, tlv(0x16, Bytes{'o'})))))}),
      GCERT_ERR_CORRUPT) << "noticeRef without its numbers";
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, tlv(0x30, cat({tlv(0x16, Bytes{'o'}),
      tlv(0x30, tlv(0x04, Bytes{1}))})))))}), GCERT_ERR_CORRUPT) << "a number not an INTEGER";
  auto numbered = [&](const Bytes & n) {
    return parse({with(qual(kQtUnotice, tlv(0x30, tlv(0x30, cat({tlv(0x16, Bytes{'o'}),
        tlv(0x30, tlv(0x02, n))})))))});
  };
  EXPECT_EQ(numbered(Bytes{0x00, 0x80}), GCERT_OK);
  EXPECT_EQ(numbered(Bytes{0xff, 0x7f}), GCERT_OK) << "negative is still an INTEGER";
  EXPECT_EQ(numbered(Bytes{0x00, 0x01}), GCERT_ERR_CORRUPT) << "padded positive";
  EXPECT_EQ(numbered(Bytes{0xff, 0x80}), GCERT_ERR_CORRUPT) << "padded negative";
  EXPECT_EQ(numbered(Bytes{}), GCERT_ERR_CORRUPT) << "empty";
  EXPECT_EQ(parse({with(qual(kQtUnotice, text))}), GCERT_ERR_CORRUPT)
      << "a UserNotice is a SEQUENCE";
  /* explicitText longer than the 200 the profile allows: RFC 5280 asks for
   * it to be handled gracefully (PKITS 4.8.19). */
  EXPECT_EQ(parse({with(qual(kQtUnotice, tlv(0x30, tlv(0x0c, Bytes(300, 'a')))))}), GCERT_OK);
  /* Any other qualifier: one value, not interpreted. */
  EXPECT_EQ(parse({with(qual(P(99), tlv(0x05, {})))}), GCERT_OK);
  EXPECT_EQ(parse({with(tlv(0x30, tlv(0x06, P(99))))}), GCERT_ERR_CORRUPT)
      << "a qualifier with no value";
  EXPECT_EQ(parse({with(tlv(0x30, cat({tlv(0x06, P(99)), tlv(0x05, {}), tlv(0x05, {})})))}),
      GCERT_ERR_CORRUPT) << "a qualifier with two values";
}

TEST(PolicyParse, PolicyMappings) {
  GCERT_X509 x;
  ASSERT_EQ(parse({pm({{P(1), P(2)}, {P(1), P(3)}})}, &x), GCERT_OK);
  ASSERT_NE(x.policy_mappings, nullptr);
  EXPECT_EQ(parse({pm({{P(1), P(2)}}, false)}), GCERT_OK) << "non-critical is fine";
  EXPECT_EQ(parse({pki::extension(kOidPm, true, tlv(0x30, {}))}), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse({pm({{kAny, P(2)}})}), GCERT_ERR_CORRUPT) << "from anyPolicy";
  EXPECT_EQ(parse({pm({{P(1), kAny}})}), GCERT_ERR_CORRUPT) << "to anyPolicy";
  EXPECT_EQ(parse({pki::extension(kOidPm, true, seq_of({tlv(0x30, tlv(0x06, P(1)))}))}),
      GCERT_ERR_CORRUPT) << "half a pair";
  EXPECT_EQ(parse({pki::extension(kOidPm, true, seq_of({tlv(0x30, cat({tlv(0x06, P(1)),
      tlv(0x06, P(2)), tlv(0x06, P(3))}))}))}), GCERT_ERR_CORRUPT) << "a pair and a half";
  EXPECT_EQ(parse({pm({{P(1), P(2)}}), pm({{P(1), P(3)}})}), GCERT_ERR_CORRUPT);
}

TEST(PolicyParse, PolicyConstraints) {
  GCERT_X509 x;
  ASSERT_EQ(parse({pc(3, -1)}, &x), GCERT_OK);
  EXPECT_EQ(x.require_explicit_policy_set, 1);
  EXPECT_EQ(x.require_explicit_policy, 3u);
  EXPECT_EQ(x.inhibit_policy_mapping_set, 0);
  ASSERT_EQ(parse({pc(-1, 0, false)}, &x), GCERT_OK);
  EXPECT_EQ(x.require_explicit_policy_set, 0);
  EXPECT_EQ(x.inhibit_policy_mapping_set, 1);
  EXPECT_EQ(x.inhibit_policy_mapping, 0u);
  ASSERT_EQ(parse({pc(0, 7)}, &x), GCERT_OK);
  EXPECT_EQ(x.require_explicit_policy, 0u);
  EXPECT_EQ(x.inhibit_policy_mapping, 7u);
  EXPECT_EQ(parse({pc(-1, -1)}), GCERT_ERR_CORRUPT) << "an empty sequence";
  auto raw = [](const Bytes & body) { return pki::extension(kOidPc, true, tlv(0x30, body)); };
  EXPECT_EQ(parse({raw(cat({tlv(0x81, Bytes{1}), tlv(0x80, Bytes{1})}))}), GCERT_ERR_CORRUPT)
      << "out of order";
  EXPECT_EQ(parse({raw(cat({tlv(0x80, Bytes{1}), tlv(0x80, Bytes{1})}))}), GCERT_ERR_CORRUPT)
      << "twice";
  EXPECT_EQ(parse({raw(tlv(0x82, Bytes{1}))}), GCERT_ERR_CORRUPT) << "an unknown field";
  EXPECT_EQ(parse({raw(tlv(0xa0, tlv(0x02, Bytes{1})))}), GCERT_ERR_CORRUPT) << "constructed";
  EXPECT_EQ(parse({raw(tlv(0x80, Bytes{0xff}))}), GCERT_ERR_CORRUPT) << "negative";
  EXPECT_EQ(parse({raw(tlv(0x80, Bytes{0x00, 0x05}))}), GCERT_ERR_CORRUPT) << "not minimal";
  EXPECT_EQ(parse({raw(tlv(0x80, {}))}), GCERT_ERR_CORRUPT) << "empty INTEGER";
  ASSERT_EQ(parse({raw(tlv(0x80, Bytes{0x00, 0x80}))}, &x), GCERT_OK);
  EXPECT_EQ(x.require_explicit_policy, 128u);
  ASSERT_EQ(parse({raw(tlv(0x80, Bytes{0x01, 0x00, 0x00, 0x00, 0x00}))}, &x), GCERT_OK);
  EXPECT_EQ(x.require_explicit_policy, UINT32_MAX) << "held at 2^32 - 1";
  EXPECT_EQ(parse({pc(1, -1), pc(2, -1)}), GCERT_ERR_CORRUPT);
}

TEST(PolicyParse, InhibitAnyPolicy) {
  GCERT_X509 x;
  ASSERT_EQ(parse({iap(2)}, &x), GCERT_OK);
  EXPECT_EQ(x.inhibit_any_policy_set, 1);
  EXPECT_EQ(x.inhibit_any_policy, 2u);
  EXPECT_EQ(parse({iap(0, false)}), GCERT_OK);
  EXPECT_EQ(parse({pki::extension(kOidIap, true, tlv(0x02, Bytes{0x80}))}), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse({pki::extension(kOidIap, true, tlv(0x04, Bytes{1}))}), GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse({pki::extension(kOidIap, true, cat({tlv(0x02, Bytes{1}), tlv(0x05, {})}))}),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(parse({iap(1), iap(1)}), GCERT_ERR_CORRUPT);
}

/* They used to be unknown extensions: refused when critical, and when not
 * critical ignored, which dropped a requireExplicitPolicy on the floor. */
TEST(PolicyParse, CriticalPolicyExtensionsAreNoLongerUnknown) {
  EXPECT_EQ(parse({pm({{P(1), P(2)}}, true), pc(0, 0, true), iap(0, true)}), GCERT_OK);
}

/* --- The valid_policy_tree ---------------------------------------------- */

TEST(PolicyPath, SamePolicyEverywhere) {
  Path p({{"CA1", {cp({P(1)})}}, {"Leaf", {cp({P(1)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(s.any_policy, 0);
  EXPECT_EQ(s.explicit_policy, 0);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  Inputs p1({P(1)}, true);
  ASSERT_EQ(p.check(&p1.in, &s), GCERT_OK);
  EXPECT_EQ(s.explicit_policy, 1);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  Inputs p2({P(2)}, true);
  EXPECT_EQ(p.check(&p2.in, &s), GCERT_ERR_MISMATCH);
  EXPECT_EQ(s.count, 0u) << "zeroed on a refusal";
  Inputs p12({P(1), P(2)}, true);
  ASSERT_EQ(p.check(&p12.in, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  /* Not explicit: the path is good, for no policy the caller named. */
  Inputs p2soft({P(2)});
  ASSERT_EQ(p.check(&p2soft.in, &s), GCERT_OK);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(s.any_policy, 0);
}

TEST(PolicyPath, NoPoliciesIsFineUnlessOneIsRequired) {
  Path p({{"CA1", {}}, {"Leaf", {}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(s.any_policy, 0);
  Inputs strict({}, true);
  EXPECT_EQ(p.check(&strict.in, &s), GCERT_ERR_MISMATCH);
  /* One certificate without the extension ends the tree for the path. */
  Path gap({{"CA1", {cp({P(1)})}}, {"CA2", {}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(gap.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(gap.check(&strict.in, &s), GCERT_ERR_MISMATCH);
}

/* The one change for every existing caller: a certificate's own
 * requireExplicitPolicy now applies. */
TEST(PolicyPath, ACertificatesRequireExplicitPolicyApplies) {
  Path bad({{"CA1", {cp({P(1)}), pc(0, -1)}}, {"Leaf", {}, false}});
  EXPECT_EQ(bad.plain(), GCERT_ERR_MISMATCH);
  EXPECT_EQ(bad.check(), GCERT_ERR_MISMATCH);
  Path good({{"CA1", {cp({P(1)}), pc(0, -1)}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(good.plain(), GCERT_OK);
  /* SkipCerts k binds a path with k or more certificates below the one
   * carrying it (PKITS 4.9.6 to 4.9.8): two below, so 2 binds and 3 does
   * not. */
  Path skip2({{"CA1", {cp({P(1)}), pc(2, -1)}}, {"CA2", {}}, {"Leaf", {}, false}});
  EXPECT_EQ(skip2.plain(), GCERT_ERR_MISMATCH);
  Path skip3({{"CA1", {cp({P(1)}), pc(3, -1)}}, {"CA2", {}}, {"Leaf", {}, false}});
  EXPECT_EQ(skip3.plain(), GCERT_OK);
  /* The leaf's own requireExplicitPolicy of 0 (6.1.5 (b)). */
  Path leaf0({{"CA1", {}}, {"Leaf", {pc(0, -1)}, false}});
  EXPECT_EQ(leaf0.plain(), GCERT_ERR_MISMATCH);
  Path leaf1({{"CA1", {}}, {"Leaf", {pc(1, -1)}, false}});
  EXPECT_EQ(leaf1.plain(), GCERT_OK);
}

TEST(PolicyPath, TheAnchorsPolicyExtensionsAreNotUsed) {
  Path p({{"CA1", {}}, {"Leaf", {}, false}}, {pc(0, 0), iap(0), cp({P(1)})});
  EXPECT_EQ(p.plain(), GCERT_OK);
}

TEST(PolicyPath, MappingRewritesWhatIsExpected) {
  /* PKITS 4.10.1 in miniature. */
  Path p({{"CA1", {cp({P(1)}), pm({{P(1), P(2)}}), pc(0, -1)}}, {"Leaf", {cp({P(2)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)})) << "named by the issuer's domain";
  Inputs p1({P(1)});
  ASSERT_EQ(p.check(&p1.in, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  Inputs p2({P(2)});
  EXPECT_EQ(p.check(&p2.in, &s), GCERT_ERR_MISMATCH);
  Inputs inhibit({}, false, true);
  EXPECT_EQ(p.check(&inhibit.in, &s), GCERT_ERR_MISMATCH);
  /* The leaf asserting the issuer-domain policy does not match: 4.10.2. */
  Path wrong({{"CA1", {cp({P(1)}), pm({{P(1), P(2)}}), pc(0, -1)}},
      {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(wrong.check(), GCERT_ERR_MISMATCH);
}

TEST(PolicyPath, OneToManyMapping) {
  Path p({{"CA1", {cp({P(1)}), pm({{P(1), P(2)}, {P(1), P(3)}}), pc(0, -1)}},
      {"Leaf", {cp({P(3)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
}

TEST(PolicyPath, MappingFromAnyPolicyNode) {
  /* 6.1.4 (b)(1): CA1 asserts anyPolicy and maps P1 to P2, so a P1 node is
   * made beside the anyPolicy node and expects P2 (PKITS 4.10.9's shape,
   * with the leaf asserting the mapped policy). */
  Path p({{"CA1", {cp({kAny}), pm({{P(1), P(2)}}), pc(0, -1)}}, {"Leaf", {cp({P(2)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
}

TEST(PolicyPath, InhibitPolicyMappingCountsDown) {
  /* CA1: inhibitPolicyMapping 1, so CA2 may map and CA3 may not. */
  Path ok({{"CA1", {cp({P(1)}), pc(0, 1)}}, {"CA2", {cp({P(1)}), pm({{P(1), P(2)}})}},
      {"Leaf", {cp({P(2)})}, false}});
  EXPECT_EQ(ok.check(), GCERT_OK);
  Path late({{"CA1", {cp({P(1)}), pc(0, 1)}}, {"CA2", {cp({P(1)})}},
      {"CA3", {cp({P(1)}), pm({{P(1), P(2)}})}}, {"Leaf", {cp({P(2)})}, false}});
  EXPECT_EQ(late.check(), GCERT_ERR_MISMATCH);
  Path zero({{"CA1", {cp({P(1)}), pc(0, 0)}}, {"CA2", {cp({P(1)}), pm({{P(1), P(2)}})}},
      {"Leaf", {cp({P(2)})}, false}});
  EXPECT_EQ(zero.check(), GCERT_ERR_MISMATCH);
}

TEST(PolicyPath, InhibitAnyPolicy) {
  /* PKITS 4.12.1 and 4.12.2 in miniature. */
  Path any({{"CA1", {cp({P(1)}), iap(0), pc(0, -1)}}, {"Leaf", {cp({kAny})}, false}});
  EXPECT_EQ(any.check(), GCERT_ERR_MISMATCH);
  Path both({{"CA1", {cp({P(1)}), iap(0), pc(0, -1)}}, {"Leaf", {cp({kAny, P(1)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(both.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  /* Without the inhibit the anyPolicy leaf matches. */
  Path free({{"CA1", {cp({P(1)}), pc(0, -1)}}, {"Leaf", {cp({kAny})}, false}});
  ASSERT_EQ(free.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
}

TEST(PolicyPath, InitialAnyPolicyInhibit) {
  /* PKITS 4.12.3: inhibitAnyPolicy 1 in CA1, anyPolicy in CA2. */
  Path p({{"CA1", {cp({P(1)}), iap(1), pc(0, -1)}}, {"CA2", {cp({kAny})}},
      {"Leaf", {cp({P(1)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1)}));
  Inputs inhibit({}, false, false, true);
  EXPECT_EQ(p.check(&inhibit.in, &s), GCERT_ERR_MISMATCH);
}

/* RFC 5280 6.1.4 (h): a self-issued intermediate does not count down; and
 * 6.1.3 (d)(2): one that is not the leaf honors anyPolicy regardless. */
TEST(PolicyPath, SelfIssuedExemptions) {
  /* PKITS 4.12.7: CA1 inhibitAnyPolicy 1, then a self-issued CA1, then
   * anyPolicy in CA2. The self-issued one does not use up the skip. */
  Path seven({{"CA1", {cp({P(1)}), iap(1), pc(0, -1)}}, {"CA1", {cp({P(1)})}},
      {"CA2", {cp({kAny})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(seven.check(), GCERT_OK);
  /* PKITS 4.12.9: a self-issued CA2 asserting anyPolicy after the skip is
   * spent still matches, because it is self-issued and not the leaf. */
  Path nine({{"CA1", {cp({P(1)}), iap(1), pc(0, -1)}}, {"CA1", {cp({P(1)})}},
      {"CA2", {cp({kAny})}}, {"CA2", {cp({kAny})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(nine.check(), GCERT_OK);
  /* PKITS 4.12.8: the same with a CA3 that is not self-issued. */
  Path eight({{"CA1", {cp({P(1)}), iap(1), pc(0, -1)}}, {"CA1", {cp({P(1)})}},
      {"CA2", {cp({kAny})}}, {"CA3", {cp({kAny})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(eight.check(), GCERT_ERR_MISMATCH);
  /* PKITS 4.12.10: the leaf is never exempt, self-issued or not. */
  Path ten({{"CA1", {cp({P(1)}), iap(1), pc(0, -1)}}, {"CA1", {cp({P(1)})}},
      {"CA2", {cp({kAny})}}, {"CA2", {cp({kAny})}, true}});
  EXPECT_EQ(ten.check(), GCERT_ERR_MISMATCH);
  /* PKITS 4.9.6 and 4.9.7: requireExplicitPolicy 2 skips a self-issued CA
   * for free. */
  Path six({{"CA1", {pc(2, -1)}}, {"CA1", {}}, {"Leaf", {}, false}});
  EXPECT_EQ(six.check(), GCERT_OK);
  Path svn({{"CA1", {pc(2, -1)}}, {"CA1", {}}, {"CA2", {}}, {"Leaf", {}, false}});
  EXPECT_EQ(svn.check(), GCERT_ERR_MISMATCH);
}

TEST(PolicyPath, IntersectionWithTheCallersSet) {
  Path p({{"CA1", {cp({P(1), P(2)})}}, {"Leaf", {cp({P(1), P(2)})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1), P(2)}));
  Inputs two({P(2), P(3)});
  ASSERT_EQ(p.check(&two.in, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(2)}));
  Inputs dup({P(2), P(2), P(1)});
  ASSERT_EQ(p.check(&dup.in, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1), P(2)})) << "duplicates in the input";
}

TEST(PolicyPath, AnyPolicyAllTheWayDown) {
  Path p({{"CA1", {cp({kAny})}}, {"Leaf", {cp({kAny})}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(s.any_policy, 1);
  EXPECT_EQ(s.count, 0u);
  size_t cursor = 0;
  const unsigned char * oid = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_FORMAT);
  /* 6.1.5 (g)(iii)(3): the anyPolicy leaf stands for the caller's set. */
  Inputs two({P(1), P(3)}, true);
  ASSERT_EQ(p.check(&two.in, &s), GCERT_OK);
  EXPECT_EQ(s.any_policy, 0);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1), P(3)}));
  /* A caller set naming anyPolicy is any-policy. */
  Inputs any({P(1), kAny});
  ASSERT_EQ(p.check(&any.in, &s), GCERT_OK);
  EXPECT_EQ(s.any_policy, 1);
}

TEST(PolicyPath, APolicyNamedTwiceInACertificate) {
  Path p({{"CA1", {cp({P(1), P(2), P(1)})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(p.check(), GCERT_ERR_CORRUPT);
  EXPECT_EQ(p.plain(), GCERT_ERR_CORRUPT) << "the default entry point too";
  Path any({{"CA1", {cp({kAny, kAny})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(any.check(), GCERT_ERR_CORRUPT);
  /* The same policy in two certificates, or in a mapping, is not that. */
  Path fine({{"CA1", {cp({P(1)}), pm({{P(1), P(1)}})}}, {"Leaf", {cp({P(1)})}, false}});
  EXPECT_EQ(fine.check(), GCERT_OK);
  /* Parsing alone does not look: a sort is what finds it, cheaply. */
  GCERT_X509 x;
  EXPECT_EQ(parse({cp({P(1), P(1)})}, &x), GCERT_OK);
}

/* Each mapping doubles the tree: CA k asserts P1 and P2 and maps each to
 * both, so depth d has 2^d nodes. */
std::vector<Cert> doubling(size_t cas) {
  std::vector<Cert> certs;
  for (size_t i = 0; i < cas; i++) {
    certs.push_back({"CA" + std::to_string(i + 1), {cp({P(1), P(2)}),
        pm({{P(1), P(1)}, {P(1), P(2)}, {P(2), P(1)}, {P(2), P(2)}})}});
  }
  certs.push_back({"Leaf", {cp({P(1)})}, false});
  return certs;
}

TEST(PolicyPath, TheTreeIsBounded) {
  /* Three CAs and a leaf: 1 + 2 + 4 + 8 nodes, then the leaf's level keeps
   * the 8 P1 children of the 8 nodes at depth 3: 23 in all. */
  Path small(doubling(3));
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  EXPECT_EQ(lim.max_policy_nodes, GCERT_POLICY_NODES_DEFAULT);
  lim.max_policy_nodes = 23;
  GCERT_PolicySet s;
  ASSERT_EQ(small.check(nullptr, &s, &lim), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(1), P(2)}));
  lim.max_policy_nodes = 22;
  EXPECT_EQ(small.check(nullptr, &s, &lim), GCERT_ERR_LIMIT) << "one node short";
  EXPECT_EQ(s.count, 0u);
  lim.max_policy_nodes = 0;
  EXPECT_EQ(small.check(nullptr, &s, &lim), GCERT_OK) << "0 is the default";
}

/* The planted unbounded tree: sixteen doubling CAs ask for 2^17 nodes. It
 * must be refused by the default bound (the memory it was allowed is
 * asserted by TheBoundHoldsTheMemoryToo). */
TEST(PolicyPath, AnExponentialTreeIsRefused) {
  Path big(doubling(GCERT_X509_CHAIN_MAX));
  EXPECT_EQ(big.plain(), GCERT_ERR_LIMIT);
  GCERT_PolicySet s;
  EXPECT_EQ(big.check(nullptr, &s), GCERT_ERR_LIMIT);
  /* Raised far enough it is built, which is what a caller who asks gets. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_policy_nodes = 1u << 19;
  EXPECT_EQ(big.check(nullptr, &s, &lim), GCERT_OK);
}

/* The longest path there is: GCERT_X509_CHAIN_MAX intermediates and the
 * leaf, whose certificatePolicies is the last level of the tree. The path's
 * own storage for the anchor, the intermediates and the leaf was one slot
 * short, so the leaf of every such path was written past the end of two
 * stack arrays (UBSan reported it once the ASan build compiled under GCC
 * 16). Here the leaf's level must decide the answer, so a leaf that was not
 * processed, or a path refused for want of room, fails. */
TEST(PolicyPath, TheLongestPathProcessesItsLeaf) {
  std::vector<Cert> certs;
  for (size_t i = 0; i < GCERT_X509_CHAIN_MAX; i++) {
    certs.push_back({"CA" + std::to_string(i + 1), {cp({P(1), P(2)})}});
  }
  certs.push_back({"Leaf", {cp({P(2)})}, false});
  Path p(certs);
  ASSERT_EQ(p.mids.size(), GCERT_X509_CHAIN_MAX);
  EXPECT_EQ(p.plain(), GCERT_OK);
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(2)})) << "the leaf's level is the answer";
  Inputs p1({P(1)}, true);
  EXPECT_EQ(p.check(&p1.in, &s), GCERT_ERR_MISMATCH) << "only the leaf leaves P1 out";
  Inputs p2({P(2)}, true);
  ASSERT_EQ(p.check(&p2.in, &s), GCERT_OK);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(2)}));
}

TEST(PolicyPath, TheSetIsCappedOnlyWhenAskedFor) {
  std::vector<Bytes> many;
  for (unsigned i = 1; i <= GCERT_X509_POLICY_SET_MAX + 1u; i++) {
    many.push_back(P(i));
  }
  Path p({{"CA1", {cp(many)}}, {"Leaf", {cp(many)}, false}});
  GCERT_PolicySet s;
  EXPECT_EQ(p.check(nullptr, &s), GCERT_ERR_LIMIT);
  EXPECT_EQ(p.check(nullptr, nullptr), GCERT_OK);
  EXPECT_EQ(p.plain(), GCERT_OK);
  many.pop_back();
  Path fits({{"CA1", {cp(many)}}, {"Leaf", {cp(many)}, false}});
  ASSERT_EQ(fits.check(nullptr, &s), GCERT_OK);
  EXPECT_EQ(s.count, GCERT_X509_POLICY_SET_MAX);
  EXPECT_EQ(policies_of(s).size(), GCERT_X509_POLICY_SET_MAX);
}

TEST(PolicyPath, BadInputs) {
  Path p({{"CA1", {cp({P(1)})}}, {"Leaf", {cp({P(1)})}, false}});
  Inputs bad({Bytes{0x80, 0x01}});
  EXPECT_EQ(p.check(&bad.in), GCERT_ERR_INVALID);
  GCERT_PolicySet s;
  std::memset(&s, 0xab, sizeof s);
  EXPECT_EQ(p.check(&bad.in, &s), GCERT_ERR_INVALID);
  EXPECT_EQ(s.count, 0u) << "zeroed on INVALID";
  EXPECT_EQ(s.any_policy, 0);
  EXPECT_EQ(s.explicit_policy, 0);
  Inputs empty_oid({Bytes{}});
  EXPECT_EQ(p.check(&empty_oid.in), GCERT_ERR_INVALID);
  Inputs cut({Bytes{0x2b, 0x86}});
  EXPECT_EQ(p.check(&cut.in), GCERT_ERR_INVALID);
  GCERT_PolicyInputs none{};
  none.initial_policy_count = 1;
  EXPECT_EQ(p.check(&none), GCERT_ERR_INVALID);
  GCERT_PolicyInputs zero{};
  EXPECT_EQ(p.check(&zero), GCERT_OK) << "all zero is the defaults";
}

TEST(PolicyPath, SetNextGuardsItsArguments) {
  GCERT_PolicySet s{};
  size_t cursor = 0;
  const unsigned char * oid = nullptr;
  size_t len = 0;
  EXPECT_EQ(gcert_policy_set_next(nullptr, &cursor, &oid, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_policy_set_next(&s, nullptr, &oid, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, nullptr, &len), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, nullptr), GCERT_ERR_INVALID);
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_FORMAT);
  s.count = GCERT_X509_POLICY_SET_MAX + 1u;
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_CORRUPT);
  s.count = 1;
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_CORRUPT) << "no OID";
  const unsigned char one[] = {0x2a};
  s.oid[0] = one;
  s.oid_len[0] = 1;
  s.any_policy = 1;
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_CORRUPT)
      << "any-policy with entries";
  s.any_policy = 0;
  ASSERT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_OK);
  EXPECT_EQ(oid, one);
  EXPECT_EQ(len, 1u);
  EXPECT_EQ(cursor, 1u);
  EXPECT_EQ(gcert_policy_set_next(&s, &cursor, &oid, &len), GCERT_ERR_FORMAT);
  EXPECT_EQ(cursor, 1u);
}

namespace {

struct Counter {
  size_t calls = 0;
  size_t fail_at = 0;
  size_t live = 0;
  size_t biggest = 0;
};

void * c_malloc(void * ctx, size_t n) {
  auto * f = static_cast<Counter *>(ctx);
  if (n > f->biggest) f->biggest = n;
  if (++f->calls == f->fail_at) return nullptr;
  void * p = std::malloc(n == 0 ? 1 : n);
  if (p) f->live++;
  return p;
}

void * c_calloc(void * ctx, size_t a, size_t b) {
  auto * f = static_cast<Counter *>(ctx);
  if (a * b > f->biggest) f->biggest = a * b;
  if (++f->calls == f->fail_at) return nullptr;
  void * p = std::calloc(a == 0 ? 1 : a, b == 0 ? 1 : b);
  if (p) f->live++;
  return p;
}

void * c_realloc(void * ctx, void * old, size_t n) {
  auto * f = static_cast<Counter *>(ctx);
  if (n > f->biggest) f->biggest = n;
  if (++f->calls == f->fail_at) return nullptr;
  void * p = std::realloc(old, n == 0 ? 1 : n);
  if (p && !old) f->live++;
  return p;
}

void c_free(void * ctx, void * p) {
  auto * f = static_cast<Counter *>(ctx);
  if (p) f->live--;
  std::free(p);
}

}  // namespace

TEST(PolicyPath, EveryAllocationFailureIsOomAndLeaksNothing) {
  /* Enough nodes that the tree grows its array more than once. */
  Path p(doubling(5));
  Counter probe;
  GCERT_Allocator a = {&probe, c_malloc, c_calloc, c_realloc, c_free};
  GCERT_PolicySet s;
  ASSERT_EQ(p.check(nullptr, &s, nullptr, &a), GCERT_OK);
  EXPECT_EQ(probe.live, 0u);
  ASSERT_GE(probe.calls, 3u);
  for (size_t k = 1; k <= probe.calls; k++) {
    Counter f;
    f.fail_at = k;
    GCERT_Allocator fa = {&f, c_malloc, c_calloc, c_realloc, c_free};
    EXPECT_EQ(p.check(nullptr, &s, nullptr, &fa), GCERT_ERR_OOM) << "failing allocation " << k;
    EXPECT_EQ(f.live, 0u) << "leak after failing allocation " << k;
  }
  /* A path with no certificatePolicies anywhere allocates nothing. */
  Path bare({{"CA1", {pc(3, -1)}}, {"Leaf", {}, false}});
  Counter none;
  none.fail_at = 1;
  GCERT_Allocator na = {&none, c_malloc, c_calloc, c_realloc, c_free};
  EXPECT_EQ(bare.check(nullptr, &s, nullptr, &na), GCERT_OK);
  EXPECT_EQ(none.calls, 0u);
}

/* The exponential tree asks for 2^17 nodes; the default bound lets it have
 * about a thousand, and no single allocation is larger than that many
 * nodes can need. A planted unbounded tree fails this (and takes seconds). */
TEST(PolicyPath, TheBoundHoldsTheMemoryToo) {
  Path big(doubling(GCERT_X509_CHAIN_MAX));
  Counter c;
  GCERT_Allocator a = {&c, c_malloc, c_calloc, c_realloc, c_free};
  GCERT_PolicySet s;
  EXPECT_EQ(big.check(nullptr, &s, nullptr, &a), GCERT_ERR_LIMIT);
  EXPECT_EQ(c.live, 0u);
  EXPECT_GT(c.biggest, 0u);
  EXPECT_LE(c.biggest, size_t{GCERT_POLICY_NODES_DEFAULT} * 32u)
      << "the node array, at most the bound's worth of 16-byte nodes, is the largest piece";
}

/* The purpose check comes after the policies, and its refusal zeroes the set
 * the policies had filled. */
TEST(PolicyPath, APurposeRefusalZeroesTheSet) {
  const Bytes email_eku = pki::extension(Bytes{0x55, 0x1d, 0x25}, false,
      tlv(0x30, tlv(0x06, Bytes{0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04})));
  Path p({{"CA1", {cp({P(1)})}}, {"Leaf", {cp({P(1)}), email_eku}, false}});
  GCERT_PolicySet s;
  ASSERT_EQ(gcert_x509_path_policy(p.leaf.data(), p.leaf.size(), p.ptrs.data(), p.lens.data(),
      p.mids.size(), p.root.data(), p.root.size(), pki::kNow, 0, nullptr, nullptr, nullptr, &s),
      GCERT_OK);
  EXPECT_EQ(s.count, 1u);
  EXPECT_EQ(gcert_x509_path_policy(p.leaf.data(), p.leaf.size(), p.ptrs.data(), p.lens.data(),
      p.mids.size(), p.root.data(), p.root.size(), pki::kNow, GCERT_X509_EKU_SERVER_AUTH,
      nullptr, nullptr, nullptr, &s), GCERT_ERR_MISMATCH);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(s.any_policy, 0);
  EXPECT_EQ(s.explicit_policy, 0);
}

/* --- Path building ------------------------------------------------------ */

namespace {

struct Store {
  GCERT_TrustStore * s = nullptr;
  Store() { EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &s), GCERT_OK); }
  ~Store() { gcert_trust_free(s); }
};

}  // namespace

TEST(PolicyChain, TheBuilderTakesThePathTheInputsAccept) {
  /* Two CAs with one name and key: one asserts P1, the other P2. The
   * caller requires P2, so only the second will do. */
  const pki::Key root_key = pki::key(0x50);
  const pki::Key ca_key = pki::key(0x51);
  const pki::Key leaf_key = pki::key(0x52);
  Bytes root = pki::raw_cert(name("R"), name("R"), root_key, root_key, {pki::ca_extension()});
  Bytes ca1 = pki::raw_cert(name("CA"), name("R"), ca_key, root_key,
      {pki::ca_extension(), cp({P(1)})}, 3);
  Bytes ca2 = pki::raw_cert(name("CA"), name("R"), ca_key, root_key,
      {pki::ca_extension(), cp({P(2)})}, 4);
  Bytes leaf = pki::raw_cert(name("L"), name("CA"), leaf_key, ca_key, {cp({kAny})}, 5);
  Store st;
  ASSERT_EQ(gcert_trust_add_der(st.s, root.data(), root.size()), GCERT_OK);
  const void * pool[] = {ca1.data(), ca2.data()};
  size_t lens[] = {ca1.size(), ca2.size()};
  GCERT_Chain c;
  GCERT_PolicySet s;
  Inputs p2({P(2)}, true);
  ASSERT_EQ(gcert_chain_build_policy(st.s, leaf.data(), leaf.size(), pool, lens, 2, pki::kNow,
      0, &p2.in, nullptr, &c, &s), GCERT_OK);
  ASSERT_EQ(c.mid_count, 1u);
  EXPECT_EQ(c.mid[0], 1u);
  EXPECT_EQ(policies_of(s), (std::set<Bytes>{P(2)}));
  Inputs p3({P(3)}, true);
  EXPECT_EQ(gcert_chain_build_policy(st.s, leaf.data(), leaf.size(), pool, lens, 2, pki::kNow,
      0, &p3.in, nullptr, &c, &s), GCERT_ERR_MISMATCH);
  EXPECT_EQ(c.failure, GCERT_CHAIN_REJECTED);
  EXPECT_EQ(s.count, 0u);
  /* The default inputs, through the old entry point, take the first. */
  ASSERT_EQ(gcert_chain_build(st.s, leaf.data(), leaf.size(), pool, lens, 2, pki::kNow, 0,
      nullptr, &c), GCERT_OK);
  EXPECT_EQ(c.mid[0], 0u);
  Inputs bad({Bytes{0x80}});
  EXPECT_EQ(gcert_chain_build_policy(st.s, leaf.data(), leaf.size(), pool, lens, 2, pki::kNow,
      0, &bad.in, nullptr, &c, &s), GCERT_ERR_INVALID);
}

TEST(PolicyChain, ACandidatePastTheBoundIsLimitUnlessAnotherIsAccepted) {
  Path big(doubling(12));
  Store st;
  ASSERT_EQ(gcert_trust_add_der(st.s, big.root.data(), big.root.size()), GCERT_OK);
  GCERT_Chain c;
  GCERT_Result r = gcert_chain_build(st.s, big.leaf.data(), big.leaf.size(), big.ptrs.data(),
      big.lens.data(), big.mids.size(), pki::kNow, 0, nullptr, &c);
  EXPECT_EQ(r, GCERT_ERR_LIMIT);
  EXPECT_EQ(c.failure, GCERT_CHAIN_REJECTED);
  /* With the bound raised the same pool builds. */
  GCERT_Limits lim;
  gcert_limits_default(&lim);
  lim.max_policy_nodes = 1u << 16;
  EXPECT_EQ(gcert_chain_build(st.s, big.leaf.data(), big.leaf.size(), big.ptrs.data(),
      big.lens.data(), big.mids.size(), pki::kNow, 0, &lim, &c), GCERT_OK);
  /* A second, ordinary issuer of the leaf is found after the bad one. */
  const pki::Key k12 = pki::key(static_cast<unsigned char>(0x41 + 11));
  const pki::Key root_key = pki::key(0x40);
  Bytes direct = pki::raw_cert(name("CA12"), name("Policy Root"), k12, root_key,
      {pki::ca_extension()}, 99);
  std::vector<const void *> pool = big.ptrs;
  std::vector<size_t> lens = big.lens;
  pool.push_back(direct.data());
  lens.push_back(direct.size());
  EXPECT_EQ(gcert_chain_build(st.s, big.leaf.data(), big.leaf.size(), pool.data(),
      lens.data(), pool.size(), pki::kNow, 0, nullptr, &c), GCERT_OK);
  EXPECT_EQ(c.mid_count, 1u);
}

TEST(PolicyChain, TheSetCapAppliesThroughTheBuilderOnlyWhenAsked) {
  std::vector<Bytes> many;
  for (unsigned i = 1; i <= GCERT_X509_POLICY_SET_MAX + 1u; i++) {
    many.push_back(P(i));
  }
  Path p({{"CA1", {cp(many)}}, {"Leaf", {cp(many)}, false}});
  Store st;
  ASSERT_EQ(gcert_trust_add_der(st.s, p.root.data(), p.root.size()), GCERT_OK);
  GCERT_Chain c;
  GCERT_PolicySet s;
  EXPECT_EQ(gcert_chain_build_policy(st.s, p.leaf.data(), p.leaf.size(), p.ptrs.data(),
      p.lens.data(), p.mids.size(), pki::kNow, 0, nullptr, nullptr, &c, &s), GCERT_ERR_LIMIT);
  EXPECT_EQ(c.failure, GCERT_CHAIN_REJECTED);
  EXPECT_EQ(s.count, 0u);
  EXPECT_EQ(gcert_chain_build_policy(st.s, p.leaf.data(), p.leaf.size(), p.ptrs.data(),
      p.lens.data(), p.mids.size(), pki::kNow, 0, nullptr, nullptr, &c, nullptr), GCERT_OK);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
