/**
 * @file
 *
 * Name constraints in gcert_x509_path, RFC 5280 sections 4.2.1.10 and
 * 6.1.3 (b)(c): directoryName subtrees are prefixes of the first RDNs, a name
 * needs one permitted subtree of its type and no excluded one, subjectAltName
 * directoryNames are constrained as the subject is, an empty subject and a
 * self-issued intermediate are exempt, and names compare by RFC 5280 7.1.
 *
 * Each case is root -> constrained CA -> leaf, built by hand (pki.h) because
 * gcert_x509_issue writes neither nameConstraints nor a directoryName.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "pki.h"

#include <string>
#include <vector>

namespace {

using pki::Bytes;
using pki::dn;
using pki::gn_dir;
using pki::gn_dns;
using pki::kOidC;
using pki::kOidCN;
using pki::kOidO;
using pki::printable;
using pki::utf8;

const pki::Key kRoot = pki::key(0x61);
const pki::Key kCa = pki::key(0x62);
const pki::Key kCa2 = pki::key(0x63);
const pki::Key kLeaf = pki::key(0x64);

const Bytes kRootName = dn({{utf8(kOidCN, "NC Root")}});
const Bytes kCaName = dn({{utf8(kOidO, "Constrained")}, {utf8(kOidCN, "NC CA")}});

Bytes root() {
  return pki::raw_cert(kRootName, kRootName, kRoot, kRoot, {pki::ca_extension()});
}

Bytes ca(const Bytes & nc) {
  return pki::raw_cert(kCaName, kRootName, kCa, kRoot, {pki::ca_extension(), nc});
}

Bytes leaf(const Bytes & subject, const std::vector<Bytes> & san = {}) {
  std::vector<Bytes> ext;
  if (!san.empty()) {
    ext.push_back(pki::san_extension(san));
  }
  return pki::raw_cert(subject, kCaName, kLeaf, kCa, ext);
}

/* The verdict on root -> ca(nc) -> leaf. */
GCERT_Result path(const Bytes & nc, const Bytes & leaf_der) {
  Bytes r = root();
  Bytes c = ca(nc);
  const void * mids[] = {c.data()};
  size_t lens[] = {c.size()};
  return gcert_x509_path(leaf_der.data(), leaf_der.size(), mids, lens, 1, r.data(), r.size(),
      pki::kNow, 0);
}

Bytes us_evil() {
  return dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Evil")}});
}

}  // namespace

TEST(NameConstraints, ExcludedSubtreeIsAPrefixOfTheFirstRdns) {
  Bytes nc = pki::nc_extension({}, {gn_dir(us_evil())});
  /* C=US, O=Evil, CN=x is inside C=US, O=Evil. */
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Evil")}, {utf8(kOidCN, "x")}}))),
      GCERT_ERR_MISMATCH);
  /* The subtree's own name is inside it. */
  EXPECT_EQ(path(nc, leaf(us_evil())), GCERT_ERR_MISMATCH);
  /* CN=x, C=US, O=Evil ends with those RDNs and is not inside. */
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidCN, "x")}, {utf8(kOidC, "US")}, {utf8(kOidO, "Evil")}}))),
      GCERT_OK);
  /* Shorter than the subtree: not inside. */
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidC, "US")}}))), GCERT_OK);
}

TEST(NameConstraints, PermittedSubtreeIsAPrefixOfTheFirstRdns) {
  Bytes good = dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Good")}});
  Bytes nc = pki::nc_extension({gn_dir(good)}, {});
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Good")}, {utf8(kOidCN, "x")}}))),
      GCERT_OK);
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidCN, "x")}, {utf8(kOidC, "US")}, {utf8(kOidO, "Good")}}))),
      GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, AnyOnePermittedSubtreeIsEnough) {
  Bytes a = dn({{utf8(kOidO, "A")}});
  Bytes b = dn({{utf8(kOidO, "B")}});
  Bytes nc = pki::nc_extension({gn_dir(a), gn_dir(b)}, {});
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "A")}, {utf8(kOidCN, "x")}}))), GCERT_OK);
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "B")}, {utf8(kOidCN, "x")}}))), GCERT_OK);
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "C")}, {utf8(kOidCN, "x")}}))), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, EveryExcludedSubtreeApplies) {
  Bytes a = dn({{utf8(kOidO, "A")}});
  Bytes b = dn({{utf8(kOidO, "B")}});
  Bytes nc = pki::nc_extension({}, {gn_dir(a), gn_dir(b)});
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "A")}}))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "B")}}))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "C")}}))), GCERT_OK);
  /* Permitted and excluded together: inside the permitted, then outside
   * every excluded. */
  Bytes nc2 = pki::nc_extension({gn_dir(a)}, {gn_dir(dn({{utf8(kOidO, "A")}, {utf8(kOidCN, "bad")}}))});
  EXPECT_EQ(path(nc2, leaf(dn({{utf8(kOidO, "A")}, {utf8(kOidCN, "ok")}}))), GCERT_OK);
  EXPECT_EQ(path(nc2, leaf(dn({{utf8(kOidO, "A")}, {utf8(kOidCN, "bad")}}))), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, SubjectAltNameDirectoryNamesAreConstrained) {
  Bytes excl = pki::nc_extension({}, {gn_dir(dn({{utf8(kOidO, "Evil")}}))});
  Bytes evil = dn({{utf8(kOidO, "Evil")}, {utf8(kOidCN, "x")}});
  Bytes fine = dn({{utf8(kOidO, "Fine")}, {utf8(kOidCN, "x")}});
  EXPECT_EQ(path(excl, leaf(dn({}), {gn_dir(evil)})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(excl, leaf(fine, {gn_dir(evil)})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(excl, leaf(dn({}), {gn_dir(fine)})), GCERT_OK);
  /* Each directoryName must be within a permitted subtree, not only the
   * subject. */
  Bytes perm = pki::nc_extension({gn_dir(dn({{utf8(kOidO, "Fine")}}))}, {});
  EXPECT_EQ(path(perm, leaf(fine, {gn_dir(fine)})), GCERT_OK);
  EXPECT_EQ(path(perm, leaf(fine, {gn_dir(fine), gn_dir(evil)})), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, AnEmptySubjectIsNotConstrained) {
  /* A constraint applies only to a name form that is present (4.2.1.10). */
  Bytes nc = pki::nc_extension({gn_dir(dn({{utf8(kOidO, "A")}}))}, {});
  EXPECT_EQ(path(nc, leaf(dn({}), {gn_dns("host.example")})), GCERT_OK);
  /* Control: a subject that is present is constrained. */
  EXPECT_EQ(path(nc, leaf(dn({{utf8(kOidO, "B")}}), {gn_dns("host.example")})),
      GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, ASelfIssuedIntermediateIsExemptAndTheLeafIsNot) {
  /* root -> CA (permits O=A; its own name is O=Z) -> self-issued CA (O=Z,
   * a key rollover) -> leaf. 6.1.3 (b) skips the constraint check for the
   * self-issued certificate when it is not the last one. */
  Bytes z = dn({{utf8(kOidO, "Z")}});
  Bytes nc = pki::nc_extension({gn_dir(dn({{utf8(kOidO, "A")}}))}, {});
  Bytes r = root();
  Bytes c = pki::raw_cert(z, kRootName, kCa, kRoot, {pki::ca_extension(), nc});
  Bytes si = pki::raw_cert(z, z, kCa2, kCa, {pki::ca_extension()});
  Bytes good = pki::raw_cert(dn({{utf8(kOidO, "A")}, {utf8(kOidCN, "leaf")}}), z, kLeaf, kCa2, {});
  Bytes bad = pki::raw_cert(dn({{utf8(kOidO, "B")}, {utf8(kOidCN, "leaf")}}), z, kLeaf, kCa2, {});
  const void * mids[] = {c.data(), si.data()};
  size_t lens[] = {c.size(), si.size()};
  EXPECT_EQ(gcert_x509_path(good.data(), good.size(), mids, lens, 2, r.data(), r.size(),
      pki::kNow, 0), GCERT_OK);
  EXPECT_EQ(gcert_x509_path(bad.data(), bad.size(), mids, lens, 2, r.data(), r.size(),
      pki::kNow, 0), GCERT_ERR_MISMATCH);
  /* A self-issued leaf is the last certificate, so it is constrained. */
  Bytes self_leaf = pki::raw_cert(z, z, kLeaf, kCa, {});
  const void * one[] = {c.data()};
  size_t one_len[] = {c.size()};
  EXPECT_EQ(gcert_x509_path(self_leaf.data(), self_leaf.size(), one, one_len, 1, r.data(),
      r.size(), pki::kNow, 0), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, NamesCompareAsRfc5280SectionSevenOneSays) {
  /* An exclusion written in UTF8String catches the name re-encoded as a
   * PrintableString, re-cased, and re-spaced. */
  Bytes nc = pki::nc_extension({}, {gn_dir(dn({{utf8(kOidC, "US")}, {utf8(kOidO, "Evil Corp")}}))});
  EXPECT_EQ(path(nc, leaf(dn({{printable(kOidC, "us")}, {printable(kOidO, "EVIL  corp ")},
      {printable(kOidCN, "x")}}))), GCERT_ERR_MISMATCH);
  /* And a permitted subtree admits it. */
  Bytes perm = pki::nc_extension({gn_dir(dn({{utf8(kOidO, "Good Corp")}}))}, {});
  EXPECT_EQ(path(perm, leaf(dn({{printable(kOidO, "good corp")}, {utf8(kOidCN, "x")}}))), GCERT_OK);
}

TEST(NameConstraints, AComparisonThatCannotBeDecidedRefuses) {
  /* A private-use code point cannot be prepared: the leaf is neither shown
   * to be outside the excluded subtree nor inside the permitted one. */
  Bytes odd = dn({{utf8(kOidO, "Evi\xee\x80\x80l")}});
  Bytes excl = pki::nc_extension({}, {gn_dir(dn({{utf8(kOidO, "Evil")}}))});
  EXPECT_EQ(path(excl, leaf(odd)), GCERT_ERR_UNSUPPORTED);
  Bytes perm = pki::nc_extension({gn_dir(dn({{utf8(kOidO, "Evil")}}))}, {});
  EXPECT_EQ(path(perm, leaf(odd)), GCERT_ERR_UNSUPPORTED);
  /* An attribute of another type never needs preparing. */
  EXPECT_EQ(path(excl, leaf(dn({{utf8(kOidCN, "Evi\xee\x80\x80l")}}))), GCERT_OK);
}

TEST(NameConstraints, ASubtreeOfNoRdnsHoldsEveryName) {
  Bytes perm = pki::nc_extension({gn_dir(dn({}))}, {});
  EXPECT_EQ(path(perm, leaf(dn({{utf8(kOidCN, "anyone")}}))), GCERT_OK);
  Bytes excl = pki::nc_extension({}, {gn_dir(dn({}))});
  EXPECT_EQ(path(excl, leaf(dn({{utf8(kOidCN, "anyone")}}))), GCERT_ERR_MISMATCH);
  /* An empty subject has no directoryName to exclude. */
  EXPECT_EQ(path(excl, leaf(dn({}), {gn_dns("h.example")})), GCERT_OK);
}

TEST(NameConstraints, DnsNameConstraintsAsBefore) {
  Bytes nc = pki::nc_extension({gn_dns("example.org")}, {gn_dns("bad.example.org")});
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  EXPECT_EQ(path(nc, leaf(subject, {gn_dns("www.example.org")})), GCERT_OK);
  EXPECT_EQ(path(nc, leaf(subject, {gn_dns("www.evil.example")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nc, leaf(subject, {gn_dns("x.bad.example.org")})), GCERT_ERR_MISMATCH);
  /* dNSName subtrees do not constrain directoryNames, and the other way. */
  EXPECT_EQ(path(nc, leaf(subject)), GCERT_OK);
  Bytes dir = pki::nc_extension({gn_dir(dn({{utf8(kOidCN, "x")}}))}, {});
  EXPECT_EQ(path(dir, leaf(subject, {gn_dns("anything.example")})), GCERT_OK);
}

TEST(NameConstraints, TheAnchorsConstraintsApply) {
  Bytes nc = pki::nc_extension({}, {gn_dir(dn({{utf8(kOidO, "Evil")}}))});
  Bytes r = pki::raw_cert(kRootName, kRootName, kRoot, kRoot, {pki::ca_extension(), nc});
  Bytes bad = pki::raw_cert(dn({{utf8(kOidO, "evil")}, {utf8(kOidCN, "x")}}), kRootName, kLeaf,
      kRoot, {});
  EXPECT_EQ(gcert_x509_path(bad.data(), bad.size(), nullptr, nullptr, 0, r.data(), r.size(),
      pki::kNow, 0), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, TheExtensionsShapeIsChecked) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  Bytes base = pki::tlv(0x30, gn_dir(dn({{utf8(kOidO, "A")}})));
  /* Two permittedSubtrees fields. */
  Bytes twice = pki::extension(Bytes{0x55, 0x1d, 0x1e}, true,
      pki::tlv(0x30, pki::cat({pki::tlv(0xa0, base), pki::tlv(0xa0, base)})));
  EXPECT_EQ(path(twice, leaf(subject)), GCERT_ERR_CORRUPT);
  /* Excluded before permitted. */
  Bytes order = pki::extension(Bytes{0x55, 0x1d, 0x1e}, true,
      pki::tlv(0x30, pki::cat({pki::tlv(0xa1, base), pki::tlv(0xa0, base)})));
  EXPECT_EQ(path(order, leaf(subject)), GCERT_ERR_CORRUPT);
  /* A directoryName base that is not a Name. */
  Bytes junk = pki::nc_extension({pki::tlv(0xa4, pki::tlv(0x30, pki::tlv(0x31, Bytes{})))}, {});
  EXPECT_EQ(path(junk, leaf(subject)), GCERT_ERR_CORRUPT);
  /* Another name form is not processed, wherever it appears. */
  Bytes email = pki::nc_extension({pki::tlv(0x81, Bytes{'a', '.', 'b'})}, {});
  EXPECT_EQ(path(email, leaf(subject)), GCERT_ERR_UNSUPPORTED);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
