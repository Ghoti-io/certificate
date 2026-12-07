/**
 * @file
 *
 * Name constraints in gcert_x509_path, RFC 5280 sections 4.2.1.10 and
 * 6.1.3 (b)(c), and RFC 9598 section 6: directoryName subtrees are prefixes
 * of the first RDNs, a name needs one permitted subtree of its type and no
 * excluded one, subjectAltName directoryNames are constrained as the subject
 * is, an empty subject and a self-issued intermediate are exempt, and names
 * compare by RFC 5280 7.1; rfc822Name (with the subject's emailAddress and
 * SmtpUTF8Mailbox), URI, iPAddress and dNSName each as the RFC says, and
 * where it is silent, the reading that fails closed; the forms this library
 * does not compare refuse only a certificate that carries one.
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
using pki::gn_email;
using pki::gn_ip;
using pki::gn_uri;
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
  /* A base that is no GeneralName choice. */
  Bytes nine = pki::nc_extension({pki::tlv(0x89, Bytes{'a'})}, {});
  EXPECT_EQ(path(nine, leaf(subject)), GCERT_ERR_CORRUPT);
  /* A choice with the wrong constructed bit. */
  Bytes flat = pki::nc_extension({pki::tlv(0x84, Bytes{'a'})}, {});
  EXPECT_EQ(path(flat, leaf(subject)), GCERT_ERR_CORRUPT);
  /* An empty extension: RFC 5280 says it MUST NOT be. */
  Bytes empty = pki::extension(Bytes{0x55, 0x1d, 0x1e}, true, pki::tlv(0x30, Bytes{}));
  EXPECT_EQ(path(empty, leaf(subject)), GCERT_ERR_CORRUPT);
  /* A subjectAltName entry that is no GeneralName choice, low and high tag
   * numbers, under a constraint. */
  Bytes dns = pki::nc_extension({gn_dns("example.org")}, {});
  EXPECT_EQ(path(dns, leaf(subject, {gn_dns("www.example.org"), pki::tlv(0x89, Bytes{'a'})})),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(dns, leaf(subject, {gn_dns("www.example.org"),
      Bytes{0x9f, 0x28, 0x01, 'a'}})), GCERT_ERR_CORRUPT);
  /* A minimum of 0, IMPLICIT and EXPLICIT, is accepted. */
  for (const Bytes & zero : {Bytes{0x80, 0x01, 0x00}, Bytes{0xa0, 0x03, 0x02, 0x01, 0x00}}) {
    Bytes nc = pki::extension(Bytes{0x55, 0x1d, 0x1e}, true,
        pki::tlv(0x30, pki::tlv(0xa0, pki::tlv(0x30, pki::cat({gn_dns("example.org"), zero})))));
    EXPECT_EQ(path(nc, leaf(subject, {gn_dns("www.example.org")})), GCERT_OK);
    EXPECT_EQ(path(nc, leaf(subject, {gn_dns("www.example.com")})), GCERT_ERR_MISMATCH);
  }
  /* A minimum other than 0 is still refused. */
  Bytes minimum = pki::extension(Bytes{0x55, 0x1d, 0x1e}, true,
      pki::tlv(0x30, pki::tlv(0xa0, pki::tlv(0x30, pki::cat({gn_dns("example.org"),
          pki::tlv(0x80, Bytes{0x02, 0x01, 0x01})})))));
  EXPECT_EQ(path(minimum, leaf(subject, {gn_dns("www.example.org")})), GCERT_ERR_UNSUPPORTED);
}

/* --- rfc822Name ----------------------------------------------------------- */

TEST(NameConstraints, Rfc822HostDomainAndMailboxBases) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  /* A host: every mailbox at it, and only at it. */
  Bytes host = pki::nc_extension({gn_email("example.com")}, {});
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@example.com")})), GCERT_OK);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@EXAMPLE.Com")})), GCERT_OK);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@www.example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@other.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@example.com"), gn_email("b@other.com")})),
      GCERT_ERR_MISMATCH);
  /* A leading dot: mailboxes at hosts below it, not at it. */
  Bytes domain = pki::nc_extension({gn_email(".example.com")}, {});
  EXPECT_EQ(path(domain, leaf(subject, {gn_email("a@mail.example.com")})), GCERT_OK);
  EXPECT_EQ(path(domain, leaf(subject, {gn_email("a@example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(domain, leaf(subject, {gn_email("a@notexample.com")})), GCERT_ERR_MISMATCH);
  /* A mailbox: the local-part exactly, the host in any case. */
  Bytes box = pki::nc_extension({gn_email("root@example.com")}, {});
  EXPECT_EQ(path(box, leaf(subject, {gn_email("root@example.com")})), GCERT_OK);
  EXPECT_EQ(path(box, leaf(subject, {gn_email("root@EXAMPLE.COM")})), GCERT_OK);
  EXPECT_EQ(path(box, leaf(subject, {gn_email("Root@example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(box, leaf(subject, {gn_email("admin@example.com")})), GCERT_ERR_MISMATCH);
  /* Excluded mailbox: the local-part is case-sensitive both ways. */
  Bytes nobox = pki::nc_extension({}, {gn_email("Root@example.com")});
  EXPECT_EQ(path(nobox, leaf(subject, {gn_email("root@example.com")})), GCERT_OK);
  EXPECT_EQ(path(nobox, leaf(subject, {gn_email("Root@Example.com")})), GCERT_ERR_MISMATCH);
  /* Excluded host, and a trailing dot does not escape it. */
  Bytes nohost = pki::nc_extension({}, {gn_email("evil.com")});
  EXPECT_EQ(path(nohost, leaf(subject, {gn_email("a@evil.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nohost, leaf(subject, {gn_email("a@evil.com.")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nohost, leaf(subject, {gn_email("a@www.evil.com")})), GCERT_OK);
  /* A quoted local-part holding an "@": the host is after the last one. */
  EXPECT_EQ(path(host, leaf(subject, {gn_email("\"a@b\"@example.com")})), GCERT_OK);
  /* A quoted local-part is the mailbox it quotes. */
  EXPECT_EQ(path(nobox, leaf(subject, {gn_email("\"Root\"@example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nobox, leaf(subject, {gn_email("\"R\\oot\"@example.com")})),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nobox, leaf(subject, {gn_email("\"root\"@example.com")})), GCERT_OK);
  EXPECT_EQ(path(box, leaf(subject, {gn_email("\"root\"@example.com")})), GCERT_OK);
  EXPECT_EQ(path(box, leaf(subject, {gn_email("\"root @example.com")})), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, Rfc822NamesThatAreNotMailboxesRefuse) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  Bytes host = pki::nc_extension({gn_email("example.com")}, {});
  Bytes excl = pki::nc_extension({}, {gn_email("evil.com")});
  EXPECT_EQ(path(host, leaf(subject, {gn_email("example.com")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("@example.com")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@exa mple.com")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a@example..com")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {gn_email("a\x01@example.com")})), GCERT_ERR_CORRUPT);
  /* An address literal or a numeric host cannot be in or out of a domain:
   * refused under an exclusion too. */
  EXPECT_EQ(path(excl, leaf(subject, {gn_email("a@[192.0.2.1]")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(excl, leaf(subject, {gn_email("a@192.0.2.1")})), GCERT_ERR_MISMATCH);
  /* With no rfc822Name subtree, rfc822Names are not looked at. */
  Bytes dns = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(dns, leaf(subject, {gn_dns("www.example.com"), gn_email("nonsense")})),
      GCERT_OK);
}

TEST(NameConstraints, SubjectEmailAddressIsConstrainedAlways) {
  Bytes perm = pki::nc_extension({gn_email("example.com")}, {});
  auto subject = [](const std::string & email) {
    return dn({{utf8(kOidCN, "x")}, {pki::ia5(pki::kOidEmail, email)}});
  };
  EXPECT_EQ(path(perm, leaf(subject("a@example.com"))), GCERT_OK);
  EXPECT_EQ(path(perm, leaf(subject("b@other.com"))), GCERT_ERR_MISMATCH);
  /* RFC 5280 asks for it when there is no subjectAltName; it is checked
   * when there is one too, rfc822Name or not. */
  EXPECT_EQ(path(perm, leaf(subject("b@other.com"), {gn_email("a@example.com")})),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(perm, leaf(subject("b@other.com"), {gn_dns("x.example.com")})),
      GCERT_ERR_MISMATCH);
  /* A UTF8String emailAddress is read as an IA5String one is. */
  EXPECT_EQ(path(perm, leaf(dn({{utf8(pki::kOidEmail, "a@example.com")}}))), GCERT_OK);
  EXPECT_EQ(path(perm, leaf(dn({{utf8(pki::kOidEmail, "b@other.com")}}))), GCERT_ERR_MISMATCH);
  /* PrintableString has no "@". */
  EXPECT_EQ(path(perm, leaf(dn({{printable(pki::kOidEmail, "a@example.com")}}))),
      GCERT_ERR_UNSUPPORTED);
  /* Not a mailbox; not ASCII; not a string type PKCS #9 allows. */
  EXPECT_EQ(path(perm, leaf(subject("example.com"))), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(perm, leaf(subject("\xc3\xa9@example.com"))), GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(path(perm, leaf(dn({{pki::Atv{pki::kOidEmail, 0x1e,
      Bytes{0, 'a', 0, '@', 0, 'b'}}}}))), GCERT_ERR_UNSUPPORTED);
  /* In a multi-valued RDN too. */
  EXPECT_EQ(path(perm, leaf(dn({{utf8(kOidCN, "x"), pki::ia5(pki::kOidEmail, "b@other.com")}}))),
      GCERT_ERR_MISMATCH);
  /* Without rfc822Name subtrees the attribute is not looked at. */
  Bytes dns = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(dns, leaf(subject("b@other.com"), {gn_dns("www.example.com")})), GCERT_OK);
}

TEST(NameConstraints, SmtpUtf8MailboxesAreConstrainedByRfc822Subtrees) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  const std::string u = "\xc3\xbc";  // U+00FC
  Bytes host = pki::nc_extension({gn_email("example.com")}, {});
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8(u + "@example.com")})), GCERT_OK);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8(u + "@EXAMPLE.com")})), GCERT_OK);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8(u + "@other.com")})), GCERT_ERR_MISMATCH);
  Bytes domain = pki::nc_extension({}, {gn_email(".evil.com")});
  EXPECT_EQ(path(domain, leaf(subject, {pki::gn_smtputf8(u + "@mx.evil.com")})),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(domain, leaf(subject, {pki::gn_smtputf8(u + "@evil.com")})), GCERT_OK);
  /* A permitted mailbox is never an SmtpUTF8Mailbox (its local-part is not
   * ASCII); an excluded one excludes its domain, as RFC 9598 compares. */
  Bytes box = pki::nc_extension({gn_email("root@example.com")}, {});
  EXPECT_EQ(path(box, leaf(subject, {pki::gn_smtputf8(u + "@example.com")})),
      GCERT_ERR_MISMATCH);
  Bytes nobox = pki::nc_extension({}, {gn_email("root@example.com")});
  EXPECT_EQ(path(nobox, leaf(subject, {pki::gn_smtputf8(u + "@example.com")})),
      GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nobox, leaf(subject, {pki::gn_smtputf8(u + "@other.com")})), GCERT_OK);
  /* An ASCII local-part belongs in rfc822Name; bad UTF-8; a U-label domain
   * would need IDNA2008, which this library does not have. */
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8("a@example.com")})), GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8("\xc3@example.com")})),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8(u + "@ex" + u + "mple.com")})),
      GCERT_ERR_UNSUPPORTED);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_smtputf8(u)})), GCERT_ERR_CORRUPT);
  /* Another otherName is not an e-mail address, and is not read past its
   * type. */
  EXPECT_EQ(path(host, leaf(subject, {pki::tlv(0xa0, pki::cat({pki::tlv(0x06, Bytes{0x2a, 0x03}),
      pki::tlv(0x04, Bytes{'x'})}))})), GCERT_OK);
  EXPECT_EQ(path(host, leaf(subject, {pki::gn_other(Bytes{0x2a, 0x03}, pki::tlv(0x0c,
      Bytes{'x'}))})), GCERT_OK);
  /* With no rfc822Name subtree, not looked at. */
  Bytes dns = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(dns, leaf(subject, {gn_dns("a.example.com"), pki::gn_smtputf8("a@b")})),
      GCERT_OK);
}

/* --- uniformResourceIdentifier ------------------------------------------- */

TEST(NameConstraints, UriConstraintsMatchTheHost) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  Bytes domain = pki::nc_extension({gn_uri(".example.com")}, {});
  EXPECT_EQ(path(domain, leaf(subject, {gn_uri("http://www.example.com/x")})), GCERT_OK);
  EXPECT_EQ(path(domain, leaf(subject, {gn_uri("https://u:p@www.example.com:8443/?q#f")})),
      GCERT_OK);
  EXPECT_EQ(path(domain, leaf(subject, {gn_uri("HTTP://WWW.EXAMPLE.COM")})), GCERT_OK);
  EXPECT_EQ(path(domain, leaf(subject, {gn_uri("http://example.com/")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(domain, leaf(subject, {gn_uri("http://www.example.com.evil/")})),
      GCERT_ERR_MISMATCH);
  Bytes host = pki::nc_extension({}, {gn_uri("evil.com")});
  EXPECT_EQ(path(host, leaf(subject, {gn_uri("ftp://evil.com:21/x")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(host, leaf(subject, {gn_uri("http://EVIL.com./")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(host, leaf(subject, {gn_uri("http://a@evil.com")})), GCERT_ERR_MISMATCH);
  /* A host base is that host only. */
  EXPECT_EQ(path(host, leaf(subject, {gn_uri("http://www.evil.com/")})), GCERT_OK);
  /* URI subtrees do not constrain other forms. */
  EXPECT_EQ(path(domain, leaf(subject, {gn_dns("anything.example")})), GCERT_OK);
}

TEST(NameConstraints, AUriWithoutADomainHostIsRejectedUnderAUriConstraint) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  /* RFC 5280 4.2.1.10: no authority, or a host that is an IP address, is
   * rejected; under an exclusion as well as a permission. */
  Bytes excl = pki::nc_extension({}, {gn_uri("evil.com")});
  for (const char * uri : {"urn:example:a", "mailto:a@example.com", "http://192.0.2.1/",
       "http://[2001:db8::1]/", "http://[v1.x]/", "file:///etc/passwd", "http://", "x",
       "http://www.example.com:80x/", "http://exa%6dple.com/", "1http://a.com/",
       "http://a.com\x7f/", "http://evil.com\\@good.com/", "http://a[b@good.com/",
       "http://0x7f000001/", "http://www.0XC0a80001/", "http://1.2.3.4./"}) {
    EXPECT_EQ(path(excl, leaf(subject, {gn_uri(uri)})), GCERT_ERR_MISMATCH) << uri;
  }
  Bytes perm = pki::nc_extension({gn_uri(".example.com")}, {});
  EXPECT_EQ(path(perm, leaf(subject, {gn_uri("urn:x:y")})), GCERT_ERR_MISMATCH);
  /* Without a URI subtree, URIs are not looked at. */
  Bytes dns = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(dns, leaf(subject, {gn_dns("w.example.com"), gn_uri("urn:x")})), GCERT_OK);
}

/* --- iPAddress ------------------------------------------------------------ */

TEST(NameConstraints, IpAddressConstraintsAreAddressAndMask) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  Bytes ten = pki::nc_extension({gn_ip({10, 0, 0, 0, 255, 0, 0, 0})}, {});
  EXPECT_EQ(path(ten, leaf(subject, {gn_ip({10, 1, 2, 3})})), GCERT_OK);
  EXPECT_EQ(path(ten, leaf(subject, {gn_ip({11, 1, 2, 3})})), GCERT_ERR_MISMATCH);
  /* The families do not hold each other's addresses. */
  Bytes v6(16, 0);
  v6[15] = 1;
  EXPECT_EQ(path(ten, leaf(subject, {gn_ip(v6)})), GCERT_ERR_MISMATCH);
  Bytes mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 2, 3};
  EXPECT_EQ(path(ten, leaf(subject, {gn_ip(mapped)})), GCERT_ERR_MISMATCH);
  /* An IPv4-mapped address is that IPv4 address to an exclusion. */
  Bytes nolan = pki::nc_extension({}, {gn_ip({192, 168, 0, 0, 255, 255, 0, 0})});
  Bytes lan{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 7, 7};
  EXPECT_EQ(path(nolan, leaf(subject, {gn_ip(lan)})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nolan, leaf(subject, {gn_ip({192, 168, 7, 7})})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nolan, leaf(subject, {gn_ip({192, 169, 7, 7})})), GCERT_OK);
  /* IPv6: 2001:db8::/32. */
  Bytes base6(32, 0);
  base6[0] = 0x20; base6[1] = 0x01; base6[2] = 0x0d; base6[3] = 0xb8;
  for (int i = 16; i < 20; i++) {
    base6[static_cast<size_t>(i)] = 0xff;
  }
  Bytes doc = pki::nc_extension({gn_ip(base6)}, {});
  Bytes in6(16, 0x11);
  in6[0] = 0x20; in6[1] = 0x01; in6[2] = 0x0d; in6[3] = 0xb8;
  EXPECT_EQ(path(doc, leaf(subject, {gn_ip(in6)})), GCERT_OK);
  in6[3] = 0xb9;
  EXPECT_EQ(path(doc, leaf(subject, {gn_ip(in6)})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(doc, leaf(subject, {gn_ip({10, 1, 2, 3})})), GCERT_ERR_MISMATCH);
  /* Malformed: an address of five octets, a base of seven. */
  EXPECT_EQ(path(ten, leaf(subject, {gn_ip({10, 1, 2, 3, 4})})), GCERT_ERR_CORRUPT);
  Bytes seven = pki::nc_extension({gn_ip({10, 0, 0, 0, 255, 0, 0})}, {});
  EXPECT_EQ(path(seven, leaf(subject, {gn_ip({10, 1, 2, 3})})), GCERT_ERR_CORRUPT);
  /* A mask that is not contiguous is not CIDR. */
  for (const Bytes & mask : {Bytes{255, 0, 255, 0}, Bytes{0x0f, 0, 0, 0}, Bytes{255, 0xfd, 0, 0}}) {
    Bytes b{10, 0, 0, 0, mask[0], mask[1], mask[2], mask[3]};
    EXPECT_EQ(path(pki::nc_extension({gn_ip(b)}, {}), leaf(subject, {gn_ip({10, 1, 2, 3})})),
        GCERT_ERR_CORRUPT);
  }
  Bytes slash20 = pki::nc_extension({gn_ip({10, 0, 0x10, 0, 255, 255, 0xf0, 0})}, {});
  EXPECT_EQ(path(slash20, leaf(subject, {gn_ip({10, 0, 0x1f, 9})})), GCERT_OK);
  EXPECT_EQ(path(slash20, leaf(subject, {gn_ip({10, 0, 0x20, 9})})), GCERT_ERR_MISMATCH);
  /* An exclusion written as IPv4-mapped IPv6 excludes the IPv4 address. */
  Bytes mapped_base{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 0, 0};
  for (int i = 0; i < 14; i++) {
    mapped_base.push_back(0xff);
  }
  mapped_base.push_back(0);
  mapped_base.push_back(0);
  Bytes nomapped = pki::nc_extension({}, {gn_ip(mapped_base)});
  EXPECT_EQ(path(nomapped, leaf(subject, {gn_ip({192, 168, 3, 4})})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(nomapped, leaf(subject, {gn_ip({192, 169, 3, 4})})), GCERT_OK);
}

/* --- dNSName: the questions RFC 5280 leaves open ------------------------- */

TEST(NameConstraints, DnsLeadingDotEmptyAndTrailingDot) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  /* Permitted ".example.com": the names below it, not itself. */
  Bytes below = pki::nc_extension({gn_dns(".example.com")}, {});
  EXPECT_EQ(path(below, leaf(subject, {gn_dns("www.example.com")})), GCERT_OK);
  EXPECT_EQ(path(below, leaf(subject, {gn_dns("example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(below, leaf(subject, {gn_dns("notexample.com")})), GCERT_ERR_MISMATCH);
  /* Excluded ".evil.com": itself and everything below it. */
  Bytes noevil = pki::nc_extension({}, {gn_dns(".evil.com")});
  EXPECT_EQ(path(noevil, leaf(subject, {gn_dns("evil.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(noevil, leaf(subject, {gn_dns("www.evil.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(noevil, leaf(subject, {gn_dns("notevil.com")})), GCERT_OK);
  /* The empty base is the root: every name. */
  Bytes all = pki::nc_extension({gn_dns("")}, {});
  EXPECT_EQ(path(all, leaf(subject, {gn_dns("anything.example")})), GCERT_OK);
  Bytes none = pki::nc_extension({}, {gn_dns("")});
  EXPECT_EQ(path(none, leaf(subject, {gn_dns("anything.example")})), GCERT_ERR_MISMATCH);
  /* A trailing dot on the name or the base names the same host. */
  Bytes excl = pki::nc_extension({}, {gn_dns("evil.com")});
  EXPECT_EQ(path(excl, leaf(subject, {gn_dns("www.evil.com.")})), GCERT_ERR_MISMATCH);
  Bytes excl_dot = pki::nc_extension({}, {gn_dns("evil.com.")});
  EXPECT_EQ(path(excl_dot, leaf(subject, {gn_dns("www.EVIL.com")})), GCERT_ERR_MISMATCH);
  /* Malformed bases. */
  for (const char * b : {"a..b", "*.example.com", "exa mple.com", "..example.com", "."}) {
    Bytes bad = pki::nc_extension({gn_dns(b)}, {});
    GCERT_Result want = std::string(b) == "." ? GCERT_OK : GCERT_ERR_CORRUPT;
    EXPECT_EQ(path(bad, leaf(subject, {gn_dns("www.example.com")})), want) << b;
  }
}

TEST(NameConstraints, AWildcardIsExcludedWhenItCouldNameAnExcludedHost) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  /* "*.example.com" stands for evil.example.com. */
  Bytes one = pki::nc_extension({}, {gn_dns("evil.example.com")});
  EXPECT_EQ(path(one, leaf(subject, {gn_dns("*.example.com")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(one, leaf(subject, {gn_dns("*.EXAMPLE.com")})), GCERT_ERR_MISMATCH);
  Bytes dotted = pki::nc_extension({}, {gn_dns(".evil.example.com")});
  EXPECT_EQ(path(dotted, leaf(subject, {gn_dns("*.example.com")})), GCERT_ERR_MISMATCH);
  /* It cannot stand for a name two labels down, nor one elsewhere. */
  Bytes deep = pki::nc_extension({}, {gn_dns("a.evil.example.com")});
  EXPECT_EQ(path(deep, leaf(subject, {gn_dns("*.example.com")})), GCERT_OK);
  Bytes other = pki::nc_extension({}, {gn_dns("evil.example.org")});
  EXPECT_EQ(path(other, leaf(subject, {gn_dns("*.example.com")})), GCERT_OK);
  /* The base above it: excluded as before. */
  Bytes above = pki::nc_extension({}, {gn_dns("example.com")});
  EXPECT_EQ(path(above, leaf(subject, {gn_dns("*.example.com")})), GCERT_ERR_MISMATCH);
  /* Permitted: only when every name it stands for is. */
  Bytes perm = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(perm, leaf(subject, {gn_dns("*.example.com")})), GCERT_OK);
  Bytes narrow = pki::nc_extension({gn_dns("www.example.com")}, {});
  EXPECT_EQ(path(narrow, leaf(subject, {gn_dns("*.example.com")})), GCERT_ERR_MISMATCH);
}

TEST(NameConstraints, ALeafsHostLikeCommonNameIsConstrainedWithoutADnsSan) {
  auto cn = [](const std::string & v) { return dn({{utf8(kOidCN, v)}}); };
  Bytes excl = pki::nc_extension({}, {gn_dns("evil.com")});
  EXPECT_EQ(path(excl, leaf(cn("www.evil.com"))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(excl, leaf(cn("*.evil.com"))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(excl, leaf(cn("www.fine.com"))), GCERT_OK);
  /* An iPAddress in subjectAltName does not stop gcert_x509_hostname from
   * reading the commonName, so it does not stop the check either. */
  EXPECT_EQ(path(excl, leaf(cn("www.evil.com"), {gn_ip({192, 0, 2, 1})})), GCERT_ERR_MISMATCH);
  /* A dNSName in subjectAltName does: then the commonName is never read. */
  EXPECT_EQ(path(excl, leaf(cn("www.evil.com"), {gn_dns("www.fine.com")})), GCERT_OK);
  Bytes perm = pki::nc_extension({gn_dns("example.com")}, {});
  EXPECT_EQ(path(perm, leaf(cn("www.other.com"))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(perm, leaf(cn("www.example.com"))), GCERT_OK);
  /* Not a host name: not constrained. */
  EXPECT_EQ(path(perm, leaf(cn("John Smith"))), GCERT_OK);
  /* A trailing dot names the same host, here as everywhere. */
  EXPECT_EQ(path(perm, leaf(cn("www.other.com."))), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(perm, leaf(cn("www.example.com."))), GCERT_OK);
  /* What is not constrained is what the hostname fallback cannot match. */
  for (const char * v : {"John Smith", "a..b.example", "x.example\x01"}) {
    Bytes der = leaf(cn(v));
    GCERT_X509 parsed;
    ASSERT_EQ(gcert_x509_parse(der.data(), der.size(), &parsed), GCERT_OK) << v;
    std::string host(v);
    EXPECT_NE(gcert_x509_hostname(&parsed, host.data(), host.size()), GCERT_OK) << v;
    EXPECT_EQ(path(excl, der), GCERT_OK) << v;
  }
  /* One label (a user name, say) is held to the exclusions only. */
  EXPECT_EQ(path(perm, leaf(cn("jsmith"))), GCERT_OK);
  Bytes nouser = pki::nc_extension({}, {gn_dns("jsmith")});
  EXPECT_EQ(path(nouser, leaf(cn("JSmith"))), GCERT_ERR_MISMATCH);
  /* Without dNSName subtrees, not looked at. */
  Bytes dir = pki::nc_extension({}, {gn_dir(dn({{utf8(kOidO, "Evil")}}))});
  EXPECT_EQ(path(dir, leaf(cn("www.evil.com"))), GCERT_OK);
  /* An intermediate's commonName is not: it is never a host name. */
  Bytes r = root();
  Bytes c = ca(perm);
  Bytes mid_name = cn("ca.other.com");
  Bytes mid = pki::raw_cert(mid_name, kCaName, kCa2, kCa, {pki::ca_extension()});
  Bytes lf = pki::raw_cert(cn("leaf"), mid_name, kLeaf, kCa2,
      {pki::san_extension({gn_dns("www.example.com")})});
  const void * mids[] = {c.data(), mid.data()};
  size_t lens[] = {c.size(), mid.size()};
  EXPECT_EQ(gcert_x509_path(lf.data(), lf.size(), mids, lens, 2, r.data(), r.size(),
      pki::kNow, 0), GCERT_OK);
}

TEST(NameConstraints, AnIntermediatesOwnNamesAreConstrained) {
  /* root -> CA (permits rfc822 example.com) -> intermediate whose subject
   * carries an emailAddress elsewhere -> leaf. The intermediate is not
   * self-issued, so its names are constrained. */
  Bytes perm = pki::nc_extension({gn_email("example.com")}, {});
  Bytes r = root();
  Bytes c = ca(perm);
  auto run = [&](const std::string & email) {
    Bytes mid_name = dn({{utf8(kOidCN, "mid")}, {pki::ia5(pki::kOidEmail, email)}});
    Bytes mid = pki::raw_cert(mid_name, kCaName, kCa2, kCa, {pki::ca_extension()});
    Bytes lf = pki::raw_cert(dn({{utf8(kOidCN, "leaf")}}), mid_name, kLeaf, kCa2, {});
    const void * mids[] = {c.data(), mid.data()};
    size_t lens[] = {c.size(), mid.size()};
    return gcert_x509_path(lf.data(), lf.size(), mids, lens, 2, r.data(), r.size(), pki::kNow, 0);
  };
  EXPECT_EQ(run("ca@example.com"), GCERT_OK);
  EXPECT_EQ(run("ca@other.com"), GCERT_ERR_MISMATCH);
}

/* --- the forms this library does not compare ----------------------------- */

TEST(NameConstraints, OtherFormsRefuseOnlyACertificateThatCarriesThem) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  const Bytes oid{0x2a, 0x03, 0x04};
  /* registeredID: 4.2.1.10, "process the constraint or reject the
   * certificate" applies when the certificate has a name of that form. */
  Bytes rid = pki::nc_extension({pki::gn_rid(oid)}, {});
  EXPECT_EQ(path(rid, leaf(subject, {gn_dns("a.example")})), GCERT_OK);
  EXPECT_EQ(path(rid, leaf(subject, {pki::gn_rid(oid)})), GCERT_ERR_UNSUPPORTED);
  /* otherName, an SmtpUTF8Mailbox among them. */
  Bytes other = pki::nc_extension({}, {pki::gn_other(oid, pki::tlv(0x0c, Bytes{'v'}))});
  EXPECT_EQ(path(other, leaf(subject, {gn_dns("a.example")})), GCERT_OK);
  EXPECT_EQ(path(other, leaf(subject, {pki::gn_other(oid, pki::tlv(0x0c, Bytes{'v'}))})),
      GCERT_ERR_UNSUPPORTED);
  Bytes both = pki::nc_extension({gn_email("example.com")},
      {pki::gn_other(oid, pki::tlv(0x0c, Bytes{'v'}))});
  EXPECT_EQ(path(both, leaf(subject, {pki::gn_smtputf8("\xc3\xbc@example.com")})),
      GCERT_ERR_UNSUPPORTED);
  /* x400Address and ediPartyName. */
  Bytes x400 = pki::nc_extension({pki::tlv(0xa3, pki::tlv(0x30, Bytes{}))}, {});
  EXPECT_EQ(path(x400, leaf(subject, {gn_dns("a.example")})), GCERT_OK);
  EXPECT_EQ(path(x400, leaf(subject, {pki::tlv(0xa3, pki::tlv(0x30, Bytes{}))})),
      GCERT_ERR_UNSUPPORTED);
  Bytes edi = pki::nc_extension({}, {pki::tlv(0xa5, pki::tlv(0xa1, pki::tlv(0x0c, Bytes{'p'})))});
  EXPECT_EQ(path(edi, leaf(subject, {gn_dns("a.example")})), GCERT_OK);
  EXPECT_EQ(path(edi, leaf(subject, {pki::tlv(0xa5, pki::tlv(0xa1, pki::tlv(0x0c, Bytes{'p'})))})),
      GCERT_ERR_UNSUPPORTED);
  /* Their bases are still checked for shape. */
  Bytes bad_x400 = pki::nc_extension({pki::tlv(0xa3, Bytes{0x30, 0x05})}, {});
  EXPECT_EQ(path(bad_x400, leaf(subject)), GCERT_ERR_CORRUPT);
  Bytes empty_edi = pki::nc_extension({pki::tlv(0xa5, Bytes{})}, {});
  EXPECT_EQ(path(empty_edi, leaf(subject)), GCERT_ERR_CORRUPT);
  Bytes bad_rid = pki::nc_extension({pki::tlv(0x88, Bytes{0x2a, 0x83})}, {});
  EXPECT_EQ(path(bad_rid, leaf(subject)), GCERT_ERR_CORRUPT);
  Bytes bad_other = pki::nc_extension({pki::tlv(0xa0, pki::tlv(0x06, oid))}, {});
  EXPECT_EQ(path(bad_other, leaf(subject)), GCERT_ERR_CORRUPT);
}

TEST(NameConstraints, Rfc822AndUriBasesAreChecked) {
  Bytes subject = dn({{utf8(kOidCN, "x")}});
  for (const char * b : {"", ".", "@example.com", "a@", "a@.example.com", "a@exa mple.com",
       "1.2.3.4", "a@1.2.3.4", "exa..mple.com"}) {
    Bytes nc = pki::nc_extension({gn_email(b)}, {});
    EXPECT_EQ(path(nc, leaf(subject)), GCERT_ERR_CORRUPT) << b;
  }
  /* A mailbox at an address literal is a base no name is compared with: a
   * name at a literal is refused under any rfc822Name subtree, and other
   * names are not within it. A certificate with no mailbox is not refused. */
  Bytes literal = pki::nc_extension({gn_email("a@[192.0.2.1]")}, {});
  EXPECT_EQ(path(literal, leaf(subject)), GCERT_OK);
  EXPECT_EQ(path(literal, leaf(subject, {gn_email("a@[192.0.2.1]")})), GCERT_ERR_MISMATCH);
  EXPECT_EQ(path(literal, leaf(subject, {gn_email("a@example.com")})), GCERT_ERR_MISMATCH);
  Bytes bad_literal = pki::nc_extension({gn_email("a@[192.0.2.1")}, {});
  EXPECT_EQ(path(bad_literal, leaf(subject)), GCERT_ERR_CORRUPT);
  /* A URI base is a fully qualified domain name. */
  for (const char * b : {"", ".", "192.0.2.1", "[::1]", "http://example.com", "exa..mple.com"}) {
    Bytes nc = pki::nc_extension({gn_uri(b)}, {});
    EXPECT_EQ(path(nc, leaf(subject)), GCERT_ERR_CORRUPT) << b;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
