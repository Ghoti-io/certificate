/**
 * @file
 *
 * The NIST Public Key Interoperability Test Suite (PKITS), sections 4.3
 * (verifying name chaining) and 4.13 (name constraints), run through
 * gcert_x509_path, and the section 4.3 CRLs through gcert_crl_check.
 *
 * The data is fetched and checked by tools/pkits/fetch.sh; without it every
 * test here fails, naming the script, rather than skipping. The paths are
 * the ones PKITS lists, from TrustAnchorRootCertificate down to the end
 * entity, validated at 2011-06-01, inside every certificate's validity.
 *
 * PKITS's own expectations are "valid" or "invalid". Rows whose constraints
 * are rfc822Name or uniformResourceIdentifier forms are refused with
 * GCERT_ERR_UNSUPPORTED whatever PKITS expects, because gcert_x509_path
 * applies only the directoryName and dNSName forms and refuses a
 * certificate under any other form rather than ignore it; those rows are
 * declared below with that result, so a change in either direction shows.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

/* 2011-06-01 00:00:00 UTC. */
constexpr int64_t kWhen = 1306886400;

std::string pkits_dir() {
  const char * env = std::getenv("GCERT_PKITS_DATA");
  if (env != nullptr && env[0] != '\0') {
    return std::string(env);
  }
  return gsectest::data_dir() + "/../../tools/pkits/data";
}

bool load(const std::string & path, Bytes & out) {
  std::ifstream in(path, std::ios::binary);
  if (!in.good()) {
    return false;
  }
  out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  return !out.empty();
}

Bytes cert(const std::string & name) {
  Bytes out;
  EXPECT_TRUE(load(pkits_dir() + "/certs/" + name, out))
      << pkits_dir() << "/certs/" << name
      << " is missing: run tools/pkits/fetch.sh (it needs the network once)";
  return out;
}

Bytes crl(const std::string & name) {
  Bytes out;
  EXPECT_TRUE(load(pkits_dir() + "/crls/" + name, out))
      << pkits_dir() << "/crls/" << name
      << " is missing: run tools/pkits/fetch.sh (it needs the network once)";
  return out;
}

struct Row {
  const char * id;          ///< The PKITS section.
  bool valid;               ///< What PKITS expects.
  GCERT_Result want;        ///< What gcert_x509_path returns.
  std::vector<const char *> mids;  ///< Intermediates, anchor's end first.
  const char * leaf;
};

const char * const kAnchor = "TrustAnchorRootCertificate.crt";

const GCERT_Result OK = GCERT_OK;
const GCERT_Result NO = GCERT_ERR_MISMATCH;
const GCERT_Result UNS = GCERT_ERR_UNSUPPORTED;

const std::vector<Row> & rows() {
  static const std::vector<Row> r = {
    /* 4.3: verifying name chaining. */
    {"4.3.1", false, NO, {"GoodCACert.crt"}, "InvalidNameChainingTest1EE.crt"},
    {"4.3.2", false, NO, {"NameOrderingCACert.crt"}, "InvalidNameChainingOrderTest2EE.crt"},
    {"4.3.3", true, OK, {"GoodCACert.crt"}, "ValidNameChainingWhitespaceTest3EE.crt"},
    {"4.3.4", true, OK, {"GoodCACert.crt"}, "ValidNameChainingWhitespaceTest4EE.crt"},
    {"4.3.5", true, OK, {"GoodCACert.crt"}, "ValidNameChainingCapitalizationTest5EE.crt"},
    {"4.3.6", true, OK, {"UIDCACert.crt"}, "ValidNameUIDsTest6EE.crt"},
    {"4.3.7", true, OK, {"RFC3280MandatoryAttributeTypesCACert.crt"},
        "ValidRFC3280MandatoryAttributeTypesTest7EE.crt"},
    {"4.3.8", true, OK, {"RFC3280OptionalAttributeTypesCACert.crt"},
        "ValidRFC3280OptionalAttributeTypesTest8EE.crt"},
    {"4.3.9", true, OK, {"UTF8StringEncodedNamesCACert.crt"},
        "ValidUTF8StringEncodedNamesTest9EE.crt"},
    {"4.3.10", true, OK, {"RolloverfromPrintableStringtoUTF8StringCACert.crt"},
        "ValidRolloverfromPrintableStringtoUTF8StringTest10EE.crt"},
    {"4.3.11", true, OK, {"UTF8StringCaseInsensitiveMatchCACert.crt"},
        "ValidUTF8StringCaseInsensitiveMatchTest11EE.crt"},
    /* 4.13: name constraints. */
    {"4.13.1", true, OK, {"nameConstraintsDN1CACert.crt"}, "ValidDNnameConstraintsTest1EE.crt"},
    {"4.13.2", false, NO, {"nameConstraintsDN1CACert.crt"}, "InvalidDNnameConstraintsTest2EE.crt"},
    {"4.13.3", false, NO, {"nameConstraintsDN1CACert.crt"}, "InvalidDNnameConstraintsTest3EE.crt"},
    {"4.13.4", true, OK, {"nameConstraintsDN1CACert.crt"}, "ValidDNnameConstraintsTest4EE.crt"},
    {"4.13.5", true, OK, {"nameConstraintsDN2CACert.crt"}, "ValidDNnameConstraintsTest5EE.crt"},
    {"4.13.6", true, OK, {"nameConstraintsDN3CACert.crt"}, "ValidDNnameConstraintsTest6EE.crt"},
    {"4.13.7", false, NO, {"nameConstraintsDN3CACert.crt"}, "InvalidDNnameConstraintsTest7EE.crt"},
    {"4.13.8", false, NO, {"nameConstraintsDN4CACert.crt"}, "InvalidDNnameConstraintsTest8EE.crt"},
    {"4.13.9", false, NO, {"nameConstraintsDN4CACert.crt"}, "InvalidDNnameConstraintsTest9EE.crt"},
    {"4.13.10", false, NO, {"nameConstraintsDN5CACert.crt"}, "InvalidDNnameConstraintsTest10EE.crt"},
    {"4.13.11", true, OK, {"nameConstraintsDN5CACert.crt"}, "ValidDNnameConstraintsTest11EE.crt"},
    {"4.13.12", false, NO, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA1Cert.crt"},
        "InvalidDNnameConstraintsTest12EE.crt"},
    {"4.13.13", false, NO, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA2Cert.crt"},
        "InvalidDNnameConstraintsTest13EE.crt"},
    {"4.13.14", true, OK, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA2Cert.crt"},
        "ValidDNnameConstraintsTest14EE.crt"},
    {"4.13.15", false, NO, {"nameConstraintsDN3CACert.crt", "nameConstraintsDN3subCA1Cert.crt"},
        "InvalidDNnameConstraintsTest15EE.crt"},
    {"4.13.16", false, NO, {"nameConstraintsDN3CACert.crt", "nameConstraintsDN3subCA1Cert.crt"},
        "InvalidDNnameConstraintsTest16EE.crt"},
    {"4.13.17", false, NO, {"nameConstraintsDN3CACert.crt", "nameConstraintsDN3subCA2Cert.crt"},
        "InvalidDNnameConstraintsTest17EE.crt"},
    {"4.13.18", true, OK, {"nameConstraintsDN3CACert.crt", "nameConstraintsDN3subCA2Cert.crt"},
        "ValidDNnameConstraintsTest18EE.crt"},
    {"4.13.19", true, OK, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1SelfIssuedCACert.crt"},
        "ValidDNnameConstraintsTest19EE.crt"},
    {"4.13.20", false, NO, {"nameConstraintsDN1CACert.crt"}, "InvalidDNnameConstraintsTest20EE.crt"},
    {"4.13.21", true, UNS, {"nameConstraintsRFC822CA1Cert.crt"}, "ValidRFC822nameConstraintsTest21EE.crt"},
    {"4.13.22", false, UNS, {"nameConstraintsRFC822CA1Cert.crt"}, "InvalidRFC822nameConstraintsTest22EE.crt"},
    {"4.13.23", true, UNS, {"nameConstraintsRFC822CA2Cert.crt"}, "ValidRFC822nameConstraintsTest23EE.crt"},
    {"4.13.24", false, UNS, {"nameConstraintsRFC822CA2Cert.crt"}, "InvalidRFC822nameConstraintsTest24EE.crt"},
    {"4.13.25", true, UNS, {"nameConstraintsRFC822CA3Cert.crt"}, "ValidRFC822nameConstraintsTest25EE.crt"},
    {"4.13.26", false, UNS, {"nameConstraintsRFC822CA3Cert.crt"}, "InvalidRFC822nameConstraintsTest26EE.crt"},
    {"4.13.27", true, UNS, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "ValidDNandRFC822nameConstraintsTest27EE.crt"},
    {"4.13.28", false, UNS, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "InvalidDNandRFC822nameConstraintsTest28EE.crt"},
    {"4.13.29", false, UNS, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "InvalidDNandRFC822nameConstraintsTest29EE.crt"},
    {"4.13.30", true, OK, {"nameConstraintsDNS1CACert.crt"}, "ValidDNSnameConstraintsTest30EE.crt"},
    {"4.13.31", false, NO, {"nameConstraintsDNS1CACert.crt"}, "InvalidDNSnameConstraintsTest31EE.crt"},
    {"4.13.32", true, OK, {"nameConstraintsDNS2CACert.crt"}, "ValidDNSnameConstraintsTest32EE.crt"},
    {"4.13.33", false, NO, {"nameConstraintsDNS2CACert.crt"}, "InvalidDNSnameConstraintsTest33EE.crt"},
    {"4.13.34", true, UNS, {"nameConstraintsURI1CACert.crt"}, "ValidURInameConstraintsTest34EE.crt"},
    {"4.13.35", false, UNS, {"nameConstraintsURI1CACert.crt"}, "InvalidURInameConstraintsTest35EE.crt"},
    {"4.13.36", true, UNS, {"nameConstraintsURI2CACert.crt"}, "ValidURInameConstraintsTest36EE.crt"},
    {"4.13.37", false, UNS, {"nameConstraintsURI2CACert.crt"}, "InvalidURInameConstraintsTest37EE.crt"},
    {"4.13.38", false, NO, {"nameConstraintsDNS1CACert.crt"}, "InvalidDNSnameConstraintsTest38EE.crt"},
  };
  return r;
}

GCERT_Result run(const Row & row) {
  Bytes anchor = cert(kAnchor);
  Bytes leaf = cert(row.leaf);
  std::vector<Bytes> mids;
  for (const char * m : row.mids) {
    mids.push_back(cert(m));
  }
  std::vector<const void *> ptrs;
  std::vector<size_t> lens;
  for (const Bytes & m : mids) {
    ptrs.push_back(m.data());
    lens.push_back(m.size());
  }
  return gcert_x509_path(leaf.data(), leaf.size(), ptrs.data(), lens.data(), mids.size(),
      anchor.data(), anchor.size(), kWhen, 0);
}

}  // namespace

TEST(Pkits, TheDataIsPresent) {
  Bytes anchor;
  ASSERT_TRUE(load(pkits_dir() + "/certs/" + kAnchor, anchor))
      << "PKITS is not in " << pkits_dir()
      << ": run tools/pkits/fetch.sh (it needs the network once)";
}

TEST(Pkits, NameChainingAndNameConstraints) {
  size_t valid = 0;
  size_t invalid = 0;
  for (const Row & row : rows()) {
    GCERT_Result got = run(row);
    EXPECT_EQ(got, row.want) << row.id << " " << row.leaf << ": " << gcert_result_string(got);
    /* Never accept what PKITS refuses, whatever the reason. */
    if (!row.valid) {
      EXPECT_NE(got, GCERT_OK) << row.id;
      invalid++;
    } else {
      valid++;
    }
  }
  EXPECT_EQ(valid + invalid, 49u);
}

/* The section 4.3 lists, checked against the certificates each path holds:
 * the anchor's list against the intermediate and the intermediate's list
 * against the end entity. The lists name their issuers in the encodings the
 * tests are about (the rollover's list is a UTF8String issuer over a
 * certificate that was PrintableString-named, the whitespace and
 * capitalization tests' certificates name GoodCA differently from its
 * list), so the issuer is matched by name, not by bytes. */
TEST(Pkits, SectionFourThreeListsMatchTheirIssuersByName) {
  struct Link {
    const char * id;
    const char * issuer;
    const char * subject;
    const char * list;
  };
  const Link links[] = {
    {"4.3.3", "GoodCACert.crt", "ValidNameChainingWhitespaceTest3EE.crt", "GoodCACRL.crl"},
    {"4.3.4", "GoodCACert.crt", "ValidNameChainingWhitespaceTest4EE.crt", "GoodCACRL.crl"},
    {"4.3.5", "GoodCACert.crt", "ValidNameChainingCapitalizationTest5EE.crt", "GoodCACRL.crl"},
    {"4.3.6", "UIDCACert.crt", "ValidNameUIDsTest6EE.crt", "UIDCACRL.crl"},
    {"4.3.7", "RFC3280MandatoryAttributeTypesCACert.crt",
        "ValidRFC3280MandatoryAttributeTypesTest7EE.crt", "RFC3280MandatoryAttributeTypesCACRL.crl"},
    {"4.3.8", "RFC3280OptionalAttributeTypesCACert.crt",
        "ValidRFC3280OptionalAttributeTypesTest8EE.crt", "RFC3280OptionalAttributeTypesCACRL.crl"},
    {"4.3.9", "UTF8StringEncodedNamesCACert.crt", "ValidUTF8StringEncodedNamesTest9EE.crt",
        "UTF8StringEncodedNamesCACRL.crl"},
    {"4.3.10", "RolloverfromPrintableStringtoUTF8StringCACert.crt",
        "ValidRolloverfromPrintableStringtoUTF8StringTest10EE.crt",
        "RolloverfromPrintableStringtoUTF8StringCACRL.crl"},
    {"4.3.11", "UTF8StringCaseInsensitiveMatchCACert.crt",
        "ValidUTF8StringCaseInsensitiveMatchTest11EE.crt", "UTF8StringCaseInsensitiveMatchCACRL.crl"},
  };
  for (const Link & l : links) {
    Bytes anchor_der = cert(kAnchor);
    Bytes issuer_der = cert(l.issuer);
    Bytes subject_der = cert(l.subject);
    Bytes anchor_list = crl("TrustAnchorRootCRL.crl");
    Bytes issuer_list = crl(l.list);
    GCERT_X509 anchor;
    GCERT_X509 issuer;
    GCERT_X509 subject;
    GCERT_Crl alist;
    GCERT_Crl ilist;
    ASSERT_EQ(gcert_x509_parse(anchor_der.data(), anchor_der.size(), &anchor), GCERT_OK) << l.id;
    ASSERT_EQ(gcert_x509_parse(issuer_der.data(), issuer_der.size(), &issuer), GCERT_OK) << l.id;
    ASSERT_EQ(gcert_x509_parse(subject_der.data(), subject_der.size(), &subject), GCERT_OK) << l.id;
    ASSERT_EQ(gcert_crl_parse(anchor_list.data(), anchor_list.size(), &alist), GCERT_OK) << l.id;
    ASSERT_EQ(gcert_crl_parse(issuer_list.data(), issuer_list.size(), &ilist), GCERT_OK) << l.id;
    GCERT_Revocation out;
    ASSERT_EQ(gcert_crl_check(&alist, &anchor, &issuer, kWhen, nullptr, &out), GCERT_OK) << l.id;
    EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD) << l.id << " anchor list, reason " << out.reason;
    ASSERT_EQ(gcert_crl_check(&ilist, &issuer, &subject, kWhen, nullptr, &out), GCERT_OK) << l.id;
    EXPECT_EQ(out.status, GCERT_REVOCATION_GOOD) << l.id << " " << l.list << ", reason " << out.reason;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
