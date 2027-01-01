/**
 * @file
 *
 * The NIST Public Key Interoperability Test Suite (PKITS), sections 4.3
 * (verifying name chaining) and 4.13 (name constraints), run through
 * gcert_x509_path; sections 4.8 to 4.12 (certificate policies) through
 * gcert_x509_path_policy with each sub-test's initial inputs; and the
 * CRLs of section 4.3 and sections 4.4 (CRLs), 4.14 (distribution points)
 * and 4.15 (delta CRLs) through gcert_crl_check.
 *
 * The data is fetched and checked by tools/pkits/fetch.sh; without it every
 * test here fails, naming the script, rather than skipping. The paths are
 * the ones PKITS lists, from TrustAnchorRootCertificate down to the end
 * entity, validated at 2011-06-01, inside every certificate's validity.
 *
 * PKITS's own expectations are "valid" or "invalid", and every row here
 * gets the one PKITS gives: the directoryName, dNSName, rfc822Name (in
 * subjectAltName and in the subject's emailAddress) and
 * uniformResourceIdentifier forms are all applied. An invalid row must be
 * refused as a constraint violation (GCERT_ERR_MISMATCH), not for some
 * other reason.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <set>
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
    {"4.13.21", true, OK, {"nameConstraintsRFC822CA1Cert.crt"}, "ValidRFC822nameConstraintsTest21EE.crt"},
    {"4.13.22", false, NO, {"nameConstraintsRFC822CA1Cert.crt"}, "InvalidRFC822nameConstraintsTest22EE.crt"},
    {"4.13.23", true, OK, {"nameConstraintsRFC822CA2Cert.crt"}, "ValidRFC822nameConstraintsTest23EE.crt"},
    {"4.13.24", false, NO, {"nameConstraintsRFC822CA2Cert.crt"}, "InvalidRFC822nameConstraintsTest24EE.crt"},
    {"4.13.25", true, OK, {"nameConstraintsRFC822CA3Cert.crt"}, "ValidRFC822nameConstraintsTest25EE.crt"},
    {"4.13.26", false, NO, {"nameConstraintsRFC822CA3Cert.crt"}, "InvalidRFC822nameConstraintsTest26EE.crt"},
    {"4.13.27", true, OK, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "ValidDNandRFC822nameConstraintsTest27EE.crt"},
    {"4.13.28", false, NO, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "InvalidDNandRFC822nameConstraintsTest28EE.crt"},
    {"4.13.29", false, NO, {"nameConstraintsDN1CACert.crt", "nameConstraintsDN1subCA3Cert.crt"},
        "InvalidDNandRFC822nameConstraintsTest29EE.crt"},
    {"4.13.30", true, OK, {"nameConstraintsDNS1CACert.crt"}, "ValidDNSnameConstraintsTest30EE.crt"},
    {"4.13.31", false, NO, {"nameConstraintsDNS1CACert.crt"}, "InvalidDNSnameConstraintsTest31EE.crt"},
    {"4.13.32", true, OK, {"nameConstraintsDNS2CACert.crt"}, "ValidDNSnameConstraintsTest32EE.crt"},
    {"4.13.33", false, NO, {"nameConstraintsDNS2CACert.crt"}, "InvalidDNSnameConstraintsTest33EE.crt"},
    {"4.13.34", true, OK, {"nameConstraintsURI1CACert.crt"}, "ValidURInameConstraintsTest34EE.crt"},
    {"4.13.35", false, NO, {"nameConstraintsURI1CACert.crt"}, "InvalidURInameConstraintsTest35EE.crt"},
    {"4.13.36", true, OK, {"nameConstraintsURI2CACert.crt"}, "ValidURInameConstraintsTest36EE.crt"},
    {"4.13.37", false, NO, {"nameConstraintsURI2CACert.crt"}, "InvalidURInameConstraintsTest37EE.crt"},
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

/* --- 4.3 lists, 4.4, 4.14, 4.15: CRLs -------------------------------------
 *
 * Each row is a path and the lists that go with it: every list PKITS
 * supplies for a CA on the path, for a CRL issuer a distribution point
 * names, and the anchor's. The path is validated with gcert_x509_path, and
 * then every certificate on it but the anchor is checked with
 * gcert_crl_check against all of the row's lists, its issuer being the
 * certificate before it, with the anchor, the path and the row's other
 * certificates (the CRL signers PKITS supplies) as what a CRL issuer's path
 * may be built from. A row is valid when the path validates and every
 * certificate is good.
 *
 * Each row also records how it ends, so that an invalid row refused for the
 * wrong reason fails: "good"; "path <result>" when gcert_x509_path refuses
 * it; or "revoked N" / "unusable <reason> N" for the first certificate from
 * the anchor's end that is not good, N counting from 1 at the certificate
 * the anchor issued. The 4.3 rows are the name chaining tests' lists, whose
 * issuers are named in the encodings those tests are about, so the issuer is
 * matched by name, not by bytes. */

namespace {

struct CrlRow {
  const char * id;
  bool valid;                        ///< What PKITS expects.
  std::vector<const char *> mids;    ///< Intermediates, anchor's end first.
  const char * leaf;
  std::vector<const char *> crls;    ///< The candidate lists.
  std::vector<const char *> extra;   ///< Other certificates: CRL signers.
  const char * ends;                 ///< How the row ends (above).
};

const std::vector<CrlRow> & crl_rows() {
  static const std::vector<CrlRow> r = {
    {"4.3.3", true, {"GoodCACert.crt"}, "ValidNameChainingWhitespaceTest3EE.crt",
        {"GoodCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.4", true, {"GoodCACert.crt"}, "ValidNameChainingWhitespaceTest4EE.crt",
        {"GoodCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.5", true, {"GoodCACert.crt"}, "ValidNameChainingCapitalizationTest5EE.crt",
        {"GoodCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.6", true, {"UIDCACert.crt"}, "ValidNameUIDsTest6EE.crt",
        {"UIDCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.7", true, {"RFC3280MandatoryAttributeTypesCACert.crt"},
        "ValidRFC3280MandatoryAttributeTypesTest7EE.crt",
        {"RFC3280MandatoryAttributeTypesCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.8", true, {"RFC3280OptionalAttributeTypesCACert.crt"},
        "ValidRFC3280OptionalAttributeTypesTest8EE.crt",
        {"RFC3280OptionalAttributeTypesCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.9", true, {"UTF8StringEncodedNamesCACert.crt"},
        "ValidUTF8StringEncodedNamesTest9EE.crt",
        {"UTF8StringEncodedNamesCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.3.10", true, {"RolloverfromPrintableStringtoUTF8StringCACert.crt"},
        "ValidRolloverfromPrintableStringtoUTF8StringTest10EE.crt",
        {"RolloverfromPrintableStringtoUTF8StringCACRL.crl", "TrustAnchorRootCRL.crl"}, {},
        "good"},
    {"4.3.11", true, {"UTF8StringCaseInsensitiveMatchCACert.crt"},
        "ValidUTF8StringCaseInsensitiveMatchTest11EE.crt",
        {"UTF8StringCaseInsensitiveMatchCACRL.crl", "TrustAnchorRootCRL.crl"}, {}, "good"},
    {"4.4.1", false, {"NoCRLCACert.crt"},
        "InvalidMissingCRLTest1EE.crt",
        {"TrustAnchorRootCRL.crl"},
        {}, "unusable wrong-issuer 2"},
    {"4.4.2", false, {"GoodCACert.crt", "RevokedsubCACert.crt"},
        "InvalidRevokedCATest2EE.crt",
        {"GoodCACRL.crl", "RevokedsubCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "revoked 2"},
    {"4.4.3", false, {"GoodCACert.crt"},
        "InvalidRevokedEETest3EE.crt",
        {"GoodCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "revoked 2"},
    /* PKITS made this CRL's signature bad in part by declaring one unused bit
     * in its BIT STRING, so it is refused before it is verified. */
    {"4.4.4", false, {"BadCRLSignatureCACert.crt"},
        "InvalidBadCRLSignatureTest4EE.crt",
        {"BadCRLSignatureCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "parse BadCRLSignatureCACRL.crl Corrupt input"},
    {"4.4.5", false, {"BadCRLIssuerNameCACert.crt"},
        "InvalidBadCRLIssuerNameTest5EE.crt",
        {"BadCRLIssuerNameCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "unusable wrong-issuer 2"},
    {"4.4.6", false, {"WrongCRLCACert.crt"},
        "InvalidWrongCRLTest6EE.crt",
        {"TrustAnchorRootCRL.crl", "WrongCRLCACRL.crl"},
        {}, "unusable wrong-issuer 2"},
    {"4.4.7", true, {"TwoCRLsCACert.crt"},
        "ValidTwoCRLsTest7EE.crt",
        {"TrustAnchorRootCRL.crl", "TwoCRLsCABadCRL.crl", "TwoCRLsCAGoodCRL.crl"},
        {}, "good"},
    {"4.4.8", false, {"UnknownCRLEntryExtensionCACert.crt"},
        "InvalidUnknownCRLEntryExtensionTest8EE.crt",
        {"TrustAnchorRootCRL.crl", "UnknownCRLEntryExtensionCACRL.crl"},
        {}, "unusable malformed 2"},
    {"4.4.9", false, {"UnknownCRLExtensionCACert.crt"},
        "InvalidUnknownCRLExtensionTest9EE.crt",
        {"TrustAnchorRootCRL.crl", "UnknownCRLExtensionCACRL.crl"},
        {}, "unusable malformed 2"},
    {"4.4.10", false, {"UnknownCRLExtensionCACert.crt"},
        "InvalidUnknownCRLExtensionTest10EE.crt",
        {"TrustAnchorRootCRL.crl", "UnknownCRLExtensionCACRL.crl"},
        {}, "unusable malformed 2"},
    {"4.4.11", false, {"OldCRLnextUpdateCACert.crt"},
        "InvalidOldCRLnextUpdateTest11EE.crt",
        {"OldCRLnextUpdateCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "unusable stale 2"},
    {"4.4.12", false, {"pre2000CRLnextUpdateCACert.crt"},
        "Invalidpre2000CRLnextUpdateTest12EE.crt",
        {"TrustAnchorRootCRL.crl", "pre2000CRLnextUpdateCACRL.crl"},
        {}, "unusable stale 2"},
    {"4.4.13", true, {"GeneralizedTimeCRLnextUpdateCACert.crt"},
        "ValidGeneralizedTimeCRLnextUpdateTest13EE.crt",
        {"GeneralizedTimeCRLnextUpdateCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "good"},
    {"4.4.14", true, {"NegativeSerialNumberCACert.crt"},
        "ValidNegativeSerialNumberTest14EE.crt",
        {"NegativeSerialNumberCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "good"},
    {"4.4.15", false, {"NegativeSerialNumberCACert.crt"},
        "InvalidNegativeSerialNumberTest15EE.crt",
        {"NegativeSerialNumberCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "path Corrupt input"},
    {"4.4.16", true, {"LongSerialNumberCACert.crt"},
        "ValidLongSerialNumberTest16EE.crt",
        {"LongSerialNumberCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "good"},
    {"4.4.17", true, {"LongSerialNumberCACert.crt"},
        "ValidLongSerialNumberTest17EE.crt",
        {"LongSerialNumberCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "good"},
    {"4.4.18", false, {"LongSerialNumberCACert.crt"},
        "InvalidLongSerialNumberTest18EE.crt",
        {"LongSerialNumberCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "revoked 2"},
    {"4.4.19", true, {"SeparateCertificateandCRLKeysCertificateSigningCACert.crt"},
        "ValidSeparateCertificateandCRLKeysTest19EE.crt",
        {"SeparateCertificateandCRLKeysCRL.crl", "TrustAnchorRootCRL.crl"},
        {"SeparateCertificateandCRLKeysCRLSigningCert.crt"}, "good"},
    {"4.4.20", false, {"SeparateCertificateandCRLKeysCertificateSigningCACert.crt"},
        "InvalidSeparateCertificateandCRLKeysTest20EE.crt",
        {"SeparateCertificateandCRLKeysCRL.crl", "TrustAnchorRootCRL.crl"},
        {"SeparateCertificateandCRLKeysCRLSigningCert.crt"}, "revoked 2"},
    {"4.4.21", false, {"SeparateCertificateandCRLKeysCA2CertificateSigningCACert.crt"},
        "InvalidSeparateCertificateandCRLKeysTest21EE.crt",
        {"SeparateCertificateandCRLKeysCA2CRL.crl", "TrustAnchorRootCRL.crl"},
        {"SeparateCertificateandCRLKeysCA2CRLSigningCert.crt"}, "unusable signer 2"},
    {"4.14.1", true, {"distributionPoint1CACert.crt"},
        "ValiddistributionPointTest1EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint1CACRL.crl"},
        {}, "good"},
    {"4.14.2", false, {"distributionPoint1CACert.crt"},
        "InvaliddistributionPointTest2EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint1CACRL.crl"},
        {}, "revoked 2"},
    {"4.14.3", false, {"distributionPoint1CACert.crt"},
        "InvaliddistributionPointTest3EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint1CACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.4", true, {"distributionPoint1CACert.crt"},
        "ValiddistributionPointTest4EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint1CACRL.crl"},
        {}, "good"},
    {"4.14.5", true, {"distributionPoint2CACert.crt"},
        "ValiddistributionPointTest5EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint2CACRL.crl"},
        {}, "good"},
    {"4.14.6", false, {"distributionPoint2CACert.crt"},
        "InvaliddistributionPointTest6EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint2CACRL.crl"},
        {}, "revoked 2"},
    {"4.14.7", true, {"distributionPoint2CACert.crt"},
        "ValiddistributionPointTest7EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint2CACRL.crl"},
        {}, "good"},
    {"4.14.8", false, {"distributionPoint2CACert.crt"},
        "InvaliddistributionPointTest8EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint2CACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.9", false, {"distributionPoint2CACert.crt"},
        "InvaliddistributionPointTest9EE.crt",
        {"TrustAnchorRootCRL.crl", "distributionPoint2CACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.10", true, {"NoissuingDistributionPointCACert.crt"},
        "ValidNoissuingDistributionPointTest10EE.crt",
        {"NoissuingDistributionPointCACRL.crl", "TrustAnchorRootCRL.crl"},
        {}, "good"},
    {"4.14.11", false, {"onlyContainsUserCertsCACert.crt"},
        "InvalidonlyContainsUserCertsTest11EE.crt",
        {"TrustAnchorRootCRL.crl", "onlyContainsUserCertsCACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.12", false, {"onlyContainsCACertsCACert.crt"},
        "InvalidonlyContainsCACertsTest12EE.crt",
        {"TrustAnchorRootCRL.crl", "onlyContainsCACertsCACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.13", true, {"onlyContainsCACertsCACert.crt"},
        "ValidonlyContainsCACertsTest13EE.crt",
        {"TrustAnchorRootCRL.crl", "onlyContainsCACertsCACRL.crl"},
        {}, "good"},
    {"4.14.14", false, {"onlyContainsAttributeCertsCACert.crt"},
        "InvalidonlyContainsAttributeCertsTest14EE.crt",
        {"TrustAnchorRootCRL.crl", "onlyContainsAttributeCertsCACRL.crl"},
        {}, "unusable scope 2"},
    {"4.14.15", false, {"onlySomeReasonsCA1Cert.crt"},
        "InvalidonlySomeReasonsTest15EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA1compromiseCRL.crl", "onlySomeReasonsCA1otherreasonsCRL.crl"},
        {}, "revoked 2"},
    {"4.14.16", false, {"onlySomeReasonsCA1Cert.crt"},
        "InvalidonlySomeReasonsTest16EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA1compromiseCRL.crl", "onlySomeReasonsCA1otherreasonsCRL.crl"},
        {}, "revoked 2"},
    {"4.14.17", false, {"onlySomeReasonsCA2Cert.crt"},
        "InvalidonlySomeReasonsTest17EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA2CRL1.crl", "onlySomeReasonsCA2CRL2.crl"},
        {}, "unusable reasons 2"},
    {"4.14.18", true, {"onlySomeReasonsCA3Cert.crt"},
        "ValidonlySomeReasonsTest18EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA3compromiseCRL.crl", "onlySomeReasonsCA3otherreasonsCRL.crl"},
        {}, "good"},
    {"4.14.19", true, {"onlySomeReasonsCA4Cert.crt"},
        "ValidonlySomeReasonsTest19EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA4compromiseCRL.crl", "onlySomeReasonsCA4otherreasonsCRL.crl"},
        {}, "good"},
    {"4.14.20", false, {"onlySomeReasonsCA4Cert.crt"},
        "InvalidonlySomeReasonsTest20EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA4compromiseCRL.crl", "onlySomeReasonsCA4otherreasonsCRL.crl"},
        {}, "revoked 2"},
    {"4.14.21", false, {"onlySomeReasonsCA4Cert.crt"},
        "InvalidonlySomeReasonsTest21EE.crt",
        {"TrustAnchorRootCRL.crl", "onlySomeReasonsCA4compromiseCRL.crl", "onlySomeReasonsCA4otherreasonsCRL.crl"},
        {}, "revoked 2"},
    {"4.14.22", true, {"indirectCRLCA1Cert.crt"},
        "ValidIDPwithindirectCRLTest22EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA1CRL.crl"},
        {}, "good"},
    {"4.14.23", false, {"indirectCRLCA1Cert.crt"},
        "InvalidIDPwithindirectCRLTest23EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA1CRL.crl"},
        {}, "revoked 2"},
    {"4.14.24", true, {"indirectCRLCA2Cert.crt"},
        "ValidIDPwithindirectCRLTest24EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA1CRL.crl"},
        {"indirectCRLCA1Cert.crt"}, "good"},
    {"4.14.25", true, {"indirectCRLCA2Cert.crt"},
        "ValidIDPwithindirectCRLTest25EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA1CRL.crl"},
        {"indirectCRLCA1Cert.crt"}, "good"},
    {"4.14.26", false, {"indirectCRLCA2Cert.crt"},
        "InvalidIDPwithindirectCRLTest26EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA1CRL.crl"},
        {"indirectCRLCA1Cert.crt"}, "unusable wrong-issuer 2"},
    {"4.14.27", false, {"indirectCRLCA2Cert.crt"},
        "InvalidcRLIssuerTest27EE.crt",
        {"GoodCACRL.crl", "TrustAnchorRootCRL.crl"},
        {"GoodCACert.crt"}, "unusable scope 2"},
    {"4.14.28", true, {"indirectCRLCA3Cert.crt"},
        "ValidcRLIssuerTest28EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA3CRL.crl", "indirectCRLCA3cRLIssuerCRL.crl"},
        {"indirectCRLCA3cRLIssuerCert.crt"}, "good"},
    {"4.14.29", true, {"indirectCRLCA3Cert.crt"},
        "ValidcRLIssuerTest29EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA3CRL.crl", "indirectCRLCA3cRLIssuerCRL.crl"},
        {"indirectCRLCA3cRLIssuerCert.crt"}, "good"},
    {"4.14.30", true, {"indirectCRLCA4Cert.crt"},
        "ValidcRLIssuerTest30EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA4cRLIssuerCRL.crl"},
        {"indirectCRLCA4cRLIssuerCert.crt"}, "good"},
    {"4.14.31", false, {"indirectCRLCA6Cert.crt"},
        "InvalidcRLIssuerTest31EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA5CRL.crl"},
        {"indirectCRLCA5Cert.crt"}, "revoked 2"},
    {"4.14.32", false, {"indirectCRLCA6Cert.crt"},
        "InvalidcRLIssuerTest32EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA5CRL.crl"},
        {"indirectCRLCA5Cert.crt"}, "revoked 2"},
    {"4.14.33", true, {"indirectCRLCA6Cert.crt"},
        "ValidcRLIssuerTest33EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA5CRL.crl"},
        {"indirectCRLCA5Cert.crt"}, "good"},
    {"4.14.34", false, {"indirectCRLCA5Cert.crt"},
        "InvalidcRLIssuerTest34EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA5CRL.crl"},
        {}, "revoked 2"},
    {"4.14.35", false, {"indirectCRLCA5Cert.crt"},
        "InvalidcRLIssuerTest35EE.crt",
        {"TrustAnchorRootCRL.crl", "indirectCRLCA5CRL.crl"},
        {}, "unusable wrong-issuer 2"},
    {"4.15.1", false, {"deltaCRLIndicatorNoBaseCACert.crt"},
        "InvaliddeltaCRLIndicatorNoBaseTest1EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLIndicatorNoBaseCACRL.crl"},
        {}, "unusable scope 2"},
    {"4.15.2", true, {"deltaCRLCA1Cert.crt"},
        "ValiddeltaCRLTest2EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "good"},
    {"4.15.3", false, {"deltaCRLCA1Cert.crt"},
        "InvaliddeltaCRLTest3EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "revoked 2"},
    {"4.15.4", false, {"deltaCRLCA1Cert.crt"},
        "InvaliddeltaCRLTest4EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "revoked 2"},
    {"4.15.5", true, {"deltaCRLCA1Cert.crt"},
        "ValiddeltaCRLTest5EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "good"},
    {"4.15.6", false, {"deltaCRLCA1Cert.crt"},
        "InvaliddeltaCRLTest6EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "revoked 2"},
    {"4.15.7", true, {"deltaCRLCA1Cert.crt"},
        "ValiddeltaCRLTest7EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA1CRL.crl", "deltaCRLCA1deltaCRL.crl"},
        {}, "good"},
    {"4.15.8", true, {"deltaCRLCA2Cert.crt"},
        "ValiddeltaCRLTest8EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA2CRL.crl", "deltaCRLCA2deltaCRL.crl"},
        {}, "good"},
    {"4.15.9", false, {"deltaCRLCA2Cert.crt"},
        "InvaliddeltaCRLTest9EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA2CRL.crl", "deltaCRLCA2deltaCRL.crl"},
        {}, "revoked 2"},
    {"4.15.10", false, {"deltaCRLCA3Cert.crt"},
        "InvaliddeltaCRLTest10EE.crt",
        {"TrustAnchorRootCRL.crl", "deltaCRLCA3CRL.crl", "deltaCRLCA3deltaCRL.crl"},
        {}, "unusable stale 2"},
  };
  return r;
}

const char * reason_name(GCERT_RevocationReason r) {
  switch (r) {
    case GCERT_REVOCATION_NONE: return "none";
    case GCERT_REVOCATION_WRONG_ISSUER: return "wrong-issuer";
    case GCERT_REVOCATION_CANNOT_SIGN: return "cannot-sign";
    case GCERT_REVOCATION_BAD_SIGNATURE: return "bad-signature";
    case GCERT_REVOCATION_NOT_YET_VALID: return "not-yet-valid";
    case GCERT_REVOCATION_STALE: return "stale";
    case GCERT_REVOCATION_UNKNOWN_CERT: return "unknown-cert";
    case GCERT_REVOCATION_RESPONDER: return "responder";
    case GCERT_REVOCATION_MALFORMED: return "malformed";
    case GCERT_REVOCATION_RESPONDER_UNCHECKED: return "responder-unchecked";
    case GCERT_REVOCATION_CONFLICT: return "conflict";
    case GCERT_REVOCATION_NONCE: return "nonce";
    case GCERT_REVOCATION_REASONS: return "reasons";
    case GCERT_REVOCATION_SCOPE: return "scope";
    case GCERT_REVOCATION_SIGNER: return "signer";
    case GCERT_REVOCATION_SIGNER_UNCHECKED: return "signer-unchecked";
    case GCERT_REVOCATION_LIMIT: return "limit";
    case GCERT_REVOCATION_OWN_KEY: return "own-key";
    case GCERT_REVOCATION_KEY_REFUSED: return "key-refused";
    case GCERT_REVOCATION_WEAK_SIGNATURE: return "weak-signature";
    case GCERT_REVOCATION_EXPIRED_CERT: return "expired-cert";
    case GCERT_REVOCATION_UNPROVEN: return "unproven";
  }
  return "?";
}

/* How @p row ends, in the table's words. */
std::string run_crl_row(const CrlRow & row, bool indexed) {
  Bytes anchor = cert(kAnchor);
  std::vector<Bytes> path;
  for (const char * m : row.mids) {
    path.push_back(cert(m));
  }
  path.push_back(cert(row.leaf));
  std::vector<const void *> mid_p;
  std::vector<size_t> mid_l;
  for (size_t i = 0; i + 1 < path.size(); i++) {
    mid_p.push_back(path[i].data());
    mid_l.push_back(path[i].size());
  }
  GCERT_Result pr = gcert_x509_path(path.back().data(), path.back().size(), mid_p.data(),
      mid_l.data(), mid_p.size(), anchor.data(), anchor.size(), kWhen, 0);
  if (pr != GCERT_OK) {
    return std::string("path ") + gcert_result_string(pr);
  }
  std::vector<Bytes> list_der;
  for (const char * c : row.crls) {
    list_der.push_back(crl(c));
  }
  std::vector<GCERT_Crl> lists(list_der.size());
  std::vector<GCERT_CrlCandidate> cands(list_der.size());
  for (size_t i = 0; i < list_der.size(); i++) {
    GCERT_Result r = gcert_crl_parse(list_der[i].data(), list_der[i].size(), nullptr, &lists[i]);
    if (r != GCERT_OK) {
      return std::string("parse ") + row.crls[i] + " " + gcert_result_string(r);
    }
    cands[i].crl = &lists[i];
    cands[i].index = nullptr;
  }
  /* With an index for every candidate, when asked: the answer must not
   * change. */
  struct Indexes {
    std::vector<GCERT_CrlIndex *> v;
    ~Indexes() {
      for (GCERT_CrlIndex * ix : v) {
        gcert_crl_index_free(ix);
      }
    }
  } indexes;
  if (indexed) {
    for (size_t i = 0; i < lists.size(); i++) {
      GCERT_CrlIndex * ix = nullptr;
      GCERT_Result r = gcert_crl_index_build(&lists[i], nullptr, nullptr, &ix);
      if (r != GCERT_OK) {
        return std::string("index ") + row.crls[i] + " " + gcert_result_string(r);
      }
      indexes.v.push_back(ix);
      cands[i].index = ix;
    }
  }
  std::vector<Bytes> extra;
  for (const char * e : row.extra) {
    extra.push_back(cert(e));
  }
  std::vector<const void *> pool_p;
  std::vector<size_t> pool_l;
  for (const std::vector<Bytes> * set : {&path, &extra}) {
    for (const Bytes & b : *set) {
      pool_p.push_back(b.data());
      pool_l.push_back(b.size());
    }
  }
  GCERT_CrlOptions opt;
  std::memset(&opt, 0, sizeof opt);
  opt.anchor = anchor.data();
  opt.anchor_len = anchor.size();
  opt.pool = pool_p.data();
  opt.pool_lens = pool_l.data();
  opt.pool_count = pool_p.size();
  GCERT_X509 issuer;
  if (gcert_x509_parse(anchor.data(), anchor.size(), &issuer) != GCERT_OK) {
    return "anchor does not parse";
  }
  for (size_t i = 0; i < path.size(); i++) {
    GCERT_X509 subject;
    if (gcert_x509_parse(path[i].data(), path[i].size(), &subject) != GCERT_OK) {
      return "certificate does not parse";
    }
    GCERT_Revocation out;
    GCERT_Result r = gcert_crl_check(&subject, &issuer, cands.data(), cands.size(), &opt, kWhen,
        &out);
    if (r != GCERT_OK) {
      return std::string("check ") + gcert_result_string(r);
    }
    std::string n = " " + std::to_string(i + 1);
    if (out.status == GCERT_REVOCATION_REVOKED) {
      return "revoked" + n;
    }
    if (out.status != GCERT_REVOCATION_GOOD) {
      return std::string("unusable ") + reason_name(out.reason) + n;
    }
    issuer = subject;
  }
  return "good";
}

}  // namespace

TEST(Pkits, CrlsSectionsFourFourFourteenAndFifteen) {
  size_t counted = 0;
  for (const CrlRow & row : crl_rows()) {
    std::string got = run_crl_row(row, false);
    EXPECT_EQ(got, row.ends) << row.id << " " << row.leaf;
    EXPECT_EQ(run_crl_row(row, true), got) << row.id << " " << row.leaf << ", indexed";
    EXPECT_EQ(got == "good", row.valid) << row.id << " " << row.leaf << ": " << got;
    if (std::string(row.id).rfind("4.3.", 0) != 0) {
      counted++;
    }
  }
  EXPECT_EQ(counted, 21u + 35u + 10u);
}

/* --- 4.8 to 4.12: certificate policies ----------------------------------- */

namespace {

/** One PKITS policy sub-test: the path, the initial inputs of RFC 5280
 *  6.1.1, and what PKITS says comes out. */
struct PolicyRow {
  const char * id;
  std::vector<const char *> mids;
  const char * leaf;
  std::vector<unsigned> initial;  ///< NIST-test-policy-n; empty is any-policy.
  bool explicit_policy;           ///< initial-explicit-policy
  bool inhibit_map;               ///< initial-policy-mapping-inhibit
  bool inhibit_any;               ///< initial-any-policy-inhibit
  GCERT_Result want;
  bool any;                       ///< The user-constrained set is any-policy.
  std::vector<unsigned> set;      ///< Otherwise these policies.
  int indicator;                  ///< explicit-policy-indicator.
};

Bytes nist(unsigned n) {
  return Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30,
      static_cast<unsigned char>(n)};
}

/* Shorthands for the inputs. D is the default settings. */
struct In {
  std::vector<unsigned> set;
  bool e = false, m = false, a = false;
};
const In D{};
In E(std::vector<unsigned> s = {}) { return In{std::move(s), true, false, false}; }
In U(std::vector<unsigned> s) { return In{std::move(s), false, false, false}; }
const In M{{}, false, true, false};
const In A{{}, false, false, true};

PolicyRow ok(const char * id, std::vector<const char *> mids, const char * leaf, const In & in,
    std::vector<unsigned> set, int indicator) {
  return PolicyRow{id, std::move(mids), leaf, in.set, in.e, in.m, in.a, OK, false,
      std::move(set), indicator};
}

PolicyRow any(const char * id, std::vector<const char *> mids, const char * leaf, const In & in,
    int indicator) {
  return PolicyRow{id, std::move(mids), leaf, in.set, in.e, in.m, in.a, OK, true, {}, indicator};
}

PolicyRow no(const char * id, std::vector<const char *> mids, const char * leaf, const In & in,
    GCERT_Result why = NO) {
  return PolicyRow{id, std::move(mids), leaf, in.set, in.e, in.m, in.a, why, false, {}, -1};
}

/* The certificates the paths share. */
const char * const GOOD = "GoodCACert.crt";
const char * const P12 = "PoliciesP12CACert.crt";
const char * const P123 = "PoliciesP123CACert.crt";
const char * const ANY = "anyPolicyCACert.crt";
const std::vector<const char *> REP2{"requireExplicitPolicy2CACert.crt",
    "requireExplicitPolicy2SelfIssuedCACert.crt"};
const std::vector<const char *> MAP13{"P12Mapping1to3CACert.crt", "P12Mapping1to3subCACert.crt",
    "P12Mapping1to3subsubCACert.crt"};
const std::vector<const char *> MAP1234{"P1Mapping1to234CACert.crt",
    "P1Mapping1to234subCACert.crt"};
const std::vector<const char *> PANY{GOOD, "GoodsubCAPanyPolicyMapping1to2CACert.crt"};
const char * const IPM12 = "inhibitPolicyMapping1P12CACert.crt";
const char * const IPM12S = "inhibitPolicyMapping1P12subCACert.crt";
const char * const IPM12SS = "inhibitPolicyMapping1P12subsubCACert.crt";
const std::vector<const char *> IPM1{"inhibitPolicyMapping1P1CACert.crt",
    "inhibitPolicyMapping1P1SelfIssuedCACert.crt", "inhibitPolicyMapping1P1subCACert.crt"};
const char * const IAP1 = "inhibitAnyPolicy1CACert.crt";
const char * const IAP1SI = "inhibitAnyPolicy1SelfIssuedCACert.crt";
const char * const IAP1S2 = "inhibitAnyPolicy1subCA2Cert.crt";

std::vector<const char *> plus(std::vector<const char *> v, const char * last) {
  v.push_back(last);
  return v;
}

std::vector<const char *> rep(const char * n) {
  std::string b = std::string("requireExplicitPolicy") + n;
  static std::vector<std::string> keep;
  std::vector<const char *> out;
  for (const char * s : {"CACert.crt", "subCACert.crt", "subsubCACert.crt",
           "subsubsubCACert.crt"}) {
    keep.push_back(b + s);
  }
  for (size_t i = keep.size() - 4; i < keep.size(); i++) {
    out.push_back(keep[i].c_str());
  }
  return out;
}

const std::vector<PolicyRow> & policy_rows() {
  static const std::vector<PolicyRow> r = [] {
    std::vector<PolicyRow> v = {
      /* 4.8: certificate policies. */
      ok("4.8.1", {GOOD}, "ValidCertificatePathTest1EE.crt", D, {1}, 0),
      ok("4.8.1.1", {GOOD}, "ValidCertificatePathTest1EE.crt", E(), {1}, 1),
      ok("4.8.1.2", {GOOD}, "ValidCertificatePathTest1EE.crt", E({1}), {1}, 1),
      no("4.8.1.3", {GOOD}, "ValidCertificatePathTest1EE.crt", E({2})),
      ok("4.8.1.4", {GOOD}, "ValidCertificatePathTest1EE.crt", E({1, 2}), {1}, 1),
      ok("4.8.2.1", {"NoPoliciesCACert.crt"}, "AllCertificatesNoPoliciesTest2EE.crt", D, {}, 0),
      no("4.8.2.2", {"NoPoliciesCACert.crt"}, "AllCertificatesNoPoliciesTest2EE.crt", E()),
      ok("4.8.3.1", {GOOD, "PoliciesP2subCACert.crt"}, "DifferentPoliciesTest3EE.crt", D, {}, 0),
      no("4.8.3.2", {GOOD, "PoliciesP2subCACert.crt"}, "DifferentPoliciesTest3EE.crt", E()),
      no("4.8.3.3", {GOOD, "PoliciesP2subCACert.crt"}, "DifferentPoliciesTest3EE.crt",
          E({1, 2})),
      no("4.8.4", {GOOD, "GoodsubCACert.crt"}, "DifferentPoliciesTest4EE.crt", D),
      no("4.8.5", {GOOD, "PoliciesP2subCA2Cert.crt"}, "DifferentPoliciesTest5EE.crt", D),
      ok("4.8.6.1", {"PoliciesP1234CACert.crt", "PoliciesP1234subCAP123Cert.crt",
          "PoliciesP1234subsubCAP123P12Cert.crt"}, "OverlappingPoliciesTest6EE.crt", D, {1}, 1),
      ok("4.8.6.2", {"PoliciesP1234CACert.crt", "PoliciesP1234subCAP123Cert.crt",
          "PoliciesP1234subsubCAP123P12Cert.crt"}, "OverlappingPoliciesTest6EE.crt", U({1}),
          {1}, 1),
      no("4.8.6.3", {"PoliciesP1234CACert.crt", "PoliciesP1234subCAP123Cert.crt",
          "PoliciesP1234subsubCAP123P12Cert.crt"}, "OverlappingPoliciesTest6EE.crt", U({2})),
      no("4.8.7", {P123, "PoliciesP123subCAP12Cert.crt", "PoliciesP123subsubCAP12P1Cert.crt"},
          "DifferentPoliciesTest7EE.crt", D),
      no("4.8.8", {P12, "PoliciesP12subCAP1Cert.crt", "PoliciesP12subsubCAP1P2Cert.crt"},
          "DifferentPoliciesTest8EE.crt", D),
      no("4.8.9", {P123, "PoliciesP123subCAP12Cert.crt", "PoliciesP123subsubCAP12P2Cert.crt",
          "PoliciesP123subsubsubCAP12P2P1Cert.crt"}, "DifferentPoliciesTest9EE.crt", D),
      ok("4.8.10.1", {P12}, "AllCertificatesSamePoliciesTest10EE.crt", D, {1, 2}, 1),
      ok("4.8.10.2", {P12}, "AllCertificatesSamePoliciesTest10EE.crt", U({1}), {1}, 1),
      ok("4.8.10.3", {P12}, "AllCertificatesSamePoliciesTest10EE.crt", U({2}), {2}, 1),
      any("4.8.11.1", {ANY}, "AllCertificatesanyPolicyTest11EE.crt", D, 1),
      ok("4.8.11.2", {ANY}, "AllCertificatesanyPolicyTest11EE.crt", U({1}), {1}, 1),
      no("4.8.12", {"PoliciesP3CACert.crt"}, "DifferentPoliciesTest12EE.crt", D),
      ok("4.8.13", {P123}, "AllCertificatesSamePoliciesTest13EE.crt", D, {1, 2, 3}, 1),
      ok("4.8.13.1", {P123}, "AllCertificatesSamePoliciesTest13EE.crt", U({1}), {1}, 1),
      ok("4.8.13.2", {P123}, "AllCertificatesSamePoliciesTest13EE.crt", U({2}), {2}, 1),
      ok("4.8.13.3", {P123}, "AllCertificatesSamePoliciesTest13EE.crt", U({3}), {3}, 1),
      ok("4.8.14", {ANY}, "AnyPolicyTest14EE.crt", D, {1}, 1),
      ok("4.8.14.1", {ANY}, "AnyPolicyTest14EE.crt", U({1}), {1}, 1),
      no("4.8.14.2", {ANY}, "AnyPolicyTest14EE.crt", U({2})),
      ok("4.8.15", {}, "UserNoticeQualifierTest15EE.crt", D, {1}, 0),
      ok("4.8.15e", {}, "UserNoticeQualifierTest15EE.crt", E(), {1}, 1),
      no("4.8.15e2", {}, "UserNoticeQualifierTest15EE.crt", E({2})),
      ok("4.8.16", {GOOD}, "UserNoticeQualifierTest16EE.crt", D, {1}, 0),
      no("4.8.16e2", {GOOD}, "UserNoticeQualifierTest16EE.crt", E({2})),
      ok("4.8.17", {GOOD}, "UserNoticeQualifierTest17EE.crt", D, {1}, 0),
      no("4.8.17e2", {GOOD}, "UserNoticeQualifierTest17EE.crt", E({2})),
      ok("4.8.18", {P12}, "UserNoticeQualifierTest18EE.crt", D, {1, 2}, 1),
      ok("4.8.18.1", {P12}, "UserNoticeQualifierTest18EE.crt", U({1}), {1}, 1),
      ok("4.8.18.2", {P12}, "UserNoticeQualifierTest18EE.crt", U({2}), {2}, 1),
      ok("4.8.19", {}, "UserNoticeQualifierTest19EE.crt", D, {1}, 0),
      no("4.8.19e2", {}, "UserNoticeQualifierTest19EE.crt", E({2})),
      ok("4.8.20", {GOOD}, "CPSPointerQualifierTest20EE.crt", D, {1}, 0),
      ok("4.8.20e", {GOOD}, "CPSPointerQualifierTest20EE.crt", E(), {1}, 1),
      no("4.8.20e2", {GOOD}, "CPSPointerQualifierTest20EE.crt", E({2})),
      /* 4.9: requireExplicitPolicy. */
      ok("4.9.1", rep("10"), "ValidrequireExplicitPolicyTest1EE.crt", D, {}, 0),
      ok("4.9.2", rep("5"), "ValidrequireExplicitPolicyTest2EE.crt", D, {}, 0),
      no("4.9.3", rep("4"), "InvalidrequireExplicitPolicyTest3EE.crt", D),
      ok("4.9.4", rep("0"), "ValidrequireExplicitPolicyTest4EE.crt", D, {1}, 1),
      no("4.9.5", {"requireExplicitPolicy7CACert.crt", "requireExplicitPolicy7subCARE2Cert.crt",
          "requireExplicitPolicy7subsubCARE2RE4Cert.crt",
          "requireExplicitPolicy7subsubsubCARE2RE4Cert.crt"},
          "InvalidrequireExplicitPolicyTest5EE.crt", D),
      ok("4.9.6", REP2, "ValidSelfIssuedrequireExplicitPolicyTest6EE.crt", D, {}, 0),
      no("4.9.7", plus(REP2, "requireExplicitPolicy2subCACert.crt"),
          "InvalidSelfIssuedrequireExplicitPolicyTest7EE.crt", D),
      no("4.9.8", plus(plus(REP2, "requireExplicitPolicy2subCACert.crt"),
          "requireExplicitPolicy2SelfIssuedsubCACert.crt"),
          "InvalidSelfIssuedrequireExplicitPolicyTest8EE.crt", D),
      /* 4.10: policy mappings. */
      ok("4.10.1", {"Mapping1to2CACert.crt"}, "ValidPolicyMappingTest1EE.crt", D, {1}, 1),
      ok("4.10.1.1", {"Mapping1to2CACert.crt"}, "ValidPolicyMappingTest1EE.crt", U({1}), {1}, 1),
      no("4.10.1.2", {"Mapping1to2CACert.crt"}, "ValidPolicyMappingTest1EE.crt", U({2})),
      no("4.10.1.3", {"Mapping1to2CACert.crt"}, "ValidPolicyMappingTest1EE.crt", M),
      no("4.10.2.1", {"Mapping1to2CACert.crt"}, "InvalidPolicyMappingTest2EE.crt", D),
      no("4.10.2.2", {"Mapping1to2CACert.crt"}, "InvalidPolicyMappingTest2EE.crt", M),
      ok("4.10.3", MAP13, "ValidPolicyMappingTest3EE.crt", D, {2}, 1),
      no("4.10.3.1", MAP13, "ValidPolicyMappingTest3EE.crt", U({1})),
      ok("4.10.3.2", MAP13, "ValidPolicyMappingTest3EE.crt", U({2}), {2}, 1),
      no("4.10.4", MAP13, "InvalidPolicyMappingTest4EE.crt", D),
      ok("4.10.5", MAP1234, "ValidPolicyMappingTest5EE.crt", D, {1}, 1),
      ok("4.10.5.1", MAP1234, "ValidPolicyMappingTest5EE.crt", U({1}), {1}, 1),
      no("4.10.5.2", MAP1234, "ValidPolicyMappingTest5EE.crt", U({6})),
      ok("4.10.6", MAP1234, "ValidPolicyMappingTest6EE.crt", D, {1}, 1),
      ok("4.10.6.1", MAP1234, "ValidPolicyMappingTest6EE.crt", U({1}), {1}, 1),
      no("4.10.6.2", MAP1234, "ValidPolicyMappingTest6EE.crt", U({6})),
      /* A mapping from or to anyPolicy is refused when the certificate is
       * parsed (RFC 5280 4.2.1.5 forbids it in the extension itself). */
      no("4.10.7", {"MappingFromanyPolicyCACert.crt"}, "InvalidMappingFromanyPolicyTest7EE.crt",
          D, GCERT_ERR_CORRUPT),
      no("4.10.8", {"MappingToanyPolicyCACert.crt"}, "InvalidMappingToanyPolicyTest8EE.crt", D,
          GCERT_ERR_CORRUPT),
      ok("4.10.9", {"PanyPolicyMapping1to2CACert.crt"}, "ValidPolicyMappingTest9EE.crt", D,
          {1}, 1),
      no("4.10.10", PANY, "InvalidPolicyMappingTest10EE.crt", D),
      ok("4.10.11", PANY, "ValidPolicyMappingTest11EE.crt", D, {1}, 1),
      ok("4.10.12", {"P12Mapping1to3CACert.crt"}, "ValidPolicyMappingTest12EE.crt", D,
          {1, 2}, 1),
      ok("4.10.12.1", {"P12Mapping1to3CACert.crt"}, "ValidPolicyMappingTest12EE.crt", U({1}),
          {1}, 1),
      ok("4.10.12.2", {"P12Mapping1to3CACert.crt"}, "ValidPolicyMappingTest12EE.crt", U({2}),
          {2}, 1),
      ok("4.10.13", {"P1anyPolicyMapping1to2CACert.crt"}, "ValidPolicyMappingTest13EE.crt", D,
          {1}, 1),
      ok("4.10.14", {"P1anyPolicyMapping1to2CACert.crt"}, "ValidPolicyMappingTest14EE.crt", D,
          {1}, 1),
      /* 4.11: inhibitPolicyMapping. */
      no("4.11.1", {"inhibitPolicyMapping0CACert.crt", "inhibitPolicyMapping0subCACert.crt"},
          "InvalidinhibitPolicyMappingTest1EE.crt", D),
      ok("4.11.2", {IPM12, IPM12S}, "ValidinhibitPolicyMappingTest2EE.crt", D, {1}, 1),
      no("4.11.3", {IPM12, IPM12S, IPM12SS}, "InvalidinhibitPolicyMappingTest3EE.crt", D),
      ok("4.11.4", {IPM12, IPM12S, IPM12SS}, "ValidinhibitPolicyMappingTest4EE.crt", D, {2}, 1),
      no("4.11.5", {"inhibitPolicyMapping5CACert.crt", "inhibitPolicyMapping5subCACert.crt",
          "inhibitPolicyMapping5subsubCACert.crt", "inhibitPolicyMapping5subsubsubCACert.crt"},
          "InvalidinhibitPolicyMappingTest5EE.crt", D),
      no("4.11.6", {IPM12, "inhibitPolicyMapping1P12subCAIPM5Cert.crt",
          "inhibitPolicyMapping1P12subsubCAIPM5Cert.crt"},
          "InvalidinhibitPolicyMappingTest6EE.crt", D),
      ok("4.11.7", IPM1, "ValidSelfIssuedinhibitPolicyMappingTest7EE.crt", D, {1}, 1),
      no("4.11.8", plus(IPM1, "inhibitPolicyMapping1P1subsubCACert.crt"),
          "InvalidSelfIssuedinhibitPolicyMappingTest8EE.crt", D),
      no("4.11.9", plus(IPM1, "inhibitPolicyMapping1P1subsubCACert.crt"),
          "InvalidSelfIssuedinhibitPolicyMappingTest9EE.crt", D),
      no("4.11.10", plus(IPM1, "inhibitPolicyMapping1P1SelfIssuedsubCACert.crt"),
          "InvalidSelfIssuedinhibitPolicyMappingTest10EE.crt", D),
      no("4.11.11", plus(IPM1, "inhibitPolicyMapping1P1SelfIssuedsubCACert.crt"),
          "InvalidSelfIssuedinhibitPolicyMappingTest11EE.crt", D),
      /* 4.12: inhibitAnyPolicy. */
      no("4.12.1", {"inhibitAnyPolicy0CACert.crt"}, "InvalidinhibitAnyPolicyTest1EE.crt", D),
      ok("4.12.2", {"inhibitAnyPolicy0CACert.crt"}, "ValidinhibitAnyPolicyTest2EE.crt", D,
          {1}, 1),
      ok("4.12.3.1", {IAP1, "inhibitAnyPolicy1subCA1Cert.crt"}, "inhibitAnyPolicyTest3EE.crt",
          D, {1}, 1),
      no("4.12.3.2", {IAP1, "inhibitAnyPolicy1subCA1Cert.crt"}, "inhibitAnyPolicyTest3EE.crt",
          A),
      no("4.12.4", {IAP1, "inhibitAnyPolicy1subCA1Cert.crt"},
          "InvalidinhibitAnyPolicyTest4EE.crt", D),
      no("4.12.5", {"inhibitAnyPolicy5CACert.crt", "inhibitAnyPolicy5subCACert.crt",
          "inhibitAnyPolicy5subsubCACert.crt"}, "InvalidinhibitAnyPolicyTest5EE.crt", D),
      no("4.12.6", {IAP1, "inhibitAnyPolicy1subCAIAP5Cert.crt"},
          "InvalidinhibitAnyPolicyTest6EE.crt", D),
      ok("4.12.7", {IAP1, IAP1SI, IAP1S2}, "ValidSelfIssuedinhibitAnyPolicyTest7EE.crt", D,
          {1}, 1),
      no("4.12.8", {IAP1, IAP1SI, IAP1S2, "inhibitAnyPolicy1subsubCA2Cert.crt"},
          "InvalidSelfIssuedinhibitAnyPolicyTest8EE.crt", D),
      ok("4.12.9", {IAP1, IAP1SI, IAP1S2, "inhibitAnyPolicy1SelfIssuedsubCA2Cert.crt"},
          "ValidSelfIssuedinhibitAnyPolicyTest9EE.crt", D, {1}, 1),
      no("4.12.10", {IAP1, IAP1SI, IAP1S2}, "InvalidSelfIssuedinhibitAnyPolicyTest10EE.crt", D),
    };
    return v;
  }();
  return r;
}

}  // namespace

/* Every sub-test PKITS recommends for 4.8 to 4.12, and the default settings
 * for each test whose sub-tests leave them out, with the verdict, the
 * user-constrained-policy-set and the explicit-policy-indicator PKITS
 * gives. No row is refused for a reason of this library's own; 4.10.7 and
 * 4.10.8 are refused when their CA certificate is parsed, as
 * GCERT_ERR_CORRUPT rather than at the policy step. */
TEST(Pkits, CertificatePolicies) {
  Bytes anchor = cert(kAnchor);
  size_t accepted = 0;
  size_t refused = 0;
  for (const PolicyRow & row : policy_rows()) {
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
    std::vector<Bytes> oids;
    for (unsigned n : row.initial) {
      oids.push_back(nist(n));
    }
    std::vector<const unsigned char *> optrs;
    std::vector<size_t> olens;
    for (const Bytes & o : oids) {
      optrs.push_back(o.data());
      olens.push_back(o.size());
    }
    GCERT_PolicyInputs in{};
    in.initial_policies = optrs.empty() ? nullptr : optrs.data();
    in.initial_policy_lens = olens.empty() ? nullptr : olens.data();
    in.initial_policy_count = oids.size();
    in.initial_explicit_policy = row.explicit_policy;
    in.initial_policy_mapping_inhibit = row.inhibit_map;
    in.initial_any_policy_inhibit = row.inhibit_any;
    GCERT_PolicySet s;
    GCERT_Result got = gcert_x509_path_policy(leaf.data(), leaf.size(),
        ptrs.empty() ? nullptr : ptrs.data(), lens.empty() ? nullptr : lens.data(), mids.size(),
        anchor.data(), anchor.size(), kWhen, 0, &in, nullptr, nullptr, &s);
    EXPECT_EQ(got, row.want) << row.id << " " << row.leaf << ": " << gcert_result_string(got);
    if (got != GCERT_OK || row.want != GCERT_OK) {
      refused += got != GCERT_OK;
      continue;
    }
    accepted++;
    EXPECT_EQ(s.any_policy, row.any ? 1 : 0) << row.id;
    std::set<Bytes> want;
    for (unsigned n : row.set) {
      want.insert(nist(n));
    }
    std::set<Bytes> have;
    size_t cursor = 0;
    const unsigned char * oid = nullptr;
    size_t len = 0;
    while (gcert_policy_set_next(&s, &cursor, &oid, &len) == GCERT_OK) {
      have.insert(Bytes(oid, oid + len));
    }
    EXPECT_EQ(have, want) << row.id;
    EXPECT_EQ(have.size(), s.count) << row.id;
    if (row.indicator >= 0) {
      EXPECT_EQ(s.explicit_policy, row.indicator) << row.id;
    }
    /* The path check without the set gives the same verdict. */
    EXPECT_EQ(gcert_x509_path_policy(leaf.data(), leaf.size(),
        ptrs.empty() ? nullptr : ptrs.data(), lens.empty() ? nullptr : lens.data(), mids.size(),
        anchor.data(), anchor.size(), kWhen, 0, &in, nullptr, nullptr, nullptr), GCERT_OK)
        << row.id;
  }
  EXPECT_EQ(accepted, 55u);
  EXPECT_EQ(refused, 47u);
  EXPECT_EQ(policy_rows().size(), 102u);
}

/* Through gcert_x509_path, which runs the default settings: every default
 * row's verdict, so a caller who never asks about policies gets PKITS's
 * answer for a path whose certificates constrain them. */
TEST(Pkits, CertificatePoliciesUnderTheDefaultEntryPoint) {
  Bytes anchor = cert(kAnchor);
  size_t n = 0;
  for (const PolicyRow & row : policy_rows()) {
    if (!row.initial.empty() || row.explicit_policy || row.inhibit_map || row.inhibit_any) {
      continue;
    }
    Row plain{row.id, row.want == OK, row.want, row.mids, row.leaf};
    EXPECT_EQ(run(plain), row.want) << row.id;
    n++;
  }
  EXPECT_GT(n, 50u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
