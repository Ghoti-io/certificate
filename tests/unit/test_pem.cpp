/**
 * @file
 *
 * PEM armour round trip.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>
#include <string>

TEST(Pem, RoundTrip) {
  static const unsigned char raw[] = {0x01, 0x02, 0x03, 0xff};
  char armour[128];
  unsigned char back[8];
  char label[32];
  size_t n = 0;

  ASSERT_EQ(gcert_pem_encode("CERTIFICATE", raw, sizeof raw, armour,
      sizeof armour, &n), GCERT_OK);
  ASSERT_EQ(gcert_pem_decode(armour, n, back, sizeof back, &n, label,
      sizeof label), GCERT_OK);
  EXPECT_EQ(n, sizeof raw);
  EXPECT_EQ(std::memcmp(back, raw, sizeof raw), 0);
  EXPECT_EQ(std::string(label, 11), "CERTIFICATE");
}

TEST(Pem, RejectsABadBlock) {
  size_t n = 0;
  unsigned char out[4];
  EXPECT_EQ(gcert_pem_decode("no banner", 9, out, sizeof out, &n, nullptr, 0),
      GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_pem_encode("", out, 0, out, sizeof out, &n), GCERT_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

namespace {

std::string armour_with(const std::string & label) {
  return "-----BEGIN " + label + "-----\nAQID\n-----END " + label + "-----\n";
}

}  // namespace

TEST(Pem, TheLabelIsNulTerminated) {
  const std::string pem = armour_with("CERTIFICATE");
  unsigned char der[8];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t n = 0;
  size_t pos = 0;

  std::memset(label, 'X', sizeof label);  // no NUL a caller could lean on
  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, sizeof der, &n, label,
      sizeof label), GCERT_OK);
  EXPECT_STREQ(label, "CERTIFICATE");

  std::memset(label, 'X', sizeof label);
  ASSERT_EQ(gcert_pem_next(pem.data(), pem.size(), &pos, der, sizeof der, &n,
      label, sizeof label), GCERT_OK);
  EXPECT_STREQ(label, "CERTIFICATE");
}

TEST(Pem, TheLabelCapacityCountsTheNul) {
  const std::string pem = armour_with("CERTIFICATE");
  unsigned char der[8];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t n = 0;

  // Eleven bytes hold the label but not its NUL.
  EXPECT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, sizeof der, &n, label,
      11), GCERT_ERR_LIMIT);
  EXPECT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, sizeof der, &n, label,
      12), GCERT_OK);
  EXPECT_STREQ(label, "CERTIFICATE");
}

TEST(Pem, ALabelOfTheMaximumLengthFitsItsBuffer) {
  const std::string longest(GCERT_PEM_LABEL_MAX, 'A');
  const std::string pem = armour_with(longest);
  const std::string too_long = armour_with(longest + "A");
  unsigned char der[8];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t n = 0;

  ASSERT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, sizeof der, &n, label,
      sizeof label), GCERT_OK);
  EXPECT_EQ(std::string(label), longest);
  EXPECT_EQ(gcert_pem_decode(too_long.data(), too_long.size(), der, sizeof der,
      &n, label, sizeof label), GCERT_ERR_CORRUPT);
}

TEST(Pem, TheLabelIsWrittenOnlyOnSuccess) {
  const std::string bad_body =
      "-----BEGIN CERTIFICATE-----\nA!ID\n-----END CERTIFICATE-----\n";
  unsigned char der[8];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t n = 0;

  std::memset(label, 'X', sizeof label);
  EXPECT_EQ(gcert_pem_decode(bad_body.data(), bad_body.size(), der, sizeof der,
      &n, label, sizeof label), GCERT_ERR_CORRUPT);
  EXPECT_EQ(label[0], 'X');
  // A body too big for out is a failure too, and leaves the label alone.
  const std::string pem = armour_with("CERTIFICATE");
  EXPECT_EQ(gcert_pem_decode(pem.data(), pem.size(), der, 1, &n, label,
      sizeof label), GCERT_ERR_LIMIT);
  EXPECT_EQ(label[0], 'X');
}
