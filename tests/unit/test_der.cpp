/**
 * @file
 *
 * Strict DER: one integer inside a sequence, and the lengths it must reject.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <cstring>

TEST(Der, SequenceOfOne) {
  static const unsigned char der[] = {0x30, 0x03, 0x02, 0x01, 0x01};
  GCERT_Der view;
  GCERT_Der inner;

  ASSERT_EQ(gcert_der_tlv(der, sizeof der, &view), GCERT_OK);
  EXPECT_EQ(view.number, 16u);
  EXPECT_EQ(view.constructed, 1u);
  EXPECT_EQ(view.total_len, sizeof der);
  ASSERT_EQ(gcert_der_tlv(view.value, view.value_len, &inner), GCERT_OK);
  EXPECT_EQ(inner.number, 2u);
  EXPECT_EQ(inner.value_len, 1u);
  EXPECT_EQ(inner.value[0], 0x01);
}

TEST(Der, RejectsIndefiniteAndNonMinimal) {
  static const unsigned char indefinite[] = {0x02, 0x80, 0x01, 0x00, 0x00};
  static const unsigned char padded[] = {0x02, 0x02, 0x00, 0x01};
  static const unsigned char unsorted[] = {
    0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01
  };
  static const unsigned char sorted[] = {
    0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02
  };
  GCERT_Der view;

  EXPECT_EQ(gcert_der_tlv(indefinite, sizeof indefinite, &view), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_der_tlv(padded, sizeof padded, &view), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_der_tlv(unsorted, sizeof unsorted, &view), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_der_tlv(sorted, sizeof sorted, &view), GCERT_OK);
}

TEST(Der, RejectsALongFormThatIsShort) {
  static const unsigned char der[] = {0x02, 0x81, 0x01, 0x01};
  GCERT_Der view;

  EXPECT_EQ(gcert_der_tlv(der, sizeof der, &view), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_der_tlv(nullptr, 0, &view), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_der_tlv(der, sizeof der, nullptr), GCERT_ERR_INVALID);
}

TEST(Der, AFailedReadLeavesTheViewZeroed) {
  /* Each way a read fails, from before the tag is read (an empty buffer) to
   * after every field is filled (an unsorted SET OF): nothing of the
   * caller's memory, or of the read, is left in the view. */
  static const unsigned char truncated[] = {0x30, 0x05, 0x02, 0x01};
  static const unsigned char bad_length[] = {0x02, 0x81, 0x01, 0x01};
  static const unsigned char padded[] = {0x02, 0x02, 0x00, 0x01};
  static const unsigned char unsorted[] = {
    0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01
  };
  static const unsigned char one[] = {0x05};
  struct Case {
    const unsigned char * der;
    size_t len;
  };
  const Case cases[] = {
    {one, 0}, {one, 1}, {truncated, sizeof truncated}, {bad_length, sizeof bad_length},
    {padded, sizeof padded}, {unsorted, sizeof unsorted},
  };
  GCERT_Der zero;
  std::memset(&zero, 0, sizeof zero);
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    GCERT_Der view;
    std::memset(&view, 0xa5, sizeof view);
    EXPECT_EQ(gcert_der_tlv(cases[i].der, cases[i].len, &view), GCERT_ERR_CORRUPT) << i;
    EXPECT_EQ(std::memcmp(&view, &zero, sizeof view), 0) << i;
  }
}

/* X.690 8.1.2.4: a tag number of 31 or more follows the first octet in base
 * 128, the top bit set on every octet but the last, which for 31 to 127 is the
 * only one. */
TEST(Der, ReadsEveryLongTagNumber) {
  const struct {
    unsigned char der[8];
    size_t len;
    unsigned number;
  } cases[] = {
      {{0x1f, 0x1f, 0x00}, 3, 31u},
      {{0x1f, 0x7f, 0x00}, 3, 127u},
      {{0x1f, 0x81, 0x00, 0x00}, 4, 128u},
  };
  for (const auto & c : cases) {
    GCERT_Der view;
    ASSERT_EQ(gcert_der_tlv(c.der, c.len, &view), GCERT_OK) << c.number;
    EXPECT_EQ(view.number, c.number);
    EXPECT_EQ(view.total_len, c.len);
  }
  /* A first octet that says more follow, and none do. */
  const unsigned char cut[] = {0x1f, 0x81};
  GCERT_Der view;
  EXPECT_EQ(gcert_der_tlv(cut, sizeof cut, &view), GCERT_ERR_CORRUPT);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
