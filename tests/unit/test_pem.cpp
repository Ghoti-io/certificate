/**
 * @file
 *
 * PEM armour round trip.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"
#include "work_ratio.h"

#include <cstring>
#include <string>
#include <vector>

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

/* The 48 bytes whose encoding is the whole alphabet of RFC 4648 table 1, in
 * order. */
TEST(Pem, EveryCharacterOfTheAlphabet) {
  const unsigned char in[] = {0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8b, 0x30, 0xd3, 0x8f, 0x41, 0x14, 0x93, 0x51, 0x55, 0x97, 0x61, 0x96, 0x9b, 0x71, 0xd7, 0x9f, 0x82, 0x18, 0xa3, 0x92, 0x59, 0xa7, 0xa2, 0x9a, 0xab, 0xb2, 0xdb, 0xaf, 0xc3, 0x1c, 0xb3, 0xd3, 0x5d, 0xb7, 0xe3, 0x9e, 0xbb, 0xf3, 0xdf, 0xbf};
  const std::string want = "-----BEGIN X-----\n"
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\n-----END X-----\n";
  char out[128];
  size_t n = 0;
  ASSERT_EQ(gcert_pem_encode("X", in, sizeof in, out, sizeof out, &n), GCERT_OK);
  EXPECT_EQ(std::string(out, n), want);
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

namespace {

/* What the walk must answer, written from RFC 7468 3 with whole-string
 * searches: the block that starts at the first BEGIN mark ends at the first
 * END mark after its BEGIN line, and only base64 and whitespace are between
 * them. `result` is OK, FORMAT when there is no BEGIN mark, or CORRUPT. */
struct Expected {
  GCERT_Result result = GCERT_ERR_FORMAT;
  size_t pos = 0;
  std::string label;
  std::string body;  /* the bytes */
};

Expected expect_next(const std::string & text, size_t pos) {
  const std::string kBegin = "-----BEGIN ";
  const std::string kEnd = "-----END ";
  Expected e;
  e.pos = pos;
  size_t b = text.find(kBegin, pos);
  if (b == std::string::npos) {
    return e;
  }
  e.result = GCERT_ERR_CORRUPT;
  e.pos = b + kBegin.size();
  size_t dashes = text.find("-----\n", e.pos);
  if (dashes == std::string::npos) {
    return e;
  }
  std::string label = text.substr(e.pos, dashes - e.pos);
  if (label.empty() || label.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ ") != std::string::npos) {
    return e;
  }
  size_t body = dashes + 6;
  size_t end = text.find(kEnd, body);
  const std::string line = kEnd + label + "-----";
  if (end == std::string::npos || text.compare(end, line.size(), line) != 0) {
    return e;
  }
  const std::string alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string bytes;
  unsigned bits = 0;
  size_t digits = 0;
  for (char c : text.substr(body, end - body)) {
    if (c == '\n' || c == ' ') {
      continue;
    }
    const size_t digit = alphabet.find(c);
    if (digit == std::string::npos) {
      return e;
    }
    bits = (bits << 6 | static_cast<unsigned>(digit)) & 0xffffffu;
    if (++digits % 4 == 0) {
      bytes += static_cast<char>(bits >> 16);
      bytes += static_cast<char>(bits >> 8);
      bytes += static_cast<char>(bits);
    }
  }
  if (digits % 4 != 0) {
    return e;
  }
  e.result = GCERT_OK;
  e.pos = end + line.size();
  e.label = label;
  e.body = bytes;
  return e;
}

}  // namespace

/* Every text of up to five of these pieces, which are the lines of a bundle
 * and what damages them, walked to its end. */
TEST(Pem, TheWalkAnswersEveryDamagedBundleAsRfc7468Reads) {
  const std::vector<std::string> pieces = {"-----BEGIN A-----\n", "-----BEGIN B C-----\n",
      "-----END A-----\n", "-----END B C-----\n", "AQID\n", "AQ\n", "-----BEGIN ", "-----END ",
      "# text\n"};
  size_t walks = 0;
  size_t blocks = 0;
  size_t damaged = 0;
  size_t total = 1;
  for (int len = 1; len <= 5; len++) {
    total *= pieces.size();
    for (size_t n = 0; n < total; n++) {
      std::string text;
      size_t v = n;
      for (int i = 0; i < len; i++) {
        text += pieces[v % pieces.size()];
        v /= pieces.size();
      }
      size_t pos = 0;
      walks++;
      for (;;) {
        const Expected e = expect_next(text, pos);
        unsigned char der[64];
        char label[GCERT_PEM_LABEL_MAX + 1u];
        size_t got = 0;
        GCERT_Result r = gcert_pem_next(text.data(), text.size(), &pos, der, sizeof der, &got,
            label, sizeof label);
        ASSERT_EQ(r, e.result) << text;
        ASSERT_EQ(pos, e.pos) << text;
        if (r == GCERT_ERR_FORMAT) {
          break;
        }
        if (r != GCERT_OK) {
          damaged++;
          continue;
        }
        blocks++;
        ASSERT_EQ(std::string(label), e.label) << text;
        ASSERT_EQ(std::string(reinterpret_cast<const char *>(der), got), e.body) << text;
      }
    }
  }
  EXPECT_EQ(walks, 9u + 81u + 729u + 6561u + 59049u);
  EXPECT_GT(blocks, 1000u);
  EXPECT_GT(damaged, 10000u);
}

/* A block with no END of its own is damaged, whatever its length: one too
 * long for `out` is not reported as a block that a larger buffer would hold. */
TEST(Pem, ABlockWithoutAnEndIsDamagedHoweverLong) {
  const std::string text = "-----BEGIN A-----\nAQIDAQIDAQID\n" + armour_with("A");
  unsigned char der[4];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t n = 0;
  size_t pos = 0;
  EXPECT_EQ(gcert_pem_next(text.data(), text.size(), &pos, der, sizeof der, &n, label,
      sizeof label), GCERT_ERR_CORRUPT);
  EXPECT_EQ(gcert_pem_next(text.data(), text.size(), &pos, der, sizeof der, &n, label,
      sizeof label), GCERT_OK);
  EXPECT_EQ(n, 3u);
  /* With its END, and too long, it is the limit. */
  const std::string whole = "-----BEGIN A-----\nAQIDAQIDAQID\n-----END A-----\n";
  pos = 0;
  EXPECT_EQ(gcert_pem_next(whole.data(), whole.size(), &pos, der, sizeof der, &n, label,
      sizeof label), GCERT_ERR_LIMIT);
}

/* The cost of a walk is in proportion to the text, whatever it holds. */
TEST(Pem, TheWalkIsLinearInTheText) {
  for (const std::string & line : unended_pem_lines()) {
    auto walk = [&line](size_t n) {
      const std::string text = repeat(line, n);
      size_t pos = 0;
      size_t failed = 0;
      unsigned char der[64];
      char label[GCERT_PEM_LABEL_MAX + 1u];
      size_t got = 0;
      while (gcert_pem_next(text.data(), text.size(), &pos, der, sizeof der, &got, label,
                 sizeof label) != GCERT_ERR_FORMAT) {
        failed++;
      }
      EXPECT_EQ(failed, n) << line;
    };
    EXPECT_LT(work_ratio(walk, 1000), kLinearRatio) << line;
  }
}
