/**
 * @file
 *
 * PEM armor round trip.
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

namespace {

/* The body decoder as it was before it was made to run in constant time,
 * with its table of digits and its early answers: what is accepted, what is
 * refused and with which result has to be the same. */
int old_digit(unsigned char c) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const char * at = c != 0 ? std::strchr(alphabet, c) : nullptr;
  return at != nullptr ? static_cast<int>(at - alphabet) : -1;
}

GCERT_Result old_decode(const std::string & body, size_t cap,
    std::string & out) {
  int group[4];
  int k = 0;
  int pads = 0;
  bool finished = false;
  out.clear();
  for (char ch : body) {
    const unsigned char c = static_cast<unsigned char>(ch);
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      continue;
    }
    if (finished) {
      return GCERT_ERR_CORRUPT;
    }
    if (c == '=') {
      if (k < 2) {
        return GCERT_ERR_CORRUPT;
      }
      group[k++] = 0;
      pads++;
    }
    else {
      if (pads != 0 || old_digit(c) < 0) {
        return GCERT_ERR_CORRUPT;
      }
      group[k++] = old_digit(c);
    }
    if (k != 4) {
      continue;
    }
    if (out.size() + static_cast<size_t>(3 - pads) > cap) {
      return GCERT_ERR_LIMIT;
    }
    out += static_cast<char>((group[0] << 2) | (group[1] >> 4));
    if (pads < 2) {
      out += static_cast<char>(((group[1] & 0x0f) << 4) | (group[2] >> 2));
    }
    if (pads == 0) {
      out += static_cast<char>(((group[2] & 0x03) << 6) | group[3]);
    }
    finished = pads != 0;
    k = 0;
    pads = 0;
  }
  return k != 0 ? GCERT_ERR_CORRUPT : GCERT_OK;
}

void same_as_before(const std::string & body, size_t cap) {
  /* The END line has to start a line of its own only for a reader's eye: the
   * decoder takes the mark wherever it is. */
  const std::string text =
      "-----BEGIN X-----\n" + body + "-----END X-----\n";
  unsigned char out[64];
  size_t n = 0;
  std::string want;
  const GCERT_Result expected = old_decode(body, cap, want);
  const GCERT_Result got = gcert_pem_decode(text.data(), text.size(), out,
      cap, &n, nullptr, 0);
  ASSERT_EQ(got, expected) << testing::PrintToString(body) << " cap " << cap;
  if (got == GCERT_OK) {
    ASSERT_EQ(std::string(reinterpret_cast<const char *>(out), n), want)
        << testing::PrintToString(body);
  }
}

}  // namespace

/* All 256 byte values at every place of bodies with and without padding. */
TEST(Pem, EveryByteAtEveryPlaceDecodesAsBefore) {
  const std::vector<std::string> bodies = {"AQIDBAUG\n", "AQIDBA==\n",
      "AQIDBAU=\n", "Az+/90aZ\n", "AQ ID\r\n\tBA==\n"};
  size_t accepted = 0;
  size_t cases = 0;
  for (const std::string & body : bodies) {
    for (size_t at = 0; at <= body.size(); at++) {
      for (int c = 0; c < 256; c++) {
        std::string changed = body;
        if (at < body.size()) {
          changed[at] = static_cast<char>(c);
        }
        else {
          changed.insert(changed.begin(), static_cast<char>(c));
        }
        same_as_before(changed, 64);
        std::string unused;
        cases++;
        accepted += old_decode(changed, 64, unused) == GCERT_OK;
        if (HasFatalFailure()) {
          return;
        }
      }
    }
  }
  /* One case for each byte at each place, and one for it put in front. */
  EXPECT_EQ(cases, 256u * (10u + 10u + 10u + 10u + 14u));
  EXPECT_GT(accepted, 1000u);
}

/* Every body of up to six of these characters, at every capacity that can
 * tell them apart. */
TEST(Pem, ShortBodiesDecodeAsBeforeAtEveryCapacity) {
  const char pieces[] = {'A', 'Q', 'z', '7', '+', '/', '=', ' ', '\n', '!'};
  size_t total = 1;
  for (int len = 0; len <= 5; len++) {
    for (size_t n = 0; n < total; n++) {
      std::string body;
      size_t v = n;
      for (int i = 0; i < len; i++) {
        body += pieces[v % sizeof pieces];
        v /= sizeof pieces;
      }
      for (size_t cap = 0; cap <= 4; cap++) {
        same_as_before(body, cap);
        if (HasFatalFailure()) {
          return;
        }
      }
    }
    total *= sizeof pieces;
  }
}

/* A buffer one byte too small for a block is not given the start of it. */
TEST(Pem, TheEncoderWritesNothingThatDoesNotFit) {
  for (size_t len : {0u, 1u, 3u, 47u, 48u, 49u, 96u, 200u}) {
    const std::vector<unsigned char> der(len, 0x5a);
    unsigned char out[400];
    size_t need = 0;
    ASSERT_EQ(gcert_pem_encode("PRIVATE KEY", der.data(), len, out, sizeof out,
        &need), GCERT_OK);
    size_t n = 0;
    ASSERT_EQ(gcert_pem_encode("PRIVATE KEY", der.data(), len, out, need, &n),
        GCERT_OK);
    EXPECT_EQ(n, need);
    for (size_t cap = 0; cap < need; cap++) {
      std::memset(out, 0xaa, sizeof out);
      ASSERT_EQ(gcert_pem_encode("PRIVATE KEY", der.data(), len, out, cap, &n),
          GCERT_ERR_LIMIT) << len << " " << cap;
      for (size_t i = 0; i < sizeof out; i++) {
        ASSERT_EQ(out[i], 0xaa) << len << " " << cap;
      }
    }
  }
}
