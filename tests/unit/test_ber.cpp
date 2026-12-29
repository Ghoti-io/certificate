/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate.
 *
 * Ghoti.io Certificate is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The bounded BER reader: what it accepts, what it refuses, its bounds, and
 * the DER it writes.
 */

#include "test_helpers.h"

#include "../ber_build.h"

#include "../../src/ber/ber_int.h"
extern "C" {
#include "../../src/core/allocator_int.h"
}

using namespace berbuild;

namespace {

GCERT_Result read(const Bytes & in, GCERT_Ber * out, uint32_t elements = 1000,
    uint32_t depth = 32) {
  GCERT_BerContext c = {elements, depth};
  return gcert_ber_read(&c, in.data(), in.size(), 1, out);
}

/* The DER form, or a marker of the refusal. */
GCERT_Result der(const Bytes & in, Bytes * out, unsigned flags = 0) {
  GCERT_BerContext c = {1000, 32};
  GCERT_Ber v;
  GCERT_Result r = gcert_ber_read(&c, in.data(), in.size(), 1, &v);
  if (r != GCERT_OK) {
    return r;
  }
  unsigned char * p = nullptr;
  size_t n = 0;
  r = gcert_ber_to_der(&c, gcert_allocator_default(), &v, flags, &p, &n);
  if (r == GCERT_OK) {
    out->assign(p, p + n);
    gcert_wiped_free(gcert_allocator_default(), p);
  } else {
    EXPECT_EQ(p, nullptr);
  }
  return r;
}

void becomes(const Bytes & in, const Bytes & want) {
  Bytes out;
  ASSERT_EQ(der(in, &out), GCERT_OK);
  EXPECT_EQ(out, want);
  Bytes again;
  ASSERT_EQ(der(out, &again), GCERT_OK);
  EXPECT_EQ(again, out);
}

TEST(Ber, IndefiniteLengthsAreMeasured) {
  Bytes inner = open_tlv(0x30, integer(7));
  Bytes outer = open_tlv(0x30, cat({inner, octets({1, 2})}));
  Bytes in = cat({outer, Bytes{0xaa, 0xbb}});
  GCERT_Ber v;
  ASSERT_EQ(read(in, &v), GCERT_OK);
  EXPECT_EQ(v.indefinite, 1);
  EXPECT_EQ(v.total_len, outer.size());
  EXPECT_EQ(v.value_len, outer.size() - 4);
}

TEST(Ber, TheLongFormNeedNotBeShortest) {
  Bytes in = {0x04, 0x83, 0x00, 0x00, 0x02, 0x61, 0x62};
  GCERT_Ber v;
  ASSERT_EQ(read(in, &v), GCERT_OK);
  EXPECT_EQ(v.value_len, 2u);
  becomes(in, {0x04, 0x02, 0x61, 0x62});
}

TEST(Ber, RefusesWhatIsNotBer) {
  const std::pair<const char *, Bytes> bad[] = {
      {"empty", {}},
      {"no length", {0x30}},
      {"truncated", {0x04, 0x02, 0x61}},
      {"reserved length", {0x04, 0xff, 0x00}},
      {"length octets missing", {0x04, 0x82, 0x01}},
      {"length past size_t", {0x04, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0}},
      {"indefinite primitive", {0x04, 0x80, 0x00, 0x00}},
      {"no end-of-contents", {0x30, 0x80, 0x02, 0x01, 0x01}},
      {"half end-of-contents", {0x30, 0x80, 0x00}},
      {"end-of-contents with a length", {0x30, 0x80, 0x00, 0x01, 0x00, 0x00}},
      {"end-of-contents alone", {0x00, 0x00}},
      {"constructed end-of-contents", {0x20, 0x00}},
      {"primitive sequence", {0x10, 0x00}},
      {"primitive set", {0x11, 0x00}},
      {"constructed integer", {0x22, 0x80, 0x00, 0x00}},
      {"constructed boolean", {0x21, 0x00}},
      {"constructed object identifier", {0x26, 0x00}},
      {"long tag for a short number", {0x1f, 0x01, 0x00}},
      {"reserved universal type", {0x0f, 0x00}},
      {"reserved universal type, constructed", {0x2f, 0x00}},
      {"constructed TIME", {0x2e, 0x00}},
      {"primitive CHARACTER STRING", {0x1d, 0x00}},
      {"constructed DATE", {0x3f, 0x1f, 0x00}},
      {"constructed RELATIVE-OID-IRI", {0x3f, 0x24, 0x00}},
      {"inner value past the end", {0x30, 0x80, 0x04, 0x05, 0x00, 0x00}},
  };
  for (const auto & c : bad) {
    GCERT_Ber v;
    EXPECT_EQ(read(c.second, &v), GCERT_ERR_CORRUPT) << c.first;
  }
}

TEST(Ber, AcceptsTheFormsX690Gives) {
  for (const Bytes & in : {Bytes{0x0e, 0x00}, Bytes{0x3d, 0x00},
           Bytes{0x1f, 0x1f, 0x00}, Bytes{0x1f, 0x24, 0x00}}) {
    GCERT_Ber v;
    EXPECT_EQ(read(in, &v), GCERT_OK) << (int)in[0];
  }
}

/* Each end-of-contents is a header read, and is counted. */
TEST(Ber, EndOfContentsCountsAsAnElement) {
  /* Two values, the integer and two ends: five. */
  Bytes in = open_tlv(0x30, open_tlv(0x30, integer(1)));
  GCERT_Ber v;
  EXPECT_EQ(read(in, &v, 5), GCERT_OK);
  EXPECT_EQ(read(in, &v, 4), GCERT_ERR_LIMIT);
}

TEST(Ber, TheDepthBoundIsExact) {
  Bytes in = integer(1);
  for (int i = 0; i < 9; i++) {
    in = open_tlv(0x30, in);
  }
  /* Nine indefinite values: the integer inside is not one of them. */
  GCERT_Ber v;
  EXPECT_EQ(read(in, &v, 1000, 9), GCERT_OK);
  EXPECT_EQ(read(in, &v, 1000, 8), GCERT_ERR_LIMIT);
}

TEST(Ber, TheElementBoundIsExact) {
  /* The SEQUENCE, three integers and the end-of-contents: five headers. */
  Bytes in = open_tlv(0x30, cat({integer(1), integer(2), integer(3)}));
  GCERT_Ber v;
  EXPECT_EQ(read(in, &v, 5), GCERT_OK);
  EXPECT_EQ(read(in, &v, 4), GCERT_ERR_LIMIT);
  EXPECT_EQ(read(in, &v, 0), GCERT_ERR_LIMIT);
}

TEST(Ber, WritesDefiniteLengthsAndWholeStrings) {
  Bytes segments = cat({octets({1, 2}), open_tlv(0x24, octets({3})), octets({})});
  becomes(open_tlv(0x24, segments), {0x04, 0x03, 1, 2, 3});
  becomes(tlv(0x24, segments), {0x04, 0x03, 1, 2, 3});
  becomes(tlv(0x2c, cat({octets({'a'}), octets({'b'})})), {0x0c, 0x02, 'a', 'b'});
  becomes(open_tlv(0x30, open_tlv(0xa0, integer(5))),
      seq({ctx(0, {integer(5)})}));
  /* A long one, so that the length takes more than the three octets the
   * indefinite form did. */
  Bytes big(70000, 0x5a);
  becomes(open_tlv(0x30, octets(big)), seq({octets(big)}));
}

TEST(Ber, LeavesWhatOnlyTheTypeWouldSay) {
  /* Behind an implicit tag a string cannot be known for one. */
  Bytes in = tlv(0xa0, cat({octets({1}), octets({2})}));
  becomes(in, in);
}

TEST(Ber, WritesBitStringsAndBooleans) {
  becomes(tlv(0x23, cat({tlv(0x03, {0, 0x12}), tlv(0x03, {4, 0x3f})})),
      {0x03, 0x03, 0x04, 0x12, 0x30});
  becomes({0x23, 0x00}, {0x03, 0x01, 0x00});
  becomes({0x23, 0x80, 0x00, 0x00}, {0x03, 0x01, 0x00});
  becomes({0x03, 0x02, 0x03, 0xff}, {0x03, 0x02, 0x03, 0xf8});
  becomes({0x01, 0x01, 0x01}, {0x01, 0x01, 0xff});
  becomes({0x01, 0x01, 0x00}, {0x01, 0x01, 0x00});
}

TEST(Ber, SortsSets) {
  Bytes a = integer(1);
  Bytes b = integer(2);
  Bytes c = octets({0});
  becomes(set({c, b, a, b}), set({a, b, b, c}));
  /* Sets inside are sorted first, and then ordered by what they became. */
  becomes(set({set({b, a}), set({a, a})}), set({set({a, a}), set({a, b})}));
  /* A shorter encoding that starts the same goes first. */
  becomes(set({octets({0, 0}), octets({0})}), set({octets({0}), octets({0, 0})}));
}

/* An empty constructed BIT STRING is the one value that grows: three octets
 * for two. */
TEST(Ber, TheDerCanBeLongerThanWhatItCameFrom) {
  Bytes in;
  Bytes want;
  for (int i = 0; i < 200; i++) {
    in = cat({in, Bytes{0x23, 0x00}});
    want = cat({want, Bytes{0x03, 0x01, 0x00}});
  }
  becomes(tlv(0x30, in), tlv(0x30, want));
}

TEST(Ber, AsSetTakesAnImplicitlyTaggedSet) {
  Bytes out;
  ASSERT_EQ(der(open_tlv(0xa0, cat({integer(2), integer(1)})), &out,
      GCERT_BER_AS_SET), GCERT_OK);
  EXPECT_EQ(out, set({integer(1), integer(2)}));
}

TEST(Ber, RefusesToWriteWhatNoDerCanSay) {
  const std::pair<const char *, Bytes> bad[] = {
      {"segment of another type", tlv(0x24, integer(1))},
      {"segment with a context tag", tlv(0x24, tlv(0x80, {1}))},
      {"bit segment of another type", tlv(0x23, octets({1}))},
      {"unused bits before the last segment",
          tlv(0x23, cat({tlv(0x03, {4, 0xf0}), tlv(0x03, {0, 1})}))},
      {"eight unused bits", {0x03, 0x02, 0x08, 0x00}},
      {"unused bits of nothing", {0x03, 0x01, 0x01}},
      {"bit string without its octet", {0x03, 0x00}},
      {"long integer", {0x02, 0x02, 0x00, 0x01}},
      {"long negative integer", {0x02, 0x02, 0xff, 0x80}},
      {"empty integer", {0x02, 0x00}},
      {"two-octet boolean", {0x01, 0x02, 0x00, 0x00}},
      {"null with contents", {0x05, 0x01, 0x00}},
      {"a bad value inside", seq({seq({tlv(0x02, {})})})},
  };
  for (const auto & c : bad) {
    Bytes out;
    EXPECT_EQ(der(c.second, &out), GCERT_ERR_CORRUPT) << c.first;
  }
}

TEST(Ber, StringsOfSegmentsAreBoundedInDepth) {
  Bytes in = octets({1});
  for (int i = 0; i < 40; i++) {
    in = tlv(0x24, in);
  }
  Bytes out;
  EXPECT_EQ(der(in, &out), GCERT_ERR_LIMIT);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
