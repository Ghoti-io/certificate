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
 * BER written by hand, for the tests of the reader and of CMS.
 */

#ifndef GHOTI_IO_GCERT_TESTS_BER_BUILD_H
#define GHOTI_IO_GCERT_TESTS_BER_BUILD_H

#include <cstddef>
#include <initializer_list>
#include <vector>

namespace berbuild {

typedef std::vector<unsigned char> Bytes;

inline Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes & p : parts) {
    out.insert(out.end(), p.begin(), p.end());
  }
  return out;
}

/** A value of definite length in the shortest form. */
inline Bytes tlv(unsigned char tag, const Bytes & content) {
  Bytes out = {tag};
  size_t n = content.size();
  if (n < 128) {
    out.push_back((unsigned char)n);
  } else {
    Bytes digits;
    for (size_t left = n; left != 0; left >>= 8) {
      digits.insert(digits.begin(), (unsigned char)left);
    }
    out.push_back((unsigned char)(0x80 | digits.size()));
    out.insert(out.end(), digits.begin(), digits.end());
  }
  out.insert(out.end(), content.begin(), content.end());
  return out;
}

/** A constructed value of indefinite length. */
inline Bytes open_tlv(unsigned char tag, const Bytes & content) {
  Bytes out = {tag, 0x80};
  out.insert(out.end(), content.begin(), content.end());
  out.push_back(0);
  out.push_back(0);
  return out;
}

inline Bytes seq(std::initializer_list<Bytes> parts) { return tlv(0x30, cat(parts)); }
inline Bytes set(std::initializer_list<Bytes> parts) { return tlv(0x31, cat(parts)); }
inline Bytes ctx(unsigned n, std::initializer_list<Bytes> parts) {
  return tlv((unsigned char)(0xa0 | n), cat(parts));
}
inline Bytes integer(unsigned v) { return tlv(0x02, Bytes{(unsigned char)v}); }
inline Bytes octets(const Bytes & b) { return tlv(0x04, b); }
inline Bytes oid(const Bytes & content) { return tlv(0x06, content); }

} // namespace berbuild

#endif
