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
 * Whether work grows in proportion to its input, without a time limit that a
 * slow machine would miss: the cost of one input of 8N against that of eight
 * inputs of N. Linear work makes them equal, quadratic work makes the first
 * eight times the second, and the machine's speed divides out.
 */

#ifndef GHOTI_IO_CERTIFICATE_TESTS_WORK_RATIO_H
#define GHOTI_IO_CERTIFICATE_TESTS_WORK_RATIO_H

#include <algorithm>
#include <cstddef>
#include <ctime>
#include <string>
#include <vector>

/** Between linear (1) and quadratic (8), with room for noise on each side. */
constexpr double kLinearRatio = 3.0;

/** The processor time of one run of @p f(8n) over that of eight of @p f(n).
 * Each is repeated until it is long enough for the clock to measure, and the
 * least of five rounds is kept, so that a stall in one does not decide. */
template <typename F> double work_ratio(F f, std::size_t n) {
  auto timed = [&f](std::size_t size, std::size_t runs) {
    std::clock_t start = std::clock();
    for (std::size_t i = 0; i < runs; i++) {
      f(size);
    }
    return static_cast<double>(std::clock() - start);
  };
  std::size_t k = 1;
  while (timed(8 * n, k) < 0.02 * CLOCKS_PER_SEC) {
    k *= 2;
  }
  double large = timed(8 * n, k);
  double small = timed(n, 8 * k);
  for (int round = 1; round < 5; round++) {
    large = std::min(large, timed(8 * n, k));
    small = std::min(small, timed(n, 8 * k));
  }
  return large / std::max(small, 1.0);
}

/** @p line @p n times. */
inline std::string repeat(const std::string & line, std::size_t n) {
  std::string out;
  out.reserve(line.size() * n);
  for (std::size_t i = 0; i < n; i++) {
    out += line;
  }
  return out;
}

/** Lines that, repeated, make a text of blocks none of which decodes: BEGIN
 * lines with no END, the same with a body, blocks whose END names another
 * label, and BEGIN marks that are not a whole line. */
inline std::vector<std::string> unended_pem_lines() {
  return {"-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nAQIDAQID\n",
      "-----BEGIN CERTIFICATE-----\nAQID\n-----END PRIVATE KEY-----\n",
      "-----BEGIN CERTIFICATE\n"};
}

#endif /* GHOTI_IO_CERTIFICATE_TESTS_WORK_RATIO_H */
