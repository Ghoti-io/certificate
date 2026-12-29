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
 * Whether PEM encoding and decoding branch on, or index by, what they carry.
 * memcheck is told that the bytes of a key, and then the digits of its base64,
 * are undefined, and reports any jump or address that depends on one. Built
 * with src/pem/pem.c and GCERT_CT_TEST, by `make check-ct`.
 *
 * With the argument `leak` it branches on such a byte itself, which has to be
 * reported: a run that cannot fail proves nothing.
 */

#include <ghoti.io/certificate/pem.h>

#include <stdio.h>
#include <string.h>

#include <valgrind/memcheck.h>

#define DER_LEN 200u

/* Whether @p c says where the text is laid out, which is public. */
static int layout(unsigned char c) {
  return c == '\n' || c == '=';
}

int main(int argc, char ** argv) {
  unsigned char der[DER_LEN];
  unsigned char back[DER_LEN];
  unsigned char pem[512];
  char label[GCERT_PEM_LABEL_MAX + 1u];
  size_t pem_len = 0;
  size_t back_len = 0;
  size_t pos;
  size_t i;
  size_t body;
  size_t end;
  size_t n;

  if (!RUNNING_ON_VALGRIND) {
    fprintf(stderr, "ct-pem: run it under valgrind\n");
    return 2;
  }
  for (i = 0; i < DER_LEN; i++) {
    der[i] = (unsigned char)(i * 151u + 7u);
  }
  if (argc > 1 && strcmp(argv[1], "leak") == 0) {
    (void)VALGRIND_MAKE_MEM_UNDEFINED(der, sizeof der);
    if (der[3] > 7u) {
      puts("ct-pem: branched on a secret");
    }
    return 0;
  }

  /* Three lengths, so that each form of the last group is run. */
  for (n = DER_LEN - 2u; n <= DER_LEN; n++) {
    (void)VALGRIND_MAKE_MEM_UNDEFINED(der, n);
    if (gcert_pem_encode("PRIVATE KEY", der, n, pem, sizeof pem, &pem_len) !=
        GCERT_OK) {
      return 1;
    }
    (void)VALGRIND_MAKE_MEM_DEFINED(pem, pem_len);
    (void)VALGRIND_MAKE_MEM_DEFINED(der, sizeof der);

    body = strlen("-----BEGIN PRIVATE KEY-----\n");
    end = pem_len - strlen("-----END PRIVATE KEY-----\n");
    for (i = body; i < end; i++) {
      if (!layout(pem[i])) {
        (void)VALGRIND_MAKE_MEM_UNDEFINED(pem + i, 1);
      }
    }
    if (gcert_pem_decode(pem, pem_len, back, sizeof back, &back_len, label,
            sizeof label) != GCERT_OK) {
      return 1;
    }
    (void)VALGRIND_MAKE_MEM_DEFINED(back, back_len);
    if (back_len != n || memcmp(back, der, n) != 0) {
      return 1;
    }
    pos = 0;
    if (gcert_pem_next(pem, pem_len, &pos, back, sizeof back, &back_len, label,
            sizeof label) != GCERT_OK) {
      return 1;
    }
    (void)VALGRIND_MAKE_MEM_DEFINED(back, back_len);
  }
  puts("ct-pem: checked");
  return 0;
}
