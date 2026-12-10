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
 * The default allocator, which is cutil's, and blocks wiped when freed.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/certificate/allocator.h>
#include <ghoti.io/security/secret.h>
#include <stdint.h>
#include <string.h>

#include "allocator_int.h"

const GCERT_Allocator * gcert_allocator_default(void) {
  return gcu_allocator_default();
}

/* The header ahead of a wiped block: its whole size, aligned for anything. */
typedef union {
  size_t total;
  max_align_t align;
} WipedHead;

void * gcert_wiped_calloc(const GCERT_Allocator * alloc, size_t n, size_t size) {
  size_t body;
  void * base;
  unsigned char * p;
  WipedHead head;
  if (n == 0 || size == 0) {
    n = 1;
    size = 1;
  }
  if (n > (SIZE_MAX - sizeof head) / size) {
    return NULL;
  }
  body = n * size;
  base = alloc->calloc_fn(alloc->ctx, 1, sizeof head + body);
  if (base == NULL) {
    return NULL;
  }
  /* The whole header, not only its size: a union as wide as max_align_t
   * would otherwise carry the stack's bytes past the size into the block. */
  memset(&head, 0, sizeof head);
  head.total = sizeof head + body;
  p = (unsigned char *)base;
  memcpy(p, &head, sizeof head);
  return p + sizeof head;
}

void gcert_wiped_free(const GCERT_Allocator * alloc, void * p) {
  unsigned char * base;
  WipedHead head;
  if (p == NULL) {
    return;
  }
  base = (unsigned char *)p - sizeof head;
  memcpy(&head, base, sizeof head);
  (void)gsec_wipe(base, head.total);
  alloc->free_fn(alloc->ctx, base);
}
