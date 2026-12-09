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
 * Blocks that are wiped when they are freed.
 *
 * Memory that holds a copy of a certificate or of revocation evidence (the
 * revocation store, a path check's result) is overwritten before it goes
 * back to the caller's allocator: a server certificate can travel
 * encrypted, and its copy should not outlive its use in freed memory. The
 * allocator interface carries no size on free, so each block records its
 * own in a header ahead of the memory handed out, and the whole block,
 * header included, is wiped.
 */

#ifndef GHOTI_IO_CERTIFICATE_CORE_ALLOCATOR_INT_H
#define GHOTI_IO_CERTIFICATE_CORE_ALLOCATOR_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/allocator.h>

#include <stddef.h>

/**
 * @brief @p n items of @p size bytes, zeroed, to be freed only with
 * ::gcert_wiped_free. NULL on failure or overflow; a zero size is one byte.
 */
void * gcert_wiped_calloc(const GCERT_Allocator * alloc, size_t n, size_t size);

/** @brief Wipe and free a block from ::gcert_wiped_calloc. NULL is a no-op. */
void gcert_wiped_free(const GCERT_Allocator * alloc, void * p);

#endif
