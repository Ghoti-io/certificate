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
 * For a function whose caller clears the registers once it has returned.
 */

#ifndef GHOTI_IO_GCERT_CORE_OUT_OF_LINE_H
#define GHOTI_IO_GCERT_CORE_OUT_OF_LINE_H

#include <ghoti.io/certificate/macros.h>

/* Kept a function of its own, so that its frame is gone, and nothing of its
 * work is left to be moved into a register, when its caller clears them. */
#if defined(__GNUC__) || defined(__clang__)
#define GCERT_OUT_OF_LINE __attribute__((noinline))
#else
#define GCERT_OUT_OF_LINE
#endif

#endif /* GHOTI_IO_GCERT_CORE_OUT_OF_LINE_H */
