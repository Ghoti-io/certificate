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
 * The one base64 encoder: RFC 4648 section 4, the standard alphabet, padded.
 * The PEM writer and the OCSP GET encoding both use it, so the two cannot
 * drift into different alphabets. Not a public header.
 */

#ifndef GHOTI_IO_GCERT_B64_INT_H
#define GHOTI_IO_GCERT_B64_INT_H

#include <ghoti.io/certificate/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Four characters for @p n octets of @p in, 1 to 3; fewer than 3 is the
 * final group, padded with '='. */
void gcert_b64_group(const unsigned char * in, size_t n, char out[4]);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_B64_INT_H */
