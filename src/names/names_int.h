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
 * Host-name syntax shared by reference-identity matching (names.c) and name
 * constraints (x509/constraints.c). Not a public header.
 */

#ifndef GHOTI_IO_GCERT_NAMES_INT_H
#define GHOTI_IO_GCERT_NAMES_INT_H

#include <ghoti.io/certificate/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A well-formed host name: letters, digits, hyphen, underscore and the
 * wildcard character, no empty label, a label of at most 63 bytes, at most
 * 253 in all. A caller's reference name is held to it before matching, so a
 * certificate's name that fails it can never match one: name constraints
 * use the same test to decide which commonNames the hostname fallback could
 * match, and the two must not drift apart.
 */
int gcert_name_host_ok(const unsigned char * name, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_NAMES_INT_H */
