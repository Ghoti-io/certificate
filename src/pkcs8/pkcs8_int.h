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
 * What PKCS#8 parsing and key loading share.
 */

#ifndef GHOTI_IO_GCERT_PKCS8_INT_H
#define GHOTI_IO_GCERT_PKCS8_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>

/**
 * Read an RSAPrivateKey's prime1 to coefficient from the fields that follow
 * privateExponent, into @p out. All five are set, or none: a key that lacks
 * one, or gives one as zero or as something other than a non-negative
 * INTEGER, is a key without CRT values.
 *
 * @param cursor The bytes after privateExponent.
 * @param left Their length.
 * @param out The view to fill.
 */
void gcert_pkcs8_rsa_crt(const unsigned char * cursor, size_t left, GCERT_Pkcs8 * out);

#endif
