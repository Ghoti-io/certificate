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
 * Name constraints, RFC 5280 sections 4.2.1.10 and 6.1.3 (b)(c), with RFC
 * 9598 section 6 for SmtpUTF8Mailbox. Not a public header; gcert_x509_path
 * in x509.h is the public face and documents what is applied.
 */

#ifndef GHOTI_IO_GCERT_CONSTRAINTS_INT_H
#define GHOTI_IO_GCERT_CONSTRAINTS_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/x509.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @p cert's names against one CA's nameConstraints extension value
 * (@p nc, @p nc_len). @p leaf is nonzero for the last certificate of the
 * path, the only one whose subject commonName is constrained (when it has no
 * dNSName in subjectAltName). GCERT_OK when every constrained name is
 * permitted; GCERT_ERR_MISMATCH when one is not; GCERT_ERR_CORRUPT for a
 * malformed extension or a malformed name of a constrained form;
 * GCERT_ERR_UNSUPPORTED for a form this library does not compare that the
 * certificate carries, a minimum or maximum, or a name that cannot be
 * prepared; GCERT_ERR_LIMIT past a name comparison's bound.
 */
GCERT_Result gcert_nc_apply(const GCERT_X509 * cert, const unsigned char * nc, size_t nc_len,
    int leaf);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_CONSTRAINTS_INT_H */
