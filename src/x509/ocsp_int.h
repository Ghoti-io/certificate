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
 * What ocsp.c shares with the revocation check: one SingleResponse read
 * whole, and the extension rules. Not a public header; ocsp.h and
 * revocation.h document the behavior.
 */

#ifndef GHOTI_IO_GCERT_OCSP_INT_H
#define GHOTI_IO_GCERT_OCSP_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/ocsp.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One SingleResponse. @p hash is 0 when the CertID names a hash this
 * library does not know, which no request could have asked about. */
typedef struct GCERT_OcspEntry {
  uint32_t hash;
  const unsigned char * name_hash;
  size_t name_hash_len;
  const unsigned char * key_hash;
  size_t key_hash_len;
  const unsigned char * serial;    /* unsigned magnitude */
  size_t serial_len;
  GCERT_Ocsp_Single single;
  const unsigned char * extensions; /* singleExtensions' Extensions, or NULL */
  size_t extensions_len;
} GCERT_OcspEntry;

/* Read the SingleResponse at the front of @p *p (the walk of
 * GCERT_Ocsp::responses), all of it, and step past it. singleExtensions are
 * located and not judged: whether a critical one matters depends on whether
 * the entry is the one being asked about (gcert_ocsp_extensions_check). */
GCERT_Result gcert_ocsp_entry_next(const unsigned char ** p, size_t * left,
    GCERT_OcspEntry * out);

/* Extensions (the SEQUENCE) well formed, and none critical that this
 * library does not understand (::GCERT_ERR_UNSUPPORTED). */
GCERT_Result gcert_ocsp_extensions_check(const unsigned char * p, size_t n);

/**
 * The invalidityDate (RFC 5280 5.3.2) among @p extensions, a SingleResponse's
 * singleExtensions, which take the extensions of a CRL entry (RFC 6960 4.4.5).
 *
 * @param extensions The Extensions SEQUENCE, or NULL.
 * @param len Its length.
 * @param date Receives the date.
 * @return 1 with a date, 0 with none, -1 with one that cannot be read.
 */
int gcert_ocsp_invalidity_date(const unsigned char * extensions, size_t len,
    int64_t * date);

/* The id-pkix-ocsp-archive-cutoff (RFC 6960 4.4.4) of the singleExtensions
 * @p p: 1 with @p *cutoff set, 0 when there is none that reads. */
int gcert_ocsp_archive_cutoff(const unsigned char * p, size_t n, int64_t * cutoff);

/* The OCSPResponse around the BasicOCSPResponse @p basic, as DER, written to
 * @p out. Returns its length; with @p out NULL, only that. */
size_t gcert_ocsp_wrap_basic(const unsigned char * basic, size_t len, unsigned char * out);

/* Two INTEGER magnitudes equal, leading zero octets ignored. */
int gcert_ocsp_same_uint(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len);

/* The certs field checked whole, at most @p max entries
 * (::GCERT_ERR_LIMIT past it); @p count receives how many. */
GCERT_Result gcert_ocsp_certs_check(const GCERT_Ocsp * ocsp, uint32_t max,
    size_t * count);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_OCSP_INT_H */
