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
 * The ML-DSA parameter table.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/certificate/x509.h>

#include "../der/der_int.h"
#include "mldsa_int.h"

/* 2.16.840.1.101.3.4.3.17 to .19 */
#define ALG(last) {0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last}

static const GCERT_MlDsa SETS[] = {
  {GCERT_X509_MLDSA44, GCERT_PKCS8_MLDSA44, GSEC_MLDSA44_PK_LEN, GSEC_MLDSA44_SK_LEN,
      GSEC_MLDSA44_SIG_LEN, ALG(0x11), gsec_mldsa44_keygen_from_seed, gsec_mldsa44_public,
      gsec_mldsa44_sign, gsec_mldsa44_verify},
  {GCERT_X509_MLDSA65, GCERT_PKCS8_MLDSA65, GSEC_MLDSA65_PK_LEN, GSEC_MLDSA65_SK_LEN,
      GSEC_MLDSA65_SIG_LEN, ALG(0x12), gsec_mldsa65_keygen_from_seed, gsec_mldsa65_public,
      gsec_mldsa65_sign, gsec_mldsa65_verify},
  {GCERT_X509_MLDSA87, GCERT_PKCS8_MLDSA87, GSEC_MLDSA87_PK_LEN, GSEC_MLDSA87_SK_LEN,
      GSEC_MLDSA87_SIG_LEN, ALG(0x13), gsec_mldsa87_keygen_from_seed, gsec_mldsa87_public,
      gsec_mldsa87_sign, gsec_mldsa87_verify},
};

#define SET_COUNT (sizeof SETS / sizeof SETS[0])

const GCERT_MlDsa * gcert_mldsa_by_kind(uint32_t kind) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (SETS[i].kind == kind) {
      return &SETS[i];
    }
  }
  return NULL;
}

const GCERT_MlDsa * gcert_mldsa_by_pkcs8(uint32_t pkcs8_kind) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (SETS[i].pkcs8_kind == pkcs8_kind) {
      return &SETS[i];
    }
  }
  return NULL;
}

const GCERT_MlDsa * gcert_mldsa_by_oid(const GCERT_Der * oid) {
  size_t i;
  for (i = 0; i < SET_COUNT; i++) {
    if (gcert_der_oid_is(oid, gcert_mldsa_oid(&SETS[i]), GCERT_MLDSA_OID_LEN)) {
      return &SETS[i];
    }
  }
  return NULL;
}
