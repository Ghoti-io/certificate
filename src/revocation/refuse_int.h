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

#ifndef GHOTI_IO_GCERT_REFUSE_INT_H
#define GHOTI_IO_GCERT_REFUSE_INT_H

#include <ghoti.io/certificate/macros.h>
#include <ghoti.io/certificate/revocation.h>

/* Why, when the second reading says nothing of its own. Its budget is not the
 * check's, so running out of it is not reported as that bound. */
static inline GCERT_RevocationReason gcert_refused_reason(GCERT_RevocationReason r) {
  return r == GCERT_REVOCATION_NONE || r == GCERT_REVOCATION_LIMIT
      ? GCERT_REVOCATION_KEY_REFUSED : r;
}

/* The outcome of one certificate under
 * GCERT_RevocationPolicy::refuse_p256_ca_keys, from @p plain, the outcome
 * without it, and @p strict, what the same evidence comes to when no refused
 * key signs anything or stands on a path. It is @p plain, or worse: nothing
 * becomes good, a revocation is neither made nor lost, and a staple only
 * turns bad. */
static inline void gcert_refuse_merge(const GCERT_RevocationOutcome * plain,
    const GCERT_RevocationOutcome * strict, GCERT_RevocationOutcome * out) {
  *out = *plain;
  if (plain->status == GCERT_OUTCOME_REVOKED) {
    return;
  }
  if (plain->status == GCERT_OUTCOME_GOOD) {
    /* The source and whose word it is go together. */
    out->source = strict->source;
    out->responder = strict->responder;
    out->responder_len = strict->responder_len;
    if (strict->status == GCERT_OUTCOME_GOOD) {
      if (strict->expires < out->expires) {
        out->expires = strict->expires;
      }
    } else {
      out->status = GCERT_OUTCOME_UNCHECKED;
      /* A past check's good answer may report a later revocation. */
      out->revoked_at = 0;
      out->reason_code = GCERT_REVOCATION_NO_REASON;
      out->invalidity_date = 0;
      out->expires = strict->expires;
      out->reason = strict->status == GCERT_OUTCOME_REVOKED
          ? GCERT_REVOCATION_SIGNER : gcert_refused_reason(strict->reason);
    }
  }
  /* A staple that was usable, and is not shown to be without a refused key,
   * is unsatisfactory; so is one the second reading finds bad. */
  if (!plain->bad_staple && (strict->bad_staple ||
          (plain->staple_status == GCERT_STAPLE_USABLE &&
              strict->staple_status != GCERT_STAPLE_USABLE))) {
    out->bad_staple = 1;
    out->staple_status = GCERT_STAPLE_BAD;
    out->staple_reason = gcert_refused_reason(
        strict->bad_staple ? strict->staple_reason : GCERT_REVOCATION_NONE);
  }
  if (out->bad_staple && out->status == GCERT_OUTCOME_UNCHECKED &&
      out->reason != GCERT_REVOCATION_LIMIT) {
    out->status = GCERT_OUTCOME_BAD_STAPLE;
  }
}

#endif /* GHOTI_IO_GCERT_REFUSE_INT_H */
