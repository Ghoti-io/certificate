/**
 * @file
 *
 * GCERT_RevocationPolicy::refuse_p256_ca_keys may only take away: what two
 * results of one path check, without it and with it, have to satisfy.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GCERT_TEST_P256_COMPARE_H
#define GHOTI_IO_GCERT_TEST_P256_COMPARE_H

#include "test_helpers.h"

#include <ghoti.io/certificate/revocation.h>

#include <cstring>
#include <string>

namespace p256cmp {

inline bool accepted(GCERT_PathVerdict v) {
  return v == GCERT_PATH_CHECKED || v == GCERT_PATH_UNCHECKED_SOFT;
}

inline void unrefused(const GCERT_RevocationResult & off, const GCERT_RevocationResult & on);

inline void outcomes(const GCERT_RevocationResult & off, const GCERT_RevocationResult & on) {
  unrefused(off, on);
  if (accepted(on.verdict)) {
    EXPECT_TRUE(accepted(off.verdict)) << "off " << off.verdict << ", on " << on.verdict;
  }
  EXPECT_EQ(off.verdict == GCERT_PATH_REVOKED, on.verdict == GCERT_PATH_REVOKED);
  ASSERT_EQ(off.outcome_count, on.outcome_count);
  for (size_t i = 0; i < off.outcome_count; i++) {
    const GCERT_RevocationOutcome & a = off.outcomes[i];
    const GCERT_RevocationOutcome & b = on.outcomes[i];
    SCOPED_TRACE("certificate " + std::to_string(i));
    EXPECT_EQ(a.status == GCERT_OUTCOME_REVOKED, b.status == GCERT_OUTCOME_REVOKED);
    if (a.status == GCERT_OUTCOME_REVOKED && b.status == GCERT_OUTCOME_REVOKED) {
      EXPECT_EQ(a.reason_code, b.reason_code);
      EXPECT_EQ(a.revoked_at, b.revoked_at);
      EXPECT_EQ(a.invalidity_date, b.invalidity_date);
      EXPECT_EQ(a.stale, b.stale);
      EXPECT_EQ(a.delta_only, b.delta_only);
      EXPECT_EQ(a.source, b.source);
      EXPECT_EQ(a.expires, b.expires);
    }
    if (b.status == GCERT_OUTCOME_GOOD) {
      EXPECT_EQ(a.status, GCERT_OUTCOME_GOOD);
      EXPECT_LE(b.expires, a.expires);
    }
    EXPECT_EQ(a.status == GCERT_OUTCOME_NOT_CHECKED, b.status == GCERT_OUTCOME_NOT_CHECKED);
    if (a.status == GCERT_OUTCOME_BAD_STAPLE) {
      EXPECT_EQ(b.status, GCERT_OUTCOME_BAD_STAPLE);
    }
    EXPECT_GE(b.bad_staple, a.bad_staple);
  }
}

inline std::string bytes_of(const void * p, size_t n) {
  return p == nullptr ? std::string() : std::string(static_cast<const char *>(p), n);
}

/* The unrefused view of the check made with the setting is the check made
 * without it, down to what was counted and what it says to fetch. (A request's
 * bytes are not compared: a nonce in one is drawn afresh.) */
inline void unrefused(const GCERT_RevocationResult & off, const GCERT_RevocationResult & on) {
  EXPECT_EQ(off.verdict, off.unrefused_verdict);
  EXPECT_EQ(off.outcomes, off.unrefused_outcomes);
  EXPECT_EQ(on.unrefused_verdict, off.verdict);
  EXPECT_EQ(on.checks, off.checks);
  EXPECT_EQ(on.not_stored, off.not_stored);
  ASSERT_EQ(on.outcome_count, off.outcome_count);
  for (size_t i = 0; i < off.outcome_count; i++) {
    const GCERT_RevocationOutcome & a = off.outcomes[i];
    const GCERT_RevocationOutcome & b = on.unrefused_outcomes[i];
    SCOPED_TRACE("unrefused certificate " + std::to_string(i));
    EXPECT_EQ(a.status, b.status);
    EXPECT_EQ(a.reason, b.reason);
    EXPECT_EQ(a.source, b.source);
    EXPECT_EQ(a.revoked_at, b.revoked_at);
    EXPECT_EQ(a.reason_code, b.reason_code);
    EXPECT_EQ(a.invalidity_date, b.invalidity_date);
    EXPECT_EQ(a.expires, b.expires);
    EXPECT_EQ(a.stale, b.stale);
    EXPECT_EQ(a.delta_only, b.delta_only);
    EXPECT_EQ(a.unread, b.unread);
    EXPECT_EQ(a.bad_staple, b.bad_staple);
    EXPECT_EQ(a.staple_reason, b.staple_reason);
    EXPECT_EQ(a.staple_status, b.staple_status);
    EXPECT_EQ(bytes_of(a.responder, a.responder_len), bytes_of(b.responder, b.responder_len));
  }
  ASSERT_EQ(on.target_count, off.target_count);
  for (size_t i = 0; i < off.target_count; i++) {
    const GCERT_RevocationTarget & a = off.targets[i];
    const GCERT_RevocationTarget & b = on.targets[i];
    SCOPED_TRACE("target " + std::to_string(i));
    EXPECT_EQ(a.position, b.position);
    EXPECT_EQ(a.depth, b.depth);
    EXPECT_EQ(bytes_of(a.cert, a.cert_len), bytes_of(b.cert, b.cert_len));
    EXPECT_EQ(bytes_of(a.issuer, a.issuer_len), bytes_of(b.issuer, b.issuer_len));
    EXPECT_EQ(a.url_count, b.url_count);
  }
}

/* Do two stores hold the same amount of the same kinds of thing? */
inline bool same_stores(GCERT_RevocationStore * a, GCERT_RevocationStore * b) {
  GCERT_RevocationStoreStats x;
  GCERT_RevocationStoreStats y;
  std::memset(&x, 0, sizeof x);
  std::memset(&y, 0, sizeof y);
  if (a != nullptr) {
    EXPECT_EQ(gcert_revstore_stats(a, &x), GCERT_OK);
  }
  if (b != nullptr) {
    EXPECT_EQ(gcert_revstore_stats(b, &y), GCERT_OK);
  }
  return x.entries == y.entries && x.bytes == y.bytes && x.permanent == y.permanent &&
      x.loaded == y.loaded && x.evicted == y.evicted && x.lost == y.lost;
}

} /* namespace p256cmp */

#endif /* GHOTI_IO_GCERT_TEST_P256_COMPARE_H */
