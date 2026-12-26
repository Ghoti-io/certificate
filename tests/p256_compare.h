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

namespace p256cmp {

inline bool accepted(GCERT_PathVerdict v) {
  return v == GCERT_PATH_CHECKED || v == GCERT_PATH_UNCHECKED_SOFT;
}

inline void outcomes(const GCERT_RevocationResult & off, const GCERT_RevocationResult & on) {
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
