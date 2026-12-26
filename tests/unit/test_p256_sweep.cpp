/**
 * @file
 *
 * Every topology of test_revpath.cpp again, with its root, CA, CRL issuer and
 * responder keys on P-256 in each combination, and every check made a second
 * time with GCERT_RevocationPolicy::refuse_p256_ca_keys: the second may only
 * take away (p256_compare.h).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#define REVPATH_P256_SWEEP
#include "test_revpath.cpp"

#include <cstdio>

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  /* Left out, all run by the other suite: what fails allocations, in every turn
   * or in one store of the two compared; what counts every verification made,
   * which the second check adds to; and what makes no path check through
   * PathRun. */
  if (::testing::GTEST_FLAG(filter) == "*") {
    ::testing::GTEST_FLAG(filter) =
        "RevPath.*-RevPath.EveryAllocationMayFail*:RevPath.FreedResultsAndStoresAreWiped:"
        "RevPath.EvidenceWhoseSuccessorFindsNoMemoryNoLongerSaysGood:"
        "RevPath.EveryVerificationIsCounted:"
        "RevPath.ABudgetSpentOnACrlIssuersPathLeavesTheRevocationUnread:"
        "RevPath.AFullStoreTakesItsOwnListsSuccessor";
  }
  pki::Key * const keys[4] = {&kRootKey, &kCaKey, &kIcaKey, &kResponderKey};
  const unsigned char tags[4] = {0x41, 0x42, 0x45, 0x44};
  int failed = 0;
  for (unsigned mask = 1; mask < 16; mask++) {
    for (unsigned k = 0; k < 4; k++) {
      *keys[k] = (mask >> k) & 1u ? pki::ec_key(GCERT_X509_P256, tags[k]) : pki::key(tags[k]);
    }
    p256_compared = 0;
    p256_downgraded = 0;
    const int r = RUN_ALL_TESTS();
    std::printf("P-256 keys %#x: %zu checks compared, %zu good answers taken away\n", mask,
        p256_compared, p256_downgraded);
    /* A sweep that compared nothing, or never saw the setting act, says
     * nothing. */
    if (::testing::GTEST_FLAG(filter).find("RevPath.*") == 0 &&
        (p256_compared < 100 || p256_downgraded == 0)) {
      std::printf("the sweep did not see the setting act\n");
      failed = 1;
    }
    failed |= r;
  }
  return failed;
}
