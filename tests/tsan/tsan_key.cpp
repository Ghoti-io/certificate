/**
 * @file
 *
 * One loaded private key under several threads at once, for `make test-tsan`:
 * a server's contexts share the key, and its RSA key object with it, and sign
 * from whichever thread holds a connection. ThreadSanitizer reports any
 * unsynchronized access.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "test_helpers.h"

#include <ghoti.io/certificate/key.h>

#include <fstream>
#include <string>
#include <thread>
#include <vector>

TEST(KeyThreads, SignWithOneRsaKey) {
  std::ifstream in(gsectest::data_dir() + "/keys/rsa.pk8.pem", std::ios::binary);
  ASSERT_TRUE(in.good());
  const std::string pem((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  GCERT_Key * key = nullptr;
  ASSERT_EQ(gcert_key_from_pem(nullptr, pem.data(), pem.size(), nullptr, 0, nullptr, &key),
      GCERT_OK);

  std::vector<int> failures(4, 0);
  std::vector<std::thread> threads;
  for (size_t t = 0; t < failures.size(); t++) {
    threads.emplace_back([&, t] {
      static const unsigned char msg[] = "from several threads";
      unsigned char sig[GCERT_SIG_MAX];
      size_t n = 0;
      const GCERT_SigScheme scheme = t % 2 == 0 ? GCERT_SIG_RSA_PSS_SHA256
                                                : GCERT_SIG_RSA_PKCS1_SHA256;
      for (int i = 0; i < 20; i++) {
        failures[t] += gcert_key_sign(key, scheme, msg, sizeof msg, sig, sizeof sig, &n) !=
            GCERT_OK;
      }
    });
  }
  for (std::thread & t : threads) {
    t.join();
  }
  EXPECT_EQ(failures, std::vector<int>(4, 0));
  gcert_key_free(key);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
