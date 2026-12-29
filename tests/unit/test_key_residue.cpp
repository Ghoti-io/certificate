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
 * What a call that handled a private key leaves behind: nothing of it on the
 * stack, and nothing in the registers.
 *
 * The stack is read by running the call on a thread whose stack is this
 * test's own memory, and searching all of it afterwards for bytes of the key.
 * The registers are read by register_snapshot.h the moment the call returns,
 * each filled with a pattern beforehand, so a function that does not clear
 * them fails whether or not it used them.
 */

#include "test_helpers.h"

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/pem.h>
#include <ghoti.io/certificate/pkcs12.h>
#include <ghoti.io/certificate/pkcs8.h>
#include <ghoti.io/security/pbkdf2.h>
#include <ghoti.io/security/rsa.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <type_traits>
#include <vector>

#include "../register_snapshot.h"

#if !defined(_WIN32)
#include <pthread.h>
#endif

/* A sanitizer keeps locals where it likes and runs its own code on the way out
 * of a function, so neither reading means anything under one. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define GCERT_RESIDUE_SKIP "a sanitizer's code runs after the call's own"
#endif

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes read_file(const std::string & path) {
  std::ifstream in(gsectest::data_dir() + "/" + path, std::ios::binary);
  EXPECT_TRUE(in.good()) << path;
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

Bytes pem_der(const Bytes & pem) {
  Bytes out(pem.size() + 1u);
  size_t pos = 0;
  size_t n = 0;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  EXPECT_EQ(gcert_pem_next(pem.data(), pem.size(), &pos, out.data(), out.size(),
      &n, label, sizeof label), GCERT_OK);
  out.resize(n);
  return out;
}

/* Bytes of @p field that are the key's alone, long enough not to turn up by
 * chance: from @p from, after any leading zeros. */
Bytes piece(const unsigned char * field, size_t len, size_t from = 0) {
  while (len != 0 && *field == 0) {
    field++;
    len--;
  }
  EXPECT_GE(len, from + 24u);
  return Bytes(field + from, field + from + 24);
}

/* One private key: its file, its parts, and pieces of what is secret in it. */
struct Case {
  std::string name;
  Bytes der;
  GCERT_Pkcs8 view;
  std::vector<Bytes> secrets;
  GCERT_Key * key = nullptr;

  explicit Case(const std::string & path) : name(path) {
    der = pem_der(read_file(path));
    EXPECT_EQ(gcert_pkcs8_parse(der.data(), der.size(), &view), GCERT_OK);
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, der.data(), der.size(), &key),
        GCERT_OK) << path;
    if (view.kind == GCERT_PKCS8_RSA) {
      secrets = {piece(view.d, view.d_len, 8), piece(view.p, view.p_len, 8),
          piece(view.q, view.q_len, 8), piece(view.dp, view.dp_len, 8),
          piece(view.dq, view.dq_len, 8), piece(view.qinv, view.qinv_len, 8)};
    }
    else if (view.scalar != nullptr) {
      secrets = {piece(view.scalar, view.scalar_len)};
    }
    else {
      /* The expanded ML-DSA key starts with the public rho; K follows. */
      secrets = {piece(view.expanded, view.expanded_len, 40)};
    }
  }
  Case(const Case &) = delete;
  ~Case() { gcert_key_free(key); }
};

const char * const kFiles[] = {"keys/rsa.pk8.pem", "keys/p256.pk8.pem",
    "keys/p384.pk8.pem", "keys/p521.pk8.pem", "keys/ed25519.pk8.pem",
    "mldsa/mldsa44.seed.pem", "mldsa/mldsa65.expanded.pem",
    "mldsa/mldsa87.seed.pem", "slhdsa/sha2-128f.key.pem",
    "slhdsa/hash-shake-256f.key.pem"};

const char kPassword[] = "correct horse";
const GCERT_Pkcs8Encryption kQuick = {0, 0, 2000};

/* What the calls under test write to. */
struct Buffers {
  Bytes out = Bytes(16384);
  Bytes scratch = Bytes(16384);
  size_t n = 0;
  size_t pos = 0;
  GCERT_Key * key = nullptr;
  char label[GCERT_PEM_LABEL_MAX + 1u];
  ~Buffers() { gcert_key_free(key); }
};

/* The key and IV that open @p sealed, which gcert_pkcs8_encrypt wrote with its
 * default cipher: what it derives from the password is as secret as the key. */
Bytes derived_key(const Bytes & sealed) {
  static const unsigned char kPbkdf2[] = {0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
      0xf7, 0x0d, 0x01, 0x05, 0x0c};
  auto at = std::search(sealed.begin(), sealed.end(), std::begin(kPbkdf2),
      std::end(kPbkdf2));
  Bytes key(32);
  EXPECT_NE(at, sealed.end());
  if (at == sealed.end()) {
    return key;
  }
  /* The OID, the parameters' SEQUENCE header, then the salt. */
  const unsigned char * p = &*at + sizeof kPbkdf2;
  EXPECT_EQ(p[2], 0x04);
  EXPECT_EQ(p[3], 16);
  EXPECT_EQ(gsec_pbkdf2(GSEC_PBKDF2_SHA256, kPassword, sizeof kPassword - 1,
      p + 4, 16, kQuick.iterations, key.data(), key.size(), nullptr), GSEC_OK);
  return key;
}

Bytes sealed_form(const Bytes & der) {
  Bytes out(der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD);
  size_t n = 0;
  EXPECT_EQ(gcert_pkcs8_encrypt(der.data(), der.size(), kPassword,
      sizeof kPassword - 1, &kQuick, out.data(), out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

Bytes pem_of(const char * label, const Bytes & der) {
  Bytes out(der.size() * 2 + 128);
  size_t n = 0;
  EXPECT_EQ(gcert_pem_encode(label, der.data(), der.size(), out.data(),
      out.size(), &n), GCERT_OK);
  out.resize(n);
  return out;
}

/* ---- the stack --------------------------------------------------------- */

#if !defined(_WIN32) && !defined(GCERT_RESIDUE_SKIP)

#define GCERT_STACK_READ 1

/* Kept apart from the thread's own frames, so that what the call left is far
 * below anything the thread does after it. */
__attribute__((noinline)) void call_deep(const std::function<void()> & fn) {
  volatile unsigned char gap[65536];
  gap[0] = 0;
  fn();
  gap[sizeof gap - 1] = gap[0];
}

void * run_thread(void * arg) {
  call_deep(*static_cast<const std::function<void()> *>(arg));
  return nullptr;
}

/* Run @p fn on a zeroed stack and count the secrets found on it afterwards.
 * @p make_secrets runs after the call, on this thread's stack, so that it can
 * work out what the call chose for itself. */
size_t left_on_stack(const std::function<void()> & fn,
    const std::function<std::vector<Bytes>()> & make_secrets) {
  const size_t size = 4u << 20;
  void * stack = std::aligned_alloc(65536, size);
  EXPECT_NE(stack, nullptr);
  std::memset(stack, 0, size);
  pthread_attr_t attr;
  pthread_t thread;
  EXPECT_EQ(pthread_attr_init(&attr), 0);
  EXPECT_EQ(pthread_attr_setstack(&attr, stack, size), 0);
  EXPECT_EQ(pthread_create(&thread, &attr, run_thread,
      const_cast<std::function<void()> *>(&fn)), 0);
  EXPECT_EQ(pthread_join(thread, nullptr), 0);
  pthread_attr_destroy(&attr);
  const unsigned char * begin = static_cast<const unsigned char *>(stack);
  size_t found = 0;
  for (const Bytes & secret : make_secrets()) {
    found += std::search(begin, begin + size, secret.begin(), secret.end()) !=
        begin + size;
  }
  std::free(stack);
  return found;
}

/* memcheck holds a thread's finished stack to be out of bounds. */
bool under_valgrind() {
  const char * preload = std::getenv("LD_PRELOAD");
  return preload != nullptr && std::strstr(preload, "vgpreload") != nullptr;
}

#endif

/* ---- the registers ----------------------------------------------------- */

#if defined(GCERT_SNAPSHOT) && !defined(GCERT_RESIDUE_SKIP)

#define GCERT_REGISTERS_READ 1

template <class T> uintptr_t word(T value) {
  if constexpr (std::is_pointer_v<T> || std::is_null_pointer_v<T>) {
    return reinterpret_cast<uintptr_t>(value);
  }
  else {
    return static_cast<uintptr_t>(value);
  }
}

/* The DER of the key in hand, which no register may hold eight bytes of. */
const Bytes * secret_der = nullptr;

/* Whether @p value is eight bytes of the key, read either way round. */
bool of_the_key(uint64_t value) {
  unsigned char bytes[8];
  if (secret_der == nullptr || value <= 0xffffffffu) {
    return false;
  }
  std::memcpy(bytes, &value, sizeof bytes);
  auto held = [&] {
    return std::search(secret_der->begin(), secret_der->end(), bytes,
        bytes + sizeof bytes) != secret_der->end();
  };
  if (held()) {
    return true;
  }
  std::reverse(bytes, bytes + sizeof bytes);
  return held();
}

/* Call, and require every vector and mask register, which is where a copy of
 * a key goes, to be zero, every general register the function may destroy to
 * hold nothing of the key, and every other to be as it was. A general register
 * is not required to be zero: after the clear the function's own epilogue can
 * pop a word of its frame into one. */
template <class... P, class... A>
void expect_clear(const std::string & what, GCERT_Result expected,
    GCERT_Result (*fn)(P...), A... a) {
  using gcerttest::Registers;
  static Registers in, out;
  const uint64_t level = gcerttest::register_level();
  std::vector<uintptr_t> args = {word(static_cast<P>(a))...};
  args.resize(GCERT_SNAPSHOT_ARGS, 0);
  gcerttest::fill_registers(in, level, 0x11);
  gcerttest::fill_registers(out, level, 0);
  gcert_snapshot(reinterpret_cast<void (*)(void)>(fn), args.data(), &in, &out);

  const unsigned char * before = reinterpret_cast<const unsigned char *>(&in);
  const unsigned char * after = reinterpret_cast<const unsigned char *>(&out);
  EXPECT_EQ(static_cast<int>(static_cast<uint32_t>(out.gpr[0])),
      static_cast<int>(expected)) << what;
  std::string dirty;
  bool first = true;
  for (const auto & slot : gcerttest::register_slots(level)) {
    const bool is_result = first;
    first = false;
    if (slot.preserved) {
      EXPECT_EQ(std::memcmp(before + slot.offset, after + slot.offset,
          slot.size), 0) << what << " did not preserve " << slot.name;
      continue;
    }
    if (is_result) {
      continue;
    }
    if (slot.offset < offsetof(Registers, mask)) {
      uint64_t value = 0;
      std::memcpy(&value, after + slot.offset, slot.size);
      if (of_the_key(value)) {
        dirty += " " + slot.name;
      }
      continue;
    }
    for (size_t i = 0; i < slot.size; i++) {
      if (after[slot.offset + i] != 0) {
        dirty += " " + slot.name;
        break;
      }
    }
  }
  EXPECT_EQ(dirty, "") << what << " returned with these registers not cleared";
}

#endif

} /* namespace */

/* The reading has to be able to find something, or finding nothing says
 * nothing. */
TEST(KeyResidue, ACopyLeftOnTheStackIsFound) {
#if !defined(GCERT_STACK_READ)
  GTEST_SKIP() << "no stack reading in this build";
#else
  if (under_valgrind()) {
    GTEST_SKIP() << "memcheck forbids reading a finished stack";
  }
  Bytes secret(32);
  for (size_t i = 0; i < secret.size(); i++) {
    secret[i] = static_cast<unsigned char>(0xc3u ^ (i * 29u));
  }
  const unsigned char * from = secret.data();
  EXPECT_EQ(left_on_stack([from] {
    volatile unsigned char copy[32];
    for (size_t i = 0; i < 32; i++) {
      copy[i] = from[i];
    }
    (void)copy[31]; /* read once, so that it is not only ever written */
  }, [&] { return std::vector<Bytes>{secret}; }), 1u);
#endif
}

/* A block refused in the middle still had its digits decoded: what stands for
 * the last four of them is wiped on every way out. */
TEST(KeyResidue, NoGroupOfARefusedBlockIsLeft) {
#if !defined(GCERT_STACK_READ)
  GTEST_SKIP() << "no stack reading in this build";
#else
  if (under_valgrind()) {
    GTEST_SKIP() << "memcheck forbids reading a finished stack";
  }
  /* The six-bit values of "/+98", each in a word of the group. */
  const unsigned values[4] = {63, 62, 61, 60};
  Bytes three(3 * sizeof values[0]);
  std::memcpy(three.data(), values, three.size());
  const struct {
    const char * what;
    const char * body;
    size_t cap;
    GCERT_Result result;
  } cases[] = {
      {"a character outside the alphabet", "/+9!", 16, GCERT_ERR_CORRUPT},
      {"text after the padding", "/+9=/", 16, GCERT_ERR_CORRUPT},
      {"no room", "/+98", 1, GCERT_ERR_LIMIT},
      {"a group cut short", "/+9", 16, GCERT_ERR_CORRUPT},
  };
  for (const auto & c : cases) {
    const std::string text = std::string("-----BEGIN A-----\n") + c.body +
        "\n-----END A-----\n";
    const Bytes pem(text.begin(), text.end());
    Buffers b;
    GCERT_Result result = GCERT_OK;
    const size_t left = left_on_stack([&] {
      result = gcert_pem_decode(pem.data(), pem.size(), b.out.data(), c.cap,
          &b.n, nullptr, 0);
    }, [&] { return std::vector<Bytes>{three}; });
    EXPECT_EQ(result, c.result) << c.what;
    EXPECT_EQ(left, 0u) << c.what;
  }
#endif
}

TEST(KeyResidue, NoKeyIsLeftOnTheStack) {
#if !defined(GCERT_STACK_READ)
  GTEST_SKIP() << "no stack reading in this build";
#else
  if (under_valgrind()) {
    GTEST_SKIP() << "memcheck forbids reading a finished stack";
  }
  for (const char * path : kFiles) {
    SCOPED_TRACE(path);
    Case c(path);
    const Bytes sealed = sealed_form(c.der);
    const Bytes plain_pem = pem_of("PRIVATE KEY", c.der);
    const Bytes sealed_pem = pem_of("ENCRYPTED PRIVATE KEY", sealed);
    Buffers b;
    auto check = [&](const char * what, const std::function<void()> & fn,
                     const std::function<std::vector<Bytes>()> & secrets) {
      gcert_key_free(b.key);
      b.key = nullptr;
      EXPECT_EQ(left_on_stack(fn, secrets), 0u) << what;
    };
    const std::function<std::vector<Bytes>()> key_only = [&] {
      return c.secrets;
    };
    const std::function<std::vector<Bytes>()> and_derived = [&] {
      std::vector<Bytes> all = c.secrets;
      all.push_back(derived_key(sealed));
      return all;
    };
    check("to_pkcs8", [&] {
      (void)gcert_key_to_pkcs8(c.key, b.out.data(), b.out.size(), &b.n);
    }, key_only);
    check("to_pkcs8, no room", [&] {
      (void)gcert_key_to_pkcs8(c.key, b.out.data(), 8, &b.n);
    }, key_only);
    check("from_pkcs8", [&] {
      (void)gcert_key_from_pkcs8(nullptr, c.der.data(), c.der.size(), &b.key);
    }, key_only);
    check("from_parts", [&] {
      (void)gcert_key_from_parts(nullptr, &c.view, &b.key);
    }, key_only);
    check("from_pem", [&] {
      (void)gcert_key_from_pem(nullptr, plain_pem.data(), plain_pem.size(),
          nullptr, 0, nullptr, &b.key);
    }, key_only);
    check("pem_encode", [&] {
      (void)gcert_pem_encode("PRIVATE KEY", c.der.data(), c.der.size(),
          b.out.data(), b.out.size(), &b.n);
    }, key_only);
    check("pem_decode", [&] {
      (void)gcert_pem_decode(plain_pem.data(), plain_pem.size(), b.out.data(),
          b.out.size(), &b.n, nullptr, 0);
    }, key_only);

    size_t n = 0;
    Bytes again(c.der.size() + GCERT_PKCS8_ENCRYPT_OVERHEAD);
    check("encrypt", [&] {
      (void)gcert_pkcs8_encrypt(c.der.data(), c.der.size(), kPassword,
          sizeof kPassword - 1, &kQuick, again.data(), again.size(), &n);
    }, [&] {
      std::vector<Bytes> all = c.secrets;
      all.push_back(derived_key(Bytes(again.begin(), again.begin() + n)));
      return all;
    });
    check("decrypt", [&] {
      (void)gcert_pkcs8_decrypt(sealed.data(), sealed.size(), kPassword,
          sizeof kPassword - 1, b.out.data(), b.out.size(), &b.n, nullptr);
    }, and_derived);
    check("from_pem, encrypted", [&] {
      (void)gcert_key_from_pem(nullptr, sealed_pem.data(), sealed_pem.size(),
          kPassword, sizeof kPassword - 1, nullptr, &b.key);
    }, and_derived);
    if (c.view.kind == GCERT_PKCS8_RSA) {
      GSEC_RsaPrivateKey * rsa = nullptr;
      GSEC_RsaPrivateParts parts = {c.view.n, c.view.n_len, c.view.e,
          c.view.e_len, c.view.d, c.view.d_len, c.view.p, c.view.p_len,
          c.view.q, c.view.q_len, c.view.dp, c.view.dp_len, c.view.dq,
          c.view.dq_len, c.view.qinv, c.view.qinv_len};
      ASSERT_EQ(gsec_rsa_private_key_new(&parts, &rsa), GSEC_OK);
      check("from_rsa", [&] {
        (void)gcert_key_from_rsa(nullptr, rsa, &b.key);
      }, key_only);
      gsec_rsa_private_key_free(rsa);
    }
  }
#endif
}

TEST(KeyResidue, NoKeyOfAContainerIsLeftOnTheStack) {
#if !defined(GCERT_STACK_READ)
  GTEST_SKIP() << "no stack reading in this build";
#else
  if (under_valgrind()) {
    GTEST_SKIP() << "memcheck forbids reading a finished stack";
  }
  const Bytes p12 = read_file("certs/leaf.p12");
  const Bytes plain = read_file("certs/leaf.plain.p8");
  GCERT_Pkcs8 key;
  ASSERT_EQ(gcert_pkcs8_parse(plain.data(), plain.size(), &key), GCERT_OK);
  const std::vector<Bytes> secrets = {piece(key.scalar, key.scalar_len)};
  Bytes scratch(65536);
  static GCERT_Pkcs12 opened;
  EXPECT_EQ(left_on_stack([&] {
    (void)gcert_pkcs12_open(p12.data(), p12.size(), "secret", 6,
        scratch.data(), scratch.size(), &opened, nullptr);
  }, [&] { return secrets; }), 0u);
#endif
}

TEST(KeyResidue, TheCallsReturnWithTheRegistersClear) {
#if !defined(GCERT_REGISTERS_READ)
  GTEST_SKIP() << "no register reading in this build";
#else
  for (const char * path : kFiles) {
    SCOPED_TRACE(path);
    Case c(path);
    const Bytes sealed = sealed_form(c.der);
    const Bytes plain_pem = pem_of("PRIVATE KEY", c.der);
    const Bytes sealed_pem = pem_of("ENCRYPTED PRIVATE KEY", sealed);
    Buffers b;
    auto fresh = [&] {
      gcert_key_free(b.key);
      b.key = nullptr;
    };
    secret_der = &c.der;
    expect_clear("to_pkcs8", GCERT_OK, gcert_key_to_pkcs8, c.key,
        b.out.data(), b.out.size(), &b.n);
    expect_clear("to_pkcs8, no room", GCERT_ERR_LIMIT, gcert_key_to_pkcs8,
        c.key, b.out.data(), 8, &b.n);
    expect_clear("from_pkcs8", GCERT_OK, gcert_key_from_pkcs8, nullptr,
        c.der.data(), c.der.size(), &b.key);
    fresh();
    expect_clear("from_parts", GCERT_OK, gcert_key_from_parts, nullptr,
        &c.view, &b.key);
    fresh();
    expect_clear("from_pem", GCERT_OK, gcert_key_from_pem, nullptr,
        plain_pem.data(), plain_pem.size(), nullptr, 0, nullptr, &b.key);
    fresh();
    expect_clear("from_pem, encrypted", GCERT_OK, gcert_key_from_pem, nullptr,
        sealed_pem.data(), sealed_pem.size(), kPassword, sizeof kPassword - 1,
        nullptr, &b.key);
    expect_clear("encrypt", GCERT_OK, gcert_pkcs8_encrypt, c.der.data(),
        c.der.size(), kPassword, sizeof kPassword - 1, &kQuick, b.out.data(),
        b.out.size(), &b.n);
    expect_clear("decrypt", GCERT_OK, gcert_pkcs8_decrypt, sealed.data(),
        sealed.size(), kPassword, sizeof kPassword - 1, b.out.data(),
        b.out.size(), &b.n, nullptr);
    expect_clear("pem_encode", GCERT_OK, gcert_pem_encode, "PRIVATE KEY",
        c.der.data(), c.der.size(), b.out.data(), b.out.size(), &b.n);
    expect_clear("pem_decode", GCERT_OK, gcert_pem_decode, plain_pem.data(),
        plain_pem.size(), b.out.data(), b.out.size(), &b.n, b.label,
        sizeof b.label);
    b.pos = 0;
    expect_clear("pem_next", GCERT_OK, gcert_pem_next, plain_pem.data(),
        plain_pem.size(), &b.pos, b.out.data(), b.out.size(), &b.n, b.label,
        sizeof b.label);
    if (c.view.kind == GCERT_PKCS8_RSA) {
      GSEC_RsaPrivateKey * rsa = nullptr;
      GSEC_RsaPrivateParts parts = {c.view.n, c.view.n_len, c.view.e,
          c.view.e_len, c.view.d, c.view.d_len, c.view.p, c.view.p_len,
          c.view.q, c.view.q_len, c.view.dp, c.view.dp_len, c.view.dq,
          c.view.dq_len, c.view.qinv, c.view.qinv_len};
      ASSERT_EQ(gsec_rsa_private_key_new(&parts, &rsa), GSEC_OK);
      fresh();
      expect_clear("from_rsa", GCERT_OK, gcert_key_from_rsa, nullptr, rsa,
          &b.key);
      gsec_rsa_private_key_free(rsa);
    }
  }
  /* The one that opens a container of keys. */
  const Bytes contained = read_file("certs/leaf.plain.p8");
  secret_der = &contained;
  const Bytes p12 = read_file("certs/leaf.p12");
  Bytes scratch(65536);
  static GCERT_Pkcs12 opened;
  expect_clear("pkcs12_open", GCERT_OK, gcert_pkcs12_open, p12.data(),
      p12.size(), "secret", 6, scratch.data(), scratch.size(), &opened, nullptr);
  secret_der = nullptr;
#endif
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
