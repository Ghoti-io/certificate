/**
 * @file
 *
 * libFuzzer harness for gcert_x509_name_equal (x509.h): comparing
 * distinguished names as RFC 5280 section 7.1 says, over RFC 4518's string
 * preparation.
 *
 * The first two bytes cut the rest into three names, a, b and c. Beyond "did
 * not crash" and "returns one of the documented results", the invariants are
 * the ones an equality has to keep for path validation to mean anything:
 *
 *  - reflexive: a name is equal to itself exactly when it is well formed;
 *  - symmetric: a against b and b against a give the same result, the
 *    undecided ones included (the most serious one is reported);
 *  - transitive: a equal to b and b equal to c make a equal to c;
 *  - a function of the bytes: asking twice gives the same answer.
 *
 * Symmetry and transitivity are what the attribute matching inside one RDN
 * depends on: it looks for a one-to-one matching between the two sets of
 * attributes, and that answer is order-free only while attribute equality
 * is an equivalence.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>

#include <ghoti.io/certificate/x509.h>

static void allowed(GCERT_Result r) {
  if (r != GCERT_OK && r != GCERT_ERR_MISMATCH && r != GCERT_ERR_CORRUPT &&
      r != GCERT_ERR_UNSUPPORTED && r != GCERT_ERR_LIMIT) {
    __builtin_trap();
  }
}

static GCERT_Result eq(const uint8_t * a, size_t an, const uint8_t * b, size_t bn) {
  GCERT_Result r = gcert_x509_name_equal(a, an, b, bn);
  allowed(r);
  return r;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const uint8_t * rest = data + 2;
  const size_t n = size - 2;
  const size_t cut1 = n == 0 ? 0 : (static_cast<size_t>(data[0]) * n) / 255u;
  const size_t cut2 = cut1 + (n - cut1 == 0 ? 0 : (static_cast<size_t>(data[1]) * (n - cut1)) / 255u);
  const uint8_t * a = rest;
  const size_t an = cut1;
  const uint8_t * b = rest + cut1;
  const size_t bn = cut2 - cut1;
  const uint8_t * c = rest + cut2;
  const size_t cn = n - cut2;

  /* An empty buffer is no Name at all; NULL is reserved for "no buffer". */
  static const uint8_t none = 0;
  if (an == 0) a = &none;
  if (bn == 0) b = &none;
  if (cn == 0) c = &none;

  GCERT_Result aa = eq(a, an, a, an);
  GCERT_Result bb = eq(b, bn, b, bn);
  if ((aa != GCERT_OK && aa != GCERT_ERR_CORRUPT) || (bb != GCERT_OK && bb != GCERT_ERR_CORRUPT)) {
    __builtin_trap();
  }

  GCERT_Result ab = eq(a, an, b, bn);
  GCERT_Result ba = eq(b, bn, a, an);
  if (ab != eq(a, an, b, bn)) {
    __builtin_trap();
  }
  if (ab != ba) {
    __builtin_trap();
  }
  /* A malformed name is never equal to anything, itself included. */
  if (ab == GCERT_OK && (aa != GCERT_OK || bb != GCERT_OK)) {
    __builtin_trap();
  }

  GCERT_Result bc = eq(b, bn, c, cn);
  if (ab == GCERT_OK && bc == GCERT_OK && eq(a, an, c, cn) != GCERT_OK) {
    __builtin_trap();
  }
  return 0;
}
