/**
 * @file
 *
 * libFuzzer harness for name constraints, called below path validation so
 * that the fuzzer reaches every name form without having to forge a
 * signature.
 *
 * Input: one flag byte (bit 0: the certificate is the leaf; bit 1: it has a
 * dNSName in subjectAltName), a subject Name and a subjectAltName value,
 * each preceded by a two-byte length, then base records to the end: a byte
 * whose bit 0 puts the base in the excluded list, a one-byte length, and the
 * base's GeneralName TLV. The harness encodes the extension itself, so the
 * fuzzer spends its time on names and bases rather than on the extension's
 * framing (which the unit tests and fuzz_x509 cover).
 *
 * Checked, beyond not crashing: the result is one of the defined ones; it is
 * the same when asked twice, and the same with each list's subtrees in the
 * reverse order; a certificate the extension accepts is accepted by the
 * extension with either list removed (dropping subtrees can only free
 * names, never refuse one); and one accepted as the leaf is accepted as an
 * intermediate (the leaf only adds its commonNames).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <ghoti.io/certificate/x509.h>

#include "../../src/x509/constraints_int.h"

namespace {

using Bytes = std::vector<unsigned char>;

void allowed(GCERT_Result r) {
  if (r != GCERT_OK && r != GCERT_ERR_MISMATCH && r != GCERT_ERR_CORRUPT &&
      r != GCERT_ERR_UNSUPPORTED && r != GCERT_ERR_LIMIT) {
    __builtin_trap();
  }
}

void put_len(Bytes & out, size_t n) {
  if (n < 0x80) {
    out.push_back(static_cast<unsigned char>(n));
  } else if (n < 0x100) {
    out.push_back(0x81);
    out.push_back(static_cast<unsigned char>(n));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<unsigned char>(n >> 8));
    out.push_back(static_cast<unsigned char>(n & 0xff));
  }
}

Bytes tlv(unsigned char tag, const Bytes & body) {
  Bytes out{tag};
  put_len(out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

/* NameConstraints from the two lists; an empty list is left out, and both
 * empty is no extension at all (an empty vector, which applies nothing). */
Bytes encode(const std::vector<Bytes> & permitted, const std::vector<Bytes> & excluded) {
  auto subtrees = [](unsigned char tag, const std::vector<Bytes> & bases) {
    Bytes body;
    for (const Bytes & b : bases) {
      Bytes t = tlv(0x30, b);
      body.insert(body.end(), t.begin(), t.end());
    }
    return tlv(tag, body);
  };
  Bytes body;
  if (!permitted.empty()) {
    Bytes p = subtrees(0xa0, permitted);
    body.insert(body.end(), p.begin(), p.end());
  }
  if (!excluded.empty()) {
    Bytes e = subtrees(0xa1, excluded);
    body.insert(body.end(), e.begin(), e.end());
  }
  if (body.empty()) {
    return Bytes{};
  }
  return tlv(0x30, body);
}

GCERT_Result apply(const GCERT_X509 & cert, const Bytes & nc, int leaf) {
  if (nc.empty()) {
    return GCERT_OK;
  }
  GCERT_Result r = gcert_nc_apply(&cert, nc.data(), nc.size(), leaf);
  allowed(r);
  return r;
}

bool take(const uint8_t *& p, size_t & left, const uint8_t *& out, size_t & n) {
  if (left < 2) {
    return false;
  }
  n = static_cast<size_t>(p[0]) << 8 | p[1];
  p += 2;
  left -= 2;
  if (n > left) {
    return false;
  }
  out = p;
  p += n;
  left -= n;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 1) {
    return 0;
  }
  const uint8_t * p = data + 1;
  size_t left = size - 1;
  const int leaf = data[0] & 1;
  const uint8_t * subject;
  size_t subject_len;
  const uint8_t * san;
  size_t san_len;
  if (!take(p, left, subject, subject_len) || !take(p, left, san, san_len)) {
    return 0;
  }
  std::vector<Bytes> permitted;
  std::vector<Bytes> excluded;
  while (left >= 2) {
    size_t n = p[1];
    if (n + 2 > left) {
      break;
    }
    Bytes base(p + 2, p + 2 + n);
    ((p[0] & 1) ? excluded : permitted).push_back(base);
    p += n + 2;
    left -= n + 2;
  }

  GCERT_X509 cert;
  std::memset(&cert, 0, sizeof cert);
  cert.subject = subject;
  cert.subject_len = subject_len;
  cert.san = san_len != 0 ? san : nullptr;
  cert.san_len = san_len;
  cert.dns_san = (data[0] >> 1) & 1;

  Bytes both = encode(permitted, excluded);
  GCERT_Result r = apply(cert, both, leaf);
  if (apply(cert, both, leaf) != r) {
    __builtin_trap();
  }
  std::vector<Bytes> rp(permitted.rbegin(), permitted.rend());
  std::vector<Bytes> re(excluded.rbegin(), excluded.rend());
  if (apply(cert, encode(rp, re), leaf) != r) {
    __builtin_trap();
  }
  if (r == GCERT_OK) {
    if (apply(cert, encode(permitted, {}), leaf) != GCERT_OK ||
        apply(cert, encode({}, excluded), leaf) != GCERT_OK ||
        (leaf && apply(cert, both, 0) != GCERT_OK)) {
      __builtin_trap();
    }
  }
  return 0;
}
