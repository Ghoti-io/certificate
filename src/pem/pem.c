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
 * PEM armor. Base64 is the standard alphabet. Whitespace between the
 * banners is ignored.
 *
 * A block may hold a private key, so neither direction branches on, or forms
 * an address from, what a base64 character stands for. A character is turned
 * into its class (whitespace, padding, a digit of the alphabet, or none of
 * these) and its value by arithmetic alone, and only the class, which is the
 * layout of the text, decides anything. The marks are compared whole. `make
 * check-ct` asks memcheck whether this holds in the compiled code.
 */

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/pem.h>

#include <ghoti.io/security/secret.h>

#include "../core/out_of_line.h"
#include "b64_int.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* What the constant-time gate is told may be branched on. */
#if defined(GCERT_CT_TEST)
#include <valgrind/memcheck.h>
#define PUBLIC_VALUE(x) (void)VALGRIND_MAKE_MEM_DEFINED(&(x), sizeof(x))
#else
#define PUBLIC_VALUE(x) (void)0
#endif

#define B64_SPACE 1u
#define B64_PAD 2u
#define B64_DIGIT 4u

/* 1 if lo <= c <= hi, else 0, for values no larger than a byte: either
 * difference wraps, and sets the top bit, exactly when c is outside. */
static unsigned within(unsigned c, unsigned lo, unsigned hi) {
  return 1u ^ (((c - lo) | (hi - c)) >> (sizeof(unsigned) * CHAR_BIT - 1u));
}

/* The class of a character of a block's body, as one of the B64_ bits or 0,
 * and in *value the six bits a digit stands for. */
static unsigned b64_class(unsigned c, unsigned * value) {
  unsigned upper = within(c, 'A', 'Z');
  unsigned lower = within(c, 'a', 'z');
  unsigned digit = within(c, '0', '9');
  unsigned plus = within(c, '+', '+');
  unsigned slash = within(c, '/', '/');
  unsigned space = within(c, ' ', ' ') | within(c, '\t', '\t') |
      within(c, '\r', '\r') | within(c, '\n', '\n');
  unsigned pad = within(c, '=', '=');
  unsigned kind;

  *value = ((0u - upper) & (c - 'A')) | ((0u - lower) & (c - 'a' + 26u)) |
      ((0u - digit) & (c - '0' + 52u)) | ((0u - plus) & 62u) |
      ((0u - slash) & 63u);
  kind = space * B64_SPACE | pad * B64_PAD |
      (upper | lower | digit | plus | slash) * B64_DIGIT;
  PUBLIC_VALUE(kind);
  return kind;
}

static int label_eq(const unsigned char * a, size_t a_len,
    const unsigned char * b, size_t b_len) {
  size_t i;

  if (a_len != b_len) {
    return 0;
  }
  for (i = 0; i < a_len; i++) {
    if (a[i] != b[i]) {
      return 0;
    }
  }
  return 1;
}

static int label_char(unsigned char c) {
  if (c >= 'A' && c <= 'Z') {
    return 1;
  }
  if (c >= 'a' && c <= 'z') {
    return 1;
  }
  if (c >= '0' && c <= '9') {
    return 1;
  }
  return c == ' ' || c == '-';
}

static GCERT_Result b64_decode(const unsigned char * text, size_t n,
    unsigned char * out, size_t cap, size_t * out_len) {
  unsigned group[4];
  int k;
  int pads;
  size_t i;
  size_t o;
  int finished;
  GCERT_Result result;

  result = GCERT_OK;
  k = 0;
  pads = 0;
  o = 0;
  finished = 0;
  for (i = 0; i < n; i++) {
    unsigned value = 0;
    unsigned kind = b64_class(text[i], &value);

    if (kind == B64_SPACE) {
      continue;
    }
    if (finished) {
      result = GCERT_ERR_CORRUPT;
      break;
    }
    if (kind == B64_PAD) {
      if (k < 2) {
        result = GCERT_ERR_CORRUPT;
        break;
      }
      group[k++] = 0;
      pads++;
    } else {
      if (pads != 0 || kind != B64_DIGIT) {
        result = GCERT_ERR_CORRUPT;
        break;
      }
      group[k++] = value;
    }
    if (k != 4) {
      continue;
    }
    if (o >= cap || (pads < 2 && o + 1 >= cap) || (pads == 0 && o + 2 >= cap)) {
      result = GCERT_ERR_LIMIT;
      break;
    }
    out[o++] = (unsigned char)((group[0] << 2) | (group[1] >> 4));
    if (pads < 2) {
      out[o++] = (unsigned char)(((group[1] & 0x0f) << 4) | (group[2] >> 2));
    }
    if (pads == 0) {
      out[o++] = (unsigned char)(((group[2] & 0x03) << 6) | group[3]);
    }
    if (pads != 0) {
      finished = 1;
    }
    k = 0;
    pads = 0;
  }
  /* The last group of a key is still here, however the loop ended. */
  (void)gsec_wipe(group, sizeof group);
  if (result != GCERT_OK) {
    return result;
  }
  if (k != 0) {
    return GCERT_ERR_CORRUPT;
  }
  *out_len = o;
  return GCERT_OK;
}

/* The character for a value below 64 (RFC 4648 table 1), by arithmetic: the
 * bytes may be a private key's, and a table would be read at an address that
 * depends on them. Each term adds the step to the next run of the alphabet
 * once @p v is past the end of the one before; `(limit - v) >> 8` has all the
 * high bits set exactly then. */
static char b64_char(unsigned v) {
  unsigned c = v + 'A';

  c += ((25u - v) >> 8) & (unsigned)('a' - 'A' - 26);
  c -= ((51u - v) >> 8) & (unsigned)(('a' + 25) - '0' + 1);
  c -= ((61u - v) >> 8) & (unsigned)('0' + 10 - '+');
  c += ((62u - v) >> 8) & (unsigned)('/' - '+' - 1);
  return (char)c;
}

void gcert_b64_group(const unsigned char * in, size_t n, char out[4]) {
  unsigned v = (unsigned)in[0] << 16;
  if (n > 1) {
    v |= (unsigned)in[1] << 8;
  }
  if (n > 2) {
    v |= in[2];
  }
  out[0] = b64_char((v >> 18) & 63u);
  out[1] = b64_char((v >> 12) & 63u);
  out[2] = n > 1 ? b64_char((v >> 6) & 63u) : '=';
  out[3] = n > 2 ? b64_char(v & 63u) : '=';
}

static const char BEGIN_MARK[] = "-----BEGIN ";
static const char END_MARK[] = "-----END ";
#define BEGIN_MARK_LEN (sizeof BEGIN_MARK - 1u)
#define END_MARK_LEN (sizeof END_MARK - 1u)

/* Whether the `n` bytes of `mark` are at offset `i` of the text. The search
 * for the END line runs over the body, so every byte is compared before the
 * one answer, which says only where a line is, is looked at. */
static int mark_at(const unsigned char * p, size_t len, size_t i, const char * mark,
    size_t n) {
  size_t k;
  unsigned differ = 0;
  unsigned same;

  if (i > len || n > len - i) {
    return 0;
  }
  for (k = 0; k < n; k++) {
    differ |= (unsigned)(p[i + k] ^ (unsigned char)mark[k]);
  }
  same = within(differ, 0, 0);
  PUBLIC_VALUE(same);
  return (int)same;
}

/* The offset of the first BEGIN mark at or after `i`, or `len`. */
static size_t find_begin(const unsigned char * p, size_t len, size_t i) {
  while (i < len && !mark_at(p, len, i, BEGIN_MARK, BEGIN_MARK_LEN)) {
    i++;
  }
  return i;
}

/* Decode the first block at or after `start`. `end_pos` receives the offset
 * just past its END line, `no_block` is what to return when there is none.
 *
 * Nothing past the next mark after the BEGIN line is read. A block holds only
 * base64 between its own two lines (RFC 7468 3), and '-' is not in that
 * alphabet, so a BEGIN mark met before any END mark means this block has no
 * END: looking further could only find another block's. gcert_pem_next
 * depends on it, because it steps past one BEGIN line at a time: a search
 * that went on to the end of the text would read the rest of the file again
 * for every BEGIN line without an END. */
static GCERT_Result decode_from(const void * text, size_t text_len, size_t start,
    void * out, size_t cap, size_t * out_len, char * label, size_t label_cap,
    size_t * end_pos, GCERT_Result no_block) {
  const unsigned char * p;
  const unsigned char * begin;
  const unsigned char * end_banner;
  size_t i;
  size_t label_len;
  size_t body;

  if (out_len == NULL || (text == NULL && text_len != 0) ||
      (out == NULL && cap != 0) || (label == NULL && label_cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  p = (const unsigned char *)text;
  if (start > text_len) {
    return GCERT_ERR_INVALID;
  }
  i = find_begin(p, text_len, start);
  if (i == text_len) {
    return no_block;
  }
  begin = p + i + BEGIN_MARK_LEN;
  label_len = 0;
  while ((size_t)(begin + label_len - p) + 5u <= text_len &&
      !(begin[label_len] == '-' && begin[label_len + 1u] == '-' )) {
    if (!label_char(begin[label_len]) || label_len >= GCERT_PEM_LABEL_MAX) {
      return GCERT_ERR_CORRUPT;
    }
    label_len++;
  }
  if (label_len == 0 || (size_t)(begin + label_len - p) + 5u > text_len) {
    return GCERT_ERR_CORRUPT;
  }
  if (begin[label_len] != '-' || begin[label_len + 1u] != '-' ||
      begin[label_len + 2u] != '-' || begin[label_len + 3u] != '-' ||
      begin[label_len + 4u] != '-') {
    return GCERT_ERR_CORRUPT;
  }
  body = (size_t)(begin + label_len + 5u - p);
  if (body < text_len && p[body] == '\r') {
    body++;
  }
  if (body >= text_len || p[body] != '\n') {
    return GCERT_ERR_CORRUPT;
  }
  body++;
  end_banner = NULL;
  for (i = body; i + END_MARK_LEN + label_len + 5u <= text_len; i++) {
    size_t k;
    if (mark_at(p, text_len, i, BEGIN_MARK, BEGIN_MARK_LEN)) {
      break;  /* the next block starts, and this one had no END */
    }
    if (!mark_at(p, text_len, i, END_MARK, END_MARK_LEN)) {
      continue;
    }
    if (!label_eq(begin, label_len, p + i + END_MARK_LEN, label_len)) {
      return GCERT_ERR_CORRUPT;
    }
    k = i + END_MARK_LEN + label_len;
    if (k + 5u > text_len || p[k] != '-' || p[k + 1u] != '-' ||
        p[k + 2u] != '-' || p[k + 3u] != '-' || p[k + 4u] != '-') {
      return GCERT_ERR_CORRUPT;
    }
    end_banner = p + i;
    break;
  }
  if (end_banner == NULL) {
    return GCERT_ERR_CORRUPT;
  }
  if (label_cap != 0 && label_len >= label_cap) {
    return GCERT_ERR_LIMIT;  /* the label and its NUL do not fit */
  }
  {
    GCERT_Result result = b64_decode(p + body, (size_t)(end_banner - (p + body)),
        (unsigned char *)out, cap, out_len);
    if (result != GCERT_OK) {
      return result;
    }
    if (label_cap != 0) {
      for (i = 0; i < label_len; i++) {
        label[i] = (char)begin[i];
      }
      label[label_len] = '\0';
    }
    if (end_pos != NULL) {
      *end_pos = (size_t)(end_banner - p) + END_MARK_LEN + label_len + 5u;
    }
    return GCERT_OK;
  }
}

GCERT_OUT_OF_LINE
static GCERT_Result pem_decode_body(const void * text, size_t text_len, void * out,
    size_t cap, size_t * out_len, char * label, size_t label_cap) {
  return decode_from(text, text_len, 0, out, cap, out_len, label, label_cap, NULL,
      GCERT_ERR_CORRUPT);
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_pem_decode(const void * text, size_t text_len, void * out,
    size_t cap, size_t * out_len, char * label, size_t label_cap) {
  GCERT_Result result = pem_decode_body(
      text, text_len, out, cap, out_len, label, label_cap);

  (void)gsec_registers_clear();
  return result;
}

GCERT_OUT_OF_LINE
static GCERT_Result pem_next_body(const void * text, size_t text_len, size_t * pos,
    void * out, size_t cap, size_t * out_len, char * label, size_t label_cap) {
  size_t end = 0;
  GCERT_Result result;
  if (pos == NULL) {
    return GCERT_ERR_INVALID;
  }
  result = decode_from(text, text_len, *pos, out, cap, out_len, label,
      label_cap, &end, GCERT_ERR_FORMAT);
  if (result == GCERT_OK) {
    *pos = end;
  } else if (result == GCERT_ERR_CORRUPT || result == GCERT_ERR_LIMIT) {
    /* Step over the BEGIN line of the block that failed, so that calling
     * again finds the next one rather than the same one forever. */
    size_t i = find_begin((const unsigned char *)text, text_len, *pos);
    if (i != text_len) {
      *pos = i + BEGIN_MARK_LEN;
    }
  }
  return result;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_pem_next(const void * text, size_t text_len, size_t * pos,
    void * out, size_t cap, size_t * out_len, char * label, size_t label_cap) {
  GCERT_Result result = pem_next_body(
      text, text_len, pos, out, cap, out_len, label, label_cap);

  (void)gsec_registers_clear();
  return result;
}

/* The caller has already measured the whole block against the capacity. */
static void emit(unsigned char * out, size_t * used, const char * bytes, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    out[*used + i] = (unsigned char)bytes[i];
  }
  *used += n;
}

GCERT_OUT_OF_LINE
static GCERT_Result pem_encode_body(const char * label, const void * der, size_t der_len,
    void * out, size_t cap, size_t * out_len) {
  const unsigned char * raw;
  unsigned char * dest;
  size_t label_len;
  size_t i;
  size_t used;
  size_t col;
  size_t body;

  if (label == NULL || out_len == NULL || (der == NULL && der_len != 0) ||
      (out == NULL && cap != 0)) {
    return GCERT_ERR_INVALID;
  }
  label_len = 0;
  while (label[label_len] != '\0') {
    if (!label_char((unsigned char)label[label_len]) || label_len >= 64u) {
      return GCERT_ERR_INVALID;
    }
    label_len++;
  }
  if (label_len == 0) {
    return GCERT_ERR_INVALID;
  }
  /* Nothing is written unless all of it fits, so that a short buffer never
   * holds the start of a private key. */
  if (der_len > SIZE_MAX / 2u) {
    return GCERT_ERR_LIMIT;
  }
  body = (der_len + 2u) / 3u * 4u;
  if (body + (body + 63u) / 64u + 2u * label_len + 32u > cap) {
    return GCERT_ERR_LIMIT;
  }
  dest = (unsigned char *)out;
  used = 0;
  emit(dest, &used, "-----BEGIN ", 11);
  emit(dest, &used, label, label_len);
  emit(dest, &used, "-----\n", 6);
  raw = (const unsigned char *)der;
  col = 0;
  for (i = 0; i < der_len; i += 3) {
    char chunk[4];
    gcert_b64_group(raw + i, der_len - i < 3 ? der_len - i : 3, chunk);
    emit(dest, &used, chunk, 4);
    (void)gsec_wipe(chunk, sizeof chunk);
    col += 4;
    if (col == 64) {
      emit(dest, &used, "\n", 1);
      col = 0;
    }
  }
  if (col != 0) {
    emit(dest, &used, "\n", 1);
  }
  emit(dest, &used, "-----END ", 9);
  emit(dest, &used, label, label_len);
  emit(dest, &used, "-----\n", 6);
  *out_len = used;
  return GCERT_OK;
}

/* What was copied or decoded may still be in registers. */
GCERT_Result gcert_pem_encode(const char * label, const void * der, size_t der_len,
    void * out, size_t cap, size_t * out_len) {
  GCERT_Result result = pem_encode_body(label, der, der_len, out, cap, out_len);

  (void)gsec_registers_clear();
  return result;
}
