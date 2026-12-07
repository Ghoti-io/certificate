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
 * Name constraints: RFC 5280 sections 4.2.1.10 and 6.1.3 (b)(c), and RFC
 * 9598 section 6 for SmtpUTF8Mailbox. What each form means, and where the
 * RFC leaves a choice, which way it was taken and why, is in x509.h at
 * gcert_x509_path and in documentation/design.md.
 */

#include <ghoti.io/certificate/macros.h>
#include "../core/sec_result.h"

#include <ghoti.io/certificate/x509.h>
#include <ghoti.io/unicode/utf.h>

#include "../der/der_int.h"
#include "../names/dn_int.h"
#include "../names/names_int.h"
#include "constraints_int.h"

#include <string.h>

/* The GeneralName choices, by context tag number (RFC 5280 4.2.1.6). */
enum {
  GN_OTHER = 0,
  GN_RFC822 = 1,
  GN_DNS = 2,
  GN_X400 = 3,
  GN_DIR = 4,
  GN_EDI = 5,
  GN_URI = 6,
  GN_IP = 7,
  GN_RID = 8
};

#define FORM(f) (1u << (f))

/* The choices whose encoding is constructed: otherName (a SEQUENCE),
 * x400Address and ediPartyName (SEQUENCEs), directoryName (EXPLICIT). */
static int form_constructed(unsigned form) {
  return form == GN_OTHER || form == GN_X400 || form == GN_DIR || form == GN_EDI;
}

static const unsigned char OID_CN[] = {0x55, 0x04, 0x03};
/* PKCS #9 emailAddress, 1.2.840.113549.1.9.1. */
static const unsigned char OID_EMAIL[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01};
/* id-on-SmtpUTF8Mailbox, 1.3.6.1.5.5.7.8.9 (RFC 9598). */
static const unsigned char OID_SMTPUTF8[] = {0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09};

static GCERT_Result whole(const unsigned char * p, size_t n, GCERT_Der * out) {
  GCERT_Result result = gcert_der_tlv(p, n, out);
  if (result != GCERT_OK) {
    return result;
  }
  if (out->total_len != n) {
    return GCERT_ERR_CORRUPT;
  }
  return GCERT_OK;
}

/* ---- host names ---------------------------------------------------------- */

static unsigned char lower(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

/* ASCII case-insensitive equality: host names hold A-labels only. */
static int ci_eq(const unsigned char * a, size_t an, const unsigned char * b, size_t bn) {
  size_t i;
  if (an != bn) {
    return 0;
  }
  for (i = 0; i < an; i++) {
    if (lower(a[i]) != lower(b[i])) {
      return 0;
    }
  }
  return 1;
}

/* One trailing dot names the same host (the root label written out), so it
 * is dropped before any comparison: "www.evil.com." must not escape an
 * exclusion of "evil.com". */
static size_t strip_dot(const unsigned char * s, size_t n) {
  return (n != 0 && s[n - 1u] == '.') ? n - 1u : n;
}

/* Is @p name a proper subdomain of @p dom: longer, and ending in "." @p dom. */
static int is_under(const unsigned char * name, size_t nn, const unsigned char * dom,
    size_t dn) {
  return dn != 0 && nn > dn + 1u && name[nn - dn - 1u] == '.' &&
      ci_eq(name + (nn - dn), dn, dom, dn);
}

/* A host name as a constraint or an address carries it: labels of letters,
 * digits, hyphen and underscore, none empty. Nothing else can be in a domain
 * subtree, so nothing else is compared. */
static int host_syntax(const unsigned char * s, size_t n) {
  size_t i;
  size_t label = 0;
  if (n == 0) {
    return 0;
  }
  for (i = 0; i < n; i++) {
    unsigned char c = s[i];
    if (c == '.') {
      if (label == 0) {
        return 0;
      }
      label = 0;
      continue;
    }
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '_')) {
      return 0;
    }
    label++;
  }
  return label != 0;
}

/* A last label that is a number - decimal digits, or "0x" and hex digits,
 * which URL parsers read as an IPv4 address too - makes the host an address
 * written as a name (no top-level domain is numeric), so it is not a domain
 * name. */
static int numeric_host(const unsigned char * s, size_t n) {
  size_t start = n;
  size_t i;
  int hex;
  while (start > 0 && s[start - 1u] != '.') {
    start--;
  }
  if (start == n) {
    return 0;
  }
  hex = n - start >= 2u && s[start] == '0' && (s[start + 1u] == 'x' || s[start + 1u] == 'X');
  for (i = hex ? start + 2u : start; i < n; i++) {
    unsigned char c = s[i];
    int digit = c >= '0' && c <= '9';
    if (!digit && !(hex && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))) {
      return 0;
    }
  }
  return 1;
}

/* ---- one name, ready to compare ------------------------------------------ */

typedef struct {
  unsigned form;                ///< GN_*.
  const unsigned char * v;      ///< dNSName, mailbox or URI host, address, or Name.
  size_t n;
  const unsigned char * local;  ///< A mailbox's local-part.
  size_t local_n;
  int utf8_local;               ///< An SmtpUTF8Mailbox: its local-part is not ASCII.
  int excluded_only;            ///< A single-label commonName: excluded subtrees only.
} NcName;

/* A mailbox, split at its last "@" (a quoted local-part may hold one; a
 * domain never does). GCERT_OK with name->local and name->v set;
 * GCERT_ERR_MISMATCH when the host is an address literal or numeric, which
 * no domain subtree can hold and an exclusion could not name (refused, as
 * 4.2.1.10 refuses a URI whose host is an address); GCERT_ERR_CORRUPT when
 * it is not a mailbox. The local-part's bytes are checked by the caller. */
static GCERT_Result mailbox_parts(const unsigned char * s, size_t n, NcName * name) {
  size_t at = n;
  size_t hn;
  while (at > 0 && s[at - 1u] != '@') {
    at--;
  }
  if (at == 0) {
    return GCERT_ERR_CORRUPT;  /* no "@" */
  }
  at--;
  if (at == 0 || at + 1u >= n) {
    return GCERT_ERR_CORRUPT;
  }
  name->local = s;
  name->local_n = at;
  name->v = s + at + 1u;
  hn = n - at - 1u;
  if (name->v[0] == '[') {
    return GCERT_ERR_MISMATCH;
  }
  hn = strip_dot(name->v, hn);
  name->n = hn;
  if (!host_syntax(name->v, hn)) {
    return GCERT_ERR_CORRUPT;
  }
  if (numeric_host(name->v, hn)) {
    return GCERT_ERR_MISMATCH;
  }
  return GCERT_OK;
}

/* An ASCII local-part: printable, space allowed (a quoted string may hold
 * one). */
static int local_ascii(const unsigned char * s, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (s[i] < 0x20 || s[i] > 0x7e) {
      return 0;
    }
  }
  return 1;
}

/* The next character of a local-part as RFC 5321 means it: in a quoted
 * string ("...", the whole local-part) the quotes are not part of it and a
 * backslash escapes the next character. @p q is nonzero for a quoted one.
 * Returns -1 at the end. */
static int local_next(const unsigned char * s, size_t n, int q, size_t * i) {
  size_t end = q ? n - 1u : n;
  if (*i >= end) {
    return -1;
  }
  if (q && s[*i] == '\\' && *i + 1u < end) {
    (*i)++;
  }
  return s[(*i)++];
}

/* A quoted local-part that is well formed: quotes at both ends, and no
 * backslash that escapes the closing one. */
static int local_quoted(const unsigned char * s, size_t n) {
  size_t i;
  if (n < 2u || s[0] != '"' || s[n - 1u] != '"') {
    return 0;
  }
  for (i = 1; i + 1u < n; i++) {
    if (s[i] == '\\') {
      if (i + 2u >= n) {
        return 0;
      }
      i++;
    }
  }
  return 1;
}

/* Two local-parts name the same mailbox: byte for byte (RFC 5280 7.5: the
 * local-part is case-sensitive), once a quoted string is read as the
 * characters it quotes, so that "root"@example.com is root@example.com to
 * a mailbox base as it is to the mail system. */
static int local_eq(const unsigned char * a, size_t an, const unsigned char * b, size_t bn) {
  int qa = local_quoted(a, an);
  int qb = local_quoted(b, bn);
  size_t i = qa ? 1u : 0u;
  size_t j = qb ? 1u : 0u;
  for (;;) {
    int ca = local_next(a, an, qa, &i);
    int cb = local_next(b, bn, qb, &j);
    if (ca != cb) {
      return 0;
    }
    if (ca < 0) {
      return 1;
    }
  }
}

static GCERT_Result rfc822_name(const unsigned char * s, size_t n, NcName * name) {
  GCERT_Result result;
  memset(name, 0, sizeof *name);
  name->form = GN_RFC822;
  result = mailbox_parts(s, n, name);
  if (result != GCERT_OK) {
    return result;
  }
  return local_ascii(name->local, name->local_n) ? GCERT_OK : GCERT_ERR_CORRUPT;
}

/* An otherName that is an SmtpUTF8Mailbox (RFC 9598 section 3):
 * SEQUENCE { type-id, [0] EXPLICIT UTF8String }. *is_smtp is set when the
 * type-id is that one. The local-part must hold a non-ASCII character
 * (otherwise rfc822Name is required) and the domain must be A-labels; a
 * U-label domain is GCERT_ERR_UNSUPPORTED, because comparing it would need
 * IDNA2008's conversion, which this library does not have. */
static GCERT_Result smtputf8_name(const GCERT_Der * gn, NcName * name, int * is_smtp) {
  const unsigned char * p = gn->value;
  size_t left = gn->value_len;
  GCERT_Der oid;
  GCERT_Der wrap;
  GCERT_Der str;
  GCERT_Result result;
  size_t i;
  size_t at;
  int wide = 0;

  *is_smtp = 0;
  memset(name, 0, sizeof *name);
  name->form = GN_RFC822;
  name->utf8_local = 1;
  if (gcert_der_next(&p, &left, &oid) != GCERT_OK ||
      !gcert_der_is(&oid, GCERT_DER_UNIVERSAL, 0, 6)) {
    return GCERT_ERR_CORRUPT;  /* cannot tell which otherName it is */
  }
  if (!gcert_der_oid_is(&oid, OID_SMTPUTF8, sizeof OID_SMTPUTF8)) {
    return GCERT_OK;  /* another otherName: not constrained, not read */
  }
  *is_smtp = 1;
  if (gcert_der_next(&p, &left, &wrap) != GCERT_OK ||
      !gcert_der_is(&wrap, GCERT_DER_CONTEXT, 1, 0) || left != 0) {
    return GCERT_ERR_CORRUPT;
  }
  if (whole(wrap.value, wrap.value_len, &str) != GCERT_OK ||
      !gcert_der_is(&str, GCERT_DER_UNIVERSAL, 0, 12) ||
      guni_utf8_validate((const char *)str.value, str.value_len, NULL) != GUNI_OK) {
    return GCERT_ERR_CORRUPT;
  }
  /* The domain must be A-labels: a non-ASCII byte after the last "@" is a
   * U-label. */
  at = str.value_len;
  while (at > 0 && str.value[at - 1u] != '@') {
    at--;
  }
  if (at == 0) {
    return GCERT_ERR_CORRUPT;
  }
  for (i = at; i < str.value_len; i++) {
    if (str.value[i] >= 0x80) {
      return GCERT_ERR_UNSUPPORTED;
    }
  }
  result = mailbox_parts(str.value, str.value_len, name);
  if (result != GCERT_OK) {
    return result;
  }
  for (i = 0; i < name->local_n; i++) {
    if (name->local[i] >= 0x80) {
      wide = 1;
    } else if (name->local[i] < 0x20 || name->local[i] == 0x7f) {
      return GCERT_ERR_CORRUPT;
    }
  }
  if (wide) {
    return GCERT_OK;
  }
  return GCERT_ERR_CORRUPT;  /* an ASCII local-part belongs in rfc822Name */
}

/* The host of a URI, RFC 3986 scheme "://" [userinfo "@"] host [":" port].
 * GCERT_ERR_MISMATCH when there is no authority, or its host is not a domain
 * name (an IP literal, a numeric host, or anything but labels), which
 * 4.2.1.10 says a certificate under a URI constraint must be rejected for. */
static GCERT_Result uri_name(const unsigned char * s, size_t n, NcName * name) {
  size_t i;
  size_t start;
  size_t end;
  size_t colon;

  memset(name, 0, sizeof *name);
  name->form = GN_URI;
  for (i = 0; i < n; i++) {
    if (s[i] < 0x21 || s[i] > 0x7e) {
      return GCERT_ERR_MISMATCH;
    }
  }
  if (n == 0 || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) {
    return GCERT_ERR_MISMATCH;
  }
  for (i = 1; i < n && s[i] != ':'; i++) {
    unsigned char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '+' || c == '-' || c == '.')) {
      return GCERT_ERR_MISMATCH;
    }
  }
  if (i + 3u > n || s[i + 1u] != '/' || s[i + 2u] != '/') {
    return GCERT_ERR_MISMATCH;  /* no authority */
  }
  start = i + 3u;
  for (end = start; end < n && s[end] != '/' && s[end] != '?' && s[end] != '#'; end++) {
  }
  for (i = end; i > start; i--) {
    if (s[i - 1u] == '@') {
      size_t k;
      /* RFC 3986 userinfo: unreserved, pct-encoded, sub-delims and ":".
       * Anything else (a backslash, say, which URL parsers read as a path
       * separator) would let another parser find another host. */
      for (k = start; k + 1u < i; k++) {
        unsigned char c = s[k];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            memchr("-._~%!$&'()*+,;=:", c, 17) != NULL)) {
          return GCERT_ERR_MISMATCH;
        }
      }
      start = i;  /* past the userinfo */
      break;
    }
  }
  if (start < end && s[start] == '[') {
    return GCERT_ERR_MISMATCH;  /* an IP literal */
  }
  colon = end;
  for (i = start; i < end; i++) {
    if (s[i] == ':') {
      colon = i;
      break;
    }
  }
  for (i = colon + 1u; i < end; i++) {
    if (s[i] < '0' || s[i] > '9') {
      return GCERT_ERR_MISMATCH;  /* a port that is not one */
    }
  }
  name->v = s + start;
  name->n = strip_dot(name->v, colon - start);
  if (!host_syntax(name->v, name->n) || numeric_host(name->v, name->n)) {
    return GCERT_ERR_MISMATCH;
  }
  return GCERT_OK;
}

/* ---- subtrees ------------------------------------------------------------- */

/* One nameConstraints extension, split into its permitted and excluded
 * GeneralSubtrees (either may be absent: n == 0), and which forms its bases
 * use, both lists together. */
typedef struct {
  const unsigned char * p;
  size_t n;
} Subtrees;

/* [0] and [1] are IMPLICIT. Their contents are the GeneralSubtree values.
 * An EXPLICIT encoding wraps those values in one more SEQUENCE. */
static GCERT_Result general_subtrees(const GCERT_Der * choice,
    const unsigned char ** p, size_t * left) {
  GCERT_Der outer;
  GCERT_Der first;
  GCERT_Result result;

  *p = choice->value;
  *left = choice->value_len;
  if (*left == 0) {
    return GCERT_ERR_CORRUPT;
  }
  result = gcert_der_tlv(*p, *left, &outer);
  if (result != GCERT_OK) {
    return result;
  }
  if (!gcert_der_is(&outer, GCERT_DER_UNIVERSAL, 1, 16) ||
      outer.total_len != *left || outer.value_len == 0) {
    return GCERT_OK;
  }
  result = gcert_der_tlv(outer.value, outer.value_len, &first);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_der_is(&first, GCERT_DER_UNIVERSAL, 1, 16)) {
    *p = outer.value;
    *left = outer.value_len;
  }
  return GCERT_OK;
}

/* The base of the next GeneralSubtree in @p *p. */
static GCERT_Result next_base(const unsigned char ** p, size_t * left, GCERT_Der * base) {
  GCERT_Der tree;
  const unsigned char * tp;
  size_t tleft;
  GCERT_Result result;

  result = gcert_der_next(p, left, &tree);
  if (result != GCERT_OK || !gcert_der_is(&tree, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  tp = tree.value;
  tleft = tree.value_len;
  result = gcert_der_next(&tp, &tleft, base);
  if (result != GCERT_OK) {
    return result;
  }
  if (tleft != 0) {
    GCERT_Der extra;
    result = gcert_der_next(&tp, &tleft, &extra);
    if (result != GCERT_OK) {
      return result;
    }
    /* A minimum of 0, IMPLICIT as RFC 5280's module tags it or EXPLICIT
     * (DER leaves the DEFAULT out, but encoders write it). */
    if (!(extra.tag_class == GCERT_DER_CONTEXT && extra.number == 0 &&
        ((extra.constructed == 0 && extra.value_len == 1 && extra.value[0] == 0x00) ||
        (extra.constructed == 1 && extra.value_len == 3 && extra.value[0] == 0x02 &&
        extra.value[1] == 0x01 && extra.value[2] == 0x00))) || tleft != 0) {
      return GCERT_ERR_UNSUPPORTED;  /* a minimum other than 0, or a maximum */
    }
  }
  return GCERT_OK;
}

/* A domain base, as dNSName, rfc822Name and URI write one: one trailing dot
 * dropped, an optional leading dot, then labels. @p allow_empty lets the
 * empty dNSName base through (the root: every name). */
static int domain_base_ok(const unsigned char * b, size_t bn, int allow_empty) {
  bn = strip_dot(b, bn);
  if (bn == 0) {
    return allow_empty;
  }
  if (b[0] == '.') {
    b++;
    bn--;
  }
  return host_syntax(b, bn) && !numeric_host(b, bn);
}

/* Each base's own syntax, checked before any name is compared with it. */
static GCERT_Result base_ok(const GCERT_Der * base) {
  const unsigned char * b = base->value;
  size_t bn = base->value_len;

  if (base->tag_class != GCERT_DER_CONTEXT || base->number > GN_RID ||
      (base->constructed != 0) != form_constructed(base->number)) {
    return GCERT_ERR_CORRUPT;
  }
  switch (base->number) {
  case GN_DIR:
    return gcert_dn_check(b, bn, NULL) == GCERT_OK ? GCERT_OK : GCERT_ERR_CORRUPT;
  case GN_DNS:
    /* dNSName: a host name, with a leading dot read as in the other two
     * forms (RFC 5280 gives a dNSName base no leading dot; CAs write one). */
    return domain_base_ok(b, bn, 1) ? GCERT_OK : GCERT_ERR_CORRUPT;
  case GN_URI:
    /* "MUST be specified as a fully qualified domain name". */
    return domain_base_ok(b, bn, 0) ? GCERT_OK : GCERT_ERR_CORRUPT;
  case GN_RFC822: {
    size_t at = bn;
    while (at > 0 && b[at - 1u] != '@') {
      at--;
    }
    if (at == 0) {
      return domain_base_ok(b, bn, 0) ? GCERT_OK : GCERT_ERR_CORRUPT;
    }
    /* A whole mailbox. */
    if (at == 1u || !local_ascii(b, at - 1u) || at >= bn) {
      return GCERT_ERR_CORRUPT;
    }
    if (b[at] == '[') {
      /* A mailbox at an address literal. No name is ever compared with it:
       * a name at a literal is refused under any rfc822Name subtree. */
      return (bn - at >= 3u && b[bn - 1u] == ']' && local_ascii(b + at, bn - at)) ?
          GCERT_OK : GCERT_ERR_CORRUPT;
    }
    if (b[at] == '.') {
      return GCERT_ERR_CORRUPT;
    }
    return domain_base_ok(b + at, bn - at, 0) ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
  case GN_IP: {
    /* Address and mask, the mask contiguous as CIDR writes one. */
    size_t half = bn / 2u;
    size_t i;
    int zero = 0;
    if (bn != 8u && bn != 32u) {
      return GCERT_ERR_CORRUPT;
    }
    for (i = half; i < bn; i++) {
      unsigned char inv = (unsigned char)~b[i];
      /* Past the first byte that is not all ones, every byte is zero; that
       * byte is ones then zeros, so its complement is 2^k - 1. */
      if ((zero && b[i] != 0) || (inv & (unsigned char)(inv + 1u)) != 0) {
        return GCERT_ERR_CORRUPT;
      }
      if (b[i] != 0xff) {
        zero = 1;
      }
    }
    return GCERT_OK;
  }
  case GN_RID: {
    /* [8] IMPLICIT OBJECT IDENTIFIER: the contents are an OID's. */
    GCERT_Der oid = *base;
    oid.tag_class = GCERT_DER_UNIVERSAL;
    oid.number = 6;
    return gcert_der_oid_ok(&oid) == GCERT_OK ? GCERT_OK : GCERT_ERR_CORRUPT;
  }
  case GN_OTHER: {
    const unsigned char * p = b;
    size_t left = bn;
    GCERT_Der oid;
    GCERT_Der val;
    if (gcert_der_next(&p, &left, &oid) != GCERT_OK ||
        !gcert_der_is(&oid, GCERT_DER_UNIVERSAL, 0, 6) || gcert_der_oid_ok(&oid) != GCERT_OK ||
        gcert_der_next(&p, &left, &val) != GCERT_OK ||
        !gcert_der_is(&val, GCERT_DER_CONTEXT, 1, 0) || left != 0) {
      return GCERT_ERR_CORRUPT;
    }
    return GCERT_OK;
  }
  default: {
    /* x400Address and ediPartyName: never compared, so only checked to be
     * DER values end to end; a certificate carrying either form is refused
     * below. */
    const unsigned char * p = b;
    size_t left = bn;
    if (left == 0) {
      return GCERT_ERR_CORRUPT;
    }
    while (left != 0) {
      GCERT_Der one;
      if (gcert_der_next(&p, &left, &one) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
    }
    return GCERT_OK;
  }
  }
}

/* Split and check the whole extension before any name is compared with it,
 * so that what it refuses does not depend on the certificate below. */
static GCERT_Result nc_split(const unsigned char * nc, size_t nc_len, Subtrees * permitted,
    Subtrees * excluded, unsigned * forms) {
  GCERT_Der seq;
  GCERT_Result result;
  const unsigned char * p;
  size_t left;
  int last = -1;
  int unsupported = 0;

  permitted->p = NULL;
  permitted->n = 0;
  excluded->p = NULL;
  excluded->n = 0;
  *forms = 0;
  result = whole(nc, nc_len, &seq);
  if (result != GCERT_OK || !gcert_der_is(&seq, GCERT_DER_UNIVERSAL, 1, 16)) {
    return GCERT_ERR_CORRUPT;
  }
  p = seq.value;
  left = seq.value_len;
  while (left != 0) {
    GCERT_Der choice;
    Subtrees * into;
    const unsigned char * sp;
    size_t sleft;
    result = gcert_der_next(&p, &left, &choice);
    if (result != GCERT_OK || choice.tag_class != GCERT_DER_CONTEXT ||
        choice.constructed == 0 || choice.number > 1 || (int)choice.number <= last) {
      return GCERT_ERR_CORRUPT;  /* [0] then [1], each at most once */
    }
    last = (int)choice.number;
    into = choice.number == 0 ? permitted : excluded;
    result = general_subtrees(&choice, &into->p, &into->n);
    if (result != GCERT_OK) {
      return result;
    }
    if (into->n == 0) {
      return GCERT_ERR_CORRUPT;
    }
    sp = into->p;
    sleft = into->n;
    while (sleft != 0) {
      GCERT_Der base;
      result = next_base(&sp, &sleft, &base);
      if (result == GCERT_ERR_UNSUPPORTED) {
        /* A minimum or maximum: keep reading, so that a malformed subtree
         * later is reported as such whatever the order. */
        unsupported = 1;
      } else if (result != GCERT_OK) {
        return result;
      }
      result = base_ok(&base);
      if (result != GCERT_OK) {
        return result;
      }
      *forms |= FORM(base.number);
    }
  }
  if (last < 0) {
    return GCERT_ERR_CORRUPT;  /* "MUST NOT be an empty sequence" */
  }
  return unsupported ? GCERT_ERR_UNSUPPORTED : GCERT_OK;
}

/* dNSName: the name is the base or below it. A leading-dot base holds only
 * the names below it when permitting, and itself as well when excluding
 * (RFC 5280 does not define one; the narrow reading of a permission and the
 * wide reading of an exclusion are the two that fail closed). An empty base
 * holds every name. A wildcard "*.D" is excluded as well when the base is
 * exactly one label left of D, a name the wildcard stands for. */
static int dns_within(const NcName * name, const unsigned char * b, size_t bn, int excluded) {
  const unsigned char * s = name->v;
  size_t n = name->n;
  int below_only = 0;

  bn = strip_dot(b, bn);
  if (bn == 0) {
    return 1;
  }
  if (b[0] == '.') {
    b++;
    bn--;
    below_only = !excluded;
  }
  if (!below_only && ci_eq(s, n, b, bn)) {
    return 1;
  }
  if (is_under(s, n, b, bn)) {
    return 1;
  }
  if (excluded && n > 2u && s[0] == '*' && s[1] == '.' && is_under(b, bn, s + 2, n - 2u) &&
      memchr(b, '.', bn - (n - 2u) - 1u) == NULL) {
    return 1;
  }
  return 0;
}

/* rfc822Name: a mailbox base is that mailbox (local-part exact, host in any
 * case); a host base is every mailbox at that host; a leading-dot base every
 * mailbox at a host below it. An SmtpUTF8Mailbox is never a permitted
 * mailbox base's mailbox (its local-part is not ASCII), and an excluded
 * mailbox base excludes its domain, as RFC 9598 section 6 compares domains
 * only. */
static int rfc822_within(const NcName * name, const unsigned char * b, size_t bn,
    int excluded) {
  size_t at = bn;
  while (at > 0 && b[at - 1u] != '@') {
    at--;
  }
  if (at != 0) {
    const unsigned char * h = b + at;
    size_t hn = strip_dot(h, bn - at);
    if (name->utf8_local) {
      return excluded && ci_eq(name->v, name->n, h, hn);
    }
    return local_eq(name->local, name->local_n, b, at - 1u) &&
        ci_eq(name->v, name->n, h, hn);
  }
  bn = strip_dot(b, bn);
  if (b[0] == '.') {
    return is_under(name->v, name->n, b + 1, bn - 1u);
  }
  return ci_eq(name->v, name->n, b, bn);
}

/* URI: a host base is that host; a leading-dot base every host below it. */
static int uri_within(const NcName * name, const unsigned char * b, size_t bn) {
  bn = strip_dot(b, bn);
  if (b[0] == '.') {
    return is_under(name->v, name->n, b + 1, bn - 1u);
  }
  return ci_eq(name->v, name->n, b, bn);
}

static int masked_eq(const unsigned char * addr, const unsigned char * base, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    if ((addr[i] & base[n + i]) != (base[i] & base[n + i])) {
      return 0;
    }
  }
  return 1;
}

/* iPAddress: address and mask, 8 octets for IPv4 and 32 for IPv6. The two
 * families never hold each other's addresses, except that an IPv4-mapped
 * IPv6 address (::ffff:a.b.c.d) is that IPv4 address to an exclusion: it is
 * tested against an excluded IPv4 base, and an IPv4 address against an
 * excluded IPv6 base as its mapped form. */
static int ip_within(const NcName * name, const unsigned char * b, size_t bn, int excluded) {
  static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (name->n * 2u == bn) {
    return masked_eq(name->v, b, name->n);
  }
  if (excluded && name->n == 16u && bn == 8u && gcert_der_eq(name->v, 12, mapped, 12)) {
    return masked_eq(name->v + 12, b, 4);
  }
  if (excluded && name->n == 4u && bn == 32u) {
    unsigned char as6[16];
    memcpy(as6, mapped, 12);
    memcpy(as6 + 12, name->v, 4);
    return masked_eq(as6, b, 16);
  }
  return 0;
}

/* Undecided results, most serious first, as the name comparison ranks them,
 * so the one reported does not depend on the order of the subtrees. */
static int rank(GCERT_Result r) {
  switch (r) {
  case GCERT_ERR_CORRUPT:
    return 3;
  case GCERT_ERR_UNSUPPORTED:
    return 2;
  case GCERT_OK:
    return 0;
  default:
    return 1;  /* GCERT_ERR_LIMIT and anything else gcert_dn_within adds */
  }
}

/* Is @p name within any subtree of its own form in @p t? GCERT_OK when
 * within one, GCERT_ERR_MISMATCH when within none, and a comparison that
 * could not be decided otherwise (only when no subtree held the name; the
 * most serious one).
 * @p any is set when @p t has at least one subtree of the form. */
static GCERT_Result within_any(const Subtrees * t, const NcName * name, int excluded,
    int * any) {
  const unsigned char * p = t->p;
  size_t left = t->n;
  GCERT_Result undecided = GCERT_OK;

  *any = 0;
  while (left != 0) {
    GCERT_Der base;
    int in = 0;
    (void)next_base(&p, &left, &base);  /* checked by nc_split */
    if (base.number != name->form) {
      continue;
    }
    *any = 1;
    switch (name->form) {
    case GN_DIR: {
      GCERT_Result r = gcert_dn_within(name->v, name->n, base.value, base.value_len);
      if (r != GCERT_OK && r != GCERT_ERR_MISMATCH && rank(r) > rank(undecided)) {
        undecided = r;
      }
      in = r == GCERT_OK;
      break;
    }
    case GN_DNS:
      in = dns_within(name, base.value, base.value_len, excluded);
      break;
    case GN_RFC822:
      in = rfc822_within(name, base.value, base.value_len, excluded);
      break;
    case GN_URI:
      in = uri_within(name, base.value, base.value_len);
      break;
    case GN_IP:
      in = ip_within(name, base.value, base.value_len, excluded);
      break;
    default:
      break;
    }
    if (in) {
      return GCERT_OK;
    }
  }
  return undecided != GCERT_OK ? undecided : GCERT_ERR_MISMATCH;
}

/* One name against one extension: within no excluded subtree of its form,
 * and within a permitted one when there are any of its form. */
static GCERT_Result nc_name(const Subtrees * permitted, const Subtrees * excluded,
    const NcName * name) {
  GCERT_Result r;
  int any;

  r = within_any(excluded, name, 1, &any);
  if (r == GCERT_OK) {
    return GCERT_ERR_MISMATCH;
  }
  if (r != GCERT_ERR_MISMATCH) {
    return r;
  }
  if (name->excluded_only) {
    return GCERT_OK;
  }
  r = within_any(permitted, name, 0, &any);
  if (any && r != GCERT_OK) {
    return r;
  }
  return GCERT_OK;
}

/* ---- the certificate's names ---------------------------------------------- */

/* The subject's emailAddress attributes, when there are rfc822Name subtrees
 * (RFC 5280 4.2.1.10 requires it when there is no subjectAltName; it is
 * done always, because the attribute is a name the certificate asserts
 * either way), and its commonNames, for a leaf with no dNSName in
 * subjectAltName when there are dNSName subtrees (the case in which
 * gcert_x509_hostname falls back to them). The subject's shape has been
 * checked. */
static GCERT_Result subject_attributes(const GCERT_X509 * cert, const Subtrees * permitted,
    const Subtrees * excluded, int emails, int cns) {
  GCERT_Der name;
  const unsigned char * p;
  size_t left;
  GCERT_Result result;

  if (!emails && !cns) {
    return GCERT_OK;
  }
  if (whole(cert->subject, cert->subject_len, &name) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  p = name.value;
  left = name.value_len;
  while (left != 0) {
    GCERT_Der rdn;
    const unsigned char * rp;
    size_t rleft;
    if (gcert_der_next(&p, &left, &rdn) != GCERT_OK) {
      return GCERT_ERR_CORRUPT;
    }
    rp = rdn.value;
    rleft = rdn.value_len;
    while (rleft != 0) {
      GCERT_Der atv;
      GCERT_Der oid;
      GCERT_Der val;
      const unsigned char * ap;
      size_t aleft;
      NcName nm;
      if (gcert_der_next(&rp, &rleft, &atv) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      ap = atv.value;
      aleft = atv.value_len;
      if (gcert_der_next(&ap, &aleft, &oid) != GCERT_OK ||
          gcert_der_next(&ap, &aleft, &val) != GCERT_OK || aleft != 0) {
        return GCERT_ERR_CORRUPT;
      }
      if (emails && gcert_der_oid_is(&oid, OID_EMAIL, sizeof OID_EMAIL)) {
        size_t i;
        if (val.tag_class != GCERT_DER_UNIVERSAL || val.constructed ||
            (val.number != 22u && val.number != 12u)) {
          /* IA5String, as PKCS #9 has it, or UTF8String; PrintableString
           * has no "@". */
          return GCERT_ERR_UNSUPPORTED;
        }
        for (i = 0; i < val.value_len; i++) {
          if (val.value[i] >= 0x80) {
            return GCERT_ERR_UNSUPPORTED;  /* no internationalized form here */
          }
        }
        result = rfc822_name(val.value, val.value_len, &nm);
        if (result == GCERT_OK) {
          result = nc_name(permitted, excluded, &nm);
        }
        if (result != GCERT_OK) {
          return result;
        }
      } else if (cns && gcert_der_oid_is(&oid, OID_CN, sizeof OID_CN) && !val.constructed &&
          gcert_name_host_ok(val.value, strip_dot(val.value, val.value_len))) {
        /* The host names the fallback could match, by the test it holds a
         * caller's name to; one trailing dot dropped first, as everywhere
         * here, so it is constrained whether or not a matcher drops it. */
        memset(&nm, 0, sizeof nm);
        nm.form = GN_DNS;
        nm.v = val.value;
        nm.n = strip_dot(val.value, val.value_len);
        nm.excluded_only = memchr(nm.v, '.', nm.n) == NULL;
        result = nc_name(permitted, excluded, &nm);
        if (result != GCERT_OK) {
          return result;
        }
      }
    }
  }
  return GCERT_OK;
}

/* One subjectAltName entry, when its form is constrained. */
static GCERT_Result san_entry(const GCERT_Der * gn, const Subtrees * permitted,
    const Subtrees * excluded, unsigned forms) {
  NcName nm;
  GCERT_Result result;

  if (gn->tag_class != GCERT_DER_CONTEXT || gn->number > GN_RID) {
    return GCERT_ERR_CORRUPT;
  }
  if (gn->number == GN_OTHER && (forms & FORM(GN_OTHER)) == 0 &&
      (forms & FORM(GN_RFC822)) != 0) {
    int is_smtp;
    if (!gn->constructed) {
      return GCERT_ERR_CORRUPT;
    }
    result = smtputf8_name(gn, &nm, &is_smtp);
    if (result != GCERT_OK || !is_smtp) {
      return result;
    }
    return nc_name(permitted, excluded, &nm);
  }
  if ((forms & FORM(gn->number)) == 0) {
    return GCERT_OK;  /* a form this extension does not constrain */
  }
  if ((gn->constructed != 0) != form_constructed(gn->number)) {
    return GCERT_ERR_CORRUPT;
  }
  memset(&nm, 0, sizeof nm);
  nm.form = gn->number;
  switch (gn->number) {
  case GN_DIR:
    nm.v = gn->value;
    nm.n = gn->value_len;
    break;
  case GN_DNS:
    nm.v = gn->value;
    nm.n = strip_dot(gn->value, gn->value_len);
    break;
  case GN_RFC822:
    result = rfc822_name(gn->value, gn->value_len, &nm);
    if (result != GCERT_OK) {
      return result;
    }
    break;
  case GN_URI:
    result = uri_name(gn->value, gn->value_len, &nm);
    if (result != GCERT_OK) {
      return result;
    }
    break;
  case GN_IP:
    if (gn->value_len != 4u && gn->value_len != 16u) {
      return GCERT_ERR_CORRUPT;
    }
    nm.v = gn->value;
    nm.n = gn->value_len;
    break;
  default:
    /* otherName, x400Address, ediPartyName, registeredID under a constraint
     * of the same form: 4.2.1.10 says process it or reject the certificate,
     * and this library does not compare these forms. */
    return GCERT_ERR_UNSUPPORTED;
  }
  return nc_name(permitted, excluded, &nm);
}

GCERT_Result gcert_nc_apply(const GCERT_X509 * cert, const unsigned char * nc, size_t nc_len,
    int leaf) {
  Subtrees permitted;
  Subtrees excluded;
  unsigned forms;
  GCERT_Result result;
  size_t rdns = 0;

  result = nc_split(nc, nc_len, &permitted, &excluded, &forms);
  if (result != GCERT_OK) {
    return result;
  }
  if (gcert_dn_check(cert->subject, cert->subject_len, &rdns) != GCERT_OK) {
    return GCERT_ERR_CORRUPT;
  }
  /* The subject is a directoryName when it has an RDN: a constraint
   * applies only to a name form that is present. */
  if (rdns != 0 && (forms & FORM(GN_DIR)) != 0) {
    NcName nm;
    memset(&nm, 0, sizeof nm);
    nm.form = GN_DIR;
    nm.v = cert->subject;
    nm.n = cert->subject_len;
    result = nc_name(&permitted, &excluded, &nm);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (rdns != 0) {
    result = subject_attributes(cert, &permitted, &excluded,
        (forms & FORM(GN_RFC822)) != 0,
        leaf && !cert->dns_san && (forms & FORM(GN_DNS)) != 0);
    if (result != GCERT_OK) {
      return result;
    }
  }
  if (cert->san != NULL && cert->san_len != 0) {
    GCERT_Der names;
    const unsigned char * np;
    size_t nleft;
    result = whole(cert->san, cert->san_len, &names);
    if (result != GCERT_OK || !gcert_der_is(&names, GCERT_DER_UNIVERSAL, 1, 16)) {
      return GCERT_ERR_CORRUPT;
    }
    np = names.value;
    nleft = names.value_len;
    while (nleft != 0) {
      GCERT_Der gn;
      if (gcert_der_next(&np, &nleft, &gn) != GCERT_OK) {
        return GCERT_ERR_CORRUPT;
      }
      result = san_entry(&gn, &permitted, &excluded, forms);
      if (result != GCERT_OK) {
        return result;
      }
    }
  }
  return GCERT_OK;
}
