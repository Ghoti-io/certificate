# Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting on this
repository (the Security tab, "Report a vulnerability"), rather than in a
public issue. The certificate, key or file that misbehaves, the call, the
commit you tested and the platform are what make a report easiest to act on.

## No support and no warranty

This library has not been released, and no version of it is supported. Nothing
here promises a response, a fix, a timeline, an advisory or credit.

The library is distributed under the GNU Lesser General Public License version
3, WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. The disclaimer of warranty and the
limitation of liability are sections 15 and 16 of the GNU General Public
License (`COPYING`), which the Lesser General Public License incorporates.
Nothing in this file, or anywhere else in the documentation, changes them.

## Things that are deliberate

These are listed because they are the ones most likely to be mistaken for
defects; all of them are in the headers as well. A report about one is still
welcome if you think the decision is wrong.

- **Old schemes are opened.** PKCS#12 and PBES1 name DES, RC2, RC4, MD5 and
  SHA-1, so a file that uses them can be read. The primitives are
  `security`'s, and that library says what each is. `gcert_x509_path` refuses
  MD5 and SHA-1 in a chain, which is the place where the choice is a trust
  decision rather than a caller's.
- **A successful `gcert_pkcs8_decrypt` is not an integrity check.** PBES2 with
  a CBC cipher, and every PBES1 scheme, has no MAC. See pkcs8.h.
- **Revocation needs evidence the caller fetched.** The library does no I/O.
  `gcert_x509_path` and `gcert_chain_build` check no CRL or OCSP response;
  `gcert_revocation_check_path` checks a validated path against the staples,
  the evidence store and the answers the caller fetched, and says what to
  fetch when they are not enough. No usable evidence **refuses** by default
  (`GCERT_RevocationPolicy::soft_fail` zero); soft fail is the caller's
  choice. An answer that is not about this issuer, is not signed by someone
  allowed to sign it, or is past `nextUpdate` is not evidence, and is
  reported as unusable and not as good. A response is held to a nonce only
  when the caller sent one, and its absence is refused only under
  `require_nonce`: a stapled response carries none.
- **A chain is not a name.** A path that validates says the certificate is
  good, not that it is for the host you meant. `gcert_x509_verify_host` is the
  other half, and a client needs both.
- **There is no public-suffix list.** `*.co.uk` matches `a.co.uk`, as it does
  in OpenSSL. The label count rule stops `*.com`.
- **The common name is not a host name.** It is read only if the caller sets
  `common_name_fallback`, which RFC 9525 removed.
- **A trust bundle is read leniently.** What this library cannot parse is
  counted in `skipped` and the load goes on, because an operating system's
  bundle always has a few. Check the count if you need to be strict.
- **The operating system's list is enumerated, not trusted blindly.** What the
  platform keeps beside it (distrust dates, per-purpose restrictions) is not
  carried over, and the path validation is this library's own.
- **Names compare ASCII.** A name that is not is `GCERT_ERR_INVALID`; turning
  an internationalised name into its A-label is the caller's.
- **A key in memory is not hidden.** `GCERT_Key` wipes its bytes on free; it is
  not locked and not guarded against a process that can read memory.

## Things that are not deliberate

Worth a report, and the shapes most likely to matter here:

- Any read or write outside a buffer, including one only a sanitizer would
  see. `make test-asan`, `make test-valgrind` and `make fuzz` are the three
  that look for these; a case any of them misses is worth more than one they
  catch.
- A malformed certificate, CRL, OCSP response, PKCS#8 key or PKCS#12 archive
  that is *accepted*. `tests/unit/test_negative.cpp` is where a case like that
  belongs, and one that survives those sweeps is exactly the report wanted.
- A chain that `gcert_x509_path` validates and should not, or one that
  `gcert_chain_build` returns that `gcert_x509_path` would refuse (`fuzz_chain`
  checks exactly that).
- A name that `gcert_x509_verify_*` matches and should not, or a malformed
  `subjectAltName` that is accepted or silently shortened.
- A CRL or OCSP response that decides a certificate when it should not: one
  signed by a key not allowed to sign it, out of its scope or its time, or a
  revoked certificate reported good.
- A password-based derivation that runs longer than `GCERT_Limits` says it may.
- A secret left in a buffer the library owned after it returned, including a
  private key after `gcert_key_free` or a failed load.
