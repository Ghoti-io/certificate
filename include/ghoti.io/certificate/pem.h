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
 * @file pem.h
 *
 * One PEM block, as RFC 7468 writes it.
 *
 * The textual
 * headers are not encrypted. A file that holds several blocks yields the
 * first one; ::gcert_pem_next walks them all. Password-encrypted blocks are still PEM; the bytes inside
 * are whatever the armor carried, and PKCS#8 decides whether it can
 * read them.
 *
 * A block may hold a private key. Neither decoding nor encoding branches on,
 * or forms an address from, what a base64 character stands for, so the time
 * taken does not depend on the key. It does depend on what is not secret: the
 * length of the text, where its whitespace, padding and lines are, the label,
 * and whether and where a character that does not belong stands.
 */

#ifndef GHOTI_IO_GCERT_PEM_H
#define GHOTI_IO_GCERT_PEM_H

#include <ghoti.io/certificate/core.h>
#include <ghoti.io/certificate/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief The longest label the decoders accept, in bytes, without the NUL. */
#define GCERT_PEM_LABEL_MAX 64u

/**
 * @brief Decode the first PEM block.
 *
 * @p label receives the label between BEGIN and END as a NUL-terminated
 * string, so its capacity must be the label's length plus one; a buffer of
 * ::GCERT_PEM_LABEL_MAX + 1 holds any label this decoder accepts, and a
 * smaller one that the label does not fit returns ::GCERT_ERR_LIMIT. It is
 * written only on ::GCERT_OK. @p label_cap of 0 skips that copy. The decoded
 * bytes are not a string.
 *
 * @param text The armor, not necessarily NUL-terminated.
 * @param text_len Length of @p text.
 * @param out Decoded bytes. NULL only when @p cap is 0.
 * @param cap Capacity of @p out.
 * @param out_len Receives the decoded length. Not NULL.
 * @param label Receives the label, NUL-terminated. NULL only when
 *   @p label_cap is 0.
 * @param label_cap Capacity of @p label, counting the NUL.
 * @return ::GCERT_OK, ::GCERT_ERR_CORRUPT, ::GCERT_ERR_LIMIT, or
 *   ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_pem_decode(const void * text, size_t text_len,
    void * out, size_t cap, size_t * out_len, char * label, size_t label_cap);

/**
 * @brief Decode the next PEM block at or after @p *pos, for a file of many.
 *
 * A bundle of trust anchors is hundreds of blocks in one file. Call this
 * with @p *pos of 0 and again until it returns ::GCERT_ERR_FORMAT, which
 * here means the rest of the text holds no block. Text between blocks is
 * skipped, which is what a bundle's comment lines are. On success @p *pos
 * is the offset just past the block's END line. On ::GCERT_ERR_CORRUPT or
 * ::GCERT_ERR_LIMIT it is moved past that block's BEGIN line, so a caller
 * that wants to carry on past a bad block calls again and reaches the next
 * one. On the other results it is unchanged. Arguments are as
 * ::gcert_pem_decode's.
 *
 * A BEGIN line that another BEGIN line follows before any END line is a
 * block without an END (RFC 7468 3 allows only base64 between a block's two
 * lines), and is ::GCERT_ERR_CORRUPT whatever its length. A call reads no
 * further than that second line, so walking a text costs time in proportion
 * to its length, whatever the text holds.
 *
 * @return ::GCERT_OK, ::GCERT_ERR_FORMAT when no block remains,
 *   ::GCERT_ERR_CORRUPT, ::GCERT_ERR_LIMIT, or ::GCERT_ERR_INVALID.
 */
GCERT_API GCERT_Result gcert_pem_next(const void * text, size_t text_len,
    size_t * pos, void * out, size_t cap, size_t * out_len, char * label,
    size_t label_cap);

/**
 * @brief Encode one PEM block.
 *
 * The label is the words between BEGIN and END, such as @c CERTIFICATE.
 * The output is not NUL-terminated. Lines are 64 characters, ending in
 * a newline.
 *
 * @param label Label. Not NULL. Empty is rejected.
 * @param der Bytes to armor. NULL only when @p der_len is 0.
 * @param der_len Length of @p der.
 * @param out Armor. NULL only when @p cap is 0.
 * @param cap Capacity of @p out.
 * @param out_len Receives the armor length. Not NULL.
 * @return ::GCERT_OK, ::GCERT_ERR_LIMIT, or ::GCERT_ERR_INVALID. Nothing is
 *   written to @p out unless the whole block fits.
 */
GCERT_API GCERT_Result gcert_pem_encode(const char * label, const void * der,
    size_t der_len, void * out, size_t cap, size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GCERT_PEM_H */
