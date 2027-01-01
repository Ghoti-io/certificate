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
 * Signing over a digest by its hash, for the signatures no TLS scheme names.
 * Not a public header.
 */

#ifndef GHOTI_IO_GCERT_KEY_INT_H
#define GHOTI_IO_GCERT_KEY_INT_H

#include <ghoti.io/certificate/macros.h>

#include <ghoti.io/certificate/key.h>

#include <stddef.h>
#include <stdint.h>

/**
 * ::gcert_key_sign_digest with the hash named by its GSEC_RSA_* id, for an RSA
 * or elliptic-curve key: RSASSA-PKCS1-v1_5 when @p pss is NULL, or RSASSA-PSS
 * under @p pss, whose hash is @p hash (a SHAKE only so, as its own mask
 * function), or ECDSA as a DER ECDSA-Sig-Value. An ::GCERT_X509_RSA_PSS key
 * signs only PSS, within its parameters.
 */
GCERT_Result gcert_key_sign_hashed(const GCERT_Key * key, uint32_t hash,
    const GCERT_PssParams * pss, const void * digest, size_t digest_len,
    void * out, size_t cap, size_t * out_len);

/** Pure Ed448 with the empty context over @p msg, which no scheme names.
 * ::GCERT_ERR_UNSUPPORTED for another kind of key. */
GCERT_Result gcert_key_sign_ed448(const GCERT_Key * key, const void * msg,
    size_t msg_len, void * out, size_t cap, size_t * out_len);

/**
 * ::gcert_key_matches without the RSASSA-PSS limits: the certificate holds the
 * public half of @p key. For a signer that chooses parameters within the
 * certificate's limit itself.
 */
GCERT_Result gcert_key_same_numbers(const GCERT_Key * key,
    const GCERT_X509 * cert);

/**
 * RSAES-PKCS1-v1_5 decryption to exactly @p msg_len octets, with implicit
 * rejection: a bad padding or another length gives ::GCERT_OK and a substitute
 * that only the key's holder can compute, the same every time for the same
 * ciphertext and @p msg_len. Substitutes for one ciphertext at two lengths, one
 * of them under 16 octets, are unrelated. All @p msg_len octets are written. An
 * RSA key only; ::GCERT_ERR_MISMATCH for another, and for a ciphertext that is
 * not the modulus's length.
 */
GCERT_Result gcert_key_rsa_decrypt_v15(const GCERT_Key * key,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_len);

/** RSAES-OAEP decryption. Every bad input is ::GCERT_ERR_MISMATCH. */
GCERT_Result gcert_key_rsa_decrypt_oaep(const GCERT_Key * key, uint32_t hash,
    uint32_t mgf_hash, const void * label, size_t label_len,
    const void * cipher, size_t cipher_len, void * msg, size_t msg_cap,
    size_t * msg_len);

/**
 * ECDH with an elliptic-curve key and a peer's point, x then y: the shared x
 * coordinate, the curve's width of octets, into @p shared, which has room for
 * 66. ::GCERT_ERR_MISMATCH for a key that is no curve key, or a point that is
 * not on the curve.
 */
GCERT_Result gcert_key_ecdh(const GCERT_Key * key, const void * peer,
    size_t peer_len, unsigned char * shared, size_t * shared_len);

#endif /* GHOTI_IO_GCERT_KEY_INT_H */
