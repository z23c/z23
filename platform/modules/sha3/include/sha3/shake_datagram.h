/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: Define packet formats, bounds and operations for SHAKE datagram AEAD. */
#ifndef ZCL_SHA3_SHAKE_DATAGRAM_H
#define ZCL_SHA3_SHAKE_DATAGRAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHAKE_DATAGRAM_KEY_SIZE 32u
#define SHAKE_DATAGRAM_MAX_PAYLOAD 4096u
#define SHAKE_DATAGRAM_MAX_AD 4096u

/* Z23 datagram framing over the (Turbo)SHAKE256 overwrite duplex.
 * Each packet starts from zero and absorbs a key frame containing the
 * protocol version, suite, tag length and LE64 packet number. Use a fresh
 * key per session, suite, and direction. Never reuse a packet number under a sending
 * key. The receiver owns replay filtering and may authenticate in any order.
 *
 * Seal appends a 16- or 32-byte tag to the ciphertext. Open takes the entire
 * ciphertext and tag, and writes only after authentication. Every nonempty
 * span (key, AD, input and full output capacity) must be disjoint. NULL is
 * allowed for empty spans. All failures leave caller-owned bytes unchanged.
 * The selected tag length is authenticated and should be fixed by the session.
 */
bool shake_datagram_seal(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity, size_t tag_len);
bool shake_datagram_open(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity, size_t tag_len);
bool turboshake_datagram_seal(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity, size_t tag_len);
bool turboshake_datagram_open(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity, size_t tag_len);

#endif
