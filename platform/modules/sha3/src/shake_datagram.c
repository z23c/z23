/* purpose: Authenticate independent datagrams with SHAKE or TurboSHAKE overwrite duplexes. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "sha3/sha3.h"
#include "sha3/shake_datagram.h"
#include "shake_wrap_internal.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include <string.h>

const struct wrap_profile wrap_datagram_shake = {keccak_p1600_24, WRAP_SHAKE_TRAILER, 0};
const struct wrap_profile wrap_datagram_turbo = {keccak_p1600_12, WRAP_TURBOSHAKE_TRAILER, 0};

void wrap_datagram_prepare(const struct wrap_profile *profile, struct wrap_lanes *state,
    const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number, size_t tag_len)
{
    /* Fixed key frame: key[32] || "Z23DGRAM" || version || rounds ||
     * tag_bytes || LE64(packet_number). Its length separates it from Wrap's
     * bare key frame. Session and direction separation come from the key. */
    uint8_t frame[51];
    memcpy(frame, key, SHAKE_DATAGRAM_KEY_SIZE);
    memcpy(frame + 32, "Z23DGRAM", 8);
    frame[40] = 1;
    frame[41] = profile == &wrap_datagram_turbo ? 12 : 24;
    frame[42] = (uint8_t)tag_len;
    zcl_write_u64_le(frame + 43, packet_number);
    wrap_duplex(profile, state, frame, sizeof(frame), 1);
    memory_cleanse(frame, sizeof(frame));
}

static bool datagram_valid(const uint8_t *key, const uint8_t *ad, size_t ad_len,
    const uint8_t *input, size_t input_len, uint8_t *out, size_t cap, size_t required)
{
    const struct wrap_span spans[] = {{key, SHAKE_DATAGRAM_KEY_SIZE}, {ad, ad_len},
        {input, input_len}, {out, cap}};
    return ad_len <= SHAKE_DATAGRAM_MAX_AD && cap >= required &&
        wrap_spans_valid(spans, sizeof(spans) / sizeof(spans[0]));
}

static bool datagram_seal(const struct wrap_profile *profile, const uint8_t *key,
    uint64_t packet_number, const uint8_t *ad, size_t ad_len, const uint8_t *input, size_t len,
    uint8_t *out, size_t cap, size_t tag_len)
{
    if ((tag_len != 16 && tag_len != 32) || len > SHAKE_DATAGRAM_MAX_PAYLOAD ||
        !datagram_valid(key, ad, ad_len, input, len, out, cap, len + tag_len)) return false;

    struct wrap_lanes state = {0};
    uint8_t tag[SHAKE_WRAP_TAG_SIZE];
    wrap_datagram_prepare(profile, &state, key, packet_number, tag_len);
    wrap_record(profile, &state, ad, ad_len, input, len, out, tag, false);
    memcpy(out + len, tag, tag_len);
    memory_cleanse(tag, sizeof(tag));
    memory_cleanse(&state, sizeof(state));
    return true;
}

static bool datagram_open(const struct wrap_profile *profile, const uint8_t *key,
    uint64_t packet_number, const uint8_t *ad, size_t ad_len, const uint8_t *input,
    size_t input_len, uint8_t *out, size_t cap, size_t tag_len)
{
    if ((tag_len != 16 && tag_len != 32) || input_len < tag_len ||
        input_len - tag_len > SHAKE_DATAGRAM_MAX_PAYLOAD) return false;
    size_t len = input_len - tag_len;
    if (!datagram_valid(key, ad, ad_len, input, input_len, out, cap, len)) return false;

    struct wrap_lanes state = {0};
    uint8_t trial[SHAKE_DATAGRAM_MAX_PAYLOAD], tag[SHAKE_WRAP_TAG_SIZE];
    wrap_datagram_prepare(profile, &state, key, packet_number, tag_len);
    wrap_record(profile, &state, ad, ad_len, input, len, trial, tag, true);
    bool authenticated = wrap_tag_equal(tag, input + len, tag_len);
    if (authenticated && len) memcpy(out, trial, len);
    memory_cleanse(trial, len);
    memory_cleanse(tag, sizeof(tag));
    memory_cleanse(&state, sizeof(state));
    return authenticated;
}

bool shake_datagram_seal(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity, size_t tag_len)
{
    return datagram_seal(&wrap_datagram_shake, key, packet_number,
        ad, ad_len, plaintext, plaintext_len, ciphertext, capacity, tag_len);
}

bool shake_datagram_open(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity, size_t tag_len)
{
    return datagram_open(&wrap_datagram_shake, key, packet_number,
        ad, ad_len, ciphertext, ciphertext_len, plaintext, capacity, tag_len);
}

bool turboshake_datagram_seal(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity, size_t tag_len)
{
    return datagram_seal(&wrap_datagram_turbo, key, packet_number,
        ad, ad_len, plaintext, plaintext_len, ciphertext, capacity, tag_len);
}

bool turboshake_datagram_open(const uint8_t key[SHAKE_DATAGRAM_KEY_SIZE], uint64_t packet_number,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity, size_t tag_len)
{
    return datagram_open(&wrap_datagram_turbo, key, packet_number,
        ad, ad_len, ciphertext, ciphertext_len, plaintext, capacity, tag_len);
}
