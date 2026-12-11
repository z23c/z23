/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * purpose: Share overwrite-duplex framing and validation across Wrap and datagrams. */
#ifndef ZCL_SHAKE_WRAP_INTERNAL_H
#define ZCL_SHAKE_WRAP_INTERNAL_H

#include "sha3/shake_wrap.h"
#include "keccak_p1600_internal.h"

struct wrap_span { const void *pointer; size_t size; };
struct wrap_lanes { uint64_t lane[25]; uint32_t offset; };
struct wrap_profile {
    void (*permute)(uint64_t state[25]);
    uint64_t trailer;
    uint32_t initialized;
};

#define WRAP_MAX_BATCH 8u
struct wrap_record_io {
    const uint8_t *ad, *input;
    uint8_t *output, *tag;
};

void wrap_records(const struct wrap_profile *profile, struct wrap_lanes *states,
    const struct wrap_record_io *io, size_t ad_len, size_t len, bool opening,
    unsigned width, keccak_batch_kernel kernel, unsigned first_round);
bool wrap_seal_batch(const struct wrap_profile *profile, struct shake_wrap_state *const *states,
    const void *state_table, const struct shake_wrap_seal_job *jobs, size_t ad_len, size_t len,
    unsigned width, keccak_batch_kernel kernel, unsigned first_round);

extern const struct wrap_profile wrap_shake_profile, wrap_turbo_profile;
extern const struct wrap_profile wrap_datagram_shake, wrap_datagram_turbo;
void wrap_datagram_prepare(const struct wrap_profile *profile, struct wrap_lanes *state,
    const uint8_t key[SHAKE_WRAP_KEY_SIZE], uint64_t packet_number, size_t tag_len);

#define WRAP_SHAKE_TRAILER UINT64_C(0x9f00000000000000)
#define WRAP_TURBOSHAKE_TRAILER UINT64_C(0x8000000000000000)

bool wrap_spans_valid(const struct wrap_span *spans, size_t count);
void wrap_duplex(const struct wrap_profile *profile, struct wrap_lanes *w,
    const uint8_t *input, size_t length, unsigned domain);
void wrap_record(const struct wrap_profile *profile, struct wrap_lanes *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *input, size_t length, uint8_t *output,
    uint8_t tag[SHAKE_WRAP_TAG_SIZE], bool opening);
bool wrap_tag_equal(const uint8_t *left, const uint8_t *right, size_t length);

bool wrap_init(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t key[SHAKE_WRAP_KEY_SIZE]);
bool wrap_seal(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity);
bool wrap_open(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity);

#endif
