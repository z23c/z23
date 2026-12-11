/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT
 * Fixed independently implemented SHAKE256-Wrap (Daemen et al., EuroS&P 2025).
 * OD domains follow the published construction; no vendor runtime is imported. */
#include "shake_wrap_internal.h"
#include "sha3/sha3.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include <string.h>

#define WRAP_RHO 128u
const struct wrap_profile wrap_shake_profile = {
    sha3_keccakf_scalar, WRAP_SHAKE_TRAILER, UINT32_C(0x57524150)
};

bool wrap_spans_valid(const struct wrap_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t start = (uintptr_t)spans[i].pointer;
        if (!spans[i].size) continue;
        if (!start || spans[i].size > UINTPTR_MAX - start) return false;
        for (size_t j = 0; j < i; ++j) {
            if (!spans[j].size) continue;
            uintptr_t prior = (uintptr_t)spans[j].pointer;
            if (start < prior + spans[j].size && prior < start + spans[i].size) return false;
        }
    }
    return true;
}
/* Working form of the sponge state for one record: 25 little-endian lanes,
 * loaded once from the stored bytes and written back once at the end, so the
 * permutation never round-trips through byte-wise conversion. */
static void wrap_load(struct wrap_lanes *w, const struct shake_wrap_state *state)
{
    for (size_t i = 0; i < 25; ++i) w->lane[i] = zcl_read_u64_le(state->bytes + 8 * i);
    w->offset = state->offset;
}
static void wrap_store(struct shake_wrap_state *state, const struct wrap_lanes *w)
{
    for (size_t i = 0; i < 25; ++i) zcl_write_u64_le(state->bytes + 8 * i, w->lane[i]);
    state->offset = w->offset;
}
/* OD overwrites the rho bytes, pads partial blocks, and XORs a 64-bit
 * trailer. E concatenates its leading-one encoding with full-block bit.
 * The profile selects the suffix in the trailer's final byte. */
static void wrap_overwrite(const struct wrap_profile *profile, struct wrap_lanes *w, const uint8_t *input,
    size_t length, unsigned domain)
{
    if (length == WRAP_RHO) {
        for (size_t i = 0; i < WRAP_RHO / 8; ++i)
            w->lane[i] = zcl_read_u64_le(input + 8 * i);
    } else {
        size_t words = length / 8, tail = length % 8;
        for (size_t i = 0; i < words; ++i)
            w->lane[i] = zcl_read_u64_le(input + 8 * i);
        uint8_t padded[8] = {0};
        if (tail) memcpy(padded, input + 8 * words, tail);
        padded[tail] = 1;
        w->lane[words] = zcl_read_u64_le(padded);
        memset(w->lane + words + 1, 0, (WRAP_RHO / 8 - words - 1) * sizeof(w->lane[0]));
        memory_cleanse(padded, sizeof(padded));
    }
    unsigned leading = domain < 2 ? 1u : 4u;
    w->lane[WRAP_RHO / 8] ^= (uint64_t)(uint8_t)(domain + leading * (length == WRAP_RHO ? 2u : 1u));
    w->lane[WRAP_RHO / 8] ^= profile->trailer;
    w->offset = 0;
}
void wrap_duplex(const struct wrap_profile *profile, struct wrap_lanes *w, const uint8_t *input,
    size_t length, unsigned domain)
{
    wrap_overwrite(profile, w, input, length, domain);
    profile->permute(w->lane);
}

static void wrap_extract(struct wrap_lanes *w, const uint8_t *input,
    uint8_t *output, size_t length)
{
    /* Every extraction starts at offset 0 or at the end of the 64-byte tag. */
    const uint64_t *rate = w->lane + w->offset / 8;
    size_t words = length / 8;
    for (size_t i = 0; i < words; ++i)
        zcl_write_u64_le(output + 8 * i, rate[i] ^ zcl_read_u64_le(input + 8 * i));
    size_t tail = length % 8;
    if (tail) {
        uint8_t bytes[8];
        zcl_write_u64_le(bytes, rate[words]);
        for (size_t i = 0; i < tail; ++i)
            output[8 * words + i] = bytes[i] ^ input[8 * words + i];
        memory_cleanse(bytes, sizeof(bytes));
    }
    w->offset += (uint32_t)length;
}
struct wrap_group {
    const struct wrap_profile *profile;
    struct wrap_lanes *states;
    const struct wrap_record_io *io;
    unsigned width;
    keccak_batch_kernel kernel;
    unsigned first_round;
    bool opening;
};

static inline void wrap_group_permute(const struct wrap_group *group)
{
    if (!group->kernel) {
        group->profile->permute(group->states[0].lane);
        return;
    }
    uint64_t *states[WRAP_MAX_BATCH] = {0};
    for (unsigned i = 0; i < group->width; ++i) states[i] = group->states[i].lane;
    group->kernel(states, group->first_round);
}

static inline void wrap_group_ad(const struct wrap_group *group, size_t offset,
    size_t length, unsigned domain)
{
    for (unsigned i = 0; i < group->width; ++i) {
        const uint8_t *ad = length ? group->io[i].ad + offset : NULL;
        wrap_overwrite(group->profile, &group->states[i], ad, length, domain);
    }
    wrap_group_permute(group);
}

static inline void wrap_group_feedback(const struct wrap_group *group, size_t offset,
    size_t length, unsigned domain)
{
    for (unsigned i = 0; i < group->width; ++i) {
        const uint8_t *ciphertext = group->opening ? group->io[i].input : group->io[i].output;
        wrap_overwrite(group->profile, &group->states[i], ciphertext + offset, length, domain);
    }
    wrap_group_permute(group);
}

static inline void wrap_group_extract(const struct wrap_group *group, size_t offset, size_t length)
{
    for (unsigned i = 0; i < group->width; ++i)
        wrap_extract(&group->states[i], group->io[i].input + offset, group->io[i].output + offset, length);
}

/* Repeat the same framing for a single stream or equal-length streams.
 * Keep the first squeezed block distinct: without AD it is rho-tag bytes. */
[[gnu::always_inline]]
static inline void wrap_schedule(const struct wrap_group *group, size_t ad_len, size_t length)
{
    size_t ad_pos = 0;
    while (ad_len > WRAP_RHO) {
        wrap_group_ad(group, ad_pos, WRAP_RHO, 5);
        ad_pos += WRAP_RHO;
        ad_len -= WRAP_RHO;
    }
    if (!length) {
        wrap_group_ad(group, ad_pos, ad_len, 7);
    } else {
        size_t first_limit = WRAP_RHO - SHAKE_WRAP_TAG_SIZE;
        if (ad_len) {
            wrap_group_ad(group, ad_pos, ad_len, 5);
            first_limit = WRAP_RHO;
        }
        size_t block = length < first_limit ? length : first_limit;
        wrap_group_extract(group, 0, block);
        size_t position = block;
        while (position < length) {
            wrap_group_feedback(group, position - block, block, 4);
            block = length - position;
            if (block > WRAP_RHO) block = WRAP_RHO;
            wrap_group_extract(group, position, block);
            position += block;
        }
        wrap_group_feedback(group, position - block, block, 6);
    }
    for (unsigned i = 0; i < group->width; ++i) {
        for (size_t j = 0; j < SHAKE_WRAP_TAG_SIZE / 8; ++j)
            zcl_write_u64_le(group->io[i].tag + 8 * j, group->states[i].lane[j]);
        group->states[i].offset = SHAKE_WRAP_TAG_SIZE;
    }
}

void wrap_record(const struct wrap_profile *profile, struct wrap_lanes *state, const uint8_t *ad,
    size_t ad_len, const uint8_t *input, size_t length, uint8_t *output,
    uint8_t tag[SHAKE_WRAP_TAG_SIZE], bool opening)
{
    const struct wrap_record_io io = {ad, input, output, tag};
    const struct wrap_group group = {profile, state, &io, 1, NULL, 0, opening};
    wrap_schedule(&group, ad_len, length);
}

void wrap_records(const struct wrap_profile *profile, struct wrap_lanes *states,
    const struct wrap_record_io *io, size_t ad_len, size_t len, bool opening,
    unsigned width, keccak_batch_kernel kernel, unsigned first_round)
{
    const struct wrap_group group = {profile, states, io, width, kernel, first_round, opening};
    wrap_schedule(&group, ad_len, len);
}

static bool wrap_state_valid(const struct wrap_profile *profile, const struct shake_wrap_state *state)
{
    return state->initialized == profile->initialized &&
        (state->offset == 0 || state->offset == SHAKE_WRAP_TAG_SIZE);
}

static bool wrap_operation_valid(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *input, size_t input_len,
    uint8_t *output, size_t capacity, size_t required)
{
    if (!state || ad_len > SHAKE_WRAP_MAX_AD || capacity < required) return false;
    const struct wrap_span spans[] = {{state, sizeof(*state)}, {ad, ad_len},
        {input, input_len}, {output, capacity}};
    if (!wrap_spans_valid(spans, sizeof(spans) / sizeof(spans[0]))) return false;
    return wrap_state_valid(profile, state);
}
bool wrap_init(const struct wrap_profile *profile, struct shake_wrap_state *state, const uint8_t key[SHAKE_WRAP_KEY_SIZE])
{
    const struct wrap_span spans[] = {{state, sizeof(*state)}, {key, SHAKE_WRAP_KEY_SIZE}};
    if (!wrap_spans_valid(spans, sizeof(spans) / sizeof(spans[0]))) return false;
    struct wrap_lanes lanes = {{0}, 0};
    struct shake_wrap_state trial = {0};
    wrap_duplex(profile, &lanes, key, SHAKE_WRAP_KEY_SIZE, 1);
    wrap_store(&trial, &lanes);
    trial.initialized = profile->initialized;
    *state = trial;
    memory_cleanse(&lanes, sizeof(lanes));
    memory_cleanse(&trial, sizeof(trial));
    return true;
}
bool wrap_seal(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity)
{
    if (plaintext_len > SHAKE_WRAP_MAX_PLAINTEXT) return false;
    size_t written = plaintext_len + SHAKE_WRAP_TAG_SIZE;
    if (!wrap_operation_valid(profile, state, ad, ad_len, plaintext, plaintext_len,
        ciphertext, capacity, written)) return false;
    struct shake_wrap_state trial = *state;
    struct wrap_lanes lanes;
    wrap_load(&lanes, &trial);
    wrap_record(profile, &lanes, ad, ad_len, plaintext, plaintext_len, ciphertext,
        ciphertext + plaintext_len, false);
    wrap_store(&trial, &lanes);
    memory_cleanse(&lanes, sizeof(lanes));
    *state = trial;
    memory_cleanse(&trial, sizeof(trial));
    return true;
}
bool wrap_tag_equal(const uint8_t *left, const uint8_t *right, size_t length)
{
    unsigned difference = 0;
    for (size_t i = 0; i < length; ++i) difference |= left[i] ^ right[i];
    return difference == 0;
}
bool wrap_open(const struct wrap_profile *profile, struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity)
{
    if (ciphertext_len < SHAKE_WRAP_TAG_SIZE ||
        ciphertext_len > SHAKE_WRAP_MAX_PLAINTEXT + SHAKE_WRAP_TAG_SIZE) return false;
    size_t length = ciphertext_len - SHAKE_WRAP_TAG_SIZE;
    if (!wrap_operation_valid(profile, state, ad, ad_len, ciphertext, ciphertext_len,
        plaintext, capacity, length)) return false;
    struct shake_wrap_state trial = *state;
    uint8_t private_plaintext[SHAKE_WRAP_MAX_PLAINTEXT], tag[SHAKE_WRAP_TAG_SIZE];
    struct wrap_lanes lanes;
    wrap_load(&lanes, &trial);
    wrap_record(profile, &lanes, ad, ad_len, ciphertext, length, private_plaintext, tag, true);
    wrap_store(&trial, &lanes);
    memory_cleanse(&lanes, sizeof(lanes));
    bool authenticated = wrap_tag_equal(tag, ciphertext + length, sizeof(tag));
    if (authenticated) {
        if (length) memcpy(plaintext, private_plaintext, length);
        *state = trial;
    }
    memory_cleanse(private_plaintext, sizeof(private_plaintext));
    memory_cleanse(tag, sizeof(tag));
    memory_cleanse(&trial, sizeof(trial));
    return authenticated;
}
void shake_wrap_destroy(struct shake_wrap_state *state)
{
    if (state) memory_cleanse(state, sizeof(*state));
}

bool shake_wrap_init(struct shake_wrap_state *state, const uint8_t key[SHAKE_WRAP_KEY_SIZE])
{
    return wrap_init(&wrap_shake_profile, state, key);
}

bool shake_wrap_seal(struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, size_t capacity)
{
    return wrap_seal(&wrap_shake_profile, state, ad, ad_len, plaintext, plaintext_len, ciphertext, capacity);
}

bool shake_wrap_open(struct shake_wrap_state *state,
    const uint8_t *ad, size_t ad_len, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t capacity)
{
    return wrap_open(&wrap_shake_profile, state, ad, ad_len, ciphertext, ciphertext_len, plaintext, capacity);
}

static bool wrap_batch_valid(const struct wrap_profile *profile,
    struct shake_wrap_state *const *states, const void *state_table,
    const struct shake_wrap_seal_job *jobs,
    size_t ad_len, size_t len, unsigned width)
{
    if (!states || !jobs || ad_len > SHAKE_WRAP_MAX_AD || len > SHAKE_WRAP_MAX_PLAINTEXT)
        return false;

    struct wrap_span spans[4 * WRAP_MAX_BATCH + 2] = {
        {state_table, width * sizeof(*states)}, {jobs, width * sizeof(*jobs)}
    };
    for (unsigned i = 0; i < width; ++i) {
        if (jobs[i].capacity < len + SHAKE_WRAP_TAG_SIZE) return false;
        unsigned start = 2 + 4 * i;
        spans[start] = (struct wrap_span){states[i], sizeof(*states[i])};
        spans[start + 1] = (struct wrap_span){jobs[i].ad, ad_len};
        spans[start + 2] = (struct wrap_span){jobs[i].plaintext, len};
        spans[start + 3] = (struct wrap_span){jobs[i].ciphertext, jobs[i].capacity};
    }
    if (!wrap_spans_valid(spans, 2 + 4 * width)) return false;
    for (unsigned i = 0; i < width; ++i)
        if (!wrap_state_valid(profile, states[i])) return false;
    return true;
}

bool wrap_seal_batch(const struct wrap_profile *profile, struct shake_wrap_state *const *states,
    const void *state_table, const struct shake_wrap_seal_job *jobs, size_t ad_len, size_t len,
    unsigned width, keccak_batch_kernel kernel, unsigned first_round)
{
    if (!wrap_batch_valid(profile, states, state_table, jobs, ad_len, len, width)) return false;

    struct wrap_lanes lanes[WRAP_MAX_BATCH];
    struct wrap_record_io io[WRAP_MAX_BATCH] = {0};
    for (unsigned i = 0; i < width; ++i) {
        wrap_load(&lanes[i], states[i]);
        io[i] = (struct wrap_record_io){jobs[i].ad, jobs[i].plaintext,
            jobs[i].ciphertext, jobs[i].ciphertext + len};
    }
    wrap_records(profile, lanes, io, ad_len, len, false, width, kernel, first_round);
    for (unsigned i = 0; i < width; ++i) wrap_store(states[i], &lanes[i]);
    memory_cleanse(lanes, width * sizeof(lanes[0]));
    return true;
}
