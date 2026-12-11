/* purpose: Provide batched SHAKE256 and the RFC 9861 TurboSHAKE256 sponge. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: MIT */
#include "sha3/sha3.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include <string.h>

#define SHAKE256_RATE 136u

typedef void (*xof_permute)(uint64_t *const *);

static void xof_absorb(uint64_t lanes[][25], uint64_t **states,
    const uint8_t *const *data, size_t len, unsigned width, uint8_t domain, xof_permute permute)
{
    size_t offset = 0;
    while (len >= SHAKE256_RATE) {
        for (unsigned i = 0; i < width; ++i)
            for (unsigned j = 0; j < SHAKE256_RATE / 8; ++j)
                lanes[i][j] ^= zcl_read_u64_le(data[i] + offset + 8 * j);
        permute(states);
        offset += SHAKE256_RATE;
        len -= SHAKE256_RATE;
    }
    for (unsigned i = 0; i < width; ++i) {
        size_t j = 0;
        for (; j + 8 <= len; j += 8)
            lanes[i][j / 8] ^= zcl_read_u64_le(data[i] + offset + j);
        for (; j < len; ++j)
            lanes[i][j / 8] ^= (uint64_t)data[i][offset + j] << (8 * (j % 8));
        lanes[i][len / 8] ^= (uint64_t)domain << (8 * (len % 8));
        lanes[i][SHAKE256_RATE / 8 - 1] ^= UINT64_C(0x8000000000000000);
    }
    permute(states);
}

static void xof_squeeze(uint64_t lanes[][25], uint64_t **states, uint8_t **output,
    size_t out_len, unsigned width, xof_permute permute)
{
    uint8_t word[8];
    while (out_len) {
        size_t take = out_len < SHAKE256_RATE ? out_len : SHAKE256_RATE;
        for (unsigned i = 0; i < width; ++i) {
            size_t j = 0;
            for (; j + 8 <= take; j += 8)
                zcl_write_u64_le(output[i] + j, lanes[i][j / 8]);
            if (j < take) {
                zcl_write_u64_le(word, lanes[i][j / 8]);
                memcpy(output[i] + j, word, take - j);
            }
            output[i] += take;
        }
        out_len -= take;
        if (out_len) permute(states);
    }
    memory_cleanse(word, sizeof(word));
}

static bool xof256(const uint8_t *const *data, size_t len, uint8_t *const *out,
    size_t out_len, unsigned width, uint8_t domain, xof_permute permute)
{
    if (!data || !out) return false;
    uint64_t lanes[8][25] = {0};
    uint64_t *states[8] = {0};
    uint8_t *output[8];
    for (unsigned i = 0; i < width; ++i) {
        if ((!data[i] && len) || (!out[i] && out_len)) return false;
        states[i] = lanes[i];
        output[i] = out[i];
    }
    xof_absorb(lanes, states, data, len, width, domain, permute);
    xof_squeeze(lanes, states, output, out_len, width, permute);
    memory_cleanse(lanes, width * sizeof(lanes[0]));
    return true;
}

bool shake256_x2(const uint8_t *const data[2], size_t len, uint8_t *const out[2], size_t out_len)
{
    return xof256(data, len, out, out_len, 2, 0x1f, keccak_p1600_24_x2);
}

bool shake256_x4(const uint8_t *const data[4], size_t len, uint8_t *const out[4], size_t out_len)
{
    return xof256(data, len, out, out_len, 4, 0x1f, keccak_p1600_24_x4);
}

bool shake256_x8(const uint8_t *const data[8], size_t len, uint8_t *const out[8], size_t out_len)
{
    return xof256(data, len, out, out_len, 8, 0x1f, keccak_p1600_24_x8);
}

static void turbo_permute(uint64_t *const *states)
{
    keccak_p1600_12(states[0]);
}

bool turboshake256(uint8_t domain, const uint8_t *data, size_t len,
    uint8_t *output, size_t output_len)
{
    if (domain == 0 || domain > 0x7f) return false;
    return xof256(&data, len, &output, output_len, 1, domain, turbo_permute);
}
