/* SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

static uint64_t rotate(uint64_t x, unsigned n)
{
    return (x << n) | (x >> ((64 - n) % 64));
}

static void permute(uint64_t a[25])
{
    static const uint64_t rc[24] = {
        0x1, 0x8082, 0x800000000000808a, 0x8000000080008000,
        0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009,
        0x8a, 0x88, 0x80008009, 0x8000000a,
        0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008
    };
    static const unsigned rho[25] = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21, 8, 18, 2, 61, 56, 14
    };
    for (unsigned round = 0; round < 24; ++round) {
        uint64_t c[5], b[25];
        for (unsigned x = 0; x < 5; ++x)
            c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (unsigned x = 0; x < 5; ++x) {
            uint64_t d = c[(x+4)%5] ^ rotate(c[(x+1)%5], 1);
            for (unsigned y = 0; y < 5; ++y) {
                unsigned i = x + 5*y;
                b[y + 5*((2*x + 3*y)%5)] = rotate(a[i] ^ d, rho[i]);
            }
        }
        for (unsigned row = 0; row < 25; row += 5)
            for (unsigned x = 0; x < 5; ++x)
                a[row+x] = b[row+x] ^ (~b[row+(x+1)%5] & b[row+(x+2)%5]);
        a[0] ^= rc[round];
    }
}

static void absorb(uint64_t a[25], size_t i, uint8_t byte)
{
    a[i / 8] ^= (uint64_t)byte << (8 * (i % 8));
}

enum zsc_status zsc_digest(const void *data, size_t size, zsc_hash *out)
{
    if (!out || (!data && size))
        return ZSC_ERR_INVALID;
    uint64_t a[25] = {0};
    const unsigned char *bytes = data;
    size_t pos = 0;
    for (size_t i = 0; i < size; ++i) {
        absorb(a, pos++, bytes[i]);
        if (pos == 136) {
            permute(a);
            pos = 0;
        }
    }
    absorb(a, pos, 6);
    absorb(a, 135, 128);
    permute(a);
    for (size_t i = 0; i < ZSC_HASH_BYTES; ++i)
        out->bytes[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
    return ZSC_OK;
}

enum zsc_status zsc_shader_key(const zsc_key *key, zsc_hash *out)
{
    if (!key)
        return ZSC_ERR_INVALID;
    uint8_t data[104] = {0x5a, 0x53, 0x43, 1};
    memcpy(data + 4, key->source_sha3.bytes, 32);
    memcpy(data + 36, key->defines_hash.bytes, 32);
    for (unsigned i = 0; i < 4; ++i)
        data[68+i] = (uint8_t)(key->target_profile_id >> (8*i));
    memcpy(data + 72, key->driver_abi_hash.bytes, 32);
    return zsc_digest(data, sizeof data, out);
}

enum zsc_status zsc_pipeline_key(const zsc_hash *first, const zsc_hash *fragment,
                                 const zsc_hash *state, zsc_hash *out)
{
    if (!first || !state)
        return ZSC_ERR_INVALID;
    uint8_t data[101] = {0x5a, 0x53, 0x50, 1, fragment ? ZSC_VERTEX | ZSC_FRAGMENT : ZSC_COMPUTE};
    memcpy(data + 5, first->bytes, 32);
    if (fragment)
        memcpy(data + 37, fragment->bytes, 32);
    memcpy(data + 69, state->bytes, 32);
    return zsc_digest(data, sizeof data, out);
}
