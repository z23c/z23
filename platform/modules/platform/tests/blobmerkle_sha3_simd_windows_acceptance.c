/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: qualify Windows Keccak SIMD dispatch, Merkle parity and throughput. */
#include "base/hex.h"
#include "blobmerkle/blobmerkle.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

enum {
    MANIFEST_COUNT = 1024,
    CHUNK_COUNT = 4096,
    SHAKE_BYTES = 16 * 1024,
    SHAKE_OUTPUT = 64,
    SAMPLES = 128,
    REPEATS = 128,
    RATE = 136,
    MIB = 1024 * 1024
};

static struct bmerk_item manifest[MANIFEST_COUNT];
static uint8_t paths[MANIFEST_COUNT][89];
static uint8_t manifest_leaves[MANIFEST_COUNT][32];
static uint8_t chunk_leaves[CHUNK_COUNT][32];
static uint8_t work[CHUNK_COUNT][32];
static uint8_t shake_message[4][SHAKE_BYTES];

static void require(bool ok, const char *expression, int line)
{
    if (ok) return;
    fprintf(stderr, "blobmerkle_sha3_simd: FAIL line %d: %s\n", line, expression);
    exit(EXIT_FAILURE);
}

#define REQUIRE(expr) require((expr), #expr, __LINE__)

static void check_backend(void)
{
    const char *backend = keccak_simd_active_backend();
#if defined(__x86_64__)
    if (__builtin_cpu_supports("avx2")) {
        REQUIRE(strcmp(backend, "avx2-x4") == 0 ||
                strcmp(backend, "avx512-x8") == 0);
    }
#endif
    printf("Keccak backend: %s\n", backend);
}

static uint64_t random_word(uint64_t *seed)
{
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    return *seed;
}

typedef void (*permute_one)(uint64_t *);
typedef void (*permute_many)(uint64_t *const *);
typedef bool (*shake_many)(const uint8_t *const *, size_t, uint8_t *const *, size_t);

static void permutation_parity(size_t width, permute_one scalar, permute_many batch)
{
    uint64_t seed = UINT64_C(0xace14257c0954d3b);
    for (size_t sample = 0; sample < SAMPLES; ++sample) {
        uint64_t expected[8][25], actual[8][25];
        uint64_t *states[8];
        for (size_t i = 0; i < width; ++i) {
            for (size_t lane = 0; lane < 25; ++lane)
                actual[i][lane] = expected[i][lane] = random_word(&seed);
            scalar(expected[i]);
            states[i] = actual[i];
        }
        batch(states);
        REQUIRE(memcmp(actual, expected, width * sizeof(*expected)) == 0);
    }
}

static void shake_parity(size_t width, shake_many batch)
{
    static const size_t lengths[] = {0, 1, 7, 8, 135, 136, 137, 271, 272, 273, 1024};
    uint64_t seed = UINT64_C(0x9f21e310ccfa8d51);
    uint8_t message[8][1024], actual[8][1024], expected[1024];
    const uint8_t *inputs[8];
    uint8_t *outputs[8];
    for (size_t i = 0; i < width; ++i) {
        for (size_t byte = 0; byte < sizeof(message[i]); ++byte)
            message[i][byte] = (uint8_t)random_word(&seed);
        inputs[i] = message[i];
        outputs[i] = actual[i];
    }
    for (size_t i = 0; i < sizeof(lengths) / sizeof(*lengths); ++i) {
        for (size_t j = 0; j < sizeof(lengths) / sizeof(*lengths); ++j) {
            REQUIRE(batch(inputs, lengths[i], outputs, lengths[j]));
            for (size_t lane = 0; lane < width; ++lane) {
                REQUIRE(zcl_shake256(inputs[lane], lengths[i], expected, lengths[j]));
                REQUIRE(memcmp(actual[lane], expected, lengths[j]) == 0);
            }
        }
    }
}

static void turbo_xor(uint64_t state[25], const uint8_t *input, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        state[i / 8] ^= (uint64_t)input[i] << (8 * (i % 8));
}

/* Bytewise reference sponge. The single-state 12-round API is scalar on x86. */
static void turbo_reference(uint8_t domain, const uint8_t *input, size_t len,
                             uint8_t *output, size_t out_len)
{
    uint64_t state[25] = {0};
    while (len >= RATE) {
        turbo_xor(state, input, RATE);
        keccak_p1600_12(state);
        input += RATE;
        len -= RATE;
    }
    turbo_xor(state, input, len);
    state[len / 8] ^= (uint64_t)domain << (8 * (len % 8));
    state[16] ^= UINT64_C(1) << 63;
    while (out_len > 0) {
        keccak_p1600_12(state);
        size_t take = out_len < RATE ? out_len : RATE;
        for (size_t i = 0; i < take; ++i)
            output[i] = (uint8_t)(state[i / 8] >> (8 * (i % 8)));
        output += take;
        out_len -= take;
    }
}

static void turbo_parity(void)
{
    static const size_t lengths[] = {0, 1, 135, 136, 137, 271, 272, 273};
    static const uint8_t domains[] = {1, TURBOSHAKE_DEFAULT_DOMAIN, 0x7f};
    uint8_t input[273], actual[273], expected[273];
    for (size_t i = 0; i < sizeof(input); ++i) input[i] = (uint8_t)(i % 251);
    for (size_t d = 0; d < sizeof(domains); ++d) {
        for (size_t i = 0; i < sizeof(lengths) / sizeof(*lengths); ++i) {
            for (size_t j = 0; j < sizeof(lengths) / sizeof(*lengths); ++j) {
                turbo_reference(domains[d], input, lengths[i], expected, lengths[j]);
                REQUIRE(turboshake256(domains[d], input, lengths[i], actual, lengths[j]));
                REQUIRE(memcmp(actual, expected, lengths[j]) == 0);
            }
        }
    }
    /* RFC 9861 anchors the permutation shared by both sponge paths. */
    REQUIRE(zcl_hex_decode_lower(
        "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db"
        "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0",
        expected, 64));
    REQUIRE(turboshake256(TURBOSHAKE_DEFAULT_DOMAIN, NULL, 0, actual, 64));
    REQUIRE(memcmp(actual, expected, 64) == 0);
}

static void sha3_parity(void)
{
    permutation_parity(2, keccak_p1600_12, keccak_p1600_12_x2);
    permutation_parity(4, keccak_p1600_12, keccak_p1600_12_x4);
    permutation_parity(8, keccak_p1600_12, keccak_p1600_12_x8);
    permutation_parity(2, sha3_keccakf_scalar, keccak_p1600_24_x2);
    permutation_parity(4, sha3_keccakf_scalar, keccak_p1600_24_x4);
    permutation_parity(8, sha3_keccakf_scalar, keccak_p1600_24_x8);
    shake_parity(2, shake256_x2);
    shake_parity(4, shake256_x4);
    shake_parity(8, shake256_x8);
    turbo_parity();
    puts("Parity: Keccak-12/24 x2/x4/x8 (128 inputs each), SHAKE256 x2/x4/x8"
         " (121 length pairs each), TurboSHAKE256 (192 cases and RFC vector)");
}

static void scalar_leaf(const struct bmerk_item *item, uint8_t out[32])
{
    uint8_t preimage[48 + 89] = "\000Z23BM/leaf/v1";
    preimage[14] = (uint8_t)item->path_len;
    preimage[15] = (uint8_t)(item->path_len >> 8);
    memcpy(preimage + 16, item->path, item->path_len);
    memcpy(preimage + 16 + item->path_len, item->blob_sha3, 32);
    sha3_256(preimage, 48 + item->path_len, out);
}

static void scalar_node(const uint8_t left[32], const uint8_t right[32], uint8_t out[32])
{
    uint8_t preimage[78] = "\001Z23BM/node/v1";
    memcpy(preimage + 14, left, 32);
    memcpy(preimage + 46, right, 32);
    sha3_256(preimage, sizeof(preimage), out);
}

static void scalar_tree(size_t count, size_t index, struct bmerk_result *out)
{
    *out = (struct bmerk_result){.count = count, .index = index};
    if (count == 0) {
        const uint8_t empty[] = "\002Z23BM/empty/v1";
        sha3_256(empty, sizeof(empty) - 1, out->root);
        return;
    }
    bool proving = index < count;
    while (count > 1) {
        size_t sibling = index ^ 1u;
        if (proving && sibling < count)
            memcpy(out->siblings[out->used++], work[sibling], 32);
        size_t child = 0;
        for (; child + 1 < count; child += 2)
            scalar_node(work[child], work[child + 1], work[child / 2]);
        if (child < count) memcpy(work[child / 2], work[child], 32);
        count = (count + 1) / 2;
        index /= 2;
    }
    memcpy(out->root, work[0], 32);
}

static void make_manifest(size_t path_len)
{
    static const size_t lengths[] = {86, 88, 87, 89};
    const char digits[] = "0123456789abcdefghijklmnopqrstuv";
    for (size_t i = 0; i < MANIFEST_COUNT; ++i) {
        memset(paths[i], 'a' + (int)(i % 26), sizeof(paths[i]));
        paths[i][0] = 'p';
        paths[i][1] = (uint8_t)digits[i / 32];
        paths[i][2] = (uint8_t)digits[i % 32];
        manifest[i].path = paths[i];
        manifest[i].path_len = path_len ? path_len : lengths[i % 4];
        for (size_t byte = 0; byte < 32; ++byte)
            manifest[i].blob_sha3[byte] = (uint8_t)(i * 29 + i / 32 + byte * 17);
        scalar_leaf(&manifest[i], manifest_leaves[i]);
    }
}

static uint8_t chunk_byte(uint32_t index)
{
    return (uint8_t)(index * 19 + index / 256);
}

/* Fixture chunks each contain one byte, with at most 4,096 chunks. */
static void make_chunks(uint32_t count)
{
    uint8_t preimage[40] = "\003Z23BM/chunk/v1";
    preimage[19] = preimage[23] = (uint8_t)count;
    preimage[20] = preimage[24] = (uint8_t)(count >> 8);
    preimage[31] = 1;
    for (uint32_t i = 0; i < count; ++i) {
        preimage[15] = (uint8_t)i;
        preimage[16] = (uint8_t)(i >> 8);
        preimage[39] = chunk_byte(i);
        sha3_256(preimage, sizeof(preimage), chunk_leaves[i]);
    }
}

static void same_result(const struct bmerk_result *actual, const struct bmerk_result *expected)
{
    REQUIRE(actual->count == expected->count);
    REQUIRE(actual->index == expected->index);
    REQUIRE(actual->used == expected->used);
    REQUIRE(memcmp(actual->root, expected->root, 32) == 0);
    REQUIRE(memcmp(actual->siblings, expected->siblings, 32 * expected->used) == 0);
}

static void manifest_proof_parity(size_t count, size_t index)
{
    struct bmerk_result expected, actual;
    memcpy(work, manifest_leaves, count * sizeof(*work));
    scalar_tree(count, index, &expected);
    REQUIRE(bmerk_prove(manifest, count, index, work, count, &actual));
    same_result(&actual, &expected);
    REQUIRE(bmerk_verify_proof(&manifest[index], &actual, expected.root, count, index));
}

static void manifest_parity(size_t count)
{
    struct bmerk_result expected, actual;
    memcpy(work, manifest_leaves, count * sizeof(*work));
    scalar_tree(count, count, &expected);
    REQUIRE(bmerk_root(manifest, count, work, count, &actual));
    same_result(&actual, &expected);
    if (count == 0) {
        REQUIRE(!bmerk_prove(NULL, 0, 0, NULL, 0, &actual));
        REQUIRE(!bmerk_verify_proof(manifest, &actual, expected.root, 0, 0));
    } else if (count <= 65) {
        for (size_t i = 0; i < count; ++i) manifest_proof_parity(count, i);
    } else {
        manifest_proof_parity(count, 0);
        manifest_proof_parity(count, count / 2);
        manifest_proof_parity(count, count - 1);
    }
}

static void chunk_proof_parity(uint32_t count, uint32_t index)
{
    struct bmerk_result expected;
    struct blobmerkle_proof actual;
    uint8_t root[32];
    memcpy(work, chunk_leaves, count * sizeof(*work));
    scalar_tree(count, index, &expected);
    memcpy(work, chunk_leaves, count * sizeof(*work));
    REQUIRE(blobmerkle_prove(work, count, count, count, index, &actual, root));
    REQUIRE(actual.index == index && actual.count == count && actual.total_bytes == count);
    REQUIRE(actual.depth == expected.used);
    REQUIRE(memcmp(root, expected.root, 32) == 0);
    REQUIRE(memcmp(actual.siblings, expected.siblings, 32 * expected.used) == 0);
    uint8_t byte = chunk_byte(index);
    REQUIRE(blobmerkle_verify(&actual, &byte, sizeof(byte), expected.root));
}

static void chunk_parity(uint32_t count)
{
    make_chunks(count);
    if (count == 0) {
        struct blobmerkle_proof proof = {0};
        uint8_t root[32] = {0};
        REQUIRE(!blobmerkle_prove(NULL, 0, 0, 0, 0, &proof, root));
        REQUIRE(!blobmerkle_verify(&proof, root, 1, root));
    } else if (count <= 65) {
        for (uint32_t i = 0; i < count; ++i) chunk_proof_parity(count, i);
    } else {
        chunk_proof_parity(count, 0);
        chunk_proof_parity(count, count / 2);
        chunk_proof_parity(count, count - 1);
    }
}

static void merkle_parity(void)
{
    const size_t layouts[] = {0, 86, 87, 88, 89};
    for (size_t i = 0; i < sizeof(layouts) / sizeof(*layouts); ++i) {
        make_manifest(layouts[i]);
        for (size_t count = 0; count <= 65; ++count) manifest_parity(count);
        manifest_parity(256);
        manifest_parity(1024);
    }
    for (uint32_t count = 0; count <= 65; ++count) chunk_parity(count);
    chunk_parity(256);
    chunk_parity(1024);
    chunk_parity(CHUNK_COUNT);
    puts("Parity: manifest roots/proofs and chunk proofs at counts 0..65, 256, 1024"
         " (all indices through 65, three thereafter)");
    puts("Parity: manifest path lengths 86/87/88/89 in uniform and mixed trees,"
         " plus 4096-chunk proof parity");
}

static LONGLONG ticks(void)
{
    LARGE_INTEGER now;
    REQUIRE(QueryPerformanceCounter(&now) != 0);
    return now.QuadPart;
}

static LONGLONG measure_manifest(bool batch)
{
    struct bmerk_result out;
    LONGLONG start = ticks();
    for (unsigned i = 0; i < REPEATS; ++i) {
        if (batch) REQUIRE(bmerk_root(manifest, MANIFEST_COUNT, work, MANIFEST_COUNT, &out));
        else {
            for (size_t leaf = 0; leaf < MANIFEST_COUNT; ++leaf)
                scalar_leaf(&manifest[leaf], work[leaf]);
            scalar_tree(MANIFEST_COUNT, MANIFEST_COUNT, &out);
        }
    }
    return ticks() - start;
}

static LONGLONG measure_chunks(bool batch)
{
    struct blobmerkle_proof proof;
    struct bmerk_result expected;
    uint8_t root[32];
    LONGLONG elapsed = 0;
    for (unsigned i = 0; i < REPEATS; ++i) {
        memcpy(work, chunk_leaves, sizeof(chunk_leaves));
        LONGLONG start = ticks();
        if (batch)
            REQUIRE(blobmerkle_prove(work, CHUNK_COUNT, CHUNK_COUNT, CHUNK_COUNT,
                                     CHUNK_COUNT / 2, &proof, root));
        else scalar_tree(CHUNK_COUNT, CHUNK_COUNT / 2, &expected);
        elapsed += ticks() - start;
    }
    return elapsed;
}

static LONGLONG measure_shake(bool batch)
{
    const uint8_t *inputs[4];
    uint8_t result[4][SHAKE_OUTPUT];
    uint8_t *outputs[4];
    for (size_t lane = 0; lane < 4; ++lane) {
        inputs[lane] = shake_message[lane];
        outputs[lane] = result[lane];
    }
    LONGLONG start = ticks();
    for (unsigned i = 0; i < REPEATS; ++i) {
        if (batch) REQUIRE(shake256_x4(inputs, SHAKE_BYTES, outputs, SHAKE_OUTPUT));
        else {
            for (size_t lane = 0; lane < 4; ++lane)
                REQUIRE(zcl_shake256(inputs[lane], SHAKE_BYTES, outputs[lane], SHAKE_OUTPUT));
        }
    }
    return ticks() - start;
}

typedef LONGLONG (*measure)(bool batch);

static void benchmark(const char *name, measure run, size_t bytes_per_call, double freq)
{
    LONGLONG scalar = run(false);
    LONGLONG batched = run(true);
    REQUIRE(scalar > 0 && batched > 0);
    double us_per_tick = 1000000.0 / (freq * REPEATS);
    printf("%s: batched %.3f us, scalar %.3f us, speedup %.3fx", name,
           (double)batched * us_per_tick, (double)scalar * us_per_tick,
           (double)scalar / (double)batched);
    if (bytes_per_call > 0) {
        double mib_ticks = (double)bytes_per_call * REPEATS * freq / MIB;
        printf(", batched %.3f MiB/s, scalar %.3f MiB/s",
               mib_ticks / (double)batched, mib_ticks / (double)scalar);
    }
    putchar('\n');
}

static void benchmarks(void)
{
    LARGE_INTEGER freq;
    REQUIRE(QueryPerformanceFrequency(&freq) != 0 && freq.QuadPart > 0);
    make_manifest(32);
    make_chunks(CHUNK_COUNT);
    uint64_t seed = UINT64_C(0x769abd80292cdb42);
    for (size_t lane = 0; lane < 4; ++lane) {
        for (size_t i = 0; i < SHAKE_BYTES; ++i)
            shake_message[lane][i] = (uint8_t)random_word(&seed);
    }
    printf("Benchmarks: %d calls per path, QueryPerformanceCounter\n", REPEATS);
    benchmark("bmerk_root (1024 items, 32-byte paths)", measure_manifest, 0,
              (double)freq.QuadPart);
    benchmark("blobmerkle_prove (4096 leaf hashes)", measure_chunks, CHUNK_COUNT * 32,
              (double)freq.QuadPart);
    benchmark("shake256_x4 (16 KiB input per lane, 64 B output)", measure_shake,
              4 * SHAKE_BYTES, (double)freq.QuadPart);
}

int main(void)
{
    DWORD before, after;
    REQUIRE(GetProcessHandleCount(GetCurrentProcess(), &before) != 0);
    check_backend();
    sha3_parity();
    merkle_parity();
    benchmarks();
    REQUIRE(GetProcessHandleCount(GetCurrentProcess(), &after) != 0);
    printf("Handle delta: %lld (%lu -> %lu)\n",
           (long long)after - (long long)before, (unsigned long)before, (unsigned long)after);
    REQUIRE(after == before);
    return EXIT_SUCCESS;
}
