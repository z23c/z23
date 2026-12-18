#include "base/hex.h"
#include "sha3/sha3.h"
#include "../src/keccak_p1600_internal.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "sha3 test failed: %s:%d: %s\n", __FILE__, __LINE__, #expr); \
    return 1; \
} } while (0)

static int sha3_known_vectors(void)
{
    static const char *h256 =
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
    static const char *x128 =
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26";
    static const char *x256 =
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be";
    uint8_t want256[32], want128[32], wantx256[64];
    uint8_t got[402], prefix[169], message[169];

    CHECK(zcl_hex_decode_lower(h256, want256, sizeof(want256)));
    CHECK(zcl_hex_decode_lower(x128, want128, sizeof(want128)));
    CHECK(zcl_hex_decode_lower(x256, wantx256, sizeof(wantx256)));
    sha3_256(NULL, 0, got);
    CHECK(memcmp(got, want256, sizeof(want256)) == 0);
    CHECK(zcl_shake128(NULL, 0, got, sizeof(want128)) &&
          memcmp(got, want128, sizeof(want128)) == 0);
    CHECK(zcl_shake256(NULL, 0, got, sizeof(wantx256)) &&
          memcmp(got, wantx256, sizeof(wantx256)) == 0);

    memset(message, 0x3c, sizeof(message));
    memset(got, 0xa5, sizeof(got));
    CHECK(zcl_shake128(message, sizeof(message), got + 1, 400));
    CHECK(zcl_shake128(message, sizeof(message), prefix, sizeof(prefix)));
    CHECK(got[0] == 0xa5 && got[401] == 0xa5);
    CHECK(memcmp(got + 1, prefix, sizeof(prefix)) == 0);
    CHECK(zcl_shake128(NULL, 0, NULL, 0));
    CHECK(!zcl_shake128(NULL, 1, got, 1));
    CHECK(!zcl_shake256(message, sizeof(message), NULL, 1));

    /* Finalization leaves no working state in the caller's context, and the
     * zeroed context is a valid fresh context. */
    struct sha3_256_ctx c256;
    struct sha3_512_ctx c512;
    uint8_t d256[32], d512[64], again[32];
    sha3_256_init(&c256);
    sha3_256_write(&c256, message, sizeof(message));
    sha3_256_finalize(&c256, d256);
    for (size_t i = 0; i < sizeof(c256); i++)
        CHECK(((const uint8_t *)&c256)[i] == 0);
    sha3_256_write(&c256, message, sizeof(message));
    sha3_256_finalize(&c256, again);
    CHECK(memcmp(d256, again, sizeof(d256)) == 0);
    sha3_512_init(&c512);
    sha3_512_write(&c512, message, sizeof(message));
    sha3_512_finalize(&c512, d512);
    for (size_t i = 0; i < sizeof(c512); i++)
        CHECK(((const uint8_t *)&c512)[i] == 0);
    return 0;
}

static int turbo_vectors(void)
{
    /* RFC 9861 section 5, TurboSHAKE256. */
    static const struct { uint8_t domain; size_t len; const char *hex; } vectors[] = {
        {0x1f, 0,
         "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db"
         "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0"},
        {0x1f, 289,
         "66b810db8e90780424c0847372fdc95710882fde31c6df75beb9d4cd9305cfca"
         "e35e7b83e8b7e6eb4b78605880116316fe2c078a09b94ad7b8213c0a738b65c0"},
        {0x01, 3,
         "d21c6fbbf587fa2282f29aea620175fb0257413af78a0b1b2a87419ce031d933"
         "ae7a4d383327a8a17641a34f8a1d1003ad7da6b72dba84bb62fef28f62f12424"},
    };
    uint8_t message[289], output[10032], want[64];
    for (size_t i = 0; i < sizeof(message); ++i) message[i] = (uint8_t)(i % 251);
    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        const uint8_t ff[] = {0xff, 0xff, 0xff};
        const uint8_t *data = vectors[i].domain == 1 ? ff : message;
        CHECK(zcl_hex_decode_lower(vectors[i].hex, want, sizeof(want)));
        CHECK(turboshake256(vectors[i].domain, data, vectors[i].len, output, sizeof(want)));
        CHECK(memcmp(output, want, sizeof(want)) == 0);
    }
    CHECK(zcl_hex_decode_lower("abefa11630c661269249742685ec082f207265dccf2f43534e9c61ba0c9d1d75", want, 32));
    CHECK(turboshake256(TURBOSHAKE_DEFAULT_DOMAIN, NULL, 0, output, sizeof(output)));
    CHECK(memcmp(output + sizeof(output) - 32, want, 32) == 0);
    CHECK(turboshake256(0x7f, NULL, 0, NULL, 0));
    output[0] = 0xa5;
    CHECK(!turboshake256(0, NULL, 0, output, 1) && output[0] == 0xa5);
    CHECK(!turboshake256(0x80, NULL, 0, output, 1) && output[0] == 0xa5);
    CHECK(!turboshake256(0x1f, NULL, 1, output, 1) && output[0] == 0xa5);
    return 0;
}

static uint64_t test_word(uint64_t *seed)
{
    uint64_t value = *seed;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    return *seed = value;
}

static int permutation_parity(void)
{
    static const struct {
        unsigned width;
        void (*full)(uint64_t *const *);
        void (*reduced)(uint64_t *const *);
    } dispatched[] = {
        {2, keccak_p1600_24_x2, keccak_p1600_12_x2},
        {4, keccak_p1600_24_x4, keccak_p1600_12_x4},
        {8, keccak_p1600_24_x8, keccak_p1600_12_x8},
    };
#if ZCL_KECCAK_X86 || ZCL_KECCAK_ARM
    static const struct { unsigned width, features; keccak_batch_kernel kernel; } direct[] = {
#if ZCL_KECCAK_X86
        {4, KECCAK_AVX2, keccak_p1600_avx2_x4},
        {4, KECCAK_AVX512VL, keccak_p1600_avx512vl_x4},
        {8, KECCAK_AVX512F, keccak_p1600_avx512_x8},
#elif ZCL_KECCAK_ARM
        {2, 0, keccak_p1600_neon_x2},
        {2, KECCAK_ARM_SHA3, keccak_p1600_armsha3_x2},
#endif
    };
    unsigned features = keccak_p1600_cpu_features();
#endif
    uint64_t seed = UINT64_C(0x10733723f021dc02);
    for (unsigned first = 0; first <= 12; first += 12) {
        for (unsigned iteration = 0; iteration < 89; ++iteration) {
            uint64_t original[8][25] = {0}, got[8][25], want[8][25];
            uint64_t *states[8];
            for (unsigned i = 0; i < 8; ++i) {
                states[i] = got[i];
                if (iteration > 25) {
                    for (unsigned j = 0; j < 25; ++j)
                        original[i][j] = test_word(&seed);
                } else if (iteration) {
                    original[i][iteration - 1] = UINT64_C(1) << ((iteration * 13 + i) % 64);
                }
                memcpy(want[i], original[i], sizeof(want[i]));
                keccak_p1600_scalar(want[i], first);
            }
            alignas(16) uint64_t single[26];
            for (unsigned offset = 0; offset < 2; ++offset) {
                uint64_t *state = &single[offset];
                memcpy(state, original[0], sizeof(original[0]));
                (first ? keccak_p1600_12 : keccak_p1600_24)(state);
                CHECK(memcmp(state, want[0], sizeof(want[0])) == 0);
#if ZCL_KECCAK_ARM_X1
                if (features & KECCAK_ARM_SHA3) {
                    memcpy(state, original[0], sizeof(original[0]));
                    keccak_p1600_armsha3_x1(state, first);
                    CHECK(memcmp(state, want[0], sizeof(want[0])) == 0);
                }
#endif
            }
            if (!first) {
                memcpy(got[1], original[1], sizeof(got[1]));
                sha3_keccakf_scalar(got[1]);
                CHECK(memcmp(got[1], want[1], sizeof(got[1])) == 0);
            }
            for (size_t i = 0; i < sizeof(dispatched) / sizeof(dispatched[0]); ++i) {
                unsigned width = dispatched[i].width;
                memcpy(got, original, sizeof(got));
                (first ? dispatched[i].reduced : dispatched[i].full)(states);
                CHECK(memcmp(got, want, width * sizeof(got[0])) == 0);
                CHECK(memcmp(got + width, original + width, (8 - width) * sizeof(got[0])) == 0);
            }
#if ZCL_KECCAK_X86 || ZCL_KECCAK_ARM
            for (size_t i = 0; i < sizeof(direct) / sizeof(direct[0]); ++i) {
                if ((features & direct[i].features) != direct[i].features) continue;
                memcpy(got, original, sizeof(got));
                direct[i].kernel(states, first);
                CHECK(memcmp(got, want, direct[i].width * sizeof(got[0])) == 0);
            }
#endif
        }
    }
    return 0;
}

static int shake_batch_parity(void)
{
    static const struct {
        unsigned width;
        bool (*shake)(const uint8_t *const *, size_t, uint8_t *const *, size_t);
    } cases[] = {{2, shake256_x2}, {4, shake256_x4}, {8, shake256_x8}};
    static const size_t sizes[] = {0, 1, 7, 8, 135, 136, 137, 272, 273};
    uint8_t message[8][273], output[8][273], want[273];
    const uint8_t *in[8];
    uint8_t *out[8];
    for (unsigned i = 0; i < 8; ++i) {
        in[i] = message[i];
        out[i] = output[i];
        for (unsigned j = 0; j < sizeof(message[i]); ++j)
            message[i][j] = (uint8_t)(i * 17 + j * 53);
    }
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
            for (size_t j = 0; j < sizeof(sizes) / sizeof(sizes[0]); ++j) {
                size_t len = sizes[i], out_len = sizes[j];
                memset(output, 0xa5, sizeof(output));
                CHECK(cases[c].shake(in, len, out, out_len));
                for (unsigned k = 0; k < cases[c].width; ++k) {
                    CHECK(zcl_shake256(in[k], len, want, out_len));
                    CHECK(memcmp(out[k], want, out_len) == 0);
                    if (out_len < sizeof(output[k])) CHECK(out[k][out_len] == 0xa5);
                }
            }
        }
    }
    memset(output, 0xa5, sizeof(output));
    out[7] = NULL;
    CHECK(!shake256_x8(in, 1, out, 1) && output[0][0] == 0xa5);
    return 0;
}

int main(void)
{
    if (sha3_known_vectors() || turbo_vectors() || permutation_parity() || shake_batch_parity())
        return 1;
    printf("SHA-3 vectors and backend parity passed (%s)\n", keccak_simd_active_backend());
    return 0;
}
