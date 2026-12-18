#include "zsha256/zsha256.h"

#include <string.h>

#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
#include <cpuid.h>
#include <immintrin.h>
#include <stdatomic.h>
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
#include <arm_neon.h>
#include <stdatomic.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#endif
#endif

static const uint32_t zsha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t zsha256_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32 - n));
}

static void zsha256_compress_portable(uint32_t state[8],
                                     const uint8_t block[ZSHA256_BLOCK_LEN])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24)
             | ((uint32_t)block[4 * i + 1] << 16)
             | ((uint32_t)block[4 * i + 2] << 8)
             | (uint32_t)block[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = zsha256_rotr32(w[i - 15], 7) ^ zsha256_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = zsha256_rotr32(w[i - 2], 17) ^ zsha256_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = zsha256_rotr32(e, 6) ^ zsha256_rotr32(e, 11) ^ zsha256_rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + zsha256_k[i] + w[i];
        uint32_t S0 = zsha256_rotr32(a, 2) ^ zsha256_rotr32(a, 13) ^ zsha256_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
static bool zsha256_cpu_has_sha(void)
{
    unsigned int a, b, c, d;
    const unsigned int sse = (1u << 9) | (1u << 19);
    return __get_cpuid(1, &a, &b, &c, &d) && (c & sse) == sse
        && __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 29));
}

__attribute__((target("sha,sse4.1")))
static inline void zsha256_x86_rounds(__m128i *state0, __m128i *state1,
                                     __m128i w, const uint32_t *k)
{
    __m128i msg = _mm_add_epi32(w, _mm_loadu_si128((const __m128i_u *)k));
    *state1 = _mm_sha256rnds2_epu32(*state1, *state0, msg);
    *state0 = _mm_sha256rnds2_epu32(*state0, *state1, _mm_shuffle_epi32(msg, 0x0e));
}

__attribute__((target("sha,sse4.1")))
static inline __m128i zsha256_x86_schedule(__m128i a, __m128i b, __m128i c, __m128i d)
{
    __m128i w = _mm_sha256msg1_epu32(a, b);
    w = _mm_add_epi32(w, _mm_alignr_epi8(d, c, 4));
    return _mm_sha256msg2_epu32(w, d);
}

__attribute__((target("sha,sse4.1")))
static void zsha256_compress_shani_blocks(uint32_t h[8], const uint8_t *p, size_t nblocks)
{
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    /* Convert ABCD/EFGH to the SHA-NI lane order, once for the whole batch. */
    __m128i tmp = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i_u *)h), 0xb1);
    __m128i state1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i_u *)(h + 4)), 0x1b);
    __m128i state0 = _mm_alignr_epi8(tmp, state1, 8);
    state1 = _mm_blend_epi16(state1, tmp, 0xf0);

    for (; nblocks; --nblocks, p += ZSHA256_BLOCK_LEN) {
        const __m128i saved0 = state0, saved1 = state1;
        __m128i a = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i_u *)p), swap);
        __m128i b = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i_u *)(p + 16)), swap);
        __m128i c = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i_u *)(p + 32)), swap);
        __m128i d = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i_u *)(p + 48)), swap);
        /* Each group consumes four words and generates the next four. */
        for (size_t i = 0; i < 48; i += 16) {
            zsha256_x86_rounds(&state0, &state1, a, zsha256_k + i);
            a = zsha256_x86_schedule(a, b, c, d);
            zsha256_x86_rounds(&state0, &state1, b, zsha256_k + i + 4);
            b = zsha256_x86_schedule(b, c, d, a);
            zsha256_x86_rounds(&state0, &state1, c, zsha256_k + i + 8);
            c = zsha256_x86_schedule(c, d, a, b);
            zsha256_x86_rounds(&state0, &state1, d, zsha256_k + i + 12);
            d = zsha256_x86_schedule(d, a, b, c);
        }
        zsha256_x86_rounds(&state0, &state1, a, zsha256_k + 48);
        zsha256_x86_rounds(&state0, &state1, b, zsha256_k + 52);
        zsha256_x86_rounds(&state0, &state1, c, zsha256_k + 56);
        zsha256_x86_rounds(&state0, &state1, d, zsha256_k + 60);
        state0 = _mm_add_epi32(state0, saved0);
        state1 = _mm_add_epi32(state1, saved1);
    }

    tmp = _mm_shuffle_epi32(state0, 0x1b);
    state1 = _mm_shuffle_epi32(state1, 0xb1);
    _mm_storeu_si128((__m128i_u *)h, _mm_blend_epi16(tmp, state1, 0xf0));
    _mm_storeu_si128((__m128i_u *)(h + 4), _mm_alignr_epi8(state1, tmp, 8));
}
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
static bool zsha256_cpu_has_sha(void)
{
#if defined(__APPLE__)
    int present = 0;
    size_t size = sizeof present;
    return sysctlbyname("hw.optional.arm.FEAT_SHA256", &present, &size, NULL, 0) == 0
        && size == sizeof present && present == 1;
#elif defined(__linux__) && defined(HWCAP_SHA2)
    return (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#else
    return false;
#endif
}

__attribute__((target("+sha2")))
static void zsha256_compress_arm_blocks(uint32_t h[8], const uint8_t *p, size_t nblocks)
{
    uint32x4_t abcd = vld1q_u32(h), efgh = vld1q_u32(h + 4);
    for (; nblocks; --nblocks, p += ZSHA256_BLOCK_LEN) {
        const uint32x4_t saved_abcd = abcd, saved_efgh = efgh;
        uint32x4_t w[16];
        for (size_t i = 0; i < 16; ++i) {
            if (i < 4) {
                uint8x16_t bytes = vld1q_u8(p + 16 * i);
#if !defined(__AARCH64EB__)
                bytes = vrev32q_u8(bytes);
#endif
                w[i] = vreinterpretq_u32_u8(bytes);
            } else {
                w[i] = vsha256su1q_u32(vsha256su0q_u32(w[i - 4], w[i - 3]),
                                       w[i - 2], w[i - 1]);
            }
            uint32x4_t msg = vaddq_u32(w[i], vld1q_u32(zsha256_k + 4 * i));
            uint32x4_t prev_abcd = abcd;
            abcd = vsha256hq_u32(abcd, efgh, msg);
            efgh = vsha256h2q_u32(efgh, prev_abcd, msg);
        }
        abcd = vaddq_u32(abcd, saved_abcd);
        efgh = vaddq_u32(efgh, saved_efgh);
    }
    vst1q_u32(h, abcd);
    vst1q_u32(h + 4, efgh);
}
#endif

#if (defined(__x86_64__) || defined(__i386__) || defined(__aarch64__)) \
    && (defined(__GNUC__) || defined(__clang__))
typedef void (*zsha256_compress_fn)(uint32_t h[8], const uint8_t *p, size_t nblocks);

static bool zsha256_hardware_ready(zsha256_compress_fn hardware)
{
    static _Atomic int available = -1;
    int result = atomic_load_explicit(&available, memory_order_relaxed);
    if (result >= 0) return result == 1;

    result = 0;
    if (zsha256_cpu_has_sha()) {
        static const uint8_t abc[ZSHA256_BLOCK_LEN] = {'a', 'b', 'c', 0x80, [63] = 24};
        zsha256_ctx expected, actual;
        zsha256_init(&expected);
        zsha256_init(&actual);
        zsha256_compress_portable(expected.h, abc);
        hardware(actual.h, abc, 1);
        result = memcmp(actual.h, expected.h, sizeof actual.h) == 0;
    }
    /* Concurrent first callers test independently and publish only the verdict. */
    atomic_store_explicit(&available, result, memory_order_relaxed);
    return result == 1;
}
#endif

static void zsha256_compress_blocks(uint32_t h[8], const uint8_t *p, size_t nblocks)
{
#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
    if (zsha256_hardware_ready(zsha256_compress_shani_blocks)) {
        zsha256_compress_shani_blocks(h, p, nblocks);
        return;
    }
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    if (zsha256_hardware_ready(zsha256_compress_arm_blocks)) {
        zsha256_compress_arm_blocks(h, p, nblocks);
        return;
    }
#endif
    for (; nblocks; --nblocks, p += ZSHA256_BLOCK_LEN)
        zsha256_compress_portable(h, p);
}

void zsha256_init(zsha256_ctx *ctx)
{
    if (!ctx) return;
    ctx->h[0] = 0x6a09e667; ctx->h[1] = 0xbb67ae85;
    ctx->h[2] = 0x3c6ef372; ctx->h[3] = 0xa54ff53a;
    ctx->h[4] = 0x510e527f; ctx->h[5] = 0x9b05688c;
    ctx->h[6] = 0x1f83d9ab; ctx->h[7] = 0x5be0cd19;
    ctx->block_used = 0;
    ctx->total_len = 0;
}

void zsha256_update(zsha256_ctx *ctx, const void *data, size_t len)
{
    if (!ctx || len == 0 || !data) return;
    const uint8_t *p = data;
    ctx->total_len += len;

    if (ctx->block_used > 0) {
        size_t take = ZSHA256_BLOCK_LEN - ctx->block_used;
        if (take > len) take = len;
        memcpy(ctx->block + ctx->block_used, p, take);
        ctx->block_used += take;
        p += take;
        len -= take;
        if (ctx->block_used == ZSHA256_BLOCK_LEN) {
            zsha256_compress_blocks(ctx->h, ctx->block, 1);
            ctx->block_used = 0;
        }
    }
    size_t nblocks = len / ZSHA256_BLOCK_LEN;
    if (nblocks > 0) {
        zsha256_compress_blocks(ctx->h, p, nblocks);
        p += nblocks * ZSHA256_BLOCK_LEN;
        len %= ZSHA256_BLOCK_LEN;
    }
    if (len > 0) {
        memcpy(ctx->block, p, len);
        ctx->block_used = len;
    }
}

void zsha256_final(zsha256_ctx *ctx, uint8_t out[ZSHA256_DIGEST_LEN])
{
    if (!ctx || !out) return;
    uint64_t bit_len = ctx->total_len * 8;

    uint8_t pad = 0x80;
    zsha256_update(ctx, &pad, 1);
    uint8_t zero = 0x00;
    while (ctx->block_used != 56)
        zsha256_update(ctx, &zero, 1);

    uint8_t len_be[8];
    for (int i = 0; i < 8; i++)
        len_be[i] = (uint8_t)(bit_len >> (56 - 8 * i));
    zsha256_update(ctx, len_be, 8);

    for (int i = 0; i < 8; i++) {
        out[4 * i]     = (uint8_t)(ctx->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(ctx->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(ctx->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(ctx->h[i]);
    }
    /* Leave no usable state behind. */
    memset(ctx, 0, sizeof *ctx);
}

void zsha256(const void *data, size_t len, uint8_t out[ZSHA256_DIGEST_LEN])
{
    zsha256_ctx ctx;
    zsha256_init(&ctx);
    zsha256_update(&ctx, data, len);
    zsha256_final(&ctx, out);
}

void zsha256_hex(const void *data, size_t len, char out[ZSHA256_HEX_LEN])
{
    if (!out) return;
    uint8_t d[ZSHA256_DIGEST_LEN];
    zsha256(data, len, d);
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < ZSHA256_DIGEST_LEN; i++) {
        out[2 * i]     = digits[d[i] >> 4];
        out[2 * i + 1] = digits[d[i] & 0x0f];
    }
    out[ZSHA256_HEX_LEN - 1] = '\0';
}

void zsha256_hmac_init(zsha256_hmac_ctx *ctx, const void *key, size_t key_len)
{
    if (!ctx) return;
    uint8_t k[ZSHA256_BLOCK_LEN];
    memset(k, 0, sizeof k);
    if (key && key_len > 0) {
        if (key_len > ZSHA256_BLOCK_LEN) {
            uint8_t kh[ZSHA256_DIGEST_LEN];
            zsha256(key, key_len, kh);
            memcpy(k, kh, ZSHA256_DIGEST_LEN);
            memset(kh, 0, sizeof kh);
        } else {
            memcpy(k, key, key_len);
        }
    }

    uint8_t pad[ZSHA256_BLOCK_LEN];
    for (int i = 0; i < ZSHA256_BLOCK_LEN; i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
    zsha256_init(&ctx->inner);
    zsha256_update(&ctx->inner, pad, ZSHA256_BLOCK_LEN);
    for (int i = 0; i < ZSHA256_BLOCK_LEN; i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
    zsha256_init(&ctx->outer);
    zsha256_update(&ctx->outer, pad, ZSHA256_BLOCK_LEN);
    memset(k, 0, sizeof k);
    memset(pad, 0, sizeof pad);
}

void zsha256_hmac_update(zsha256_hmac_ctx *ctx, const void *data, size_t len)
{
    if (!ctx) return;
    zsha256_update(&ctx->inner, data, len);
}

void zsha256_hmac_final(zsha256_hmac_ctx *ctx, uint8_t out[ZSHA256_DIGEST_LEN])
{
    if (!ctx || !out) return;
    uint8_t ih[ZSHA256_DIGEST_LEN];
    zsha256_final(&ctx->inner, ih);
    zsha256_update(&ctx->outer, ih, ZSHA256_DIGEST_LEN);
    zsha256_final(&ctx->outer, out);
    memset(ih, 0, sizeof ih);
}

void zsha256_hmac(const void *key, size_t key_len,
                  const void *data, size_t data_len,
                  uint8_t out[ZSHA256_DIGEST_LEN])
{
    zsha256_hmac_ctx ctx;
    zsha256_hmac_init(&ctx, key, key_len);
    zsha256_hmac_update(&ctx, data, data_len);
    zsha256_hmac_final(&ctx, out);
}

int zsha256_compare(const uint8_t a[ZSHA256_DIGEST_LEN],
                    const uint8_t b[ZSHA256_DIGEST_LEN])
{
    if (!a || !b) return (a == b) ? 0 : 1;
    uint8_t diff = 0;
    for (int i = 0; i < ZSHA256_DIGEST_LEN; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff;
}
