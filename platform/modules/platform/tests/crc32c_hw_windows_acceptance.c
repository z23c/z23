/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Check native Windows CRC-32C dispatch and streaming parity, and
 * measure software, serial SSE4.2, pipelined SSE4.2, and seeded streaming. */

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "util/crc32c.h"

#include <cpuid.h>
#include <nmmintrin.h>
#include <string.h>
#include <windows.h>

enum { MAX_BYTES = 1024 * 1024, BENCH_BYTES = 64 * MAX_BYTES };
static volatile uint32_t g_bench_sink;

/* The former single dependency chain, retained only as a benchmark baseline. */
__attribute__((target("sse4.2")))
static uint32_t crc32c_serial(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t crc = UINT32_MAX;
    while (len >= 8) {
        uint64_t word;
        memcpy(&word, p, sizeof(word));
        crc = (uint32_t)_mm_crc32_u64(crc, word);
        p += sizeof(word);
        len -= sizeof(word);
    }
    while (len != 0) {
        crc = _mm_crc32_u8(crc, *p++);
        len--;
    }
    return ~crc;
}

static uint32_t seeded_oracle(uint32_t seed, const uint8_t *p, size_t len)
{
    uint32_t crc = ~seed;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (unsigned bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static bool check_stream(const uint8_t *p, size_t len, uint32_t seed, uint32_t expected)
{
    const size_t first = len / 7;
    const size_t second = (len - first) / 3;
    const size_t tail = len - first - second;

    zcl_crc32c_ctx_t ctx = { .crc = seed };
    zcl_crc32c_update(&ctx, p, first);
    zcl_crc32c_update(&ctx, p + first, second);
    zcl_crc32c_update(&ctx, p + first + second, tail);
    zcl_crc32c_update(&ctx, NULL, 0);
    uint32_t prefix = zcl_crc32c_extend(seed, p, first);
    uint32_t suffix = zcl_crc32c_sw(p + first, len - first);
    uint32_t extended = zcl_crc32c_extend(prefix, p + first, second);
    extended = zcl_crc32c_extend(extended, p + first + second, tail);
    return zcl_crc32c_final(&ctx) == expected && extended == expected &&
           zcl_crc32c_extend(seed, p, len) == expected &&
           zcl_crc32c_combine(prefix, suffix, len - first) == expected;
}

static bool check_case(const uint8_t *p, size_t len, size_t offset, bool cpu_sse42)
{
    uint32_t seed = ((uint32_t)(len + 1) * 0x9e3779b9u + (uint32_t)offset) | 1u;
    uint32_t expected = zcl_crc32c_sw(p, len);
    bool serial_ok = !cpu_sse42 || crc32c_serial(p, len) == expected;
    if (zcl_crc32c(p, len) == expected && serial_ok &&
        check_stream(p, len, seed, seeded_oracle(seed, p, len)))
        return true;
    fprintf(stderr, "CRC parity failure at len=%zu offset=%zu seed=%08lx\n",
            len, offset, (unsigned long)seed);
    return false;
}

static bool check_parity(const uint8_t *buf, bool cpu_sse42)
{
    static const size_t boundaries[] = {
        767, 768, 769, 770, 3071, 3072, 3073, 3074,
        6143, 6144, 6145, 6146, 65537
    };
    const uint32_t seed = 0x12345678u;
    zcl_crc32c_ctx_t ctx = { .crc = seed };
    zcl_crc32c_update(&ctx, NULL, 0);
    if (zcl_crc32c(NULL, 0) != 0 || zcl_crc32c_sw(NULL, 0) != 0 ||
        zcl_crc32c_extend(seed, NULL, 0) != seed || zcl_crc32c_final(&ctx) != seed ||
        zcl_crc32c_combine(seed, UINT32_MAX, 0) != seed) {
        fputs("CRC zero-length NULL input failure\n", stderr);
        return false;
    }
    for (size_t offset = 0; offset < 8; offset++) {
        for (size_t len = 0; len <= 4100; len++) {
            if (!check_case(buf + offset, len, offset, cpu_sse42))
                return false;
        }
        for (size_t i = 0; i < sizeof(boundaries) / sizeof(boundaries[0]); i++) {
            if (!check_case(buf + offset, boundaries[i], offset, cpu_sse42))
                return false;
        }
    }
    return true;
}

typedef uint32_t (*crc32c_oneshot_fn)(const void *, size_t);

/* A NULL function selects streaming, carrying the previous result forward.
 * Reload the one-shot callback on each iteration to keep the compiler from
 * replacing repeated serial baseline calls with a single checksum. */
static double measure_gib(crc32c_oneshot_fn fn, const uint8_t *p, size_t len,
                          LONGLONG ticks_per_second)
{
    LARGE_INTEGER start, stop;
    size_t iterations = BENCH_BYTES / len;
    uint32_t crc = 0x12345678u;
    if (!QueryPerformanceCounter(&start))
        return 0;
    crc32c_oneshot_fn volatile call = fn;
    if (fn != NULL) {
        for (size_t i = 0; i < iterations; i++)
            crc ^= call(p, len);
    } else {
        for (size_t i = 0; i < iterations; i++)
            crc = zcl_crc32c_extend(crc, p, len);
    }
    if (!QueryPerformanceCounter(&stop) || stop.QuadPart <= start.QuadPart)
        return 0;
    g_bench_sink = crc;
    double seconds = (double)(stop.QuadPart - start.QuadPart) / (double)ticks_per_second;
    return (double)(iterations * len) / (1073741824.0 * seconds);
}

static bool run_benchmarks(const uint8_t *buf, LONGLONG ticks_per_second)
{
    static const size_t sizes[] = {256, 1024, 4096, 65536, MAX_BYTES};
    puts("bytes       software     serial     pipelined    extend  (GiB/s)");
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t len = sizes[i];
        double sw = measure_gib(zcl_crc32c_sw, buf, len, ticks_per_second);
        double serial = measure_gib(crc32c_serial, buf, len, ticks_per_second);
        double pipelined = measure_gib(zcl_crc32c, buf, len, ticks_per_second);
        double extend = measure_gib(NULL, buf, len, ticks_per_second);
        if (sw <= 0 || serial <= 0 || pipelined <= 0 || extend <= 0) {
            fputs("CRC benchmark timer failed\n", stderr);
            return false;
        }
        printf("%7zu %12.4f %10.4f %12.4f %9.4f\n", len, sw, serial, pipelined, extend);
    }
    return true;
}

static bool host_has_sse42(void)
{
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    return __get_cpuid(1u, &eax, &ebx, &ecx, &edx) != 0 &&
           (ecx & (1u << 20)) != 0;
}

static bool dispatch_matches_cpu(bool cpu_sse42, bool hw, const char *impl)
{
    if (cpu_sse42)
        return hw && strcmp(impl, "hardware-sse4.2") == 0;
    return !hw && strcmp(impl, "software-table") == 0;
}

static int run_acceptance(const uint8_t *buf)
{
    LARGE_INTEGER start, ready, frequency;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&start))
        return 1;
    bool cpu_sse42 = host_has_sse42();
    bool hw = zcl_crc32c_hw_available();
    if (!QueryPerformanceCounter(&ready))
        return 1;
    const char *impl = zcl_crc32c_impl_name();
    if (!dispatch_matches_cpu(cpu_sse42, hw, impl)) {
        fprintf(stderr, "CRC dispatch mismatch (cpu_sse42=%d hw=%d impl=%s)\n",
                cpu_sse42 ? 1 : 0, hw ? 1 : 0, impl);
        return 1;
    }
    printf("%s, first dispatch %.2f us\n", impl,
           (double)(ready.QuadPart - start.QuadPart) * 1e6 / (double)frequency.QuadPart);

    /* Warm the checksum entry points and the output stream before counting. */
    if (!check_case(buf, 7001, 0, cpu_sse42))
        return 1;
    DWORD before, after;
    HANDLE process = GetCurrentProcess();
    if (!GetProcessHandleCount(process, &before))
        return 1;
    bool ok = check_parity(buf, cpu_sse42) &&
              (!cpu_sse42 || run_benchmarks(buf, frequency.QuadPart));
    if (!GetProcessHandleCount(process, &after))
        return 1;
    printf("handle delta = %lld\n", (long long)after - (long long)before);
    if (!ok || after != before)
        return 1;
    if (!cpu_sse42) {
        puts("crc32c_hw_acceptance: UNAVAILABLE (CPU lacks SSE4.2; software fallback verified)");
        return 77;
    }
    puts("crc32c_hw_acceptance: PASS");
    return 0;
}

int main(void)
{
    uint8_t *storage = zcl_malloc(MAX_BYTES + 7, "CRC-32C acceptance buffer");
    if (storage == NULL)
        return 1;
    size_t padding = (8 - ((uintptr_t)storage & 7u)) % 8;
    uint8_t *buf = storage + padding;
    uint32_t state = 194u;
    for (size_t i = 0; i < MAX_BYTES; i += sizeof(state)) {
        state = state * 1664525u + 1013904223u;
        zcl_write_u32_le(buf + i, state);
    }
    int result = run_acceptance(buf);
    free(storage);
    return result;
}
