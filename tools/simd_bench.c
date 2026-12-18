/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * simd_bench — per-ISA-tier microbenchmark for the node's crypto primitives.
 *
 * WHY THIS EXISTS
 * ---------------
 * This tree ships several "accelerated" code paths (SHA-NI, AVX2, AVX-512,
 * BMI2/MULX). Some are faster than the generic C they replace. At least one is
 * measurably SLOWER and is correctly switched off. Until a primitive has been
 * driven through every tier IN ONE PROCESS, on the SAME input, with the outputs
 * compared byte-for-byte, "accelerated" is a claim and not a fact.
 *
 * So this tool does exactly three things, and refuses to report a speed number
 * unless all three hold:
 *
 *   1. FORCE each tier explicitly through the primitive's *_select_impl hook
 *      (never by hoping the CPU dispatcher picks it). A tier that cannot run on
 *      this host is reported UNAVAILABLE, never silently folded into another.
 *   2. VERIFY every tier produced BIT-IDENTICAL output to the generic tier.
 *      A mismatch aborts the whole run with exit 2. A faster path that returns
 *      different bytes is a chain split, not an optimization, and this harness
 *      must never be the thing that reports it as a win.
 *   3. Only then TIME them, reporting p50, p90, p95, and worst sample across
 *      repetitions rather than a mean — this box runs other workloads, and a
 *      mean is noise.
 *
 * METHODOLOGY NOTES (read before trusting a number)
 * -------------------------------------------------
 *  - Use --pin-cpu to require affinity on Windows/Linux. Linux also reports
 *    the sysfs L3 domain to distinguish CCDs on asymmetric hosts. Darwin
 *    has no logical-CPU pin, so compare tiers in the same paired process run.
 *  - Each measurement is a full independent repetition of `inner` operations.
 *    We report p50, p90, p95, and max OF THE REPETITIONS. The tail above p50
 *    is the honest signal for interference; the tool prints p95/p50 so a reader
 *    can discount a contended run instead of being handed a clean-looking mean.
 *  - A warmup repetition is discarded (page faults, DVFS ramp, icache).
 *  - Loads are anti-optimized with a volatile sink so the compiler cannot
 *    delete the work being timed.
 *
 * Deliberately standalone: it links the real crypto sources directly (see the
 * `simd_bench` target in the Makefile) so it measures the SHIPPED code at the
 * SHIPPED flags, not a copy that has drifted.
 */

#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include "crypto/blake2b.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "crypto/sha3.h"
#include "crypto/simd_dispatch.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "sapling/bn254_accel.h"
#include "sapling/fr_accel.h"
#include "platform/clock.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__)
#include <sched.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

/* ── Configuration ───────────────────────────────────────────────── */

#define BENCH_REPS_DEFAULT   31    /* odd → median is a real sample */
#define BENCH_MAX_REPS       501
#define MAX_TIERS            4
#define MIB                  (1024u * 1024u)

static int      g_reps = BENCH_REPS_DEFAULT;
static int      g_pin_cpu = -1;
static bool     g_csv = false;
static bool     g_chacha_only = false;
static bool     g_require_chacha_wins = false;
static bool     g_allow_promoted_auto = false;
static bool     g_require_pin = false;
static bool     g_sweep = false;
static bool     g_cold_cache = false;
static unsigned g_failures = 0;
static unsigned g_promotion_refusals = 0;
static struct {
    bool pinned;
    size_t llc_bytes;
    char running_cpu[32];
    char features[160];
} g_host;

/* Anti-optimization sink: every timed body folds its result in here so the
 * compiler cannot prove the work is dead and delete it. */
static volatile uint64_t g_sink = 0;

/* ── Timing ──────────────────────────────────────────────────────── */

#if defined(_WIN32)
static double g_qpc_ns_per_tick;
static LARGE_INTEGER g_qpc_origin;

static uint64_t now_ns(void)
{
    LARGE_INTEGER ticks;
    if (!QueryPerformanceCounter(&ticks)) {
        fprintf(stderr, "QueryPerformanceCounter failed (Windows error %lu).\n",
                (unsigned long)GetLastError());
        exit(1);
    }
    return (uint64_t)((double)(ticks.QuadPart - g_qpc_origin.QuadPart) *
                      g_qpc_ns_per_tick);
}

static bool bench_clock_init(void)
{
    LARGE_INTEGER freq;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 ||
        !QueryPerformanceCounter(&g_qpc_origin)) {
        fprintf(stderr, "Cannot initialize the Windows performance counter.\n");
        return false;
    }
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;
    return true;
}
#else
static uint64_t now_ns(void)
{
    int64_t ns = clock_now_monotonic_ns();
    if (ns <= 0) {
        fprintf(stderr, "Cannot read the monotonic benchmark clock.\n");
        exit(1);
    }
    return (uint64_t)ns;
}

static bool bench_clock_init(void)
{
    (void)now_ns();
    return true;
}
#endif

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Percentile over an ALREADY SORTED array, nearest-rank. */
static uint64_t pct_sorted(const uint64_t *v, int n, double p)
{
    if (n <= 0) return 0;
    int idx = (int)(p * (double)(n - 1) + 0.5);
    if (idx < 0) idx = 0;
    if (idx >= n) idx = n - 1;
    return v[idx];
}

/* ── CPU pinning + CCD identification ────────────────────────────── */

struct cpu_topo {
    char l3_shared[128];   /* e.g. "0-7,16-23" */
    long l3_kb;
    int  ccd_index;        /* ordinal among distinct L3 domains */
    bool known;
};

#if defined(__linux__)
static bool read_str_file(const char *path, char *out, size_t outsz)
{
    FILE *f = fopen(path, "r");
    if (!f) return false;
    if (!fgets(out, (int)outsz, f)) { fclose(f); return false; }
    fclose(f);
    out[strcspn(out, "\n")] = '\0';
    return true;
}

/* Derive the CCD/L3 domain of `cpu` from sysfs. Nothing here is hardcoded to a
 * particular part — on a host with one uniform L3 this simply reports ccd 0. */
static void linux_topo_probe(int cpu, struct cpu_topo *t)
{
    char path[256];
    t->ccd_index = -1;

    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cache/index3/shared_cpu_list", cpu);
    if (!read_str_file(path, t->l3_shared, sizeof(t->l3_shared)))
        return;

    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cache/index3/size", cpu);
    char sz[64];
    if (read_str_file(path, sz, sizeof(sz)))
        t->l3_kb = strtol(sz, NULL, 10);   /* sysfs prints e.g. "98304K" */

    /* Ordinal = number of DISTINCT L3 shared-lists seen before ours, scanning
     * CPUs in order. Gives a stable, self-describing "ccd0/ccd1" label. */
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    char seen[16][128];
    int nseen = 0;
    for (long c = 0; c < ncpu && nseen < 16; c++) {
        char cur[128];
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%ld/cache/index3/shared_cpu_list", c);
        if (!read_str_file(path, cur, sizeof(cur))) continue;
        int found = -1;
        for (int i = 0; i < nseen; i++)
            if (strcmp(seen[i], cur) == 0) { found = i; break; }
        if (found < 0) {
            snprintf(seen[nseen], sizeof(seen[nseen]), "%s", cur);
            found = nseen++;
        }
        if (strcmp(cur, t->l3_shared) == 0 && t->ccd_index < 0)
            t->ccd_index = found;
    }
    t->known = (t->ccd_index >= 0);
}
#endif

#if defined(_WIN32)
/* CPU IDs enumerate active processors in group order. Windows x64 masks can
 * represent all 64 logical processors of an individual group. */
static bool windows_cpu_number(int cpu, PROCESSOR_NUMBER *number)
{
    for (WORD group = 0; group < GetActiveProcessorGroupCount(); group++) {
        DWORD count = GetActiveProcessorCount(group);
        if ((DWORD)cpu < count) {
            *number = (PROCESSOR_NUMBER){.Group = group, .Number = (BYTE)cpu};
            return true;
        }
        cpu -= (int)count;
    }
    return false;
}

static size_t windows_llc_bytes(void)
{
    DWORD bytes = 0;
    if (GetLogicalProcessorInformationEx(RelationCache, NULL, &bytes) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0)
        return 0;
    BYTE *records = zcl_malloc(bytes, "simd_bench.windows_cache_topology");
    if (!records) exit(1);

    size_t largest = 0;
    if (GetLogicalProcessorInformationEx(RelationCache, (void *)records, &bytes)) {
        for (DWORD offset = 0; offset < bytes;) {
            const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *r =
                (const void *)(records + offset);
            if (r->Size == 0 || r->Size > bytes - offset)
                break;
            if (r->Cache.Type != CacheInstruction && r->Cache.CacheSize > largest)
                largest = r->Cache.CacheSize;
            offset += r->Size;
        }
    }
    free(records);
    return largest;
}
#endif

static size_t bench_llc_bytes(const struct cpu_topo *topo)
{
#if defined(_WIN32)
    (void)topo;
    return windows_llc_bytes();
#elif defined(__linux__)
    return topo->l3_kb > 0 ? (size_t)topo->l3_kb * 1024u : 0;
#elif defined(__APPLE__)
    (void)topo;
    uint64_t bytes = 0;
    size_t len = sizeof bytes;
    return sysctlbyname("hw.l3cachesize", &bytes, &len, NULL, 0) == 0
        ? (size_t)bytes : 0;
#else
    (void)topo;
    return 0;
#endif
}

/* Pin to `cpu`. Returns false (and the caller must say so in the report) if the
 * pin did not take — an unpinned run on this host is not comparable. */
static bool pin_to_cpu(int cpu)
{
#if defined(_WIN32)
    PROCESSOR_NUMBER target, running;
    if (!windows_cpu_number(cpu, &target) || target.Number >= sizeof(KAFFINITY) * CHAR_BIT)
        return false;
    GROUP_AFFINITY affinity = {
        .Group = target.Group, .Mask = (KAFFINITY)1 << target.Number,
    };
    GROUP_AFFINITY previous;
    if (!SetThreadGroupAffinity(GetCurrentThread(), &affinity, &previous)) {
        fprintf(stderr, "SetThreadGroupAffinity failed (Windows error %lu).\n",
                (unsigned long)GetLastError());
        return false;
    }
    GetCurrentProcessorNumberEx(&running);
    return running.Group == target.Group && running.Number == target.Number;
#elif defined(__linux__)
    if (cpu >= CPU_SETSIZE) return false;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
        return false;
    /* Confirm the kernel actually moved us. */
    sched_yield();
    return sched_getcpu() == cpu;
#else
    /* No userspace affinity API here (Darwin exposes QoS classes, not a cpu
     * pin). Refusing honestly keeps an unpinned run visibly unpinned. */
    (void)cpu;
    return false;
#endif
}

static void running_cpu_name(char *buf, size_t len)
{
#if defined(_WIN32)
    PROCESSOR_NUMBER cpu;
    GetCurrentProcessorNumberEx(&cpu);
    snprintf(buf, len, "%u:%u", (unsigned)cpu.Group, (unsigned)cpu.Number);
#elif defined(__linux__)
    snprintf(buf, len, "%d", sched_getcpu());
#else
    snprintf(buf, len, "unknown");
#endif
}

static void cpu_features(char *buf, size_t len)
{
#if defined(__x86_64__) || defined(__i386__)
    struct simd_cpu_words w;
    simd_cpu_words_probe(&w);
    unsigned a, b, c = 0, d;
    (void)__get_cpuid_count(7, 0, &a, &b, &c, &d);
    bool ymm = (w.xcr0 & SIMD_XCR0_AVX_MASK) == SIMD_XCR0_AVX_MASK;
    snprintf(buf, len, "AVX2=%d AVX512F=%d AVX512DQ+VL=%d AVX512IFMA=%d "
             "SHA-NI=%d VAES=%d AES-NI=%d BMI2=%d ADX=%d",
             simd_avx2_usable(&w), simd_avx512f_usable(&w),
             simd_avx512_dq_vl_usable(&w), simd_avx512_ifma_usable(&w),
             sha256_cpuid_allows_shani(w.leaf1_ecx, w.leaf7_ebx),
             ymm && ((c >> 9) & 1u), (int)((w.leaf1_ecx >> 25) & 1u),
             (int)((w.leaf7_ebx >> 8) & 1u), (int)((w.leaf7_ebx >> 19) & 1u));
#elif defined(__aarch64__)
    snprintf(buf, len, "NEON=%d SHA256=%s SHA512=%s",
             chacha20_vector4_available(), sha256_implementation(),
             sha512_implementation());
#else
    snprintf(buf, len, "unknown");
#endif
}

/* ── Tier result plumbing ────────────────────────────────────────── */

struct tier_result {
    const char *name;
    bool        available;      /* tier exists AND runs on this host */
    bool        verified;       /* output byte-identical to reference tier */
    uint64_t    median_ns;      /* per repetition (inner ops) */
    uint64_t    p90_ns;
    uint64_t    p95_ns;
    uint64_t    max_ns;
    uint64_t    min_ns;
    double      ops_per_sec;
    double      bytes_per_sec;  /* 0 when the primitive is not byte-oriented */
};

struct bench {
    const char        *primitive;
    const char        *unit;        /* what one "op" is */
    long               inner;       /* ops per repetition */
    double             bytes_per_op;/* 0 → do not report throughput in B/s */
    size_t             working_set; /* input payload, excluding padding and tags */
    bool               cold;
    int                ntiers;
    struct tier_result tier[MAX_TIERS];
};

/* Run `fn` for g_reps repetitions (+1 discarded warmup) and fill `tr`. */
typedef void (*bench_fn)(long inner, void *ctx);

static void record_tier_samples(struct tier_result *tr, const struct bench *b,
                                uint64_t samples[BENCH_MAX_REPS])
{
    qsort(samples, (size_t)g_reps, sizeof(samples[0]), cmp_u64);

    tr->min_ns    = samples[0];
    tr->median_ns = pct_sorted(samples, g_reps, 0.50);
    tr->p90_ns    = pct_sorted(samples, g_reps, 0.90);
    tr->p95_ns    = pct_sorted(samples, g_reps, 0.95);
    tr->max_ns    = samples[g_reps - 1];

    double per_op_ns = (double)tr->median_ns / (double)b->inner;
    tr->ops_per_sec = per_op_ns > 0.0 ? 1e9 / per_op_ns : 0.0;
    tr->bytes_per_sec = b->bytes_per_op > 0.0
                      ? tr->ops_per_sec * b->bytes_per_op : 0.0;
}

static void time_tier(struct tier_result *tr, const struct bench *b,
                      bench_fn fn, void *ctx)
{
    uint64_t samples[BENCH_MAX_REPS];

    fn(b->inner, ctx);   /* warmup, discarded */

    for (int r = 0; r < g_reps; r++) {
        uint64_t t0 = now_ns();
        fn(b->inner, ctx);
        uint64_t t1 = now_ns();
        samples[r] = t1 - t0;
    }
    record_tier_samples(tr, b, samples);
}

static void human_bytes(double bps, char *out, size_t n)
{
    if (bps > 0.0) snprintf(out, n, "%9.2f MiB/s", bps / MIB);
    else           snprintf(out, n, "%15s", "-");
}

static void report_csv_key(const struct bench *b, const struct tier_result *t)
{
    if (strchr(b->primitive, ','))
        printf("\"%s\",%s,", b->primitive, t->name);
    else
        printf("%s,%s,", b->primitive, t->name);
}

static void report_csv_end(const struct bench *b, const struct tier_result *t)
{
    if (g_sweep) {
        printf(",%s,%.0f,%zu,%zu,%d,%d,%s,%d,%ld,%s,",
               b->cold ? "cold" : "hot", b->bytes_per_op, b->working_set,
               g_host.llc_bytes, g_host.pinned, g_pin_cpu, g_host.running_cpu,
               g_reps, b->inner, g_host.features);
        if (t->available && t->verified)
            printf("%.4f", t->bytes_per_sec / MIB);
    }
    putchar('\n');
}

static void report_samples(const struct bench *b, int i)
{
    const struct tier_result *t = &b->tier[i];
    const struct tier_result *ref = &b->tier[0];
    double med_op = (double)t->median_ns / (double)b->inner;
    double p90_op = (double)t->p90_ns / (double)b->inner;
    double p95_op = (double)t->p95_ns / (double)b->inner;
    double max_op = (double)t->max_ns / (double)b->inner;
    double rel = t->median_ns > 0 ? (double)ref->median_ns / (double)t->median_ns : 0.0;

    if (g_csv) {
        report_csv_key(b, t);
        printf("OK,%.4f,%.4f,%.4f,%.4f,%.0f,%.0f,%.4f",
               med_op, p90_op, p95_op, max_op, t->ops_per_sec,
               t->bytes_per_sec, rel);
        report_csv_end(b, t);
        return;
    }

    char thr[32], relbuf[32];
    human_bytes(t->bytes_per_sec, thr, sizeof thr);
    if (i == 0)      snprintf(relbuf, sizeof relbuf, "reference");
    else             snprintf(relbuf, sizeof relbuf, "%.2fx %s", rel,
                              rel >= 1.0 ? "FASTER" : "SLOWER");
    double spread = med_op > 0.0 ? p95_op / med_op : 0.0;
    printf("  %-23s %11.2f %11.2f %11.2f %11.2f %8.2fx %s  %s\n",
           t->name, med_op, p90_op, p95_op, max_op, spread, thr, relbuf);
}

static void report_missing(const struct bench *b, const struct tier_result *t)
{
    if (g_csv) {
        report_csv_key(b, t);
        printf("%s,,,,,,,", t->available ? "DIVERGED" : "UNAVAILABLE");
        report_csv_end(b, t);
    } else {
        printf("  %-23s %12s   %s\n", t->name, "-",
               t->available ? "*** DIVERGED from generic — NOT TIMED ***"
                            : "(not available on this host)");
    }
}

static void report(const struct bench *b)
{
    if (!g_csv) {
        printf("\n%s", b->primitive);
        if (g_sweep)
            printf(" [%s, %.0f B payload, %zu B input working set]",
                   b->cold ? "cold" : "hot", b->bytes_per_op, b->working_set);
        printf("  (%ld %s per repetition, %d repetitions)\n",
               b->inner, b->unit, g_reps);
        printf("  %-23s %11s %11s %11s %11s %9s %15s  %s\n",
               "tier", "p50 ns/op", "p90 ns/op", "p95 ns/op", "max ns/op",
               "p95/p50", "throughput", "vs generic");
    }
    for (int i = 0; i < b->ntiers; i++) {
        if (b->tier[i].available && b->tier[i].verified)
            report_samples(b, i);
        else
            report_missing(b, &b->tier[i]);
    }
}

/* Abort the whole run: a tier disagreed with the reference. */
static void parity_fail(const char *primitive, const char *tier,
                        const void *got, const void *want, size_t n)
{
    fprintf(stderr,
            "\nFATAL: %s tier '%s' is NOT bit-identical to the generic tier.\n"
            "  This is a consensus divergence, not a benchmark result.\n",
            primitive, tier);
    fprintf(stderr, "  want: ");
    for (size_t i = 0; i < n && i < 64; i++) fprintf(stderr, "%02x", ((const unsigned char *)want)[i]);
    fprintf(stderr, "\n  got : ");
    for (size_t i = 0; i < n && i < 64; i++) fprintf(stderr, "%02x", ((const unsigned char *)got)[i]);
    fprintf(stderr, "\n");
    g_failures++;
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 1 — SHA-256 (portable C vs SHA-NI)
 *
 * Consensus-critical: double-SHA256 is the block hash, the txid, and every
 * merkle combine (core/math/src/hash.c).
 * ═══════════════════════════════════════════════════════════════════ */

#define SHA_MSG_BYTES 1024

struct sha256_ctx_bench { const unsigned char *msg; };

static void sha256_body(long inner, void *vctx)
{
    struct sha256_ctx_bench *c = vctx;
    unsigned char out[32];
    for (long i = 0; i < inner; i++) {
        struct sha256_ctx s;
        sha256_init(&s);
        sha256_write(&s, c->msg, SHA_MSG_BYTES);
        sha256_finalize(&s, out);
        g_sink += out[0];
    }
}

static void bench_sha256(unsigned char *msg)
{
    struct bench b = {
        .primitive = "SHA-256 (1 KiB message)",
        .unit = "hashes",
        .inner = 20000,
        .bytes_per_op = SHA_MSG_BYTES,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (portable C)";
    b.tier[1].name = "SHA-NI";

    struct sha256_ctx_bench ctx = { .msg = msg };
    unsigned char digest[2][32];

    const enum sha256_impl want[2] = { SHA256_IMPL_PORTABLE, SHA256_IMPL_SHANI };
    for (int i = 0; i < 2; i++) {
        int got = sha256_select_impl(want[i]);
        /* SHANI falling back to PORTABLE means the host cannot supply it. */
        b.tier[i].available = (i == 0) || (got == SHA256_IMPL_SHANI);
        if (!b.tier[i].available) continue;

        struct sha256_ctx s;
        sha256_init(&s);
        sha256_write(&s, msg, SHA_MSG_BYTES);
        sha256_finalize(&s, digest[i]);

        if (i > 0 && memcmp(digest[i], digest[0], 32) != 0) {
            parity_fail(b.primitive, b.tier[i].name, digest[i], digest[0], 32);
            b.tier[i].verified = false;
            continue;
        }
        b.tier[i].verified = true;
        time_tier(&b.tier[i], &b, sha256_body, &ctx);
    }
    sha256_select_impl(SHA256_IMPL_AUTO);
    report(&b);
}

/* SHA-512 drives Ed25519 and the wallet's HMAC/PBKDF2/HD-key work. Apple
 * arm64 exposes the dedicated FEAT_SHA512 two-round and schedule operations;
 * the portable tier remains the reference on every architecture. */
static void sha512_body(long inner, void *vctx)
{
    struct sha256_ctx_bench *c = vctx;
    unsigned char out[SHA512_OUTPUT_SIZE];
    for (long i = 0; i < inner; ++i) {
        struct sha512_ctx s;
        sha512_init(&s);
        sha512_write(&s, c->msg, SHA_MSG_BYTES);
        sha512_finalize(&s, out);
        g_sink += out[0];
    }
}

static void bench_sha512(unsigned char *msg)
{
    struct bench b = {
        .primitive = "SHA-512 (1 KiB message)",
        .unit = "hashes",
        .inner = 20000,
        .bytes_per_op = SHA_MSG_BYTES,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (portable C)";
    b.tier[1].name = "ARMv8.2 SHA-512";

    struct sha256_ctx_bench ctx = { .msg = msg };
    unsigned char digest[2][SHA512_OUTPUT_SIZE];
    const enum sha512_impl want[2] = {
        SHA512_IMPL_PORTABLE, SHA512_IMPL_ARM
    };

    for (int i = 0; i < 2; ++i) {
        int got = sha512_select_impl(want[i]);
        b.tier[i].available = (i == 0) || (got == SHA512_IMPL_ARM);
        if (!b.tier[i].available)
            continue;

        struct sha512_ctx s;
        sha512_init(&s);
        sha512_write(&s, msg, SHA_MSG_BYTES);
        sha512_finalize(&s, digest[i]);
        if (i > 0 && memcmp(digest[i], digest[0], sizeof(digest[0])) != 0) {
            parity_fail(b.primitive, b.tier[i].name,
                        digest[i], digest[0], sizeof(digest[0]));
            continue;
        }
        b.tier[i].verified = true;
        time_tier(&b.tier[i], &b, sha512_body, &ctx);
    }
    sha512_select_impl(SHA512_IMPL_AUTO);
    report(&b);
}

/* There is no single-stream SHA3-256 row here any more, and that is a result,
 * not an omission. This harness measured the tree's AVX-512 single-stream
 * Keccak-f at 0.70x the scalar path it would have replaced (10047 ns vs
 * 7012 ns, 4 KiB message, 101 reps, ccd0) — a cross-lane pi gather that costs
 * more than the vector width saves. It was also default-off, so nothing but
 * its own test ever ran it. It has been deleted, leaving one permutation and
 * nothing to compare. SHA3 vectorization pays only across INDEPENDENT streams,
 * which is what the next two rows measure.
 * ═══════════════════════════════════════════════════════════════════ */

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 2 — sha3_256_x4 (4 independent messages, scalar vs AVX-512)
 * Used by the snapshot manifest / merkle combine (core/modules/net/src/fast_sync.c).
 * ═══════════════════════════════════════════════════════════════════ */

#define X4_MSG_BYTES 1024

struct x4_ctx { const uint8_t *const *msgs; const size_t *lens; };

static void sha3_256_x4_body(long inner, void *vctx)
{
    struct x4_ctx *c = vctx;
    uint8_t out[4][32];
    for (long i = 0; i < inner; i++) {
        sha3_256_x4(c->msgs, c->lens, out);
        g_sink += out[0][0];
    }
}

static void bench_sha3_256_x4(unsigned char *msg)
{
    struct bench b = {
        .primitive = "SHA3-256 x4 batch (4 x 1 KiB independent messages)",
        .unit = "batches",
        .inner = 4000,
        .bytes_per_op = 4.0 * X4_MSG_BYTES,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (scalar x4)";
    b.tier[1].name = "AVX-512 (4-lane)";

    const uint8_t *msgs[4] = { msg, msg + 1024, msg + 2048, msg + 3072 };
    size_t lens[4] = { X4_MSG_BYTES, X4_MSG_BYTES, X4_MSG_BYTES, X4_MSG_BYTES };
    struct x4_ctx ctx = { .msgs = msgs, .lens = lens };
    uint8_t digest[2][4][32];

    const enum sha3_impl want[2] = { SHA3_IMPL_SCALAR, SHA3_IMPL_AVX512 };
    for (int i = 0; i < 2; i++) {
        int got = sha3_256_x4_select_impl(want[i]);
        b.tier[i].available = (i == 0) || (got == SHA3_IMPL_AVX512);
        if (!b.tier[i].available) continue;

        sha3_256_x4(msgs, lens, digest[i]);
        if (i > 0 && memcmp(digest[i], digest[0], sizeof(digest[0])) != 0) {
            parity_fail(b.primitive, b.tier[i].name, digest[i], digest[0], 128);
            b.tier[i].verified = false;
            continue;
        }
        b.tier[i].verified = true;
        time_tier(&b.tier[i], &b, sha3_256_x4_body, &ctx);
    }
    sha3_256_x4_select_impl(SHA3_IMPL_AUTO);
    report(&b);
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 4 — sha3_512_x4 keystream (scalar vs AVX-512)
 * Used by the file-service frame cipher (core/modules/net/src/file_service.c).
 * ═══════════════════════════════════════════════════════════════════ */

struct k4_ctx { const uint8_t *key; const uint8_t *nonce; };

static void sha3_512_x4_body(long inner, void *vctx)
{
    struct k4_ctx *c = vctx;
    uint8_t out[256];
    for (long i = 0; i < inner; i++) {
        sha3_512_x4(c->key, c->nonce, (uint64_t)i, out);
        g_sink += out[0];
    }
}

static void bench_sha3_512_x4(unsigned char *msg)
{
    struct bench b = {
        .primitive = "SHA3-512 x4 keystream (256 B per call)",
        .unit = "calls",
        .inner = 20000,
        .bytes_per_op = 256.0,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (scalar x4)";
    b.tier[1].name = "AVX-512 (4-lane)";

    const uint8_t *key = msg;
    const uint8_t *nonce = msg + 32;
    struct k4_ctx ctx = { .key = key, .nonce = nonce };
    uint8_t ks[2][256];

    const enum sha3_impl want[2] = { SHA3_IMPL_SCALAR, SHA3_IMPL_AVX512 };
    for (int i = 0; i < 2; i++) {
        int got = sha3_512_x4_select_impl(want[i]);
        b.tier[i].available = (i == 0) || (got == SHA3_IMPL_AVX512);
        if (!b.tier[i].available) continue;

        sha3_512_x4(key, nonce, 12345, ks[i]);
        if (i > 0 && memcmp(ks[i], ks[0], 256) != 0) {
            parity_fail(b.primitive, b.tier[i].name, ks[i], ks[0], 256);
            b.tier[i].verified = false;
            continue;
        }
        b.tier[i].verified = true;
        time_tier(&b.tier[i], &b, sha3_512_x4_body, &ctx);
    }
    sha3_512_x4_select_impl(SHA3_IMPL_AUTO);
    report(&b);
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 5 — Equihash BLAKE2b batch (scalar vs AVX2 4-way vs AVX-512 8-way)
 *
 * THE consensus PoW inner loop. This row pins the pre-Bubbles (200,9)
 * parameters, where one block header costs 512 independent BLAKE2b
 * finalizations; the parameters consensus uses are height-selected
 * (docs/node/EQUIHASH_PARAMS.md), and this benchmark deliberately measures the
 * larger, older shape rather than tracking the active epoch. Until now this
 * had NO tier selector, so no test in the tree could force
 * scalar-vs-AVX2-vs-AVX-512 on one input, and the 8-way path at these
 * parameters was verified only by the live chain. The selector added
 * alongside this harness is what makes the row below possible.
 *
 * Base state is built exactly as equihash.c does it: BLAKE2b personalized with
 * "ZcashPoW" || N || K, digest length 2n/8 per output.
 * ═══════════════════════════════════════════════════════════════════ */

#define EH_N 200
#define EH_K 9
/* (200,9): 512 indices, each hash 2*200/8 = 50 bytes, 2 outputs per call. */
#define EH_HASH_LEN  ((2 * EH_N / 8))          /* 50 */
#define EH_BATCH     8
#define EH_BATCHES   64                        /* 64 * 8 = 512 per block */

static void eh_base_state(struct blake2b_ctx *base)
{
    uint8_t personal[BLAKE2B_PERSONALBYTES] = {0};
    memcpy(personal, "ZcashPoW", 8);
    uint32_t n = EH_N, k = EH_K;
    memcpy(personal + 8, &n, 4);
    memcpy(personal + 12, &k, 4);

    /* Digest length as equihash_initialise_state computes it. */
    size_t outlen = (size_t)((512 / EH_N) * EH_N / 8);
    blake2b_init_salt_personal(base, outlen, NULL, 0, NULL, personal);

    /* Absorb a plausible header prefix so buflen is realistic (must leave
     * room for the 4-byte index, else the batch API falls to scalar). */
    unsigned char hdr[108];
    for (size_t i = 0; i < sizeof(hdr); i++) hdr[i] = (unsigned char)(i * 7 + 1);
    blake2b_update(base, hdr, sizeof(hdr));
}

struct eh_ctx { const struct blake2b_ctx *base; };

static void eh_body(long inner, void *vctx)
{
    struct eh_ctx *c = vctx;
    unsigned char out[EH_BATCH][64];
    unsigned char *hp[EH_BATCH];
    for (int i = 0; i < EH_BATCH; i++) hp[i] = out[i];

    for (long r = 0; r < inner; r++) {
        for (int bidx = 0; bidx < EH_BATCHES; bidx++) {
            uint32_t idx[EH_BATCH];
            for (int i = 0; i < EH_BATCH; i++)
                idx[i] = (uint32_t)(bidx * EH_BATCH + i);
            equihash_generate_hash_batch8(c->base, idx, hp, EH_HASH_LEN);
            g_sink += out[0][0];
        }
    }
}

static void bench_equihash_blake2b(void)
{
    struct bench b = {
        .primitive = "Equihash BLAKE2b batch, pre-Bubbles 200,9 — 512 hashes = 1 header",
        .unit = "block headers",
        .inner = 400,
        .bytes_per_op = 0.0,   /* op = a whole header's worth of hashing */
        .ntiers = 3,
    };
    b.tier[0].name = "generic (scalar)";
    b.tier[1].name = "4-way SIMD";
    b.tier[2].name = "8-way SIMD";

    struct blake2b_ctx base;
    eh_base_state(&base);
    struct eh_ctx ctx = { .base = &base };

    /* Reference digests: all 512 indices, captured per tier, compared whole. */
    static unsigned char digests[3][EH_BATCHES * EH_BATCH][64];

    const enum blake2b_batch_impl want[3] = {
        BLAKE2B_BATCH_IMPL_SCALAR,
        BLAKE2B_BATCH_IMPL_AVX2,
        BLAKE2B_BATCH_IMPL_AVX512
    };
    const int expect[3] = {
        BLAKE2B_BATCH_IMPL_SCALAR,
        BLAKE2B_BATCH_IMPL_AVX2,
        BLAKE2B_BATCH_IMPL_AVX512
    };

    for (int i = 0; i < 3; i++) {
        int got = equihash_blake2b_batch_select_impl(want[i]);
        b.tier[i].available = (got == expect[i]);
        if (!b.tier[i].available) continue;
        b.tier[i].name = equihash_blake2b_batch_implementation();

        for (int bidx = 0; bidx < EH_BATCHES; bidx++) {
            uint32_t idx[EH_BATCH];
            unsigned char *hp[EH_BATCH];
            for (int j = 0; j < EH_BATCH; j++) {
                idx[j] = (uint32_t)(bidx * EH_BATCH + j);
                hp[j] = digests[i][bidx * EH_BATCH + j];
            }
            equihash_generate_hash_batch8(&base, idx, hp, EH_HASH_LEN);
        }

        if (i > 0 && memcmp(digests[i], digests[0], sizeof(digests[0])) != 0) {
            /* Locate the first differing index for a useful message. */
            int bad = 0;
            for (int j = 0; j < EH_BATCHES * EH_BATCH; j++)
                if (memcmp(digests[i][j], digests[0][j], EH_HASH_LEN) != 0) { bad = j; break; }
            fprintf(stderr, "  (first divergence at Equihash index %d)\n", bad);
            parity_fail(b.primitive, b.tier[i].name,
                        digests[i][bad], digests[0][bad], EH_HASH_LEN);
            b.tier[i].verified = false;
            continue;
        }
        b.tier[i].verified = true;
        time_tier(&b.tier[i], &b, eh_body, &ctx);
    }
    equihash_blake2b_batch_select_impl(BLAKE2B_BATCH_IMPL_AUTO);
    report(&b);
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 6 — caller-shaped ChaCha20-Poly1305 seal/open
 *
 * The paired schedule alternates portable→vector and vector→portable for
 * every measured repetition. This bounds first/second-order thermal and
 * scheduler drift better than timing every portable repetition before every
 * vector repetition. The result remains measurement evidence, not AUTO
 * promotion authority: Darwin cannot bind a thread to one physical core and
 * a single process run cannot establish a cross-machine policy.
 * ═══════════════════════════════════════════════════════════════════ */

#define CHACHA_BENCH_MAX_PLAIN 65520u
#define CHACHA_BENCH_MAX_AAD      85u

static uint8_t g_chacha_plain[CHACHA_BENCH_MAX_PLAIN];
static uint8_t g_chacha_aad[CHACHA_BENCH_MAX_AAD];
static uint8_t g_chacha_sealed[MAX_TIERS][CHACHA_BENCH_MAX_PLAIN + POLY1305_TAG_SIZE];
static uint8_t g_chacha_opened[MAX_TIERS][CHACHA_BENCH_MAX_PLAIN];

struct chacha_aead_ctx {
    size_t plen;
    size_t aad_len;
    uint8_t key[CHACHA20_KEY_SIZE];
    uint8_t nonce[CHACHA20_NONCE_SIZE];
    uint8_t *sealed;
    uint8_t *opened;
    bool open;
    bool failed;
};

static void chacha_aead_body(long inner, void *vctx)
{
    struct chacha_aead_ctx *c = vctx;
    uint8_t nonce[CHACHA20_NONCE_SIZE];
    for (long i = 0; i < inner; i++) {
        memcpy(nonce, c->nonce, sizeof nonce);
        if (!c->open)
            zcl_write_u32_le(nonce + 8, (uint32_t)i);
        bool ok = c->open
            ? chacha20poly1305_decrypt(
                  c->sealed, c->plen + POLY1305_TAG_SIZE,
                  g_chacha_aad, c->aad_len, nonce, c->key, c->opened)
            : chacha20poly1305_encrypt(
                  g_chacha_plain, c->plen, g_chacha_aad, c->aad_len,
                  nonce, c->key, c->sealed);
        if (!ok) {
            c->failed = true;
            return;
        }
        const uint8_t *observed = c->open ? c->opened : c->sealed;
        size_t observed_len = c->open ? c->plen
                                      : c->plen + POLY1305_TAG_SIZE;
        g_sink += observed[(size_t)i % observed_len];
    }
}

static uint64_t chacha_time_selected(enum chacha20_impl impl, long inner,
                                     struct chacha_aead_ctx *ctx)
{
    if (chacha20_select_impl(impl) != (int)impl) {
        ctx->failed = true;
        return 0;
    }
    uint64_t started = now_ns();
    chacha_aead_body(inner, ctx);
    return now_ns() - started;
}

static bool chacha_promotion_sample_passes(const struct tier_result *portable,
                                           const struct tier_result *vector,
                                           bool every_pair_won)
{
    if (!portable->available || !portable->verified ||
        !vector->available || !vector->verified ||
        portable->median_ns == 0 || portable->p95_ns == 0 ||
        portable->max_ns == 0)
        return false;
    return (double)vector->median_ns <= (double)portable->median_ns * 0.95 &&
           (double)vector->p95_ns <= (double)portable->p95_ns * 0.95 &&
           vector->max_ns < portable->max_ns && every_pair_won;
}

struct chacha_tier_desc {
    enum chacha20_impl impl;
    const char *name;
};

static const struct chacha_tier_desc g_chacha_tiers[MAX_TIERS] = {
    {CHACHA20_IMPL_PORTABLE, "generic (portable C)"},
#if defined(__aarch64__)
    {CHACHA20_IMPL_VECTOR4, "NEON four-block"},
#else
    {CHACHA20_IMPL_VECTOR4, "SSE2 four-block"},
#endif
    {CHACHA20_IMPL_AVX2, "AVX2 eight-block"},
    {CHACHA20_IMPL_AVX512, "AVX-512F sixteen-block"},
};

#if defined(__x86_64__) || defined(_M_X64)
#define CHACHA_BENCH_NTIERS 4
#else
#define CHACHA_BENCH_NTIERS 2
#endif

static bool chacha_run_one(const struct chacha_aead_ctx *c, size_t plen,
                           size_t aad_len)
{
    return c->open
        ? chacha20poly1305_decrypt(
              c->sealed, plen + POLY1305_TAG_SIZE,
              g_chacha_aad, aad_len, c->nonce, c->key, c->opened)
        : chacha20poly1305_encrypt(
              g_chacha_plain, plen, g_chacha_aad, aad_len,
              c->nonce, c->key, c->sealed);
}

/* Verify tier `t` against the portable result before it may be timed. */
static void chacha_verify_tier(struct bench *b, struct chacha_aead_ctx *ctx,
                               int t, size_t plen, size_t aad_len, bool open,
                               bool portable_ok)
{
    b->tier[t].available =
        chacha20_select_impl(g_chacha_tiers[t].impl) == (int)g_chacha_tiers[t].impl;
    if (!b->tier[t].available)
        return;
    bool ok = chacha_run_one(&ctx[t], plen, aad_len);
    const uint8_t *want = open ? ctx[0].opened : ctx[0].sealed;
    const uint8_t *got = open ? ctx[t].opened : ctx[t].sealed;
    size_t compare_len = open ? plen : plen + POLY1305_TAG_SIZE;
    if (!portable_ok || !ok || memcmp(got, want, compare_len) != 0)
        parity_fail(b->primitive, b->tier[t].name, got, want, compare_len);
    else
        b->tier[t].verified = true;
}

/* Print only losing pairs, after all timing has finished. Positions are
 * zero-based within the rotated schedule; durations cover one repetition. */
static void chacha_report_losing_pairs(const struct bench *b, const int *active,
                                       int n, uint64_t samples[MAX_TIERS][BENCH_MAX_REPS])
{
    if (!g_require_chacha_wins) return;
    for (int rep = 0; rep < g_reps; rep++) {
        for (int i = 1; i < n; i++) {
            int t = active[i];
            if (samples[t][rep] < samples[0][rep]) continue;
            fprintf(stderr, "PAIR NO-WIN: %s tier='%s' rep=%d portable_order=%d vector_order=%d portable_ns=%llu vector_ns=%llu\n",
                    b->primitive, b->tier[t].name, rep,
                    (n - rep % n) % n, (i - rep % n + n) % n,
                    (unsigned long long)samples[0][rep],
                    (unsigned long long)samples[t][rep]);
        }
    }
}

/* Rotated paired schedule over every verified tier: each repetition times each
 * active tier once, the starting tier advancing by one so no tier always runs
 * first or last. won[t] records whether tier t beat portable in every pair. */
static void chacha_time_tiers(struct bench *b, struct chacha_aead_ctx *ctx,
                              const int *active, int n, long inner,
                              bool *won)
{
    uint64_t samples[MAX_TIERS][BENCH_MAX_REPS];
    for (int warm = 0; warm < 7; warm++)
        for (int k = 0; k < n; k++) {
            int t = active[(warm + k) % n];
            (void)chacha_time_selected(g_chacha_tiers[t].impl, inner, &ctx[t]);
        }
    for (int i = 0; i < n; i++)
        won[active[i]] = true;
    for (int rep = 0; rep < g_reps; rep++) {
        for (int k = 0; k < n; k++) {
            int t = active[(rep + k) % n];
            samples[t][rep] = chacha_time_selected(
                g_chacha_tiers[t].impl, inner, &ctx[t]);
        }
        for (int i = 1; i < n; i++)
            if (samples[active[i]][rep] >= samples[0][rep])
                won[active[i]] = false;
    }
    chacha_report_losing_pairs(b, active, n, samples);
    for (int i = 0; i < n; i++) {
        if (ctx[active[i]].failed) {
            fprintf(stderr, "FATAL: %s AEAD %s failed during timing.\n",
                    b->primitive, ctx[active[i]].open ? "open" : "seal");
            g_failures++;
            for (int j = 0; j < n; j++)
                b->tier[active[j]].verified = false;
            return;
        }
    }
    for (int i = 0; i < n; i++)
        record_tier_samples(&b->tier[active[i]], b, samples[active[i]]);
}

static void chacha_name_tiers(struct bench *b)
{
    for (int t = 0; t < b->ntiers; t++)
        b->tier[t].name = g_chacha_tiers[t].name;
}

static void chacha_init_row_ctx(struct chacha_aead_ctx *ctx, int ntiers,
                                size_t plen, size_t aad_len, bool open)
{
    for (int t = 0; t < ntiers; t++) {
        ctx[t].plen = plen;
        ctx[t].aad_len = aad_len;
        ctx[t].sealed = g_chacha_sealed[t];
        ctx[t].opened = g_chacha_opened[t];
        ctx[t].open = open;
        for (size_t i = 0; i < sizeof ctx[t].key; i++)
            ctx[t].key[i] = (uint8_t)(i * 29u + 7u);
        for (size_t i = 0; i < sizeof ctx[t].nonce; i++)
            ctx[t].nonce[i] = (uint8_t)(i * 17u + 3u);
    }
}

static bool chacha_verify_portable(struct bench *b,
                                   struct chacha_aead_ctx *ctx,
                                   size_t plen, size_t aad_len, bool open)
{
    b->tier[0].available =
        chacha20_select_impl(CHACHA20_IMPL_PORTABLE) ==
        CHACHA20_IMPL_PORTABLE;
    bool portable_ok = b->tier[0].available &&
        chacha20poly1305_encrypt(g_chacha_plain, plen,
                                 g_chacha_aad, aad_len,
                                 ctx[0].nonce, ctx[0].key,
                                 ctx[0].sealed);
    if (portable_ok && open) {
        for (int t = 1; t < b->ntiers; t++)
            memcpy(ctx[t].sealed, ctx[0].sealed, plen + POLY1305_TAG_SIZE);
        portable_ok = chacha20poly1305_decrypt(
            ctx[0].sealed, plen + POLY1305_TAG_SIZE,
            g_chacha_aad, aad_len, ctx[0].nonce, ctx[0].key,
            ctx[0].opened) &&
            memcmp(ctx[0].opened, g_chacha_plain, plen) == 0;
    }
    b->tier[0].verified = portable_ok;
    return portable_ok;
}

static void chacha_collect_verified_tiers(struct bench *b, int active[],
                                          int *n, int *widest)
{
    for (int t = 0; t < b->ntiers; t++)
        if (b->tier[t].available && b->tier[t].verified) {
            active[(*n)++] = t;
            *widest = t;
        }
}

static void chacha_time_active_tiers(struct bench *b,
                                     struct chacha_aead_ctx *ctx,
                                     const int *active, int n, long inner,
                                     bool *won)
{
    if (b->tier[0].verified && n > 1) {
        chacha_time_tiers(b, ctx, active, n, inner, won);
    } else if (b->tier[0].verified) {
        chacha20_select_impl(CHACHA20_IMPL_PORTABLE);
        time_tier(&b->tier[0], b, chacha_aead_body, &ctx[0]);
    }
}

static int chacha_pick_gate_tier(int ntiers, int gate, int auto_impl)
{
    for (int t = 1; t < ntiers; t++)
        if ((int)g_chacha_tiers[t].impl == auto_impl)
            gate = t;
    return gate;
}

static void bench_chacha_aead_row(const char *label, size_t plen,
                                  size_t aad_len, long inner, bool open)
{
    bool won[MAX_TIERS] = {false};
    struct bench b = {
        .primitive = label,
        .unit = open ? "opens" : "seals",
        .inner = inner,
        .bytes_per_op = (double)plen,
        .ntiers = CHACHA_BENCH_NTIERS,
    };
    chacha_name_tiers(&b);

    struct chacha_aead_ctx ctx[MAX_TIERS];
    memset(ctx, 0, sizeof ctx);
    chacha_init_row_ctx(ctx, b.ntiers, plen, aad_len, open);

    bool portable_ok = chacha_verify_portable(&b, ctx, plen, aad_len, open);
    for (int t = 1; t < b.ntiers; t++)
        chacha_verify_tier(&b, ctx, t, plen, aad_len, open, portable_ok);

    int active[MAX_TIERS], n = 0, widest = 0;
    chacha_collect_verified_tiers(&b, active, &n, &widest);
    chacha_time_active_tiers(&b, ctx, active, n, inner, won);

    /* The promotion gate judges the tier AUTO resolves to; while AUTO is
     * portable it judges the widest verified tier, i.e. the candidate. */
    int gate = widest;
    int auto_impl = chacha20_auto_impl();
    gate = chacha_pick_gate_tier(b.ntiers, gate, auto_impl);
    chacha20_select_impl(CHACHA20_IMPL_AUTO);
    report(&b);
    if (g_require_chacha_wins &&
        !chacha_promotion_sample_passes(&b.tier[0], &b.tier[gate], won[gate])) {
        fprintf(stderr,
                "PROMOTION REFUSAL: %s did not achieve >=5%% p50/p95, "
                "strict max, and every-pair wins for tier '%s'.\n",
                b.primitive, b.tier[gate].name);
        g_promotion_refusals++;
    }
    if (!g_csv && b.tier[0].verified)
        for (int t = 1; t < b.ntiers; t++) {
            if (!b.tier[t].verified)
                continue;
            printf("  paired sample    : %-22s p95=%s worst=%s every-pair=%s "
                   "AUTO-selected=%s (measurement only; 3 physical runs required)\n",
                   b.tier[t].name,
                   b.tier[t].p95_ns < b.tier[0].p95_ns ? "WIN" : "NO-WIN",
                   b.tier[t].max_ns < b.tier[0].max_ns ? "WIN" : "NO-WIN",
                   won[t] ? "WIN" : "NO-WIN",
                   auto_impl == (int)g_chacha_tiers[t].impl ? "yes" : "no");
        }
}

static void bench_chacha_aead(void)
{
    for (size_t i = 0; i < sizeof g_chacha_plain; i++)
        g_chacha_plain[i] = (uint8_t)(i * 131u + 17u);
    for (size_t i = 0; i < sizeof g_chacha_aad; i++)
        g_chacha_aad[i] = (uint8_t)(i * 47u + 11u);

    bench_chacha_aead_row(
        "ChaCha20-Poly1305 Sapling note seal (564 B; AAD 0)",
        564u, 0u, 32768, false);
    bench_chacha_aead_row(
        "ChaCha20-Poly1305 Sapling note open (564 B; AAD 0)",
        564u, 0u, 32768, true);
    bench_chacha_aead_row(
        "ChaCha20-Poly1305 Noise frame seal (1536 B; AAD 7)",
        1536u, 7u, 12288, false);
    bench_chacha_aead_row(
        "ChaCha20-Poly1305 Noise frame open (1536 B; AAD 7)",
        1536u, 7u, 12288, true);
    bench_chacha_aead_row(
        "ChaCha20-Poly1305 private-object seal (65520 B; AAD 85)",
        65520u, 85u, 256, false);
    bench_chacha_aead_row(
        "ChaCha20-Poly1305 private-object open (65520 B; AAD 85)",
        65520u, 85u, 256, true);
}

/* Each cold repetition reads the entire ring in an odd-stride permutation,
 * with no input slot reused before the next repetition. Its hot partner
 * performs the same number of operations using slot zero. AEAD outputs reuse
 * scratch and the portable implementation prepares open inputs before timing. */
#define SWEEP_MIN_RING (64u * MIB)
#define SWEEP_MAX_MSG (64u * 1024u)
#define SWEEP_PAD 64u
#define SWEEP_OUTPUT (SWEEP_MAX_MSG + POLY1305_TAG_SIZE)

typedef bool (*sweep_fn)(const uint8_t *, size_t, size_t, uint8_t *);

struct sweep_input {
    uint8_t *data;
    size_t bytes, slots;
};

static uint8_t *sweep_slot(const struct sweep_input *input, size_t slot)
{
    return input->data + slot * (input->bytes + SWEEP_PAD);
}

static bool sweep_sha256(const uint8_t *in, size_t bytes, size_t slot, uint8_t *out)
{
    (void)slot;
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_write(&ctx, in, bytes);
    sha256_finalize(&ctx, out);
    return true;
}

static bool sweep_blake2b(const uint8_t *in, size_t bytes, size_t slot, uint8_t *out)
{
    (void)slot;
    return blake2b(out, BLAKE2B_OUTBYTES, in, bytes, NULL, 0) == 0;
}

static const uint8_t sweep_key[CHACHA20_KEY_SIZE] = {0};

static bool sweep_seal(const uint8_t *in, size_t bytes, size_t slot, uint8_t *out)
{
    uint8_t nonce[CHACHA20_NONCE_SIZE] = {0};
    zcl_write_u64_le(nonce + 4, (uint64_t)slot);
    return chacha20poly1305_encrypt(in, bytes, NULL, 0, nonce, sweep_key, out);
}

static bool sweep_open(const uint8_t *in, size_t bytes, size_t slot, uint8_t *out)
{
    uint8_t nonce[CHACHA20_NONCE_SIZE] = {0};
    zcl_write_u64_le(nonce + 4, (uint64_t)slot);
    return chacha20poly1305_decrypt(in, bytes + POLY1305_TAG_SIZE,
                                    NULL, 0, nonce, sweep_key, out);
}

static bool sweep_select_sha256(int tier)
{
    const enum sha256_impl tiers[] = {SHA256_IMPL_PORTABLE, SHA256_IMPL_SHANI};
    enum sha256_impl impl = tier < 0 ? SHA256_IMPL_AUTO : tiers[tier];
    return sha256_select_impl(impl) == (int)impl;
}

static bool sweep_select_chacha(int tier)
{
    enum chacha20_impl impl = tier < 0 ? CHACHA20_IMPL_AUTO : g_chacha_tiers[tier].impl;
    return chacha20_select_impl(impl) == (int)impl;
}

struct sweep_test {
    sweep_fn run;
    bool (*select)(int tier); /* -1 resets AUTO, NULL means a single portable tier */
    size_t out_bytes;
};

static bool sweep_verify(const struct bench *b, const struct sweep_input *in,
                         const struct sweep_test *test, int tier)
{
    uint8_t want[SWEEP_OUTPUT], got[SWEEP_OUTPUT];
    const size_t slots[] = {0, in->slots / 2, in->slots - 1};
    size_t checks = in->slots == 1 ? 1 : sizeof slots / sizeof slots[0];
    for (size_t i = 0; i < checks; i++) {
        size_t slot = slots[i];
        const uint8_t *msg = sweep_slot(in, slot);
        if (test->select) (void)test->select(0);
        bool portable_ok = test->run(msg, in->bytes, slot, want);
        if (test->select) (void)test->select(tier);
        bool tested_ok = test->run(msg, in->bytes, slot, got);
        if (!portable_ok || !tested_ok) {
            fprintf(stderr, "%s tier '%s' failed on sweep input %zu.\n",
                    b->primitive, b->tier[tier].name, slot);
            g_failures++;
            return false;
        }
        if (memcmp(want, got, test->out_bytes) != 0) {
            parity_fail(b->primitive, b->tier[tier].name, got, want, test->out_bytes);
            return false;
        }
    }
    return true;
}

static bool sweep_sample(const struct sweep_input *in, long inner, sweep_fn run,
                         uint64_t *elapsed)
{
    uint8_t out[SWEEP_OUTPUT];
    uint64_t start = now_ns();
    for (long i = 0; i < inner; i++) {
        size_t slot = ((size_t)i * 8191u) & (in->slots - 1);
        if (!run(sweep_slot(in, slot), in->bytes, slot, out))
            return false;
        g_sink += out[0];
    }
    *elapsed = now_ns() - start;
    return true;
}

static bool sweep_time(const struct sweep_input *in, const struct bench *b,
                       const struct sweep_test *test, int tier, uint64_t *elapsed)
{
    if ((!test->select || test->select(tier)) &&
        sweep_sample(in, b->inner, test->run, elapsed))
        return true;
    fprintf(stderr, "%s tier '%s' failed during sweep timing.\n",
            b->primitive, b->tier[tier].name);
    g_failures++;
    return false;
}

static void sweep_run(struct bench *b, const struct sweep_input *in,
                      const struct sweep_test *test)
{
    int active[MAX_TIERS], n = 0;
    uint64_t samples[MAX_TIERS][BENCH_MAX_REPS];
    for (int i = 0; i < b->ntiers; i++) {
        struct tier_result *t = &b->tier[i];
        t->available = !test->select || test->select(i);
        t->verified = t->available && sweep_verify(b, in, test, i);
        if (t->verified) active[n++] = i;
    }
    /* Rotate the order per repetition, as for the caller-shaped AEAD rows. */
    for (int r = -1; r < g_reps; r++) {
        for (int i = 0; i < n; i++) {
            int tier = active[(r + 1 + i) % n];
            uint64_t elapsed;
            if (!sweep_time(in, b, test, tier, &elapsed)) {
                b->tier[tier].verified = false;
                continue;
            }
            if (r >= 0) samples[tier][r] = elapsed;
        }
    }
    for (int i = 0; i < n; i++) {
        int tier = active[i];
        if (b->tier[tier].verified)
            record_tier_samples(&b->tier[tier], b, samples[tier]);
    }
    if (test->select) (void)test->select(-1);
    report(b);
}

static struct bench sweep_row(const char *name, const struct sweep_input *in, long inner)
{
    return (struct bench){
        .primitive = name, .unit = "operations", .inner = inner,
        .bytes_per_op = (double)in->bytes, .working_set = in->bytes * in->slots,
        .cold = in->slots > 1,
    };
}

static void sweep_hash_rows(const struct sweep_input *in, long inner)
{
    struct bench sha = sweep_row("SHA-256", in, inner);
    sha.ntiers = 2;
    sha.tier[0].name = "generic (portable C)";
#if defined(__aarch64__)
    sha.tier[1].name = "ARMv8 SHA-256";
#else
    sha.tier[1].name = "SHA-NI";
#endif
    const struct sweep_test sha_test = {sweep_sha256, sweep_select_sha256, 32};
    sweep_run(&sha, in, &sha_test);

    /* The SIMD selector for Equihash covers independent finalizations of one
     * common base state. The streaming BLAKE2b API has one implementation. */
    struct bench blake = sweep_row("BLAKE2b", in, inner);
    blake.ntiers = 1;
    blake.tier[0].name = "generic (streaming C)";
    const struct sweep_test blake_test = {sweep_blake2b, NULL, BLAKE2B_OUTBYTES};
    sweep_run(&blake, in, &blake_test);
}

static void sweep_chacha_row(const struct sweep_input *in, long inner, bool open)
{
    struct bench b = sweep_row(open ? "ChaCha20-Poly1305 open"
                                   : "ChaCha20-Poly1305 seal", in, inner);
    b.ntiers = CHACHA_BENCH_NTIERS;
    chacha_name_tiers(&b);
    const struct sweep_test test = {
        open ? sweep_open : sweep_seal, sweep_select_chacha,
        open ? in->bytes : in->bytes + POLY1305_TAG_SIZE,
    };
    sweep_run(&b, in, &test);
}

static bool sweep_prepare_open(const struct sweep_input *in)
{
    (void)sweep_select_chacha(0);
    for (size_t slot = 0; slot < in->slots; slot++) {
        uint8_t *msg = sweep_slot(in, slot);
        if (!sweep_seal(msg, in->bytes, slot, msg)) {
            fprintf(stderr, "Cannot seal %zu-byte sweep input %zu.\n", in->bytes, slot);
            (void)sweep_select_chacha(-1);
            return false;
        }
    }
    (void)sweep_select_chacha(-1);
    return true;
}

static bool sweep_size(uint8_t *data, size_t bytes, size_t payload)
{
    long inner = (long)(payload / bytes);
    struct sweep_input in = {data, bytes, g_cold_cache ? (size_t)inner : 1};
    struct sweep_input hot = {data, bytes, 1};
    for (size_t slot = 0; slot < in.slots; slot++) {
        uint8_t *msg = sweep_slot(&in, slot);
        for (size_t i = 0; i < bytes; i++)
            msg[i] = (uint8_t)(i * 131u + 17u);
        zcl_write_u64_le(msg, (uint64_t)slot);
    }
    if (!g_chacha_only) {
        sweep_hash_rows(&hot, inner);
        if (g_cold_cache) sweep_hash_rows(&in, inner);
    }
    sweep_chacha_row(&hot, inner, false);
    if (g_cold_cache) sweep_chacha_row(&in, inner, false);
    if (!sweep_prepare_open(&in))
        return false;
    sweep_chacha_row(&hot, inner, true);
    if (g_cold_cache) sweep_chacha_row(&in, inner, true);
    return true;
}

static bool bench_run_sweep(void)
{
    const size_t sizes[] = {256, 1024, 4096, 16384, SWEEP_MAX_MSG};
    size_t payload = g_cold_cache ? SWEEP_MIN_RING : 8u * MIB;
    /* Doubling retains a power-of-two slot count and avoids overflow both
     * when adding padding and when casting the operation count to long. */
    while (g_cold_cache && payload / 2 <= g_host.llc_bytes) {
        if (payload > SIZE_MAX / 4 || payload / sizes[0] > (size_t)LONG_MAX / 2) {
            fprintf(stderr, "LLC is too large for the cold sweep ring.\n");
            return false;
        }
        payload *= 2;
    }
    size_t alloc = g_cold_cache ? payload + payload / sizes[0] * SWEEP_PAD
                                : SWEEP_MAX_MSG + SWEEP_PAD;
    if (alloc > SIZE_MAX - 63u) {
        fprintf(stderr, "Sweep ring allocation overflows with cache-line alignment.\n");
        return false;
    }
    uint8_t *raw = zcl_malloc(alloc + 63u, "simd_bench.sweep_ring");
    if (!raw) return false;
    uint8_t *data = (uint8_t *)(((uintptr_t)raw + 63u) & ~(uintptr_t)63u);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof sizes / sizeof sizes[0]; i++)
        ok = sweep_size(data, sizes[i], payload);
    free(raw);
    return ok;
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 7 — BN254 Fq Montgomery multiply (portable vs BMI2/MULX)
 * Sprout Groth16 JoinSplit verification bottoms out here.
 * ═══════════════════════════════════════════════════════════════════ */

/* Montgomery multiplies are measured in TWO regimes, because a single regime
 * can mislead in opposite directions:
 *
 *   chains == 1  LATENCY: r = r*b, a strict serial dependency chain. This is
 *                what a Montgomery ladder / sequential field expression looks
 *                like, and it exposes the critical path of one multiply.
 *   chains == 4  THROUGHPUT: four independent accumulators interleaved, giving
 *                the out-of-order engine room to overlap. This is what a
 *                multi-scalar multiplication or a pairing's Miller loop looks
 *                like, and it exposes instruction-level parallelism.
 *
 * A path that wins one and loses the other is a genuinely nuanced result and
 * must be reported as such. A path that loses BOTH has no regime in which it
 * pays for itself. */
#define MONT_MAX_CHAINS 4

struct mont4_ctx { const uint64_t *a; const uint64_t *b; int tier; int chains; };

static void bn254_body(long inner, void *vctx)
{
    struct mont4_ctx *c = vctx;
    uint64_t r[MONT_MAX_CHAINS][4];
    for (int k = 0; k < c->chains; k++) {
        memcpy(r[k], c->a, sizeof(r[k]));
        r[k][0] ^= (uint64_t)k;      /* de-correlate the chains */
    }
    for (long i = 0; i < inner; i += c->chains) {
        for (int k = 0; k < c->chains; k++) {
            if (c->tier == 0) bn254_accel_mont_mul_portable(r[k], r[k], c->b);
            else              (void)bn254_accel_mont_mul_adx(r[k], r[k], c->b);
        }
    }
    for (int k = 0; k < c->chains; k++) g_sink += r[k][0];
}

static void bench_bn254(int chains)
{
    struct bench b = {
        .primitive = chains == 1
            ? "BN254 Fq Montgomery multiply (Sprout Groth16) [LATENCY, 1 chain]"
            : "BN254 Fq Montgomery multiply (Sprout Groth16) [THROUGHPUT, 4 chains]",
        .unit = "multiplies",
        .inner = 300000,
        .bytes_per_op = 0.0,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (portable)";
    b.tier[1].name = "BMI2+ADX (MULX+ADCX+ADOX)";

    /* Two arbitrary field elements, both < q. */
    const uint64_t a[4] = { 0x1234567890abcdefULL, 0x0fedcba987654321ULL,
                            0x1122334455667788ULL, 0x0044556677889900ULL };
    const uint64_t bb[4] = { 0x0badc0ffee123456ULL, 0x00decafbad001122ULL,
                             0x0999888777666555ULL, 0x0011223344556677ULL };
    uint64_t out[2][4];

    bn254_accel_mont_mul_portable(out[0], a, bb);
    b.tier[0].available = true;
    b.tier[0].verified = true;

    b.tier[1].available = bn254_accel_mont_mul_adx(out[1], a, bb);
    if (b.tier[1].available) {
        if (memcmp(out[1], out[0], 32) != 0) {
            parity_fail(b.primitive, b.tier[1].name, out[1], out[0], 32);
            b.tier[1].verified = false;
        } else {
            b.tier[1].verified = true;
        }
    }

    for (int i = 0; i < 2; i++) {
        if (!b.tier[i].available || !b.tier[i].verified) continue;
        struct mont4_ctx ctx = { .a = a, .b = bb, .tier = i, .chains = chains };
        time_tier(&b.tier[i], &b, bn254_body, &ctx);
    }
    report(&b);
}

/* ═══════════════════════════════════════════════════════════════════
 * Primitive 7 — BLS12-381 Fr (4-limb) and Fp (6-limb) Montgomery multiply
 * Every Sapling/Groth16 field op routes through these.
 * ═══════════════════════════════════════════════════════════════════ */

static void fr_body(long inner, void *vctx)
{
    struct mont4_ctx *c = vctx;
    uint64_t r[MONT_MAX_CHAINS][4];
    for (int k = 0; k < c->chains; k++) {
        memcpy(r[k], c->a, sizeof(r[k]));
        r[k][0] ^= (uint64_t)k;
    }
    for (long i = 0; i < inner; i += c->chains) {
        for (int k = 0; k < c->chains; k++) {
            if (c->tier == 0) fr_accel_mont_mul_portable(r[k], r[k], c->b);
            else              (void)fr_accel_mont_mul_adx(r[k], r[k], c->b);
        }
    }
    for (int k = 0; k < c->chains; k++) g_sink += r[k][0];
}

static void bench_fr(int chains)
{
    struct bench b = {
        .primitive = chains == 1
            ? "BLS12-381 Fr Montgomery multiply (4 limb) [LATENCY, 1 chain]"
            : "BLS12-381 Fr Montgomery multiply (4 limb) [THROUGHPUT, 4 chains]",
        .unit = "multiplies",
        .inner = 300000,
        .bytes_per_op = 0.0,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (portable)";
    b.tier[1].name = "BMI2+ADX (MULX+ADCX+ADOX)";

    const uint64_t a[4] = { 0x0123456789abcdefULL, 0x00fedcba98765432ULL,
                            0x0011223344556677ULL, 0x0033445566778899ULL };
    const uint64_t bb[4] = { 0x0abcdef012345678ULL, 0x0055667788990011ULL,
                             0x0099aabbccddeeffULL, 0x0012345678901234ULL };
    uint64_t out[2][4];

    fr_accel_mont_mul_portable(out[0], a, bb);
    b.tier[0].available = true;
    b.tier[0].verified = true;

    b.tier[1].available = fr_accel_mont_mul_adx(out[1], a, bb);
    if (b.tier[1].available) {
        if (memcmp(out[1], out[0], 32) != 0) {
            parity_fail(b.primitive, b.tier[1].name, out[1], out[0], 32);
            b.tier[1].verified = false;
        } else {
            b.tier[1].verified = true;
        }
    }

    for (int i = 0; i < 2; i++) {
        if (!b.tier[i].available || !b.tier[i].verified) continue;
        struct mont4_ctx ctx = { .a = a, .b = bb, .tier = i, .chains = chains };
        time_tier(&b.tier[i], &b, fr_body, &ctx);
    }
    report(&b);
}

struct mont6_ctx { const uint64_t *a; const uint64_t *b; int tier; int chains; };

static void fp_body(long inner, void *vctx)
{
    struct mont6_ctx *c = vctx;
    uint64_t r[MONT_MAX_CHAINS][6];
    for (int k = 0; k < c->chains; k++) {
        memcpy(r[k], c->a, sizeof(r[k]));
        r[k][0] ^= (uint64_t)k;
    }
    for (long i = 0; i < inner; i += c->chains) {
        for (int k = 0; k < c->chains; k++) {
            if (c->tier == 0) fp_accel_mont_mul_portable(r[k], r[k], c->b);
            else              (void)fp_accel_mont_mul_adx(r[k], r[k], c->b);
        }
    }
    for (int k = 0; k < c->chains; k++) g_sink += r[k][0];
}

static void bench_fp(int chains)
{
    struct bench b = {
        .primitive = chains == 1
            ? "BLS12-381 Fp Montgomery multiply (6 limb) [LATENCY, 1 chain]"
            : "BLS12-381 Fp Montgomery multiply (6 limb) [THROUGHPUT, 4 chains]",
        .unit = "multiplies",
        .inner = 300000,
        .bytes_per_op = 0.0,
        .ntiers = 2,
    };
    b.tier[0].name = "generic (portable)";
    b.tier[1].name = "BMI2+ADX (MULX+ADCX+ADOX)";

    const uint64_t a[6] = { 0x0123456789abcdefULL, 0x00fedcba98765432ULL,
                            0x0011223344556677ULL, 0x0033445566778899ULL,
                            0x0044556677889900ULL, 0x0011002200330044ULL };
    const uint64_t bb[6] = { 0x0abcdef012345678ULL, 0x0055667788990011ULL,
                             0x0099aabbccddeeffULL, 0x0012345678901234ULL,
                             0x0022446688aaccddULL, 0x0005500660077008ULL };
    uint64_t out[2][6];

    fp_accel_mont_mul_portable(out[0], a, bb);
    b.tier[0].available = true;
    b.tier[0].verified = true;

    b.tier[1].available = fp_accel_mont_mul_adx(out[1], a, bb);
    if (b.tier[1].available) {
        if (memcmp(out[1], out[0], 48) != 0) {
            parity_fail(b.primitive, b.tier[1].name, out[1], out[0], 48);
            b.tier[1].verified = false;
        } else {
            b.tier[1].verified = true;
        }
    }

    for (int i = 0; i < 2; i++) {
        if (!b.tier[i].available || !b.tier[i].verified) continue;
        struct mont6_ctx ctx = { .a = a, .b = bb, .tier = i, .chains = chains };
        time_tier(&b.tier[i], &b, fp_body, &ctx);
    }
    report(&b);
}

/* ═══════════════════════════════════════════════════════════════════ */

static void usage(const char *argv0)
{
    printf("usage: %s [--pin-cpu=N] [--reps=N] [--csv] [--sweep|--cold-cache] [--chacha-only] "
           "[--require-chacha-wins] [--allow-promoted-auto] [--self-test]\n\n", argv0);
    printf("  --pin-cpu=N  require a pin to logical CPU N (Windows/Linux)\n");
    printf("  --cpu=N      request a pin to logical CPU N (default 0)\n");
    printf("               use only one of --cpu and --pin-cpu\n");
    printf("  --reps=N     repetitions per tier (default %d, max %d)\n",
           BENCH_REPS_DEFAULT, BENCH_MAX_REPS);
    printf("  --csv        machine-readable output\n");
    printf("  --sweep      hot-cache SHA-256, BLAKE2b and ChaCha20-Poly1305 "
           "at 256 B, 1/4/16/64 KiB\n");
    printf("  --cold-cache requires a successful CPU pin and runs both hot rows "
           "and a >=64 MiB ring larger than twice the reported LLC\n");
    printf("  --chacha-only  run only ChaCha20-Poly1305 rows\n");
    printf("  --allow-promoted-auto  post-promotion receipt: tiers are forced, so\n");
    printf("                         AUTO already being vector-selected is not refused\n");
    printf("  --require-chacha-wins  exit 2 unless every ChaCha row meets the\n");
    printf("                 documented per-run promotion-candidate thresholds\n");
    printf("  --self-test  prove the parity checker can FAIL, then exit\n\n");
    printf("Every tier of every primitive is checked for BIT-IDENTICAL output\n");
    printf("against the generic tier before it is timed. Any mismatch exits 2.\n");
}

/* A "no divergence found" verdict is worthless unless the detector can be shown
 * to fire. This plants a one-bit divergence and asserts the checker catches it,
 * which is the only thing that makes the clean run above evidence rather than a
 * printf. Exits 0 when the detector works, 1 when it is broken. */
static int self_test(void)
{
    printf("simd_bench --self-test: planting a 1-bit divergence...\n\n");

    unsigned char good[32], bad[32];
    for (int i = 0; i < 32; i++) good[i] = bad[i] = (unsigned char)i;
    bad[17] ^= 0x01;

    unsigned before = g_failures;
    if (memcmp(bad, good, 32) != 0)
        parity_fail("SELF-TEST (synthetic)", "planted-divergence", bad, good, 32);

    if (g_failures != before + 1) {
        fprintf(stderr,
                "\nSELF-TEST FAILED: the parity checker did NOT record the "
                "planted divergence.\nEvery 'verified bit-identical' verdict "
                "this tool prints is therefore untrustworthy.\n");
        return 1;
    }
    printf("\nSELF-TEST PASSED: divergence detected and counted "
           "(a real run would exit 2).\n");

    /* Also prove the "identical input really is identical" direction, so the
     * checker cannot pass by always reporting failure. */
    g_failures = 0;
    if (memcmp(good, good, 32) != 0) {
        fprintf(stderr, "SELF-TEST FAILED: identical buffers compared unequal.\n");
        return 1;
    }
    printf("SELF-TEST PASSED: identical output is not falsely flagged.\n");

    uint64_t samples[5] = {50, 10, 40, 20, 30};
    qsort(samples, 5, sizeof(samples[0]), cmp_u64);
    if (pct_sorted(samples, 5, 0.50) != 30 ||
        pct_sorted(samples, 5, 0.95) != 50 || samples[4] != 50) {
        fprintf(stderr,
                "SELF-TEST FAILED: p50/p95/max sample accounting drifted.\n");
        return 1;
    }
    printf("SELF-TEST PASSED: p50/p95/max sample accounting is exact.\n");

    struct tier_result portable = {
        .available = true, .verified = true,
        .median_ns = 1000, .p95_ns = 1100, .max_ns = 1200,
    };
    struct tier_result vector = {
        .available = true, .verified = true,
        .median_ns = 900, .p95_ns = 1000, .max_ns = 1100,
    };
    if (!chacha_promotion_sample_passes(&portable, &vector, true)) {
        fprintf(stderr, "SELF-TEST FAILED: clean promotion sample refused.\n");
        return 1;
    }
    vector.p95_ns = 1050;
    if (chacha_promotion_sample_passes(&portable, &vector, true) ||
        chacha_promotion_sample_passes(&portable, &portable, true) ||
        chacha_promotion_sample_passes(&portable, &vector, false)) {
        fprintf(stderr, "SELF-TEST FAILED: weak promotion sample accepted.\n");
        return 1;
    }
    printf("SELF-TEST PASSED: strict ChaCha promotion judge accepts and refuses.\n");
    return 0;
}

/* Refuse flag combinations that would make a receipt meaningless. */
static int bench_preflight(void)
{
    if (g_require_chacha_wins && g_sweep) {
        fprintf(stderr, "--require-chacha-wins applies to the caller-shaped rows.\n");
        return 1;
    }
    if (g_require_chacha_wins && !g_chacha_only) {
        fprintf(stderr,
                "--require-chacha-wins requires --chacha-only so unrelated "
                "timings cannot obscure the receipt.\n");
        return 1;
    }
    if (g_require_chacha_wins && !g_allow_promoted_auto &&
        chacha20_auto_uses_vector4()) {
        fprintf(stderr,
                "PROMOTION REFUSAL: AUTO is already vector-selected; this "
                "pre-promotion measurement must start portable.\n");
        return 2;
    }
    return 0;
}

static bool bench_parse_cpu(const char *arg, bool required)
{
    if (*arg < '0' || *arg > '9')
        return false;
    char *end;
    errno = 0;
    long cpu = strtol(arg, &end, 10);
    if (errno || *end || cpu > INT_MAX)
        return false;
    if (g_pin_cpu >= 0 && g_require_pin != required) {
        fprintf(stderr, "Cannot combine --cpu and --pin-cpu.\n");
        return false;
    }
    g_pin_cpu = (int)cpu;
    g_require_pin = required;
    return true;
}

static bool bench_parse_option(const char *arg)
{
    if (strncmp(arg, "--cpu=", 6) == 0)
        return bench_parse_cpu(arg + 6, false);
    if (strncmp(arg, "--pin-cpu=", 10) == 0)
        return bench_parse_cpu(arg + 10, true);
    if (strncmp(arg, "--reps=", 7) == 0)      g_reps = atoi(arg + 7);
    else if (strcmp(arg, "--csv") == 0)       g_csv = true;
    else if (strcmp(arg, "--sweep") == 0)     g_sweep = true;
    else if (strcmp(arg, "--cold-cache") == 0) {
        g_sweep = true;
        g_cold_cache = true;
    }
    else if (strcmp(arg, "--chacha-only") == 0) g_chacha_only = true;
    else if (strcmp(arg, "--allow-promoted-auto") == 0)
        g_allow_promoted_auto = true;
    else if (strcmp(arg, "--require-chacha-wins") == 0)
        g_require_chacha_wins = true;
    else
        return false;
    return true;
}

static void bench_clamp_reps(void)
{
    if (g_reps < 3) g_reps = 3;
    if (g_reps > BENCH_MAX_REPS) g_reps = BENCH_MAX_REPS;
}

static bool bench_host_init(struct cpu_topo *topo)
{
    /* Default pin: CPU 0. Deliberately a fixed, documented choice rather than
     * "wherever we happen to be" — comparability across runs matters more than
     * picking the fastest core, and the header states which CCD that is. */
    if (g_pin_cpu < 0) g_pin_cpu = 0;
    g_host.pinned = pin_to_cpu(g_pin_cpu);
    running_cpu_name(g_host.running_cpu, sizeof g_host.running_cpu);
    if (!g_host.pinned && (g_require_pin || g_cold_cache)) {
        fprintf(stderr, "Cannot pin to logical CPU %d (running on %s).%s\n",
                g_pin_cpu, g_host.running_cpu,
                g_cold_cache ? " --cold-cache requires a successful CPU pin." : "");
        return false;
    }
#if defined(__linux__)
    if (g_host.pinned) linux_topo_probe(g_pin_cpu, topo);
#endif
    g_host.llc_bytes = bench_llc_bytes(topo);
    cpu_features(g_host.features, sizeof g_host.features);
    if (g_cold_cache && !g_host.llc_bytes)
        fprintf(stderr, "LLC size unavailable. Cold sweep uses a 64 MiB payload ring.\n");
    return bench_clock_init();
}

static void bench_fill_input(unsigned char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = (unsigned char)(i * 131 + 17);
}

static void bench_run_hash_suite(unsigned char *msg)
{
    if (!g_chacha_only) {
        bench_sha256(msg);
        bench_sha512(msg);
        bench_sha3_256_x4(msg);
        bench_sha3_512_x4(msg);
        bench_equihash_blake2b();
    }
}

static void bench_run_field_suite(void)
{
    if (!g_chacha_only) {
        bench_bn254(1);
        bench_bn254(MONT_MAX_CHAINS);
        bench_fr(1);
        bench_fr(MONT_MAX_CHAINS);
        bench_fp(1);
        bench_fp(MONT_MAX_CHAINS);
    }
}

static void bench_load_average(bool at_end)
{
#if defined(__linux__) || defined(__APPLE__)
    double la[3];
    if (getloadavg(la, 3) == 3)
        printf("  load average    : %.2f %.2f %.2f  (1m/5m/15m at %s)\n",
               la[0], la[1], la[2], at_end ? "end" : "start");
#else
    (void)at_end;
#endif
}

static void bench_header(const struct cpu_topo *topo)
{
    if (g_csv) {
        printf("primitive,tier,status,p50_ns_per_op,p90_ns_per_op,"
               "p95_ns_per_op,max_ns_per_op,ops_per_sec,bytes_per_sec,"
               "speedup_vs_generic");
        if (g_sweep)
            printf(",cache_mode,message_bytes,working_set_bytes,llc_bytes,"
                   "pinned,requested_cpu,running_cpu,repetitions,ops_per_rep,"
                   "cpu_features,mib_per_sec");
        putchar('\n');
        return;
    }
    printf("z23 simd_bench — per-ISA-tier crypto microbenchmark\n");
    printf("  pinned          : %s (requested cpu %d, running on cpu %s)\n",
           g_host.pinned ? "YES" : "NO -- NUMBERS ARE NOT COMPARABLE",
           g_pin_cpu, g_host.running_cpu);
    if (topo->known)
        printf("  L3 domain (CCD) : ccd%d  [cpus %s]  L3 %ld KiB\n",
               topo->ccd_index, topo->l3_shared, topo->l3_kb);
    else if (g_host.llc_bytes)
        printf("  reported LLC    : %zu KiB\n", g_host.llc_bytes / 1024u);
    else
        printf("  reported LLC    : unknown\n");
    printf("  repetitions     : %d per tier (p50/p90/p95/max reported)\n", g_reps);
    printf("  CPU features    : %s\n", g_host.features);
    bench_load_average(false);
    printf("\n  detected: sha256=%s  blake2b-batch=%s\n",
           sha256_implementation(), equihash_blake2b_batch_implementation());
    printf("            keccak-x4 (avx512f+vl+dq, XCR0) available=%s\n",
           keccak_x4_available() ? "yes" : "no");
    printf("            bn254=%s\n            bls12-381=%s\n",
           bn254_accel_implementation(), fr_accel_implementation());
}

static void bench_run_legacy(void)
{
    /* Shared random-ish input buffer, identical across every tier. */
    static unsigned char buf[8192];
    bench_fill_input(buf, sizeof(buf));

    bench_run_hash_suite(buf);
    bench_chacha_aead();
    bench_run_field_suite();
}

static int bench_verdict(void)
{
    if (g_failures) {
        fprintf(stderr,
                "\n%u tier(s) produced output that differs from the generic path.\n"
                "Treat every speed number above as void until that is resolved.\n",
                g_failures);
        return 2;
    }
    if (g_promotion_refusals) {
        fprintf(stderr,
                "\n%u ChaCha20 promotion-candidate row(s) refused. AUTO stays "
                "portable.\n", g_promotion_refusals);
        return 2;
    }
    if (!g_csv) printf("\nAll timed tiers verified bit-identical to generic.\n");
    return 0;
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (bench_parse_option(argv[i])) continue;
        if (strcmp(argv[i], "--self-test") == 0) return self_test();
        usage(argv[0]);
        return 1;
    }
    bench_clamp_reps();
    int refused = bench_preflight();
    if (refused) return refused;

    struct cpu_topo topo = {0};
    if (!bench_host_init(&topo))
        return 1;
    bench_header(&topo);
    if (g_sweep) {
        if (!bench_run_sweep()) return 1;
    } else {
        bench_run_legacy();
    }
    if (!g_csv) bench_load_average(true);
    return bench_verdict();
}
