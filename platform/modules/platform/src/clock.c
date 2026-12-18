/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Injectable clock — implementation. See platform/clock.h for design. */

#include "platform/clock.h"

#include "util/log_macros.h"

#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <time.h>

#if defined(_WIN32)
#include "platform/time_compat.h"
#include <limits.h>
#include <windows.h>

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002u
#endif

void platform_sleep_ms(int ms)
{
    if (ms <= 0)
        return;

    static_assert(INT_MAX <= INT64_MAX / 10000LL,
                  "A Win32 int sleep interval must fit in 100 ns units");
    HANDLE timer = CreateWaitableTimerExW(NULL, NULL,
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (timer != NULL) {
        LARGE_INTEGER due;
        due.QuadPart = -(LONGLONG)ms * 10000LL;
        bool slept = SetWaitableTimer(timer, &due, 0, NULL, NULL, FALSE) &&
                     WaitForSingleObject(timer, INFINITE) == WAIT_OBJECT_0;
        if (CloseHandle(timer) && slept)
            return;
    }
    Sleep((DWORD)ms);
}

static _Atomic int64_t g_qpc_freq;
static INIT_ONCE g_qpc_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK init_qpc_freq(PINIT_ONCE once, PVOID arg, PVOID *context)
{
    (void)once;
    (void)arg;
    (void)context;
    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) {
        fprintf(stderr, // obs-ok:platform-primitive
            "[platform] %s:%d %s(): Cannot read the Windows performance counter frequency.\n",
            __FILE__, __LINE__, __func__);
        return FALSE;
    }
    atomic_store_explicit(&g_qpc_freq, frequency.QuadPart, memory_order_relaxed);
    return TRUE;
}

/* ticks < freq, and freq is a positive int64_t. Doubling or adding two
 * reduced remainders fits in uint64_t even if ticks * scale would overflow. */
static uint64_t qpc_fraction(uint64_t ticks, uint64_t freq, uint64_t scale)
{
    if (ticks <= UINT64_MAX / scale)
        return ticks * scale / freq;

    uint64_t quotient = 0, remainder = 0;
    for (uint64_t bit = UINT64_C(1) << 63; bit != 0; bit >>= 1) {
        remainder *= 2;
        quotient *= 2;
        if (remainder >= freq) {
            remainder -= freq;
            ++quotient;
        }
        if ((scale & bit) != 0) {
            remainder += ticks;
            if (remainder >= freq) {
                remainder -= freq;
                ++quotient;
            }
        }
    }
    return quotient;
}

static int64_t qpc_scaled_time(uint64_t ticks, uint64_t freq, uint64_t scale)
{
    uint64_t seconds = ticks / freq;
    if (seconds > INT64_MAX / scale)
        return INT64_MAX;
    uint64_t time = seconds * scale + qpc_fraction(ticks % freq, freq, scale);
    return time > INT64_MAX ? INT64_MAX : (int64_t)time;
}

static int64_t qpc_now(uint64_t scale)
{
    int64_t freq = atomic_load_explicit(&g_qpc_freq, memory_order_relaxed);
    if (freq == 0) {
        if (!InitOnceExecuteOnce(&g_qpc_once, init_qpc_freq, NULL, NULL))
            return 0;
        freq = atomic_load_explicit(&g_qpc_freq, memory_order_relaxed);
    }

    LARGE_INTEGER ticks;
    if (!QueryPerformanceCounter(&ticks) || ticks.QuadPart < 0) {
        fprintf(stderr, // obs-ok:platform-primitive
            "[platform] %s:%d %s(): Cannot read elapsed time from the Windows performance counter.\n",
            __FILE__, __LINE__, __func__);
        return 0;
    }
    return qpc_scaled_time((uint64_t)ticks.QuadPart, (uint64_t)freq, scale);
}
#endif

/* ── Real-syscall implementation ─────────────────────────────────── */

static int64_t real_now_monotonic_ns(void *self)
{
    (void)self;
#if defined(_WIN32)
    return qpc_now(1000000000ULL);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        /* clock_gettime can only fail with EINVAL (bad clock id) or
         * EFAULT (bad pointer). Both are programming errors. Log and
         * return zero so callers see a stuck clock rather than UB. */
        int e = errno;
        fprintf(stderr, // obs-ok:platform-primitive
            "[platform] %s:%d %s(): Cannot read elapsed time; check system clock support (errno=%d).\n",
            __FILE__, __LINE__, __func__, e);
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#endif
}

static int64_t real_now_wall_ms(void *self)
{
    (void)self;
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t ticks = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    const uint64_t unix_epoch = 116444736000000000ULL;
    return ticks < unix_epoch ? 0 : (int64_t)((ticks - unix_epoch) / 10000ULL);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        int e = errno;
        fprintf(stderr, // obs-ok:platform-primitive
            "[platform] %s:%d %s(): Cannot read the current date and time; check system clock support (errno=%d).\n",
            __FILE__, __LINE__, __func__, e);
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
#endif
}

static const clock_iface_t g_real_iface = {
    .now_monotonic_ns = real_now_monotonic_ns,
    .now_wall_ms      = real_now_wall_ms,
    .self             = NULL,
};

/* ── Process-wide default ────────────────────────────────────────── */

/* Atomic pointer so `clock_set_default` is safe vs concurrent readers.
 * In practice swaps only happen from tests/simulator setup, but making
 * the read lock-free is essentially free and keeps the contract clean. */
static _Atomic(const clock_iface_t *) g_default = &g_real_iface;

/* Installed simulator/tape source. NULL in production. */
static _Atomic(struct platform_clock_source *) g_clock_source = NULL;

const clock_iface_t *clock_default(void)
{
    const clock_iface_t *p = atomic_load_explicit(&g_default,
                                                  memory_order_acquire);
    /* Defensive: should never be NULL because reset restores g_real_iface
     * and set rejects NULL. Belt-and-braces in case a future change
     * regresses one of those. */
    return p ? p : &g_real_iface;
}

int64_t clock_now_monotonic_ns(void)
{
    /* Fast install-hook check; see rng.c:rng_u64 for rationale. */
    struct platform_clock_source *src =
        atomic_load_explicit(&g_clock_source, memory_order_acquire);
    if (src != NULL) {
        /* Source returns microseconds; this entry point is ns. */
        return src->monotonic_us(src->user) * 1000LL;
    }
    const clock_iface_t *p = clock_default();
    return p->now_monotonic_ns(p->self);
}

int64_t clock_now_wall_ms(void)
{
    struct platform_clock_source *src =
        atomic_load_explicit(&g_clock_source, memory_order_acquire);
    if (src != NULL) {
        /* Source returns unix seconds; this entry point is ms. */
        return src->wall_unix(src->user) * 1000LL;
    }
    const clock_iface_t *p = clock_default();
    return p->now_wall_ms(p->self);
}

int64_t clock_now_monotonic_raw_us(void)
{
#if defined(_WIN32)
    return qpc_now(1000000ULL);
#else
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) == 0)
        return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
    /* CLOCK_MONOTONIC_RAW is a compile-time constant on this platform but can
     * still fail at runtime (unsupported kernel); fall through to the
     * CLOCK_MONOTONIC fallback below rather than returning a stuck zero. */
#endif
    /* No CLOCK_MONOTONIC_RAW available — CLOCK_MONOTONIC is the closest
     * substitute (still never steps backward, just may be gently slewed). */
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        int e = errno;
        fprintf(stderr, // obs-ok:platform-primitive
            "[platform] %s:%d %s(): Cannot read elapsed time, even with the backup clock; check system clock support (errno=%d).\n",
            __FILE__, __LINE__, __func__, e);
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
#endif
}

#if !defined(_WIN32)
/* Milliseconds on `id`; false when the clock cannot be read. */
static bool clock_read_ms(clockid_t id, int64_t *ms)
{
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0)
        return false;
    *ms = (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
    return true;
}
#endif

int64_t clock_now_boottime_ms(void)
{
#if defined(_WIN32)
    /* Windows QPC counts time spent in standby and hibernation. */
    return qpc_now(1000ULL);
#else
    int64_t ms = 0;
#if defined(CLOCK_BOOTTIME)
    if (clock_read_ms(CLOCK_BOOTTIME, &ms))
        return ms;
#endif
    if (clock_read_ms(CLOCK_MONOTONIC, &ms))
        return ms;
    int e = errno;
    fprintf(stderr, // obs-ok:platform-primitive
        "[platform] %s:%d %s(): Cannot read time since startup; check system clock support (errno=%d).\n",
        __FILE__, __LINE__, __func__, e);
    return 0;
#endif
}

int64_t clock_thread_cpu_ns(void)
{
    /* MinGW implements CLOCK_THREAD_CPUTIME_ID over GetThreadTimes, whose
     * 15.625 ms scheduler-tick quantization makes sub-quantum work samples
     * pure noise (observed: a constant-time ratio test read lo=31.25 ms,
     * hi=15.62 ms — exact tick multiples — and failed on quantization, not
     * on any real timing divergence). The monotonic wall clock (QPC-backed)
     * is the only fine-grained time source on Windows, and the paired-median
     * callers absorb preemption jitter by design. */
#if defined(CLOCK_THREAD_CPUTIME_ID) && !defined(_WIN32)
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0)
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#endif
    /* No per-thread CPU clock available — fall back to the monotonic wall
     * clock. The work-ratio measurement is less preemption-robust on such a
     * platform but still functions. */
    return real_now_monotonic_ns(NULL);
}

void clock_set_default(const clock_iface_t *iface)
{
    if (!iface) {
        fprintf(stderr,
            "[platform] %s:%d %s(): refusing to install NULL clock iface\n",
            __FILE__, __LINE__, __func__);
        return;
    }
    atomic_store_explicit(&g_default, iface, memory_order_release);
}

void clock_reset_default(void)
{
    atomic_store_explicit(&g_default, &g_real_iface, memory_order_release);
}

void platform_clock_set_source(struct platform_clock_source *src)
{
    if (!src) {
        fprintf(stderr,
            "[platform] %s:%d %s(): refusing NULL — use platform_clock_clear_source\n",
            __FILE__, __LINE__, __func__);
        return;
    }
    atomic_store_explicit(&g_clock_source, src, memory_order_release);
}

void platform_clock_clear_source(void)
{
    atomic_store_explicit(&g_clock_source, NULL, memory_order_release);
}
