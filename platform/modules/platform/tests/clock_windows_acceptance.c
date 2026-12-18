/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Qualify the native Win32 clock, waitable timers and clock injection.
 */
#include "platform/clock.h"
#include "platform/time_compat.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

enum { call_count = 1000000, sleep_samples = 50, wall_samples = 32 };

static void require(bool ok, const char *message)
{
    if (ok)
        return;
    fprintf(stderr, "clock_win: %s\n", message);
    exit(EXIT_FAILURE);
}

static int64_t counter(void)
{
    LARGE_INTEGER ticks;
    require(QueryPerformanceCounter(&ticks), "QueryPerformanceCounter failed");
    return ticks.QuadPart;
}

static void check_monotonic(void)
{
    int64_t start = clock_now_monotonic_ns();
    require(start > 0, "monotonic clock returned a nonpositive value");
    int64_t previous = start;
    for (int i = 0; i < 10000; ++i) {
        int64_t now = clock_now_monotonic_ns();
        require(now >= previous, "monotonic clock moved backwards");
        previous = now;
    }
    require(previous > start, "monotonic clock did not advance during work");
    platform_sleep_ms(1);
    int64_t before = clock_now_monotonic_ns();
    require(before > previous, "monotonic clock did not advance during sleep");

    int64_t raw_us = clock_now_monotonic_raw_us();
    int64_t boot_ms = clock_now_boottime_ms();
    int64_t after = clock_now_monotonic_ns();
    /* Bracket the reads so scheduler pauses and unit truncation are harmless. */
    require(raw_us >= before / 1000 && raw_us <= after / 1000,
            "raw monotonic microseconds disagree with monotonic nanoseconds");
    require(boot_ms >= before / 1000000 && boot_ms <= after / 1000000,
            "boot milliseconds disagree with monotonic nanoseconds");
}

static void check_wall(int64_t frequency)
{
    int64_t previous_start = counter();
    int64_t previous = clock_now_wall_ms();
    /* January 2025 through December 2099, in Unix milliseconds. */
    require(previous >= INT64_C(1735689600000) && previous < INT64_C(4102444800000),
            "wall clock returned an implausible Unix timestamp");

    int64_t start = previous_start;
    int64_t minimum = INT64_MAX, maximum = 0;
    for (int collected = 0; collected < wall_samples;) {
        int64_t read_start = counter();
        int64_t now = clock_now_wall_ms();
        int64_t read_end = counter();
        require(read_end - start < 2 * frequency, "wall clock did not advance enough");
        int64_t step = now - previous;
        require(step >= 0, "wall clock moved backwards while polling");
        /* A scheduling gap can hide transitions between reads. */
        if (step > 0 && read_end - previous_start <= frequency / 1000) {
            if (step < minimum) minimum = step;
            if (step > maximum) maximum = step;
            ++collected;
        }
        previous_start = read_start;
        previous = now;
    }
    printf("wall step min=%" PRId64 " ms max=%" PRId64 " ms (%d transitions)\n",
           minimum, maximum, wall_samples);
    require(maximum <= 2, "wall clock step exceeded 2 ms");
}

static double call_ns(int64_t (*read_clock)(void), int64_t frequency)
{
    (void)read_clock();
    int64_t start = counter();
    for (int i = 0; i < call_count; ++i)
        (void)read_clock();
    return (double)(counter() - start) * 1e9 / frequency / call_count;
}

static int compare_ticks(const void *left, const void *right)
{
    int64_t a = *(const int64_t *)left;
    int64_t b = *(const int64_t *)right;
    return (a > b) - (a < b);
}

static double measure_sleep(int ms, int64_t frequency)
{
    int64_t ticks[sleep_samples];
    for (int i = 0; i < sleep_samples; ++i) {
        int64_t start = counter();
        platform_sleep_ms(ms);
        ticks[i] = counter() - start;
    }
    qsort(ticks, sleep_samples, sizeof(ticks[0]), compare_ticks);
    double to_ms = 1000.0 / frequency;
    double median = ((double)ticks[sleep_samples / 2 - 1] + ticks[sleep_samples / 2])
                    / 2.0 * to_ms;
    /* Use the nearest rank for the upper percentiles. */
    double p95 = ticks[(95 * sleep_samples + 99) / 100 - 1] * to_ms;
    double p99 = ticks[(99 * sleep_samples + 99) / 100 - 1] * to_ms;
    printf("sleep(%d) ms p50=%.6f p95=%.6f p99=%.6f\n", ms, median, p95, p99);
    return median;
}

static void check_sleep(int64_t frequency)
{
    double median_0 = measure_sleep(0, frequency);
    double median_neg = measure_sleep(-5, frequency);
    require(median_0 < 1.0, "zero sleep median at least 1 ms");
    require(median_neg < 1.0, "negative sleep median at least 1 ms");

    double median_1 = measure_sleep(1, frequency);
    double median_5 = measure_sleep(5, frequency);
    require(median_1 >= 0.8 && median_1 < 5.0, "1 ms sleep median outside [0.8, 5.0) ms");
    require(median_5 >= 4.8 && median_5 < 12.0, "5 ms sleep median outside [4.8, 12.0) ms");
}

struct clock_values {
    int64_t monotonic;
    int64_t wall;
};

static int64_t fixture_monotonic(void *user)
{
    return ((const struct clock_values *)user)->monotonic;
}

static int64_t fixture_wall(void *user)
{
    return ((const struct clock_values *)user)->wall;
}

static void check_injection(void)
{
    const clock_iface_t *real = clock_default();
    int64_t real_start = clock_now_monotonic_ns();
    struct clock_values from_default = {1234567, 1740000000000LL};
    struct clock_values from_source = {7654321, 1750000000};
    const clock_iface_t iface = {fixture_monotonic, fixture_wall, &from_default};
    struct platform_clock_source source = {fixture_monotonic, fixture_wall, &from_source};

    clock_set_default(&iface);
    require(clock_default() == &iface, "default clock interface was not installed");
    require(clock_now_monotonic_ns() == from_default.monotonic &&
            clock_now_wall_ms() == from_default.wall, "injected default was not read");

    platform_clock_set_source(&source);
    require(clock_now_monotonic_ns() == from_source.monotonic * 1000 &&
            clock_now_wall_ms() == from_source.wall * 1000, "source precedence or units are wrong");

    platform_clock_clear_source();
    require(clock_now_monotonic_ns() == from_default.monotonic &&
            clock_now_wall_ms() == from_default.wall, "clearing source did not restore the default");

    clock_reset_default();
    require(clock_default() == real && clock_now_monotonic_ns() >= real_start,
            "reset did not restore the native clock");
}

int main(void)
{
    DWORD before, after;
    require(GetProcessHandleCount(GetCurrentProcess(), &before), "initial handle count failed");

    LARGE_INTEGER frequency;
    require(QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0,
            "QueryPerformanceFrequency failed");
    check_monotonic();
    check_wall(frequency.QuadPart);
    double monotonic_ns = call_ns(clock_now_monotonic_ns, frequency.QuadPart);
    double wall_ns = call_ns(clock_now_wall_ms, frequency.QuadPart);
    printf("monotonic %.6f ns/call, wall %.6f ns/call\n", monotonic_ns, wall_ns);
    check_sleep(frequency.QuadPart);
    check_injection();

    require(GetProcessHandleCount(GetCurrentProcess(), &after), "final handle count failed");
    printf("handle delta = %" PRId64 "\n", (int64_t)after - before);
    require(after == before, "process handle count changed");
    return EXIT_SUCCESS;
}
