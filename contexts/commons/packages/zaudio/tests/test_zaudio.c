/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zaudio and zinput behavioral tests and real-time benchmark. */

#include "zaudio/zaudio.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int failures;

static void expect(bool condition, const char *name)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

#include "zaudio_mixer_cases.h"
#include "zaudio_input_cases.h"
#include "zaudio_spatial_cases.h"

static double benchmark_now_ms(void)
{
#ifdef _WIN32
    return (double)clock() * 1000.0 / CLOCKS_PER_SEC;
#else
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return -1.0;
    return (double)now.tv_sec * 1000.0 + (double)now.tv_nsec / 1000000.0;
#endif
}

static void benchmark_64_voices(void)
{
    static float mono[256];
    static float stereo[512];
    static float output[48000 * 2];
    zaudio_mixer mixer;
    expect(zaudio_gen_sine(mono, 256, 48000, 440.0f, 0.2f),
           "benchmark waveform");
    for (size_t i = 0; i < 256; i++) {
        stereo[i * 2] = mono[i];
        stereo[i * 2 + 1] = mono[i];
    }
    expect(zaudio_mixer_init(&mixer, 48000), "benchmark mixer init");
    zaudio_clip_t clip = zaudio_add_clip(&mixer, stereo, 256, 2, 48000);
    for (uint32_t i = 0; i < ZAUDIO_MAX_VOICES; i++) {
        float pitch = 0.5f + (float)(i % 8) * 0.125f;
        zaudio_voice_t voice = zaudio_play(&mixer, clip, 0.02f, pitch, true);
        expect(voice != 0, "benchmark voice starts");
        expect(zaudio_voice_set_spatial(&mixer, voice,
                                        (float)((int)i % 9 - 4),
                                        (float)((int)i % 3 - 1),
                                        -2.0f - (float)(i % 5), 1.0f, 100.0f),
               "benchmark voice spatialized");
    }
    double start = benchmark_now_ms();
    expect(start >= 0.0, "benchmark start clock");
    expect(zaudio_mix_stereo(&mixer, output, 48000), "benchmark 48000-frame mix");
    double end = benchmark_now_ms();
    expect(end >= start, "benchmark end clock");
    double elapsed_ms = end - start;
    if (elapsed_ms <= 0.0)
        elapsed_ms = 0.001;
    fprintf(stderr, "benchmark: 64 active spatial stereo voices x 48000 frames: "
            "%.3f ms (%.1fx realtime)\n", elapsed_ms, 1000.0 / elapsed_ms);
    for (size_t i = 0; i < 48000 * 2; i++)
        expect(isfinite(output[i]) && output[i] >= -1.0f && output[i] <= 1.0f,
               "benchmark output bounded");
}

int main(void)
{
    test_generators();
    test_clip_validation();
    test_voice_lifetime_and_handles();
    test_spatial_and_stereo();
    test_resampling_and_limiter();
    test_input_edges_and_axes();
    test_input_recording();
    test_spatial_engine();
    benchmark_64_voices();
    if (failures) {
        fprintf(stderr, "zaudio: %d test failure(s)\n", failures);
        return 1;
    }
    puts("zaudio: all tests passed");
    return 0;
}
