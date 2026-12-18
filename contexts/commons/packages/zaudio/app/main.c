/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zaudio package selftest CLI. */

#include "zaudio/zaudio.h"

#include <stdio.h>
#include <string.h>

static int selftest_audio(void)
{
    float samples[128];
    float output[256];
    zaudio_mixer mixer;
    zaudio_clip_t clip;
    zaudio_voice_t voice;
    if (!zaudio_gen_sine(samples, 128, 48000, 440.0f, 0.25f) ||
        !zaudio_mixer_init(&mixer, 48000)) {
        fputs("zaudio: setup failed\n", stderr);
        return 1;
    }
    clip = zaudio_add_clip(&mixer, samples, 128, 1, 48000);
    voice = zaudio_play(&mixer, clip, 1.0f, 1.0f, false);
    if (!voice || !zaudio_mix_stereo(&mixer, output, 128) ||
        zaudio_voice_active(&mixer, voice)) {
        fputs("zaudio: one-shot mixing invariant failed\n", stderr);
        return 1;
    }
    return 0;
}

static int selftest_input(void)
{
    struct zinput_frame frames[2];
    zinput_recorder log;
    zinput_state state, replay;
    if (!zinput_init(&state) || !zinput_init(&replay) ||
        !zinput_bind_key(&state, 0, 32) || !zinput_bind_key(&replay, 0, 32) ||
        !zinput_recorder_init(&log, frames, 2)) {
        fputs("zaudio: input setup failed\n", stderr);
        return 1;
    }
    for (uint64_t tick = 1; tick <= 2; tick++) {
        zinput_begin_frame(&state);
        if (!zinput_feed_key(&state, 32, tick == 1) ||
            !zinput_record_frame(&log, tick, &state) ||
            !zinput_replay_tick(&log, tick, &replay)) {
            fputs("zaudio: input replay failed\n", stderr);
            return 1;
        }
    }
    if (zinput_down(&replay, 0) || !zinput_released(&replay, 0) ||
        zinput_log_checksum(&log) == 0) {
        fputs("zaudio: input edge invariant failed\n", stderr);
        return 1;
    }
    return 0;
}

static int selftest_spatial(void)
{
    static float samples[480], output[960];
    static float delay[ZAUD_MAX_VOICES * 64];
    static zaud_bus bus;
    zaud_source source = {.pcm = samples, .frames = 480,
                          .sample_rate_hz = 48000, .position = {2, 0, 0},
                          .distance = {1, 50, 1}, .gain = 1.0f, .loop = true};
    if (!zaudio_gen_sine(samples, 480, 48000, 500.0f, 0.5f) ||
        !zaud_bus_init(&bus, 48000, delay, sizeof delay / sizeof *delay) ||
        !zaud_bus_start(&bus, &source) ||
        !zaud_bus_render(&bus, output, 480) ||
        zaud_digest(output, 960) == 0) {
        fputs("zaudio: spatial bus invariant failed\n", stderr);
        return 1;
    }
    return 0;
}

static int selftest(void)
{
    if (selftest_audio() || selftest_input() || selftest_spatial())
        return 1;
    return puts("zaudio selftest: ok") < 0 ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fputs("usage: zaudio selftest\n", stderr);
    return 2;
}
