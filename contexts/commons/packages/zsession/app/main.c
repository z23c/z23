/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zsession/zsession.h"

#include <stdio.h>
#include <string.h>

static bool lobby_check(void)
{
    struct zsession_lobby lobby;
    size_t slot, recovered;
    return zsession_init(&lobby, 1, 50) && zsession_join(&lobby, 1, &slot) &&
           zsession_disconnect(&lobby, slot, 77, 100) &&
           zsession_reconnect(&lobby, 1, 77, 110, &recovered) && recovered == slot;
}

static bool voice_check(void)
{
    struct zsession_voice_slot slots[2];
    struct zsession_voice_jitter_buf buffer;
    int16_t input[ZSESSION_VOICE_FRAME_SAMPLES] = {1234}, output[ZSESSION_VOICE_FRAME_SAMPLES];
    return zsession_voice_jitter_init(&buffer, slots, 1, 2, 20000) &&
           zsession_voice_jitter_insert(&buffer, 1, 0, input) &&
           zsession_voice_jitter_pop(&buffer, output) == ZSESSION_VOICE_FRAME && output[0] == input[0] &&
           zsession_voice_ulaw_encode(0) == 0xff && zsession_voice_ulaw_decode(0xff) == 0;
}

static bool save_check(void)
{
    uint8_t data[] = {42}, save[ZPERSIST_HEADER_SIZE + 1];
    size_t len;
    struct zpersist_view view;
    return zpersist_pack(save, sizeof save, &len, 1, data, sizeof data) &&
           zpersist_unpack(save, len, &view) && view.payload_len == 1 && view.payload[0] == 42;
}

static bool liveops_check(void)
{
    struct zliveops_sample samples[2];
    struct zliveops_window window;
    struct zliveops_report report;
    uint32_t scratch[2];
    const struct zliveops_slo slo = {{100, 100, 100}, {200, 200, 200}, 0, 0};
    if (!zliveops_init(&window, samples, 2))
        return false;
    zliveops_record(&window, (struct zliveops_sample){100, 200, 0, 0});
    return zliveops_measure(&window, &slo, &slo, scratch, 2, &report) &&
           report.frame_us.p99 == 100 && report.grade == ZLIVEOPS_HEALTHY;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zsession selftest\n", stderr);
        return 2;
    }
    if (!lobby_check() || !voice_check() || !save_check() || !liveops_check()) {
        fputs("zsession selftest failed\n", stderr);
        return 1;
    }
    return puts("zsession selftest passed") < 0 || fflush(stdout) != 0;
}
