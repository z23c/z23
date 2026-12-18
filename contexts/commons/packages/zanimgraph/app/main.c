/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"

int main(void)
{
    static const char *const states[STATES] = {"IDLE", "LOCOMOTION", "JUMP", "LAND"};
    scenario_tracks tracks;
    scenario_make_tracks(&tracks);
    zag_definition definition = scenario_definition(&tracks);
    zag_runtime runtime;
    if (zag_init(&runtime, &definition) != 0) {
        fputs("Animation graph initialization failed.\n", stderr);
        return 1;
    }

    scenario_frame frame;
    zag_output out = scenario_output(&frame);
    uint64_t digest = UINT64_C(14695981039346656037);
    for (unsigned tick = 0; tick < TICKS; ++tick) {
        uint32_t previous = runtime.state;
        if (!scenario_drive(&runtime, tick, true) ||
            zag_step(&runtime, scenario_dt, &out) != 0) {
            fprintf(stderr, "Animation graph step failed at tick %u.\n", tick);
            return 1;
        }
        if (tick == 0 || runtime.state != previous)
            printf("tick %3u  %s\n", tick, states[runtime.state]);
        if (tick == 25)
            printf("tick %3u  WAVE arm rotation z %.3f, BREATHE chest height %.3f\n",
                   tick, (double)frame.local[ARM].r.z, (double)frame.local[CHEST].t.y);
        for (size_t e = 0; e < out.event_count; ++e)
            printf("tick %3u  %s at %.6f s\n", tick,
                   out.events[e].id == FOOT_LEFT ? "left foot" : "right foot",
                   tick * scenario_dt + out.events[e].time);
        digest = scenario_digest(digest, &runtime, &out);
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
