/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_GAME_RUNTIME_H
#define SKY_COMBAT_GAME_RUNTIME_H
#include <stdbool.h>
#include <stdint.h>

enum sky_game_visual_domain {
    SKY_VISUAL_SPEED = 1,
    SKY_VISUAL_WORLD,
    SKY_VISUAL_SHAKE
};

/* One game process/session. Agent time advances only at an accepted tick;
 * interactive time delegates to raylib (a fixed-step QA run uses ticks too). Reseed after fixed-layout world init. */
void sky_game_runtime_begin(bool agent, uint32_t seed);
void sky_game_runtime_reseed(void);
/* Fixed-step QA run (after begin): seed both RNG streams and drive the tick
 * clock, one sky_game_runtime_tick per frame, so time is ticks / 60. */
void sky_game_runtime_fix_step(void);
void sky_game_runtime_tick(void);
void sky_game_runtime_enable_ticks(void);
bool sky_game_runtime_agent(void);
uint64_t sky_game_runtime_ticks(void);
double sky_game_runtime_time(void);

/* Inclusive range, pure keyed sample: never touches libc/raylib RNG state.
 * Interactive cosmetics use a real-time 60 Hz bucket instead of agent ticks. */
int sky_game_visual_sample(uint32_t domain, uint32_t index, int minimum, int maximum);

void sky_game_metrics_reset(void);
void sky_game_metrics_record(float work_ms, float input_ms, float interval_ms, bool external_input);
void sky_game_metrics_report(void);

/* Bound software-renderer worker threads when launched under a finite
 * address-space limit so high-core hosts stay inside confinement. */
void sky_game_runtime_bound_sw_threads(void);
#endif
