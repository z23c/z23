/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFRAMELOOP_INTERNAL_H
#define ZFRAMELOOP_INTERNAL_H

#include "zframeloop/zframeloop.h"

uint64_t zfl_sat_add(uint64_t a, uint64_t b);
uint64_t zfl_sat_mul(uint64_t a, uint64_t b);
void zfl_account_stage(struct zframeloop *loop, enum zframeloop_stage stage,
                       const struct zframeloop_measurement *measurement);
void zfl_governor(struct zframeloop *loop);
void zfl_digest_init(struct zframeloop *loop);
void zfl_digest_frame_start(struct zframeloop *loop, uint64_t delta_ns,
                            uint64_t steps, uint64_t dropped);
void zfl_digest_stage(struct zframeloop *loop, enum zframeloop_stage stage,
                      uint64_t tick, bool succeeded);
void zfl_digest_frame_end(struct zframeloop *loop);

#endif
