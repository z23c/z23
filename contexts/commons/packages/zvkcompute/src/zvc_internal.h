/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVC_INTERNAL_H
#define ZVC_INTERNAL_H

#include <zvkcompute/zvkcompute.h>

static inline uint64_t zvc_bit(unsigned id)
{
    return UINT64_C(1) << id;
}

static inline bool zvc_power_of_two(uint64_t value)
{
    return value != 0 && (value & (value - 1)) == 0;
}

typedef struct {
    const zvc_graph *graph;
    const zvc_config *config;
    zvc_workspace *work;
    zvc_plan *plan;
} zvc_compile_state;

zvc_result zvc_barriers(const zvc_compile_state *state, uint64_t live, bool emit);
zvc_result zvc_pack_heap(const zvc_compile_state *state);

#endif
