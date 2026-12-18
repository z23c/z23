/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRM_SWEEP_H
#define ZRM_SWEEP_H
#include "internal.h"

typedef struct {
    zrm_output *out;
    const zrm_segment_desc *desc;
    const ztr_grid *terrain;
    zs_table table;
    zrm_crossings cross;
    double length;
    uint32_t segment;
    size_t first_lane, inner_count, count;
    bool at_start, at_end;
} zrm_sweep_state;

typedef struct {
    zrm_row a, b;
    double curb_a, curb_b;
    size_t row_index;
    zrm_structure structure;
    bool crossing;
} zrm_band;

bool zrm_cross_section(const zrm_sweep_state *s, const zrm_band *band);
bool zrm_structure_faces(const zrm_sweep_state *s, const zrm_band *band);
#endif
