/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTR_INTERNAL_H
#define ZTR_INTERNAL_H

#include "ztransit/ztransit.h"
#include <math.h>

#define ZTR_TIME_MAX 1000000000.0
#define ZTR_INTERVAL_MIN 0.000001

bool ztr_time(double seconds);
bool ztr_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool ztr_output(const ztr_state *state, const void *out, size_t size);
size_t ztr_find_stop(const ztr_config *config, uint32_t id);
size_t ztr_find_line(const ztr_config *config, uint32_t id);
size_t ztr_find_vehicle(const ztr_state *state, uint32_t id);
size_t ztr_find_call(const ztr_line *line, uint32_t id);
size_t ztr_visits(const ztr_line *line);
size_t ztr_call_index(const ztr_line *line, size_t visit);
size_t ztr_follow(const ztr_line *line, size_t visit);
bool ztr_shuttle_reaches(const ztr_line *line, size_t visit, size_t destination);
double ztr_travel(const ztr_line *line, size_t visit);
double ztr_offset(const ztr_line *line, size_t visit);
uint64_t ztr_slot_count(const ztr_line *line);
double ztr_slot_time(const ztr_line *line, uint64_t slot, double *headway);

#endif
