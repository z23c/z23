/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVE_INTERNAL_H
#define ZVE_INTERNAL_H

#include "zvkexec/zvkexec.h"
#include <stddef.h>

uint64_t zve_fnv_bytes(uint64_t hash, const void *data, size_t size);
void zve_sha3_256(const void *data, size_t size, uint8_t out[32]);
bool zve_range_valid(uint32_t begin, uint32_t count, uint32_t total);
uint64_t zve_pass_stage(zve_pass_kind kind);
bool zve_usage_read(zve_usage usage);
bool zve_usage_write(zve_usage usage);
bool zve_command_valid(const zve_command *command);
bool zve_cpu_reset(zve_cpu_device *cpu, const zve_graph *graph);
bool zve_cpu_begin(zve_cpu_device *cpu, const zve_graph *graph, uint32_t pass);
bool zve_cpu_bind(zve_cpu_device *cpu, const zve_pso_desc *desc);
bool zve_cpu_draw(zve_cpu_device *cpu, const zve_draw_indexed *draw);
bool zve_cpu_dispatch(zve_cpu_device *cpu, const zve_dispatch *dispatch);
bool zve_cpu_barrier(zve_cpu_device *cpu, const zve_barrier *barrier);
bool zve_cpu_end(zve_cpu_device *cpu, uint32_t pass);
bool zve_cpu_timestamp(zve_cpu_device *cpu, uint32_t query, uint64_t *ticks);
bool zve_raster_draw(zve_cpu_device *cpu, const zve_draw_indexed *draw);

#endif
