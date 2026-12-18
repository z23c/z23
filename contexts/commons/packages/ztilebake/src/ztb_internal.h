/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTB_INTERNAL_H
#define ZTB_INTERNAL_H

#include "ztilebake/ztilebake.h"
#include <stdbool.h>

#define ZTB_STATE_TAG UINT64_C(0x7a74626b31)

typedef struct {
    const void *data;
    size_t bytes;
} ztb_span;

typedef struct {
    size_t targets;
    size_t output_elements;
    size_t units;
    size_t staged_elements;
    uint64_t chunks;
    uint32_t tile_elements;
    uint32_t lightmap_tiles;
} ztb_measure;

ztb_status ztb_measure_job(const ztb_job *job, ztb_measure *measure);
bool ztb_key_equal(const ztb_key *a, const ztb_key *b);
bool ztb_ready(const ztb_bake *bake);
bool ztb_overlap(const void *a, size_t an, const void *b, size_t bn);
bool ztb_any_overlap(const ztb_span *spans, size_t count);
bool ztb_state_aliases(const ztb_bake *bake, const void *data, size_t size);
bool ztb_plan_matches(const ztb_bake *bake);
uint64_t ztb_hash_bytes(uint64_t hash, const void *data, size_t size);
uint64_t ztb_hash_u64(uint64_t hash, uint64_t value);
uint64_t ztb_hash_double(uint64_t hash, double value);
uint64_t ztb_hash_job(uint64_t hash, const ztb_job *job);

/* Direct sky and lights, plus one cosine-weighted diffuse bounce. */
void ztb_transport(const struct ztb_scene *scene, uint64_t *rng,
                   const double p[3], const double n[3], const float albedo[3],
                   float rough, const float emissive[3], double rgb[3]);

#endif
