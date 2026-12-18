/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPERCEPTION_H
#define ZPERCEPTION_H

#include <stddef.h>
#include <stdint.h>

enum { ZPER_SIGHT = 1, ZPER_SOUND = 2, ZPER_CAPACITY = 32 };

typedef struct {
    float pos[3], forward[3], max_range_m;
    double horizontal_half_rad, vertical_half_rad;
    float min_audible_db, ref_m, wall_loss_db;
} zper_observer;

typedef struct {
    float min[3], max[3];
    bool solid;
} zper_aabb;

typedef struct {
    uint64_t entity_id, tags;
    float pos[3], src_db;
} zper_stimulus;

typedef struct {
    uint64_t entity_id;
    double distance_m;
} zper_match;

typedef struct {
    uint64_t entity_id;
    float last_pos[3];
    unsigned modality;
    double confidence;
    float last_seen_s;
} zper_observation;

typedef struct {
    zper_observation entries[ZPER_CAPACITY];
    size_t head, count;
} zper_memory;

/* Positions are right-handed, +Z up. Boxes are closed, segment ends open. */
bool zper_can_see(const zper_observer *observer, const float target[3],
                  const zper_aabb *walls, size_t n);
bool zper_can_hear(const zper_observer *observer, const float target[3],
                   float src_db, const zper_aabb *walls, size_t n);

/* Any tag may match. All required modality bits must pass. */
size_t zper_query_semantic(const zper_observer *observer,
                           const zper_stimulus *items, size_t count,
                           const zper_aabb *walls, size_t n,
                           uint64_t tag_mask, float radius_m, unsigned required,
                           zper_match *out, size_t capacity);

/* Start with zeroed memory. Failed mutations preserve existing observations. */
bool zper_mem_record(zper_memory *memory, zper_observation observation);
bool zper_mem_tick(zper_memory *memory, float dt, float half_life_s, double min_conf);
bool zper_mem_query(const zper_memory *memory, uint64_t entity_id, zper_observation *out);

#endif
