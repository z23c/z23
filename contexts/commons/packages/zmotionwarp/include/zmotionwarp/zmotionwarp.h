/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMOTIONWARP_H
#define ZMOTIONWARP_H

#include <stddef.h>

enum { ZMW_DIM = 27, ZMW_BLOCK = 16 };
/* Three (x,z,forward_x,forward_z) samples at 0.2, 0.4 and 0.6 seconds,
   left and right foot xyz positions, their xyz velocities, hip xyz velocity. */
typedef struct { double v[ZMW_DIM]; } zmw_features;
typedef struct {
    zmw_features mean, inverse_sigma, weight;
} zmw_metric;
typedef struct {
    zmw_features low, high, poses[ZMW_BLOCK];
} zmw_block;
typedef struct {
    zmw_block *blocks;
    size_t capacity, count;
    zmw_metric metric;
} zmw_db;
typedef struct { size_t index, evaluated; double cost; } zmw_match;

/* Capacity counts blocks. Treat initialized storage as private. */
bool zmw_init(zmw_db *db, zmw_block *storage, size_t capacity, const zmw_metric *metric);
bool zmw_append(zmw_db *db, const zmw_features *raw);
bool zmw_search(const zmw_db *db, const zmw_features *raw, zmw_match *out);

typedef struct { double x, y, z; } zmw_vec;
typedef struct { double w, x, y, z; } zmw_quat;
typedef struct {
    zmw_vec position, velocity;
    zmw_quat rotation;
    zmw_vec angular;
} zmw_pose;

/* World velocities, radians and seconds. Incoming is sampled at the cut,
   current is the same clip at elapsed time. Output may replace any input. */
bool zmw_blend(const zmw_pose *outgoing, const zmw_pose *incoming,
               const zmw_pose *current, double rate, double elapsed, zmw_pose *out);

typedef struct { zmw_vec position; double yaw; } zmw_root;
/* Phase in [0,1]. Heading modulo 2 pi increases from +x toward +z. */
bool zmw_warp(const zmw_root *start, const zmw_root *end, const zmw_root *target,
              const zmw_root *sample, double phase, zmw_root *out);
#endif
