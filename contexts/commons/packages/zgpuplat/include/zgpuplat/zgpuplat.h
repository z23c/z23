// SPDX-License-Identifier: Apache-2.0
#ifndef ZGPUPLAT_H
#define ZGPUPLAT_H
#include <stdint.h>

typedef enum {
    ZGPL_API_YDOWN_Z01, ZGPL_API_YUP_Z01_A256,
    ZGPL_API_YUP_Z01_A64, ZGPL_API_CPU_REF, ZGPL_API_COUNT
} zgpl_api;

typedef struct {
    bool ndc_y_flip, depth_zero_to_one, origin_top_left;
    unsigned alignment, descriptors, push_bytes, attachments, frames_in_flight;
} zgpl_profile;

typedef struct { double m[4][4]; } zgpl_matrix;
typedef struct { double x, y, z; } zgpl_point;

const zgpl_profile *zgpl_backend(zgpl_api api);
// Row-major matrix times column vector. Canonical near = 1, far = 0.
bool zgpl_adapt(zgpl_api api, const zgpl_matrix *canonical, zgpl_matrix *native);
// Converts native viewport coordinates to top-left pixels and unit depth.
bool zgpl_project(zgpl_api api, const zgpl_matrix *native, const zgpl_point *world,
                  uint32_t width, uint32_t height, zgpl_point *pixel);

typedef enum { ZGPL_BEGIN, ZGPL_BIND, ZGPL_PUSH, ZGPL_DRAW, ZGPL_END } zgpl_op;
// Argument is attachment count, descriptor slot, byte count, vertex count or zero.
// Only BIND takes a byte offset. Each binding represents one uniform buffer.
typedef struct { zgpl_op op; uint32_t arg; uint64_t offset; } zgpl_command;
enum { ZGPL_CAPACITY = 64 };
typedef struct { unsigned count; zgpl_command commands[ZGPL_CAPACITY]; } zgpl_stream;
typedef struct { uint64_t submitted, completed; } zgpl_queue;

bool zgpl_encode(zgpl_stream *stream, zgpl_command command);
bool zgpl_validate(const zgpl_stream *stream);
bool zgpl_submit(zgpl_queue *queue, const zgpl_stream *stream);

typedef struct {
    unsigned percent, cooldown, shadow, volumetric, lod_bias;
    unsigned load, deviation, calm; // Governor filter state.
    bool hot;
} zgpl_quality;

zgpl_quality zgpl_full(void);
bool zgpl_step(zgpl_quality *quality, double gpu_ms, double budget_ms, double pressure);
uint64_t zgpl_digest(const zgpl_quality *quality);
bool zgpl_qualify(void);
#endif
