/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMGRAPH_H
#define ZANIMGRAPH_H

#include "zanim/zanim.h"
#include "zcontract/zcontract.h"
#include "zposeblend/zposeblend.h"
#include "zskinmesh/zskinmesh.h"

#define ZAG_NONE UINT32_MAX
#define ZAG_MAX_PARAMS 64
#define ZAG_MAX_LAYERS 8
#define ZAG_MAX_SAMPLES 32
#define ZAG_MAX_EVENTS 256
#define ZAG_MAX_TRANSITIONS_PER_STEP 16

typedef enum { ZAG_FLOAT, ZAG_BOOL, ZAG_TRIGGER } zag_param_type;
typedef enum { ZAG_LT, ZAG_LE, ZAG_EQ, ZAG_NE, ZAG_GE, ZAG_GT,
               ZAG_SET, ZAG_CLEAR } zag_op;

typedef struct { double phase; uint32_t id; } zag_marker;
typedef struct {
    const zanim_channel *channels; /* One nonempty channel per bone. */
    double duration;
    bool loop;
    const zag_marker *markers; /* Strictly ascending normalized phases in (0, 1]. */
    size_t marker_count;
} zag_clip;

typedef struct {
    uint32_t parent, clip, sync_group; /* ZAG_NONE parent means root. */
    const uint32_t *samples;         /* Blend clip indices, all looping. */
    const zp_point *points;
    size_t sample_count;            /* Zero selects clip. */
    zp_space space;
    uint32_t x_param, y_param;
    const zag_marker *markers;     /* Shared timeline for a blend state. */
    size_t marker_count;
} zag_state;

typedef struct { uint32_t param; zag_op op; double value; } zag_condition;
typedef struct {
    uint32_t from, to;
    int priority;
    double duration, exit_phase;   /* -1 means ungated; otherwise [0, 1]. */
    bool interruptible;
    const zag_condition *conditions; /* Conjunction. */
    size_t condition_count;
} zag_transition;

typedef struct {
    uint32_t clip, weight_param, sync_group;
    const zp_bone *mask; /* One entry per bone. */
    bool additive;      /* Extract the delta from the local bind pose. */
} zag_layer;

typedef struct {
    const zanim_bone *bones;
    uint32_t bone_count;
    const zag_clip *clips;
    size_t clip_count;
    const zag_state *states;
    size_t state_count;
    const zag_transition *transitions;
    size_t transition_count;
    const zag_layer *layers;
    size_t layer_count;
    const zag_param_type *params;
    size_t param_count;
    uint32_t initial;
} zag_definition;

typedef struct {
    const zag_definition *definition;
    uint32_t state;
    double phase;
    /* Runtime storage. Use the API to modify it. */
    double values[ZAG_MAX_PARAMS], layer_phase[ZAG_MAX_LAYERS];
    double fade_duration, fade_time;
    bool interruptible;
    bool has_pose;
    zp_point last_query;
    zp_motion inertia[ZSK_MAX_BONES][6];
} zag_runtime;

typedef struct { double time; uint32_t id, track; } zag_event;
typedef struct {
    zanim_trs *local, *world;
    zsk_bone *palette;
    size_t bone_capacity;
    zag_event *events;
    size_t event_capacity, event_count;
} zag_output;

/* Definition and backing arrays stay immutable and live until reinitialization. */
enum zcontract_err zag_init(zag_runtime *runtime, const zag_definition *definition);
enum zcontract_err zag_set_float(zag_runtime *runtime, uint32_t param, double value);
enum zcontract_err zag_set_bool(zag_runtime *runtime, uint32_t param, bool value);
enum zcontract_err zag_set_trigger(zag_runtime *runtime, uint32_t param);

/* Runtime and output ranges must be disjoint. On error they stay unchanged.
 * Event time is relative to this step. Track 0 is base, layer i uses i + 1. */
enum zcontract_err zag_step(zag_runtime *runtime, double dt, zag_output *output);

#endif
