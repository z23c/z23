/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAG_INTERNAL_H
#define ZAG_INTERNAL_H

#include "zanimgraph/zanimgraph.h"

typedef struct {
    double rate;
    bool loop;
    double weights[ZAG_MAX_SAMPLES];
    const zag_marker *markers;
    size_t marker_count;
} zag_playback;

typedef struct {
    zag_event events[ZAG_MAX_EVENTS];
    size_t count, capacity;
} zag_events;

enum zcontract_err zag_validate(const zag_definition *d);
zp_point zag_query(const zag_runtime *r);
bool zag_play(const zag_runtime *r, zp_point query, zag_playback *play);
bool zag_base(const zag_runtime *r, const zag_playback *p, double dt, zp_joint *out);
bool zag_layers(const zag_runtime *r, zp_joint *pose);
bool zag_palette(const zag_definition *d, const zp_joint *pose, zanim_trs *local,
                 zanim_trs *world, zsk_bone *out);
bool zag_inertia_apply(const zp_motion start[6], double duration, double time,
                       zp_joint *joint);
void zag_inertia_start(zp_motion start[6], zp_joint old, zp_joint next_old,
                       zp_joint target, zp_joint next_target, double interval);
enum zcontract_err zag_advance(zag_runtime *r, double dt, zag_events *events,
                               zag_playback *play);

#endif
