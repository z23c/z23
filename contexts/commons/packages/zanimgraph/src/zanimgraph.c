/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

enum zcontract_err zag_init(zag_runtime *r, const zag_definition *d)
{
    if (!r) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = zag_validate(d);
    if (error) return error;
    *r = (zag_runtime){.definition = d, .state = d->initial};
    return ZCONTRACT_OK;
}

static enum zcontract_err check_param(const zag_runtime *r, uint32_t param, zag_param_type type)
{
    if (!r || !r->definition) return ZCONTRACT_INVALID_ARG;
    if (param >= r->definition->param_count) return ZCONTRACT_OUT_OF_RANGE;
    if (r->definition->params[param] != type) return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zag_set_float(zag_runtime *r, uint32_t param, double value)
{
    if (!isfinite(value)) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = check_param(r, param, ZAG_FLOAT);
    if (error) return error;
    const zag_definition *d = r->definition;
    if (value < 0 || value > 1)
        for (size_t i = 0; i < d->layer_count; ++i)
            if (d->layers[i].weight_param == param) return ZCONTRACT_OUT_OF_RANGE;
    r->values[param] = value;
    return ZCONTRACT_OK;
}

enum zcontract_err zag_set_bool(zag_runtime *r, uint32_t param, bool value)
{
    enum zcontract_err error = check_param(r, param, ZAG_BOOL);
    if (!error) r->values[param] = value;
    return error;
}

enum zcontract_err zag_set_trigger(zag_runtime *r, uint32_t param)
{
    enum zcontract_err error = check_param(r, param, ZAG_TRIGGER);
    if (!error) r->values[param] = 1;
    return error;
}

typedef struct { const void *ptr; size_t bytes; } range;

static bool overlaps(range a, range b)
{
    uintptr_t x = (uintptr_t)a.ptr, y = (uintptr_t)b.ptr;
    return x <= y ? y-x < a.bytes : x-y < b.bytes;
}

static bool disjoint(const zag_runtime *r, const zag_output *o, size_t n)
{
    size_t events = o->event_capacity < ZAG_MAX_EVENTS ? o->event_capacity : ZAG_MAX_EVENTS;
    range buffers[] = {
        {r, sizeof(*r)}, {o, sizeof(*o)}, {o->local, n*sizeof(*o->local)},
        {o->world, n*sizeof(*o->world)}, {o->palette, n*sizeof(*o->palette)},
        {o->events, events*sizeof(*o->events)}
    };
    for (size_t i = 1; i < sizeof(buffers)/sizeof(*buffers); ++i)
        for (size_t j = 0; j < i; ++j)
            if (overlaps(buffers[i], buffers[j])) return false;
    return true;
}

static enum zcontract_err check_output(const zag_runtime *r, const zag_output *o)
{
    if (!o || !o->local || !o->world || !o->palette || !o->events)
        return ZCONTRACT_INVALID_ARG;
    uint32_t n = r->definition->bone_count;
    if (o->bone_capacity < n || !o->event_capacity) return ZCONTRACT_CAPACITY;
    if (!disjoint(r, o, n)) return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zag_step(zag_runtime *r, double dt, zag_output *o)
{
    if (!r || !r->definition || !isfinite(dt) || dt < 0) return ZCONTRACT_INVALID_ARG;
    if (r->state >= r->definition->state_count) return ZCONTRACT_OUT_OF_RANGE;
    enum zcontract_err error = check_output(r, o);
    if (error) return error;

    zag_runtime next = *r;
    zag_events events;
    events.count = 0;
    events.capacity = o->event_capacity < ZAG_MAX_EVENTS ? o->event_capacity : ZAG_MAX_EVENTS;
    zag_playback play = {0};
    error = zag_advance(&next, dt, &events, &play);
    if (error) return error;

    zp_joint pose[ZSK_MAX_BONES];
    zanim_trs local[ZSK_MAX_BONES], world[ZSK_MAX_BONES];
    zsk_bone palette[ZSK_MAX_BONES];
    next.last_query = zag_query(&next);
    next.has_pose = true;
    if (!zag_base(&next, &play, 0, pose) || !zag_layers(&next, pose) ||
        !zag_palette(next.definition, pose, local, world, palette))
        return ZCONTRACT_OUT_OF_RANGE;

    size_t n = next.definition->bone_count;
    memcpy(o->local, local, n*sizeof(*local));
    memcpy(o->world, world, n*sizeof(*world));
    memcpy(o->palette, palette, n*sizeof(*palette));
    memcpy(o->events, events.events, events.count*sizeof(*events.events));
    o->event_count = events.count;
    *r = next;
    return ZCONTRACT_OK;
}
