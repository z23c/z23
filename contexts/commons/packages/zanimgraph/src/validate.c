/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

static bool rigid(zanim_trs p)
{
    double n = (double)p.r.x*p.r.x + (double)p.r.y*p.r.y +
               (double)p.r.z*p.r.z + (double)p.r.w*p.r.w;
    return isfinite(p.t.x) && isfinite(p.t.y) && isfinite(p.t.z) &&
           isfinite(n) && fabs(n - 1) < 1e-5 &&
           p.s.x == 1 && p.s.y == 1 && p.s.z == 1;
}

static bool markers_valid(const zag_marker *markers, size_t n)
{
    if (n && !markers) return false;
    double last = 0;
    for (size_t i = 0; i < n; ++i) {
        double phase = markers[i].phase;
        if (!(phase > last && phase <= 1)) return false;
        last = phase;
    }
    return true;
}

static bool channel_valid(zanim_channel ch, float duration)
{
    if (!ch.keys || !ch.count) return false;
    float last = -1;
    for (uint32_t i = 0; i < ch.count; ++i) {
        zanim_key k = ch.keys[i];
        if (!(k.time >= 0 && k.time > last && k.time <= duration) || !rigid(k.pose))
            return false;
        last = k.time;
    }
    return true;
}

static bool clip_valid(const zag_definition *d, const zag_clip *c)
{
    if (!c->channels || !(c->duration > 0 && c->duration <= FLT_MAX) ||
        (float)c->duration == 0 || !markers_valid(c->markers, c->marker_count))
        return false;
    for (uint32_t i = 0; i < d->bone_count; ++i)
        if (!channel_valid(c->channels[i], (float)c->duration)) return false;
    return true;
}

static bool param_is(const zag_definition *d, uint32_t id, zag_param_type type)
{
    return id < d->param_count && d->params[id] == type;
}

static bool blend_valid(const zag_definition *d, const zag_state *s)
{
    if (!s->points || !s->samples || s->sample_count > ZAG_MAX_SAMPLES ||
        !param_is(d, s->x_param, ZAG_FLOAT) || !param_is(d, s->y_param, ZAG_FLOAT))
        return false;
    for (size_t i = 0; i < s->sample_count; ++i)
        if (s->samples[i] >= d->clip_count || !d->clips[s->samples[i]].loop)
            return false;
    double weights[ZAG_MAX_SAMPLES];
    return zp_weights(s->points, s->sample_count, s->points[0], s->space,
                      weights, ZAG_MAX_SAMPLES);
}

static bool state_valid(const zag_definition *d, const zag_state *s, size_t index)
{
    /* Parents precede descendants, so inheritance cannot form a cycle. */
    if (s->parent != ZAG_NONE && s->parent >= index) return false;
    if (s->sample_count)
        return blend_valid(d, s) && markers_valid(s->markers, s->marker_count);
    if (s->clip >= d->clip_count || s->marker_count) return false;
    return !s->sync_group || d->clips[s->clip].loop;
}

static bool condition_valid(const zag_definition *d, zag_condition c)
{
    if (!isfinite(c.value) || c.param >= d->param_count) return false;
    if (d->params[c.param] == ZAG_FLOAT) return c.op >= ZAG_LT && c.op <= ZAG_GT;
    if (d->params[c.param] == ZAG_TRIGGER) return c.op == ZAG_SET;
    return c.op == ZAG_SET || c.op == ZAG_CLEAR;
}

static bool transition_valid(const zag_definition *d, const zag_transition *t)
{
    if (t->from >= d->state_count || t->to >= d->state_count ||
        !isfinite(t->duration) || t->duration < 0 ||
        (t->exit_phase != -1 && !(t->exit_phase >= 0 && t->exit_phase <= 1)) ||
        (t->condition_count && !t->conditions))
        return false;
    for (size_t i = 0; i < t->condition_count; ++i)
        if (!condition_valid(d, t->conditions[i])) return false;
    return true;
}

static bool layer_valid(const zag_definition *d, const zag_layer *l)
{
    double mask[ZSK_MAX_BONES];
    return l->clip < d->clip_count && param_is(d, l->weight_param, ZAG_FLOAT) &&
           (!l->sync_group || d->clips[l->clip].loop) &&
           zp_mask(l->mask, d->bone_count, mask, ZSK_MAX_BONES);
}

static bool dimensions(const zag_definition *d)
{
    return d && d->bones && d->bone_count && d->bone_count <= ZSK_MAX_BONES &&
           d->clips && d->clip_count && d->clip_count <= UINT32_MAX &&
           d->states && d->state_count && d->state_count <= UINT32_MAX &&
           d->initial < d->state_count;
}

static bool tables(const zag_definition *d)
{
    return (!d->transition_count || d->transitions) &&
           (!d->param_count || d->params) && d->param_count <= ZAG_MAX_PARAMS &&
           (!d->layer_count || d->layers) && d->layer_count <= ZAG_MAX_LAYERS;
}

static enum zcontract_err validate_assets(const zag_definition *d)
{
    if (zanim_validate_skeleton(d->bones, d->bone_count)) return ZCONTRACT_OUT_OF_RANGE;
    for (uint32_t i = 0; i < d->bone_count; ++i)
        if (!rigid(d->bones[i].bind)) return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < d->param_count; ++i)
        if (d->params[i] < ZAG_FLOAT || d->params[i] > ZAG_TRIGGER)
            return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < d->clip_count; ++i)
        if (!clip_valid(d, &d->clips[i])) return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zag_validate(const zag_definition *d)
{
    if (!dimensions(d) || !tables(d)) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = validate_assets(d);
    if (error) return error;
    for (size_t i = 0; i < d->state_count; ++i)
        if (!state_valid(d, &d->states[i], i)) return ZCONTRACT_OUT_OF_RANGE;
    for (size_t i = 0; i < d->transition_count; ++i)
        if (!transition_valid(d, &d->transitions[i])) return ZCONTRACT_OUT_OF_RANGE;
    for (size_t i = 0; i < d->layer_count; ++i)
        if (!layer_valid(d, &d->layers[i])) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}
