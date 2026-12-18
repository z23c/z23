/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static bool matches(double v, zag_condition c)
{
    switch (c.op) {
    case ZAG_LT: return v < c.value;
    case ZAG_LE: return v <= c.value;
    case ZAG_EQ: return v == c.value;
    case ZAG_NE: return v != c.value;
    case ZAG_GE: return v >= c.value;
    case ZAG_GT: return v > c.value;
    case ZAG_SET: return v != 0;
    case ZAG_CLEAR: return v == 0;
    }
    return false;
}

static bool accepts(const zag_runtime *r, const zag_transition *t)
{
    uint32_t state = r->state;
    while (state != t->from && state != ZAG_NONE)
        state = r->definition->states[state].parent;
    if (state == ZAG_NONE) return false;
    for (size_t i = 0; i < t->condition_count; ++i) {
        zag_condition c = t->conditions[i];
        if (!matches(r->values[c.param], c)) return false;
    }
    return true;
}

static const zag_transition *select_transition(const zag_runtime *r, double *exit)
{
    const zag_definition *d = r->definition;
    const zag_transition *best = nullptr;
    *exit = INFINITY;
    for (size_t i = 0; i < d->transition_count; ++i) {
        const zag_transition *t = &d->transitions[i];
        if (!accepts(r, t)) continue;
        if (t->exit_phase > r->phase)
            *exit = fmin(*exit, t->exit_phase);
        else if (!best || t->priority > best->priority)
            best = t;
    }
    return best;
}

static void consume(zag_runtime *r, const zag_transition *t)
{
    for (size_t i = 0; i < t->condition_count; ++i) {
        uint32_t param = t->conditions[i].param;
        if (r->definition->params[param] == ZAG_TRIGGER) r->values[param] = 0;
    }
}

static double entry_phase(const zag_runtime *r, uint32_t next_group)
{
    const zag_definition *d = r->definition;
    if (!next_group) return 0;
    if (d->states[r->state].sync_group == next_group) return r->phase - floor(r->phase);
    for (size_t i = 0; i < d->layer_count; ++i)
        if (d->layers[i].sync_group == next_group)
            return r->layer_phase[i] - floor(r->layer_phase[i]);
    return 0;
}

static bool play_target(zag_runtime *r, uint32_t state, zag_playback *incoming)
{
    uint32_t old = r->state;
    r->state = state;
    bool ok = zag_play(r, zag_query(r), incoming);
    r->state = old;
    return ok;
}

static bool enter(zag_runtime *r, const zag_transition *t, const zag_playback *outgoing,
                  zag_playback *incoming)
{
    const zag_definition *d = r->definition;
    uint32_t group = d->states[t->to].sync_group;
    double phase = entry_phase(r, group);
    zp_joint old[ZSK_MAX_BONES], old_next[ZSK_MAX_BONES];
    zp_joint target[ZSK_MAX_BONES], target_next[ZSK_MAX_BONES];
    if (!play_target(r, t->to, incoming)) return false;
    /* The outgoing derivative includes any correction from the interrupted fade. */
    double interval = 0x1p-12/fmax(1, fmax(outgoing->rate, incoming->rate));
    if (t->duration && (!zag_base(r, outgoing, 0, old) ||
                        !zag_base(r, outgoing, interval, old_next)))
        return false;
    r->state = t->to;
    r->phase = phase;
    r->fade_duration = 0;
    r->fade_time = 0;
    r->interruptible = t->interruptible;
    if (t->duration) {
        if (!zag_base(r, incoming, 0, target) ||
            !zag_base(r, incoming, interval, target_next))
            return false;
        for (uint32_t i = 0; i < d->bone_count; ++i)
            zag_inertia_start(r->inertia[i], old[i], old_next[i], target[i], target_next[i],
                              interval);
    }
    for (size_t i = 0; i < d->layer_count; ++i)
        if (group && d->layers[i].sync_group == group)
            r->layer_phase[i] = phase;
    r->fade_duration = t->duration;
    consume(r, t);
    return true;
}

static bool emit(zag_events *out, zag_event event)
{
    if (out->count == out->capacity) return false;
    size_t i = out->count++;
    while (i && (out->events[i-1].time > event.time ||
           (out->events[i-1].time == event.time && out->events[i-1].track > event.track))) {
        out->events[i] = out->events[i-1];
        --i;
    }
    out->events[i] = event;
    return true;
}

typedef struct { double first, last, rate, offset, span; bool loop; } crossing;

static bool report(zag_events *out, const zag_marker *markers, size_t n,
                   crossing c, uint32_t track)
{
    for (size_t i = 0; i < n; ++i) {
        double phase = markers[i].phase;
        double cycle = c.loop ? floor(c.first) : 0;
        double at = cycle + phase;
        if (c.loop && at <= c.first) at = ++cycle + phase;
        while (at > c.first && at <= c.last) {
            double time = fmin(c.span, (at-c.first)/c.rate);
            if (!emit(out, (zag_event){c.offset+time, markers[i].id, track}))
                return false;
            if (!c.loop) break;
            at = ++cycle + phase;
        }
    }
    return true;
}

static double layer_rate(const zag_runtime *r, size_t index)
{
    const zag_definition *d = r->definition;
    const zag_layer *l = &d->layers[index];
    if (l->sync_group)
        for (size_t i = 0; i < index; ++i)
            if (d->layers[i].sync_group == l->sync_group)
                return 1/d->clips[d->layers[i].clip].duration;
    return 1/d->clips[l->clip].duration;
}

static enum zcontract_err advance_layers(zag_runtime *r, crossing base, zag_events *events)
{
    const zag_definition *d = r->definition;
    uint32_t group = d->states[r->state].sync_group;
    for (size_t i = 0; i < d->layer_count; ++i) {
        const zag_layer *l = &d->layers[i];
        const zag_clip *clip = &d->clips[l->clip];
        double rate = layer_rate(r, i);
        double first = r->layer_phase[i];
        crossing c = {first, first + base.span*rate, rate, base.offset, base.span, clip->loop};
        if (group && l->sync_group == group) c = base;
        if (!c.loop) c.last = fmin(c.last, 1);
        if (!(c.last <= 0x1p40)) return ZCONTRACT_OVERFLOW;
        if (r->values[l->weight_param] > 0 &&
            !report(events, clip->markers, clip->marker_count, c, (uint32_t)i+1))
            return ZCONTRACT_CAPACITY;
        r->layer_phase[i] = c.last;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err advance_segment(zag_runtime *r, const zag_playback *p,
                                          crossing c, zag_events *events)
{
    if (!c.loop) c.last = fmin(c.last, 1);
    if (!(c.last <= 0x1p40)) return ZCONTRACT_OVERFLOW;
    if (!report(events, p->markers, p->marker_count, c, 0)) return ZCONTRACT_CAPACITY;
    enum zcontract_err error = advance_layers(r, c, events);
    if (error) return error;
    r->phase = c.last;
    double left = r->fade_duration-r->fade_time;
    r->fade_time = c.span >= left ? r->fade_duration : r->fade_time+c.span;
    return ZCONTRACT_OK;
}

static bool transition(zag_runtime *r, const zag_transition *t,
                       bool first, zag_playback *p)
{
    zag_playback old = *p;
    if (first && r->has_pose && !zag_play(r, r->last_query, &old)) return false;
    return enter(r, t, &old, p);
}

enum zcontract_err zag_advance(zag_runtime *r, double dt, zag_events *events,
                               zag_playback *p)
{
    if (!zag_play(r, zag_query(r), p)) return ZCONTRACT_OUT_OF_RANGE;
    unsigned transitions = 0;
    double elapsed = 0, remaining = dt;
    for (;;) {
        double wait, exit = INFINITY;
        if (!r->interruptible && r->fade_time < r->fade_duration) {
            wait = r->fade_duration-r->fade_time;
        } else {
            const zag_transition *t = select_transition(r, &exit);
            if (t) {
                if (++transitions > ZAG_MAX_TRANSITIONS_PER_STEP) return ZCONTRACT_CORRUPT;
                if (!transition(r, t, elapsed == 0 && transitions == 1, p))
                    return ZCONTRACT_OUT_OF_RANGE;
                continue;
            }
            wait = (exit-r->phase)/p->rate;
        }
        if (remaining == 0) return ZCONTRACT_OK;
        double span = fmin(wait, remaining);
        double end = isfinite(exit) && wait <= remaining ? exit : r->phase+span*p->rate;
        crossing c = {r->phase, end, p->rate, elapsed, span, p->loop};
        enum zcontract_err error = advance_segment(r, p, c, events);
        if (error) return error;
        elapsed += span;
        remaining -= span;
    }
}
