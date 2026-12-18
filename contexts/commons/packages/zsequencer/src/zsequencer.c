/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Sequence validation and the deterministic playback controller. */
#include <float.h>

#include "zseq_internal.h"

bool zseq_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    if (a == NULL || b == NULL || a_bytes == 0u || b_bytes == 0u) return false;
    const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_bytes : x - y < b_bytes;
}

static bool aliases_tracks(const zseq_sequence *s, const void *out, size_t n)
{
    /* Bounded and NULL-safe: queries reach here before full validation. */
    for (uint32_t i = 0; s->curves != NULL && i < s->curve_count &&
                         i < ZSEQ_MAX_TRACKS; ++i)
        if (zseq_overlaps(out, n, s->curves[i].keys,
                          (size_t)s->curves[i].count * sizeof(zseq_key)))
            return true;
    for (uint32_t i = 0; s->xforms != NULL && i < s->xform_count &&
                         i < ZSEQ_MAX_TRACKS; ++i)
        if (zseq_overlaps(out, n, s->xforms[i].keys,
                          (size_t)s->xforms[i].count * sizeof(zseq_xform_key)))
            return true;
    return false;
}

bool zseq_aliases_sequence(const zseq_sequence *s, const void *out, size_t n)
{
    return zseq_overlaps(out, n, s, sizeof *s) ||
           zseq_overlaps(out, n, s->curves,
                         (size_t)s->curve_count * sizeof *s->curves) ||
           zseq_overlaps(out, n, s->xforms,
                         (size_t)s->xform_count * sizeof *s->xforms) ||
           zseq_overlaps(out, n, s->events,
                         (size_t)s->event_count * sizeof *s->events) ||
           aliases_tracks(s, out, n);
}

bool zseq_time_in(const zseq_sequence *s, double time)
{
    return isfinite(time) && time >= 0.0 && time <= s->duration;
}

static int tracks_check(const zseq_sequence *s)
{
    if (s->curve_count > ZSEQ_MAX_TRACKS || s->xform_count > ZSEQ_MAX_TRACKS)
        return ZSEQ_ERR_CAPACITY;
    if ((s->curve_count != 0u && s->curves == NULL) ||
        (s->xform_count != 0u && s->xforms == NULL))
        return ZSEQ_ERR_ARGS;
    for (uint32_t i = 0; i < s->curve_count; ++i) {
        const int rc = zseq_curve_check(&s->curves[i]);
        if (rc != ZSEQ_OK) return rc;
    }
    for (uint32_t i = 0; i < s->xform_count; ++i) {
        const int rc = zseq_xform_check(&s->xforms[i]);
        if (rc != ZSEQ_OK) return rc;
    }
    return ZSEQ_OK;
}

int zseq_sequence_validate(const zseq_sequence *s)
{
    if (s == NULL) return ZSEQ_ERR_ARGS;
    if (!isfinite(s->duration) || !(s->duration > 0.0)) return ZSEQ_ERR_VALUE;
    const int rc = tracks_check(s);
    if (rc != ZSEQ_OK) return rc;
    return zseq_events_check(s->events, s->event_count, s->duration);
}

int zseq_player_init(zseq_player *player, const zseq_sequence *sequence)
{
    if (player == NULL) return ZSEQ_ERR_ARGS;
    const int rc = zseq_sequence_validate(sequence);
    if (rc != ZSEQ_OK) return rc;
    if (zseq_aliases_sequence(sequence, player, sizeof *player))
        return ZSEQ_ERR_ALIAS;
    *player = (zseq_player){ .sequence = sequence, .speed = 1.0,
                             .mode = ZSEQ_ONCE, .bounce = 1,
                             .start_pending = 1u };
    return ZSEQ_OK;
}

static bool player_ready(const zseq_player *p)
{
    return p != NULL && p->sequence != NULL;
}

int zseq_play(zseq_player *player)
{
    if (!player_ready(player)) return ZSEQ_ERR_ARGS;
    player->playing = 1u;
    return ZSEQ_OK;
}

int zseq_pause(zseq_player *player)
{
    if (!player_ready(player)) return ZSEQ_ERR_ARGS;
    player->playing = 0u;
    return ZSEQ_OK;
}

int zseq_set_mode(zseq_player *player, zseq_mode mode)
{
    if (!player_ready(player) || (unsigned)mode > (unsigned)ZSEQ_PING_PONG)
        return ZSEQ_ERR_ARGS;
    player->mode = mode;
    player->bounce = 1;
    return ZSEQ_OK;
}

int zseq_set_speed(zseq_player *player, double speed)
{
    if (!player_ready(player)) return ZSEQ_ERR_ARGS;
    if (!isfinite(speed) || fabs(speed) > ZSEQ_MAX_SPEED) return ZSEQ_ERR_VALUE;
    player->speed = speed;
    return ZSEQ_OK;
}

int zseq_seek(zseq_player *player, double time)
{
    if (!player_ready(player)) return ZSEQ_ERR_ARGS;
    if (!zseq_time_in(player->sequence, time)) return ZSEQ_ERR_VALUE;
    player->time = time;
    player->time_error = 0.0;
    player->start_pending = time == 0.0 ? 1u : 0u;
    return ZSEQ_OK;
}

/* The playhead is time + time_error, so frame-sized steps do not drift. */
static void advance(zseq_player *p, double step)
{
    const double sum = p->time + step, part = sum - p->time;
    p->time_error += (p->time - (sum - part)) + (step - part);
    p->time = sum + p->time_error;
    p->time_error -= p->time - sum;
}

static void land(zseq_player *p, double time)
{
    p->time = time;
    p->time_error = 0.0;
}

/* Play forward by up to *left seconds, stopping at the end of the timeline.
 * `over` is how far the step runs past the edge, remainder included. */
static int pass_forward(zseq_player *p, double *left, zseq_sink *sink)
{
    const double end = p->sequence->duration;
    const double from = p->time;
    const double over = (*left - (end - from)) + p->time_error;
    const bool include = p->start_pending != 0u;
    if (over >= 0.0) land(p, end);
    else advance(p, *left);
    const zseq_span span = { from, p->time, include };
    const int rc = zseq_fire_forward(p->sequence, span, sink);
    if (rc != ZSEQ_OK) return rc;
    p->start_pending = 0u;
    *left = over > 0.0 ? over : 0.0;
    if (over < 0.0) return ZSEQ_OK;
    if (p->mode == ZSEQ_ONCE) { p->playing = 0u; *left = 0.0; }
    else if (p->mode == ZSEQ_PING_PONG) p->bounce = -p->bounce;
    else { p->time = 0.0; p->start_pending = 1u; }
    return ZSEQ_OK;
}

/* A loop wraps only once play would go past zero, not on arriving there. */
static int pass_backward(zseq_player *p, double *left, zseq_sink *sink)
{
    const double from = p->time;
    const double over = (*left - from) - p->time_error;
    if (over >= 0.0) land(p, 0.0);
    else advance(p, -*left);
    const zseq_span span = { from, p->time, false };
    const int rc = zseq_fire_backward(p->sequence, span, sink);
    if (rc != ZSEQ_OK) return rc;
    if (from > 0.0) p->start_pending = 0u;
    *left = over > 0.0 ? over : 0.0;
    if (over < 0.0) return ZSEQ_OK;
    if (p->mode == ZSEQ_ONCE) { p->playing = 0u; *left = 0.0; }
    else if (p->mode == ZSEQ_PING_PONG) p->bounce = -p->bounce;
    else if (over > 0.0) p->time = p->sequence->duration;
    return ZSEQ_OK;
}

/* Whether a step of `delta` reaches more than ZSEQ_MAX_PASSES loop edges.
 * One division, with slack for rounding: subtracting the duration pass by
 * pass drifts, and 6.3 over 0.7 would count 8 edges instead of 9. */
static bool too_many_passes(const zseq_player *p, double delta)
{
    if (p->mode == ZSEQ_ONCE) return false; /* stops at its first edge */
    const double end = p->sequence->duration;
    const bool forward = p->speed * p->bounce > 0.0;
    /* Distance already covered in the current pass. */
    const double done = forward ? p->time + p->time_error
                                : (end - p->time) - p->time_error;
    const double reached =
        floor((done + delta) / end * (1.0 + 16.0 * DBL_EPSILON));
    return reached - (done >= end ? 1.0 : 0.0) > (double)ZSEQ_MAX_PASSES;
}

static int run_passes(zseq_player *p, double delta, zseq_sink *sink)
{
    const double direction = p->speed < 0.0 ? -1.0 : 1.0;
    if (too_many_passes(p, delta)) return ZSEQ_ERR_VALUE;
    double left = delta;
    do {
        const bool forward = direction * p->bounce > 0.0;
        const int rc = forward ? pass_forward(p, &left, sink)
                               : pass_backward(p, &left, sink);
        if (rc != ZSEQ_OK) return rc;
    } while (left > 0.0);
    return ZSEQ_OK;
}

static bool outputs_alias(const zseq_player *p, const zseq_fired *fired,
                          size_t bytes, const uint32_t *count)
{
    return zseq_aliases_sequence(p->sequence, fired, bytes) ||
           zseq_aliases_sequence(p->sequence, count, sizeof *count) ||
           zseq_aliases_sequence(p->sequence, p, sizeof *p) ||
           zseq_overlaps(fired, bytes, p, sizeof *p) ||
           zseq_overlaps(count, sizeof *count, p, sizeof *p) ||
           zseq_overlaps(fired, bytes, count, sizeof *count);
}

int zseq_update(zseq_player *player, double dt, zseq_fired *fired,
                uint32_t capacity, uint32_t *count)
{
    if (!player_ready(player) || count == NULL ||
        (capacity != 0u && fired == NULL))
        return ZSEQ_ERR_ARGS;
    if (!isfinite(dt) || dt < 0.0) return ZSEQ_ERR_VALUE;
    if (outputs_alias(player, fired, (size_t)capacity * sizeof *fired, count))
        return ZSEQ_ERR_ALIAS;
    if (!player->playing || player->speed == 0.0) { *count = 0u; return ZSEQ_OK; }
    const double delta = dt * fabs(player->speed);
    if (!isfinite(delta)) return ZSEQ_ERR_VALUE;
    /* Dry run on a copy first so a failure writes nothing. */
    zseq_fired staged[ZSEQ_MAX_EVENTS];
    const uint32_t room = capacity < ZSEQ_MAX_EVENTS ? capacity : ZSEQ_MAX_EVENTS;
    zseq_sink sink = { staged, room, 0u };
    zseq_player next = *player;
    const int rc = run_passes(&next, delta, &sink);
    if (rc != ZSEQ_OK) return rc;
    if (sink.count != 0u) memcpy(fired, staged, (size_t)sink.count * sizeof *fired);
    *player = next;
    *count = sink.count;
    return ZSEQ_OK;
}
