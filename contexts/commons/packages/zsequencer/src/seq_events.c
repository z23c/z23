/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Camera-cut, performance and dialogue events: validation, scrubbing and
 * half-open window firing. */
#include "zseq_internal.h"

static int event_check(const zseq_event *e, double duration)
{
    if ((unsigned)e->kind > (unsigned)ZSEQ_TRIGGER_FX) return ZSEQ_ERR_ARGS;
    if (!isfinite(e->start) || e->start < 0.0 || !(e->start < duration))
        return ZSEQ_ERR_VALUE;
    if (!isfinite(e->duration) || e->duration < 0.0 ||
        !(e->start + e->duration <= duration))
        return ZSEQ_ERR_VALUE;
    if (!isfinite(e->fade) || e->fade < 0.0) return ZSEQ_ERR_VALUE;
    if (memchr(e->text, '\0', sizeof e->text) == NULL) return ZSEQ_ERR_VALUE;
    return ZSEQ_OK;
}

int zseq_events_check(const zseq_event *events, uint32_t count, double duration)
{
    if (count > ZSEQ_MAX_EVENTS) return ZSEQ_ERR_CAPACITY;
    if (count != 0u && events == NULL) return ZSEQ_ERR_ARGS;
    double previous = 0.0;
    for (uint32_t i = 0; i < count; ++i) {
        const int rc = event_check(&events[i], duration);
        if (rc != ZSEQ_OK) return rc;
        if (events[i].start < previous) return ZSEQ_ERR_ORDER;
        previous = events[i].start;
    }
    return ZSEQ_OK;
}

/* Index of the camera cut in force at `time`, or -1. */
static int32_t cut_at(const zseq_sequence *s, double time)
{
    int32_t found = -1;
    for (uint32_t i = 0; i < s->event_count && s->events[i].start <= time; ++i)
        if (s->events[i].kind == ZSEQ_CAMERA_CUT) found = (int32_t)i;
    return found;
}

static bool interval_active(const zseq_event *e, double time)
{
    return e->kind != ZSEQ_CAMERA_CUT && e->start <= time &&
           time < e->start + e->duration;
}

int zseq_events_active(const zseq_sequence *s, double time, uint32_t *indices,
                       uint32_t capacity, uint32_t *count)
{
    if (s == NULL || count == NULL || (capacity != 0u && indices == NULL))
        return ZSEQ_ERR_ARGS;
    int rc = zseq_events_check(s->events, s->event_count, s->duration);
    if (rc != ZSEQ_OK) return rc;
    if (!zseq_time_in(s, time)) return ZSEQ_ERR_VALUE;
    const size_t bytes = (size_t)capacity * sizeof *indices;
    if (zseq_aliases_sequence(s, indices, bytes) ||
        zseq_aliases_sequence(s, count, sizeof *count) ||
        zseq_overlaps(indices, bytes, count, sizeof *count))
        return ZSEQ_ERR_ALIAS;
    const int32_t cut = cut_at(s, time);
    uint32_t found[ZSEQ_MAX_EVENTS];
    uint32_t n = 0u;
    for (uint32_t i = 0; i < s->event_count; ++i)
        if ((int32_t)i == cut || interval_active(&s->events[i], time))
            found[n++] = i;
    if (n > capacity) return ZSEQ_ERR_CAPACITY;
    if (n != 0u) memcpy(indices, found, (size_t)n * sizeof *found);
    *count = n;
    return ZSEQ_OK;
}

int zseq_camera_at(const zseq_sequence *s, double time, zseq_shot *out)
{
    if (s == NULL || out == NULL) return ZSEQ_ERR_ARGS;
    const int rc = zseq_events_check(s->events, s->event_count, s->duration);
    if (rc != ZSEQ_OK) return rc;
    if (!zseq_time_in(s, time)) return ZSEQ_ERR_VALUE;
    if (zseq_aliases_sequence(s, out, sizeof *out)) return ZSEQ_ERR_ALIAS;
    zseq_shot shot = { s->default_camera, s->default_camera, 1.0, cut_at(s, time) };
    if (shot.event_index >= 0) {
        const zseq_event *cut = &s->events[shot.event_index];
        const int32_t before = shot.event_index - 1;
        for (int32_t i = before; i >= 0; --i)
            if (s->events[i].kind == ZSEQ_CAMERA_CUT) {
                shot.prev_camera = s->events[i].value;
                break;
            }
        shot.camera = cut->value;
        if (time - cut->start < cut->fade)
            shot.blend = (time - cut->start) / cut->fade;
    }
    *out = shot;
    return ZSEQ_OK;
}

static int sink_push(zseq_sink *sink, uint32_t index, double time)
{
    if (sink->count >= sink->capacity) return ZSEQ_ERR_CAPACITY;
    sink->items[sink->count].event_index = index;
    sink->items[sink->count].time = time;
    ++sink->count;
    return ZSEQ_OK;
}

int zseq_fire_forward(const zseq_sequence *s, zseq_span span, zseq_sink *sink)
{
    for (uint32_t i = 0; i < s->event_count; ++i) {
        const double t = s->events[i].start;
        const bool after = t > span.from || (span.include_from && t == span.from);
        if (!after || t > span.to) continue;
        const int rc = sink_push(sink, i, t);
        if (rc != ZSEQ_OK) return rc;
    }
    return ZSEQ_OK;
}

/* [to, from), latest first. */
int zseq_fire_backward(const zseq_sequence *s, zseq_span span, zseq_sink *sink)
{
    for (uint32_t i = s->event_count; i-- > 0u;) {
        const double t = s->events[i].start;
        if (t >= span.from || t < span.to) continue;
        const int rc = sink_push(sink, i, t);
        if (rc != ZSEQ_OK) return rc;
    }
    return ZSEQ_OK;
}
