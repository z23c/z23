/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Press, release and cancel edges, hold times, the buffered press queue,
 * the coyote grace timer and the state digest.
 */
#include "zinput/zinput.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

zin_status zin_tracker_init(zin_tracker *t, uint64_t window_us)
{
    if (t == NULL)
        return ZIN_ERR_ARGS;
    memset(t, 0, sizeof *t);
    t->window_us = window_us;
    return ZIN_OK;
}

static void push_press(zin_tracker *t, unsigned action, uint64_t now_us)
{
    zin_event *e = &t->queue[t->head];
    e->time_us = now_us;
    e->action = (uint8_t)action;
    e->live = 1u;
    t->head = (t->head + 1u) % ZIN_QUEUE_MAX;
}

static void track_action(zin_tracker *t, unsigned a, uint64_t now_us)
{
    uint64_t bit = UINT64_C(1) << a;
    if (t->pressed & bit) {
        t->since_us[a] = now_us;
        push_press(t, a, now_us);
    }
    if ((t->down | t->released | t->cancelled) & bit)
        t->held_us[a] = now_us - t->since_us[a];
    else
        t->held_us[a] = 0u;
}

static bool frame_finite(const zin_frame *f)
{
    for (unsigned a = 0; a < ZIN_ACTION_MAX; ++a)
        if (!isfinite(f->x[a]) || !isfinite(f->y[a]))
            return false;
    return true;
}

zin_status zin_tracker_update(zin_tracker *t, const zin_frame *f,
                              uint64_t now_us)
{
    if (t == NULL || f == NULL)
        return ZIN_ERR_ARGS;
    if (!frame_finite(f))
        return ZIN_ERR_NONFINITE;
    if (now_us < t->now_us)
        return ZIN_ERR_TIME;
    uint64_t gone = t->down & ~f->down;
    t->pressed = f->down & ~t->down;
    t->released = gone & ~f->blocked;
    t->cancelled = gone & f->blocked;
    t->down = f->down;
    t->now_us = now_us;
    zin_buffer_flush(t, t->cancelled);
    for (unsigned a = 0; a < ZIN_ACTION_MAX; ++a)
        track_action(t, a, now_us);
    memcpy(t->x, f->x, sizeof t->x);
    memcpy(t->y, f->y, sizeof t->y);
    return ZIN_OK;
}

bool zin_buffer_consume(zin_tracker *t, unsigned action, uint64_t now_us)
{
    if (t == NULL || action >= ZIN_ACTION_MAX)
        return false;
    /* head is the oldest slot, so this walks oldest to newest. */
    for (uint32_t i = 0; i < ZIN_QUEUE_MAX; ++i) {
        zin_event *e = &t->queue[(t->head + i) % ZIN_QUEUE_MAX];
        if (!e->live || e->action != action)
            continue;
        if (now_us < e->time_us || now_us - e->time_us > t->window_us)
            continue;
        e->live = 0u;
        return true;
    }
    return false;
}

void zin_buffer_flush(zin_tracker *t, uint64_t action_mask)
{
    if (t == NULL)
        return;
    for (uint32_t i = 0; i < ZIN_QUEUE_MAX; ++i)
        if ((action_mask >> t->queue[i].action) & 1u)
            t->queue[i].live = 0u;
}

static uint64_t fold(uint64_t h, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        h ^= (v >> (8 * i)) & 0xffu;
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t fold_float(uint64_t h, float v)
{
    uint32_t bits;
    float z = v + 0.0f; /* -0 and +0 hash alike */
    memcpy(&bits, &z, sizeof bits);
    return fold(h, bits);
}

uint64_t zin_digest(const zin_tracker *t)
{
    if (t == NULL)
        return 0u;
    uint64_t h = UINT64_C(14695981039346656037);
    const uint64_t words[] = {t->now_us,   t->window_us, t->down,
                              t->pressed,  t->released,  t->cancelled,
                              t->head};
    for (size_t i = 0; i < sizeof words / sizeof words[0]; ++i)
        h = fold(h, words[i]);
    for (unsigned a = 0; a < ZIN_ACTION_MAX; ++a) {
        h = fold(h, t->since_us[a]);
        h = fold(h, t->held_us[a]);
        h = fold_float(h, t->x[a]);
        h = fold_float(h, t->y[a]);
    }
    for (uint32_t i = 0; i < ZIN_QUEUE_MAX; ++i) {
        h = fold(h, t->queue[i].time_us);
        h = fold(h, t->queue[i].action);
        h = fold(h, t->queue[i].live);
    }
    return h;
}

void zin_coyote_mark(zin_coyote *c, uint64_t now_us)
{
    if (c == NULL)
        return;
    c->mark_us = now_us;
    c->armed = true;
}

bool zin_coyote_take(zin_coyote *c, uint64_t now_us, uint64_t window_us)
{
    if (c == NULL || !c->armed || now_us < c->mark_us ||
        now_us - c->mark_us > window_us)
        return false;
    c->armed = false;
    return true;
}
