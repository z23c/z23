/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Context layers resolve by "claims". Each frame every control gets the
 * smallest claim of any active binding on it: context * 2 + 1 for an engaged
 * chord, context * 2 + 2 for anything else. A binding reads a control only
 * if the claim is its own, and a button only if it also held that claim when
 * it went down.
 *
 * A chord is armed when its key goes down while the modifier is held, and
 * stays armed until either is let go. Armed chords claim last, highest
 * priority first, and take both buttons or neither.
 */
#include "zinput/zinput.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    uint16_t button[ZIN_BUTTON_MAX];
    uint16_t axis[ZIN_AXIS_MAX];
} claims;

static bool raw_down(const uint64_t bits[2], unsigned b)
{
    return (bits[b / 64u] >> (b % 64u)) & 1u;
}

static uint16_t claim_of(const zin_binding *b)
{
    unsigned plain = b->kind == ZIN_BIND_CHORD ? 1u : 2u;
    return (uint16_t)(b->context * 2u + plain);
}

static void take(uint16_t *slot, uint16_t claim)
{
    if (*slot == 0u || claim < *slot)
        *slot = claim;
}

static bool is_active(const zin_map *m, const zin_binding *b)
{
    return (m->active & zin_ctx_bit((zin_context)b->context)) != 0u;
}


static bool is_armed(const zin_map *m, uint32_t i)
{
    return raw_down(m->armed, i);
}

/* Follow the physical chord state of every binding, active or not. */
static void arm_chords(zin_map *m, const zin_raw *raw)
{
    for (uint32_t i = 0; i < m->bind_count; ++i) {
        const zin_binding *b = &m->binds[i];
        if (b->kind != ZIN_BIND_CHORD)
            continue;
        uint64_t bit = UINT64_C(1) << (i % 64u);
        if (!raw_down(raw->buttons, b->code) ||
            !raw_down(raw->buttons, b->modifier))
            m->armed[i / 64u] &= ~bit;
        else if (!raw_down(m->prev, b->code))
            m->armed[i / 64u] |= bit;
    }
}

static bool outranked(uint16_t slot, uint16_t claim)
{
    return slot != 0u && slot < claim;
}

static void claim_chord(const zin_map *m, claims *c, uint32_t i)
{
    const zin_binding *b = &m->binds[i];
    uint16_t claim = claim_of(b);
    if (!is_armed(m, i))
        return;
    if (raw_down(m->prev, b->code) && m->owner[b->code] != claim)
        return;
    if (outranked(c->button[b->code], claim) ||
        outranked(c->button[b->modifier], claim))
        return;
    take(&c->button[b->code], claim);
    take(&c->button[b->modifier], claim);
}

static void claim_binding(claims *c, const zin_binding *b)
{
    uint16_t claim = claim_of(b);
    switch (b->kind) {
    case ZIN_BIND_BUTTON:
        take(&c->button[b->code], claim);
        break;
    case ZIN_BIND_CHORD:
        break; /* claim_chords, after every other claim is known */
    case ZIN_BIND_STICK:
        take(&c->axis[b->modifier], claim);
        take(&c->axis[b->code], claim);
        break;
    default:
        take(&c->axis[b->code], claim);
        break;
    }
}

static void claim_chords(const zin_map *m, claims *c)
{
    for (unsigned ctx = 0; ctx < ZIN_CTX_COUNT; ++ctx)
        for (uint32_t i = 0; i < m->bind_count; ++i) {
            const zin_binding *b = &m->binds[i];
            if (b->kind == ZIN_BIND_CHORD && b->context == ctx &&
                is_active(m, b))
                claim_chord(m, c, i);
        }
}

/* Record the claim of each newly pressed button; forget released ones. */
static void latch_owners(zin_map *m, const claims *c, const zin_raw *raw)
{
    for (unsigned i = 0; i < ZIN_BUTTON_MAX; ++i) {
        if (!raw_down(raw->buttons, i))
            m->owner[i] = 0u;
        else if (!raw_down(m->prev, i))
            m->owner[i] = c->button[i];
    }
    m->prev[0] = raw->buttons[0];
    m->prev[1] = raw->buttons[1];
}

static void emit(zin_frame *f, unsigned action, float x, float y)
{
    float have = f->x[action] * f->x[action] + f->y[action] * f->y[action];
    if (x * x + y * y > have) {
        f->x[action] = x;
        f->y[action] = y;
    }
    f->down |= UINT64_C(1) << action;
}

static void read_button(const zin_map *m, uint32_t i, const claims *c,
                        const zin_raw *raw, zin_frame *f)
{
    const zin_binding *b = &m->binds[i];
    bool chord = b->kind == ZIN_BIND_CHORD;
    if (!raw_down(raw->buttons, b->code))
        return;
    if (chord && !raw_down(raw->buttons, b->modifier))
        return;
    uint16_t claim = claim_of(b);
    bool mine = is_active(m, b) && c->button[b->code] == claim &&
                m->owner[b->code] == claim;
    if (chord)
        mine = mine && is_armed(m, i) && c->button[b->modifier] == claim;
    if (mine)
        emit(f, b->action, 1.0f, 0.0f);
    else
        f->blocked |= UINT64_C(1) << b->action;
}

static void read_analog(const zin_map *m, const zin_binding *b,
                        const claims *c, const zin_raw *raw, zin_frame *f)
{
    const zin_curve *curve = &m->curves[b->curve];
    bool stick = b->kind == ZIN_BIND_STICK;
    float x = 0.0f, y = 0.0f;
    /* Curve and values were validated before this point. */
    if (stick)
        (void)zin_stick_apply(curve, raw->axes[b->code],
                              raw->axes[b->modifier], &x, &y);
    else
        (void)zin_axis_apply(curve, raw->axes[b->code], &x);
    if (x == 0.0f && y == 0.0f)
        return;
    uint16_t claim = claim_of(b);
    bool mine = is_active(m, b) && c->axis[b->code] == claim &&
                (!stick || c->axis[b->modifier] == claim);
    if (mine)
        emit(f, b->action, x, y);
    else
        f->blocked |= UINT64_C(1) << b->action;
}

zin_status zin_map_evaluate(zin_map *m, const zin_raw *raw, zin_frame *out)
{
    if (out == NULL)
        return ZIN_ERR_ARGS;
    memset(out, 0, sizeof *out);
    if (m == NULL || raw == NULL)
        return ZIN_ERR_ARGS;
    for (unsigned i = 0; i < ZIN_AXIS_MAX; ++i)
        if (!isfinite(raw->axes[i]))
            return ZIN_ERR_NONFINITE;
    arm_chords(m, raw);
    claims c = {0};
    for (uint32_t i = 0; i < m->bind_count; ++i)
        if (is_active(m, &m->binds[i]))
            claim_binding(&c, &m->binds[i]);
    claim_chords(m, &c);
    latch_owners(m, &c, raw);
    for (uint32_t i = 0; i < m->bind_count; ++i) {
        const zin_binding *b = &m->binds[i];
        if (b->kind == ZIN_BIND_BUTTON || b->kind == ZIN_BIND_CHORD)
            read_button(m, i, &c, raw, out);
        else
            read_analog(m, b, &c, raw, out);
    }
    return ZIN_OK;
}
