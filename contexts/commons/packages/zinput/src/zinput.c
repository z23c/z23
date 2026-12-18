/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Map and raw-sample setup: curves, bindings, active contexts and buttons.
 */
#include "zinput/zinput.h"

#include <stddef.h>
#include <string.h>

uint32_t zin_ctx_bit(zin_context ctx)
{
    return UINT32_C(1) << (unsigned)ctx;
}

zin_status zin_map_init(zin_map *m)
{
    if (m == NULL)
        return ZIN_ERR_ARGS;
    memset(m, 0, sizeof *m);
    m->active = zin_ctx_bit(ZIN_CTX_GLOBAL_UI) | zin_ctx_bit(ZIN_CTX_ON_FOOT);
    return ZIN_OK;
}

zin_status zin_map_add_curve(zin_map *m, const zin_curve *c, uint8_t *index)
{
    if (index == NULL)
        return ZIN_ERR_ARGS;
    *index = 0u;
    if (m == NULL || !zin_curve_valid(c))
        return ZIN_ERR_ARGS;
    if (m->curve_count >= ZIN_CURVE_MAX)
        return ZIN_ERR_FULL;
    *index = (uint8_t)m->curve_count;
    m->curves[m->curve_count++] = *c;
    return ZIN_OK;
}

static bool binding_valid(const zin_map *m, const zin_binding *b)
{
    if (b->context >= ZIN_CTX_COUNT || b->action >= ZIN_ACTION_MAX)
        return false;
    switch (b->kind) {
    case ZIN_BIND_BUTTON:
        return b->code < ZIN_BUTTON_MAX;
    case ZIN_BIND_CHORD:
        return b->code < ZIN_BUTTON_MAX && b->modifier < ZIN_BUTTON_MAX &&
               b->code != b->modifier;
    case ZIN_BIND_AXIS:
        return b->code < ZIN_AXIS_MAX && b->curve < m->curve_count;
    case ZIN_BIND_STICK:
        return b->code < ZIN_AXIS_MAX && b->modifier < ZIN_AXIS_MAX &&
               b->code != b->modifier && b->curve < m->curve_count;
    default:
        return false;
    }
}

zin_status zin_map_bind(zin_map *m, const zin_binding *b)
{
    if (m == NULL || b == NULL || !binding_valid(m, b))
        return ZIN_ERR_ARGS;
    if (m->bind_count >= ZIN_BIND_MAX)
        return ZIN_ERR_FULL;
    m->binds[m->bind_count++] = *b;
    return ZIN_OK;
}

zin_status zin_map_set_active(zin_map *m, uint32_t mask)
{
    if (m == NULL || mask >= zin_ctx_bit(ZIN_CTX_COUNT))
        return ZIN_ERR_ARGS;
    m->active = mask;
    return ZIN_OK;
}

zin_status zin_raw_set(zin_raw *raw, unsigned button, bool down)
{
    if (raw == NULL || button >= ZIN_BUTTON_MAX)
        return ZIN_ERR_ARGS;
    uint64_t bit = UINT64_C(1) << (button % 64u);
    if (down)
        raw->buttons[button / 64u] |= bit;
    else
        raw->buttons[button / 64u] &= ~bit;
    return ZIN_OK;
}
